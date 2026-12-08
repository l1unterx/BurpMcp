import hashlib
import json
import re
import time
import zlib
import brotli
from .bridge import TrafficError

try:  # Standard library from Python 3.14; older interpreters report an explicit stub.
    from compression import zstd
except ImportError:  # pragma: no cover - depends on the interpreter version
    zstd = None

MAX_DECODE = 8 * 1024 * 1024
DECODE_ERRORS = (UnicodeError, zlib.error, brotli.error) + (
    (zstd.ZstdError,) if zstd else ()
)
# Media decoded as strict UTF-8 text in addition to text/*, *+json and *+xml. A body that is not
# valid UTF-8 (for example a multipart upload with a binary part) still becomes an explicit stub.
TEXT_MEDIA = {
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-www-form-urlencoded",
    "application/graphql",
    "application/x-ndjson",
    "application/jsonl",
    "application/csp-report",
    "application/yaml",
    "application/x-yaml",
    "application/x-amz-json-1.0",
    "application/x-amz-json-1.1",
    "multipart/form-data",
    "multipart/mixed",
    "multipart/related",
    "multipart/alternative",
}


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def size(value):
    return len(encoded(value).encode("utf-8"))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def header_values(message, name):
    return [v for k, v in (message.get("headers") or []) if k.lower() == name.lower()]


def media(message):
    values = header_values(message, "Content-Type")
    return values[0].split(";", 1)[0].strip().lower() if values else ""


def raw_args(r, direction, length=4096):
    return {
        "request_id": r["id"],
        "revision": r["revision"],
        "direction": direction,
        "offset": 0,
        "length": length,
    }


def inflate(data, encoding, deadline):
    out = bytearray()
    if encoding in ("gzip", "x-gzip", "deflate"):
        # RFC 9110 section 8.4.1.3: recipients treat x-gzip as gzip.
        obj = zlib.decompressobj(15 if encoding == "deflate" else 31)
        # One capped decode prevents expansion beyond the configured bound.
        out.extend(obj.decompress(data, MAX_DECODE + 1))
        if len(out) > MAX_DECODE or obj.unconsumed_tail:
            raise TrafficError("DECODE_LIMIT")
        if not obj.eof or obj.unused_data:
            raise TrafficError("DECODE_FAILED")
    elif encoding == "zstd" and zstd is not None:
        # An 8 MiB window cap bounds memory for untrusted frames; larger windows fail explicitly.
        obj = zstd.ZstdDecompressor(
            options={zstd.DecompressionParameter.window_log_max: 23}
        )
        out.extend(obj.decompress(data, max_length=MAX_DECODE + 1))
        if len(out) > MAX_DECODE or not (obj.eof or obj.needs_input):
            raise TrafficError("DECODE_LIMIT")
        if not obj.eof or obj.unused_data:
            raise TrafficError("DECODE_FAILED")
    elif encoding == "br":
        obj = brotli.Decompressor()
        pos = 0
        while pos < len(data) or not obj.can_accept_more_data():
            if time.monotonic() > deadline:
                raise TrafficError("DECODE_LIMIT")
            chunk = data[pos : pos + 4096] if obj.can_accept_more_data() else b""
            pos += len(chunk)
            out.extend(
                obj.process(
                    chunk, output_buffer_limit=min(65536, MAX_DECODE + 1 - len(out))
                )
            )
            if len(out) > MAX_DECODE:
                raise TrafficError("DECODE_LIMIT")
        if not obj.is_finished():
            raise TrafficError("DECODE_FAILED")
    else:
        raise TrafficError("UNSUPPORTED_CONTENT_ENCODING")
    if time.monotonic() > deadline:
        raise TrafficError("DECODE_LIMIT")
    return bytes(out)


def readable(bridge, r, direction):
    m = r[direction]
    stub = {
        "state": "stub",
        "content_type": media(m),
        "decoded_length": None,
        "decoded_sha256": None,
        "raw": raw_args(r, direction),
    }
    try:
        if m.get("state") != "available":
            raise TrafficError("RAW_BYTES_UNAVAILABLE")
        if not m.get("api_body_matches_raw_suffix"):
            raise TrafficError("BODY_DOMAIN_UNVERIFIED")
        if any(
            v.strip().lower() != "identity"
            for v in header_values(m, "Transfer-Encoding")
        ):
            raise TrafficError("TRANSFER_ENCODING_UNVERIFIED")
        offset, total = m.get("body_offset"), m.get("length")
        if offset is None or offset < 0 or offset > total:
            raise TrafficError("BODY_DOMAIN_UNVERIFIED")
        if total - offset > MAX_DECODE:
            raise TrafficError("DECODE_LIMIT")
        data = bridge.read(r, direction, offset, total - offset)
        deadline = time.monotonic() + 2
        encodings = ",".join(header_values(m, "Content-Encoding")).lower().split(",")
        for encoding in reversed(
            [x.strip() for x in encodings if x.strip() and x.strip() != "identity"]
        ):
            data = inflate(data, encoding, deadline)
        stub.update(decoded_length=len(data), decoded_sha256=digest(data))
        ct = media(m)
        if (
            data
            and ct
            and not (
                ct.startswith("text/")
                or ct.endswith(("+json", "+xml"))
                or ct in TEXT_MEDIA
            )
        ):
            raise TrafficError("BINARY_MEDIA")
        for value in header_values(m, "Content-Type"):
            match = re.search(r"charset\s*=\s*[\"']?([^;\s\"']+)", value, re.I)
            if match and match[1].lower() not in ("utf-8", "utf8", "us-ascii", "ascii"):
                raise TrafficError("UNSUPPORTED_CHARSET")
        text = data.decode("utf-8", errors="strict")
        if not ct and any(ord(c) < 32 and c not in "\r\n\t" for c in text):
            raise TrafficError("BINARY_MEDIA")
        return {
            "state": "text",
            "text": text,
            "decoded_length": len(data),
            "decoded_sha256": digest(data),
            "total_codepoints": len(text),
        }
    except DECODE_ERRORS:
        stub["reason"] = "DECODE_FAILED"
        return stub
    except TrafficError as e:
        if e.code in (
            "REVISION_UNAVAILABLE",
            "BURP_DISCONNECTED",
            "AUTH_FAILED",
            "BRIDGE_PROTOCOL_ERROR",
        ):
            raise
        stub["reason"] = e.code
        return stub


SECURITY = {
    "host",
    "origin",
    "referer",
    "content-type",
    "content-length",
    "transfer-encoding",
    "location",
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "authorization",
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "cookie",
    "set-cookie",
}


def summary_headers(m):
    pairs = []
    for name, value in m.get("headers") or []:
        key = name.lower()
        if key not in SECURITY and not key.startswith("x-"):
            continue
        # Summaries abbreviate credentials; burp_get returns the complete values.
        if key in ("authorization", "proxy-authorization"):
            scheme, _, credential = value.partition(" ")
            value = scheme + (
                " " + credential[:12] + ("..." if len(credential) > 12 else "")
                if scheme.lower() == "bearer"
                else " [present]"
            )
        elif key == "cookie":
            value = "; ".join(x.strip().split("=", 1)[0] for x in value.split(";"))
        elif key == "set-cookie":
            bits = value.split(";")
            allowed = {
                "domain",
                "path",
                "samesite",
                "max-age",
                "expires",
                "secure",
                "httponly",
            }
            value = (
                bits[0].split("=", 1)[0]
                + "; "
                + "; ".join(
                    x.strip()
                    for x in bits[1:]
                    if x.strip().split("=", 1)[0].lower() in allowed
                )
            )
        pairs.append([name, value])
    return pairs

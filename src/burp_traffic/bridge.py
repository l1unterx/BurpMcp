import base64
import binascii
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit
import httpx

# Stable extension error codes are short upper-case tokens; anything else is not echoed.
ERROR_CODE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")


class TrafficError(Exception):
    def __init__(self, code: str, **details):
        self.code, self.details = code, details
        super().__init__(code)


class Bridge:
    """Only loopback; ignore proxy environment; never redirect or log payloads."""

    def __init__(self, config: Path | None = None):
        self.config = config or Path(
            os.environ.get(
                "BURP_TRAFFIC_CONFIG",
                str(Path.home() / ".burp-traffic" / "bridge.json"),
            )
        )
        self.client = httpx.Client(
            timeout=15,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=2),
        )

    def endpoint(self):
        cfg = json.loads(self.config.read_text(encoding="utf-8"))
        if not (
            isinstance(cfg, dict)
            and isinstance(cfg.get("url"), str)
            and isinstance(cfg.get("token"), str)
        ):
            raise TrafficError("INVALID_CONFIGURATION")
        url = urlsplit(cfg["url"])
        if (
            url.scheme != "http"
            or url.hostname != "127.0.0.1"
            or not url.port
            or url.path
            or url.query
            or url.fragment
            or url.username
        ):
            raise TrafficError("INVALID_CONFIGURATION")
        return cfg["url"], cfg["token"]

    def call(self, route, args):
        try:
            base, token = self.endpoint()
            with self.client.stream(
                "POST",
                base + route,
                json=args,
                headers={"Authorization": "Bearer " + token},
            ) as response:
                if response.status_code == 401:
                    raise TrafficError("AUTH_FAILED")
                content = bytearray()
                for chunk in response.iter_bytes():
                    content.extend(chunk)
                    if len(content) > 32 * 1024 * 1024:
                        raise TrafficError("BRIDGE_PAYLOAD_TOO_LARGE")
            if response.status_code != 200:
                # Keep the extension's stable code (for example PAYLOAD_TOO_LARGE for an
                # oversized action) instead of collapsing every rejection into BRIDGE_ERROR.
                try:
                    code = json.loads(content).get("error")
                except (ValueError, AttributeError):
                    code = None
                if not (isinstance(code, str) and ERROR_CODE.fullmatch(code)):
                    code = "BRIDGE_ERROR"
                raise TrafficError(code)
            data = json.loads(content)
            if not isinstance(data, dict):
                raise TrafficError("BRIDGE_PROTOCOL_ERROR")
            if "error" in data:
                raise TrafficError(data["error"])
            return data
        except TrafficError:
            raise
        except (OSError, ValueError, KeyError, httpx.HTTPError):
            raise TrafficError("BURP_DISCONNECTED") from None

    def status(self):
        return self.call("/status", {})

    def records(self):
        args, rows, size = {}, [], 0
        self.last_coverage = {}
        while True:
            page = self.call("/snapshot", args)
            if not args:
                self.last_coverage = page.get(
                    "coverage", {"capture_coverage": "unknown; reload extension"}
                )
            size += len(json.dumps(page))
            if size > 32 * 1024 * 1024:
                raise TrafficError(
                    "QUERY_TOO_LARGE",
                    recovery="Narrow Burp history or raise the documented local metadata limit",
                )
            rows.extend(page["items"])
            if page["next_offset"] is None:
                return rows
            args = {"cursor": page["cursor"], "offset": page["next_offset"]}

    def record(self, record_id, revision=None):
        return self.call("/record", {"id": record_id, "revision": revision})

    def read(self, record, direction, offset, length):
        result = bytearray()
        total = record[direction].get("length")
        if total is None:
            raise TrafficError("RAW_BYTES_UNAVAILABLE")
        end = min(total, offset + length)
        while offset < end:
            data = self.call(
                "/range",
                {
                    "id": record["id"],
                    "revision": record["revision"],
                    "direction": direction,
                    "offset": offset,
                    "length": min(end - offset, 524288),
                },
            )
            try:
                chunk = base64.b64decode(data["base64"], validate=True)
            except (KeyError, TypeError, binascii.Error):
                raise TrafficError("BRIDGE_PROTOCOL_ERROR") from None
            if (
                not chunk
                or data.get("revision") != record["revision"]
                or len(chunk) > end - offset
            ):
                raise TrafficError("BRIDGE_PROTOCOL_ERROR")
            result.extend(chunk)
            offset += len(chunk)
        return bytes(result)

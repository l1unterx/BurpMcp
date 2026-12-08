"""Deterministic synthetic traffic. No real accounts, tokens, or targets."""

import base64
import copy
import gzip
from .bridge import TrafficError
from .render import digest


def message(raw):
    if raw is None:
        return {"state": "unavailable"}
    prelude, sep, body = raw.partition(b"\r\n\r\n")
    headers = []
    for line in prelude.split(b"\r\n")[1:]:
        if b":" in line:
            name, value = line.split(b":", 1)
            headers.append([name.decode("ascii"), value.lstrip(b" ").decode("latin1")])
    return {
        "state": "available",
        "length": len(raw),
        "sha256": digest(raw),
        "protocol": "HTTP/1.1",
        "body_offset": len(prelude) + len(sep),
        "api_body_matches_raw_suffix": bool(sep),
        "api_body_length": len(body),
        "api_body_sha256": digest(body),
        "headers": headers,
    }


def record(
    n,
    path,
    request,
    response,
    timestamp=None,
    scope=True,
    host="example.test",
    revision=1,
):
    return {
        "id": "demo:" + str(n),
        "source_id": n,
        "revision": revision,
        "capture_stage": "synthetic_api_bytes",
        "timestamp_source": "synthetic",
        "timestamp": timestamp or f"2026-01-01T00:00:{n % 60:02d}.000000001Z",
        "method": request.split(b" ", 1)[0].decode("ascii"),
        "path": path,
        "url": "https://" + host + path,
        "service": {"scheme": "https", "host": host, "port": 443},
        "in_scope": scope,
        "status": int(response.split(b" ", 2)[1]) if response else None,
        "request": message(request),
        "response": message(response),
        "request_sent_at": None,
        "response_completed_at": None,
        "duration_ms": None,
    }


class DemoBridge:
    def __init__(self):
        self.rows, self.raws = {}, {}
        for i, path in enumerate(
            (
                "/login",
                "/api/resources",
                "/api/resources/42?owner=alice&owner=bob",
                "/api/resources/42",
                "/redirect",
                "/binary",
                "/pending",
            ),
            1,
        ):
            user = "alice" if i < 4 else "bob"
            body = (
                ('{"username":"' + user + '","password":"synthetic-password"}').encode()
                if i == 1
                else b""
            )
            req = (
                f"{'POST' if i == 1 else 'GET'} {path} HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer synthetic-{user}-token\r\nCookie: session=synthetic-{user}; csrf=synthetic-csrf\r\nX-Role: user\r\nX-Role: duplicate\r\nContent-Type: application/json\r\n\r\n"
            ).encode() + body
            payload = (
                '{"owner":"alice","data":"' + "sample-value " * 3000 + '"}'
            ).encode()
            status = (
                b"403 Forbidden" if i == 4 else b"302 Found" if i == 5 else b"200 OK"
            )
            if i == 6:
                resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n\xff\x00\x80"
            elif i == 7:
                resp = None
            else:
                resp = (
                    b"HTTP/1.1 "
                    + status
                    + b"\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nSet-Cookie: session=synthetic-rotated; HttpOnly; Secure; SameSite=Lax\r\nLocation: /api/resources\r\n\r\n"
                    + gzip.compress(payload, mtime=0)
                )
            self.add(record(i, path, req, resp), req, resp)

    def add(self, r, req, resp):
        self.rows[(r["id"], r["revision"])] = copy.deepcopy(r)
        self.raws[(r["id"], r["revision"], "request")] = req
        self.raws[(r["id"], r["revision"], "response")] = resp

    def status(self):
        return {
            "session": "demo",
            "record_count": len(self.rows),
            "capture": "synthetic",
            "import_complete": True,
        }

    def records(self):
        self.last_coverage = {
            "capture": "synthetic",
            "import_complete": True,
            "source_history_outside_window": 0,
            "evictions": 0,
            "scan_errors": 0,
            "tool_capture_drops": 0,
        }
        latest = {}
        for r in self.rows.values():
            if r["id"] not in latest or r["revision"] > latest[r["id"]]["revision"]:
                latest[r["id"]] = r
        return copy.deepcopy(list(latest.values()))

    def record(self, record_id, revision=None):
        if revision is None:
            candidates = [r for (i, v), r in self.rows.items() if i == record_id]
            if not candidates:
                raise TrafficError("REQUEST_NOT_FOUND")
            return copy.deepcopy(max(candidates, key=lambda r: r["revision"]))
        if (record_id, revision) not in self.rows:
            raise TrafficError("REVISION_UNAVAILABLE")
        return copy.deepcopy(self.rows[(record_id, revision)])

    def read(self, r, direction, offset, length):
        raw = self.raws.get((r["id"], r["revision"], direction))
        if raw is None:
            raise TrafficError("RAW_BYTES_UNAVAILABLE")
        return raw[offset : offset + length]

    def fixture(self):
        return [
            {
                "metadata": r,
                "request": base64.b64encode(self.raws[(i, v, "request")]).decode(),
                "response": base64.b64encode(self.raws[(i, v, "response")]).decode()
                if self.raws[(i, v, "response")] is not None
                else None,
            }
            for (i, v), r in self.rows.items()
        ]

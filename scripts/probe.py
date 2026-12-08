"""Controlled local fixture and live Montoya verification. Never prints traffic bodies."""

import argparse
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from burp_traffic.bridge import Bridge
from burp_traffic.render import digest, readable

PLAIN = b'{"probe":"synthetic-gzip-fixture","token":"synthetic-only"}'
COMPRESSED = gzip.compress(PLAIN, mtime=0)


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/probe-gzip":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(COMPRESSED)))
        self.end_headers()
        self.wfile.write(COMPRESSED)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["serve", "verify"])
    args = parser.parse_args()
    if args.action == "serve":
        print(
            "Synthetic fixture ready at http://127.0.0.1:8765/probe-gzip; visit through Burp browser."
        )
        with HTTPServer(("127.0.0.1", 8765), Fixture) as server:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        return
    bridge = Bridge()
    rows = [
        r
        for r in bridge.records()
        if r.get("path") == "/probe-gzip"
        and r["service"]["host"] == "127.0.0.1"
        and r["service"]["port"] == 8765
        and r["response"].get("state") == "available"
    ]
    if not rows:
        raise SystemExit(
            "No captured synthetic response found. Load extension and visit fixture through Burp first."
        )
    r = max(rows, key=lambda x: x["revision"])
    m = r["response"]
    offset = m.get("body_offset")
    raw = bridge.read(r, "response", 0, m["length"])
    body = readable(bridge, r, "response")
    result = {
        "capture_stage": r["capture_stage"],
        "raw_length": len(raw),
        "raw_sha256": digest(raw),
        "api_body_matches_raw_suffix": m.get("api_body_matches_raw_suffix"),
        "api_body_length": m.get("api_body_length"),
        "api_body_sha256": m.get("api_body_sha256"),
        "compressed_fixture_sha256": digest(COMPRESSED),
        "raw_body_matches_fixture": offset is not None and raw[offset:] == COMPRESSED,
        "readable_matches_fixture": body.get("text") == PLAIN.decode(),
        "decode_reason": body.get("reason"),
    }
    print(json.dumps(result, indent=2))
    if not all(
        result[k]
        for k in (
            "api_body_matches_raw_suffix",
            "raw_body_matches_fixture",
            "readable_matches_fixture",
        )
    ):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

"""Regression tests for adapter robustness fixes. Synthetic data and in-process doubles only."""

import gzip
import json

import httpx
import pytest

from burp_traffic import render
from burp_traffic.bridge import Bridge, TrafficError
from burp_traffic.demo import DemoBridge, record
from burp_traffic.render import summary_headers
from burp_traffic.service import Service


class RecordingBridge:
    def __init__(self):
        self.calls = []

    def call(self, path, data):
        self.calls.append((path, data))
        return {"state": "queued"}


def add_response(bridge, n, response):
    request = b"GET /item HTTP/1.1\r\nHost: example.test\r\n\r\n"
    bridge.add(record(n, "/item", request, response), request, response)


def response_body(service, n):
    out = service.call(
        "burp_get", {"request_id": f"demo:{n}", "parts": ["response_body"]}
    )
    return out["messages"]["response"]["body"]


def mock_bridge(tmp_path, handler):
    cfg = tmp_path / "bridge.json"
    cfg.write_text(json.dumps({"url": "http://127.0.0.1:9", "token": "synthetic"}))
    bridge = Bridge(cfg)
    bridge.client = httpx.Client(transport=httpx.MockTransport(handler))
    return bridge


def test_unparseable_record_timestamp_is_unknown_not_fatal():
    bridge = DemoBridge()
    # A second-level offset is valid for some historical zones but outside the strict query format.
    bridge.rows[("demo:2", 1)]["timestamp"] = "2026-01-01T00:00:00+05:30:15"
    service = Service(bridge)
    listing = service.call("burp_list", {})
    assert "error" not in listing and listing["items"][-1]["id"] == "demo:2"
    ranged = service.call("burp_list", {"since": "2020-01-01T00:00:00Z"})
    assert ranged["counts"]["unknown_timestamp_excluded"] == 1
    assert "demo:2" not in [r["id"] for r in ranged["items"]]


def test_missing_service_does_not_break_listing():
    bridge = DemoBridge()
    bridge.rows[("demo:1", 1)]["service"] = None
    service = Service(bridge)
    assert len(service.call("burp_list", {})["items"]) == 7
    hosts = service.call("burp_list", {"host": "example.test"})["items"]
    assert [r["id"] for r in hosts] == [f"demo:{n}" for n in range(2, 8)]


@pytest.mark.parametrize(
    "status,content,code",
    [
        (413, b'{"error":"PAYLOAD_TOO_LARGE"}', "PAYLOAD_TOO_LARGE"),
        (403, b'{"error":"INVALID_ORIGIN"}', "INVALID_ORIGIN"),
        (401, b'{"error":"AUTH_FAILED"}', "AUTH_FAILED"),
        # Free text is never echoed as an error code.
        (400, b'{"error":"synthetic secret text"}', "BRIDGE_ERROR"),
        (500, b"not json", "BRIDGE_ERROR"),
    ],
)
def test_bridge_keeps_extension_error_codes(tmp_path, status, content, code):
    bridge = mock_bridge(
        tmp_path, lambda request: httpx.Response(status, content=content)
    )
    with pytest.raises(TrafficError) as raised:
        bridge.status()
    assert raised.value.code == code


@pytest.mark.parametrize(
    "cfg", [[], {"url": 5, "token": "x"}, {"url": "http://127.0.0.1:9"}]
)
def test_malformed_configuration_is_reported(tmp_path, cfg):
    path = tmp_path / "bridge.json"
    path.write_text(json.dumps(cfg))
    with pytest.raises(TrafficError, match="INVALID_CONFIGURATION"):
        Bridge(path).status()


def test_malformed_range_chunk_is_a_protocol_error(tmp_path):
    bridge = mock_bridge(
        tmp_path,
        lambda request: httpx.Response(200, json={"base64": "!!!", "revision": 1}),
    )
    record_meta = {"id": "synthetic", "revision": 1, "request": {"length": 4}}
    with pytest.raises(TrafficError, match="BRIDGE_PROTOCOL_ERROR"):
        bridge.read(record_meta, "request", 0, 4)


@pytest.mark.parametrize(
    "expiration,accepted",
    [
        ("2026-12-31T23:59:59Z", True),
        ("2026-12-31T23:59:59.123+01:00", True),
        ("2026-12-31T23:59Z", True),
        ("2026-12-31 23:59:59Z", False),
        ("2026-12-31T23:59:59", False),
        ("2026-13-01T00:00:00Z", False),
        ("tomorrow", False),
    ],
)
def test_cookie_expiration_validated_before_bridge(expiration, accepted):
    bridge = RecordingBridge()
    out = Service(bridge).call(
        "burp_cookie_jar",
        {
            "action": "set",
            "operation_id": "cookie-0001",
            "name": "sid",
            "value": "synthetic",
            "domain": "example.test",
            "expiration": expiration,
        },
    )
    assert ("error" not in out) == accepted
    assert len(bridge.calls) == int(accepted)


def test_site_map_and_issue_prefix_filters():
    bridge = RecordingBridge()
    service = Service(bridge)
    service.call("burp_site_map", {"url_prefix": "https://example.test/api/"})
    assert bridge.calls[-1][1]["args"]["url_prefix"] == "https://example.test/api/"
    service.call("burp_issues", {"url_prefix": "https://example.test/"})
    assert bridge.calls[-1][1]["args"]["url_prefix"] == "https://example.test/"
    calls = len(bridge.calls)
    # Organizer has no prefix filter in Burp's API, so the argument is rejected, not ignored.
    out = service.call("burp_organizer", {"url_prefix": "https://example.test/"})
    assert out["error"]["code"] == "INVALID_ARGUMENT" and len(bridge.calls) == calls


def test_multipart_and_x_gzip_bodies_are_readable():
    bridge = DemoBridge()
    form = (
        b'--b\r\nContent-Disposition: form-data; name="q"\r\n\r\nsynthetic\r\n--b--\r\n'
    )
    multipart = (
        b"HTTP/1.1 200 OK\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n"
    )
    add_response(bridge, 8, multipart + form)
    add_response(
        bridge,
        9,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: x-gzip\r\n\r\n"
        + gzip.compress(b"synthetic-x-gzip"),
    )
    binary = b"--b\r\nContent-Type: application/octet-stream\r\n\r\n\xff\xfe\x00\r\n--b--\r\n"
    add_response(bridge, 10, multipart + binary)
    service = Service(bridge)
    assert response_body(service, 8)["text"] == form.decode()
    assert response_body(service, 9)["text"] == "synthetic-x-gzip"
    # Binary parts still fail strict UTF-8 and stay an explicit stub with raw arguments.
    stub = response_body(service, 10)
    assert stub["reason"] == "DECODE_FAILED" and stub["raw"]["direction"] == "response"


@pytest.mark.skipif(
    getattr(render, "zstd", None) is None, reason="interpreter lacks compression.zstd"
)
def test_zstd_bodies_are_readable_and_bounded():
    zstd = render.zstd
    bridge = DemoBridge()
    prefix = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: zstd\r\n\r\n"
    add_response(bridge, 8, prefix + zstd.compress(b'{"synthetic":"zstd"}'))
    add_response(bridge, 9, prefix + zstd.compress(b"x" * (9 * 1024 * 1024)))
    add_response(bridge, 10, prefix + zstd.compress(b"truncated" * 100)[:-4])
    service = Service(bridge)
    assert response_body(service, 8)["text"] == '{"synthetic":"zstd"}'
    limited = response_body(service, 9)
    assert limited["reason"] == "DECODE_LIMIT" and limited["decoded_sha256"] is None
    assert response_body(service, 10)["reason"] == "DECODE_FAILED"


def test_security_view_keeps_cors_and_abbreviates_proxy_credentials():
    credential = "c3ludGhldGljOnNlY3JldA=="
    pairs = summary_headers(
        {
            "headers": [
                ["Proxy-Authorization", "Basic " + credential],
                ["Access-Control-Allow-Origin", "https://synthetic.example"],
                ["Access-Control-Allow-Credentials", "true"],
                ["WWW-Authenticate", 'Bearer realm="synthetic"'],
                ["User-Agent", "noise"],
            ]
        }
    )
    assert ["Proxy-Authorization", "Basic [present]"] in pairs
    assert ["Access-Control-Allow-Origin", "https://synthetic.example"] in pairs
    assert ["Access-Control-Allow-Credentials", "true"] in pairs
    assert ["WWW-Authenticate", 'Bearer realm="synthetic"'] in pairs
    assert "User-Agent" not in [name for name, _ in pairs]
    assert credential not in json.dumps(pairs)


def test_oversized_selection_suggests_every_single_part_call():
    bridge = DemoBridge()
    request = b"POST /upload HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n" + b"x" * 4096
    bridge.add(record(8, "/upload", request, None), request, None)
    out = Service(bridge).call(
        "burp_get",
        {"request_id": "demo:8", "parts": ["full"], "max_output_bytes": 1024},
    )
    error = out["error"]
    assert error["code"] == "PAYLOAD_TOO_LARGE"
    assert [call["parts"] for call in error["single_part_calls"]] == [
        ["request_headers"],
        ["request_body"],
        ["response_headers"],
        ["response_body"],
    ]
    # No range suggestion for the direction whose bytes were never captured.
    assert set(error["raw_ranges"]) == {"request"}

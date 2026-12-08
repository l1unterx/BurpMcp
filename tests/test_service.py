import base64
import gzip
import json
import pytest
from burp_traffic.demo import DemoBridge, record
from burp_traffic.service import Service, timestamp
from burp_traffic.render import digest, size


@pytest.fixture
def setup():
    bridge = DemoBridge()
    return bridge, Service(bridge)


def test_exact_credentials_and_duplicate_headers(setup):
    b, s = setup
    out = s.call(
        "burp_get",
        {
            "request_id": "demo:3",
            "parts": ["request_headers"],
            "headers": ["Authorization", "Cookie", "X-Role"],
        },
    )
    hs = out["messages"]["request"]["headers"]
    assert ["Authorization", "Bearer synthetic-alice-token"] in hs
    assert [v for k, v in hs if k == "X-Role"] == ["user", "duplicate"]
    assert out["messages"]["request"]["target"].endswith("owner=alice&owner=bob")
    raw = s.call("burp_get", {"request_id": "demo:3", "parts": ["full"], "mode": "raw"})
    for d in ("request", "response"):
        assert (
            base64.b64decode(raw["messages"][d]["base64"]) == b.raws[("demo:3", 1, d)]
        )


def test_unicode_pagination_and_final_flags(setup):
    b, s = setup
    req = b"GET /unicode HTTP/1.1\r\n\r\n"
    text = 'hello\r\n"\\\U0001f680\u0633\u0644\u0627\u0645' * 2500
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + text.encode()
    b.add(record(8, "/unicode", req, resp), req, resp)
    offset = 0
    chunks = []
    while True:
        out = s.call(
            "burp_get",
            {
                "request_id": "demo:8",
                "revision": 1,
                "parts": ["response_body"],
                "offset": offset,
                "max_output_bytes": 2048,
            },
        )
        assert size(out) <= 2048
        body = out["messages"]["response"]["body"]
        chunks.append(body["text"])
        if body["next_offset"] is None:
            assert not body["complete_body"] and not body["truncated"]
            break
        assert body["next_offset"] > offset
        offset = body["next_offset"]
    assert "".join(chunks) == text


def test_raw_ranges_and_overflow(setup):
    b, s = setup
    raw = b.raws[("demo:1", 1, "request")]
    chunks = []
    for offset in range(0, len(raw), 37):
        out = s.call(
            "burp_get_raw_range",
            {
                "request_id": "demo:1",
                "revision": 1,
                "direction": "request",
                "offset": offset,
                "length": 37,
            },
        )
        data = base64.b64decode(out["base64"])
        assert digest(data) == out["chunk_sha256"]
        chunks.append(data)
    assert b"".join(chunks) == raw
    out = s.call(
        "burp_get",
        {"request_id": "demo:1", "parts": ["full"], "max_output_bytes": 1024},
    )
    assert out["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_timestamp_precision_and_snapshot(setup):
    b, s = setup
    assert timestamp("2026-01-01T03:30:00.000000001+03:30") == timestamp(
        "2026-01-01T00:00:00.000000001Z"
    )
    assert timestamp("2026-01-01T00:00:00.000000002Z") > timestamp(
        "2026-01-01T00:00:00.000000001Z"
    )
    page = s.call("burp_list", {"limit": 2})
    assert [r["id"] for r in page["items"]] == ["demo:1", "demo:2"]
    req = b"GET /new HTTP/1.1\r\n\r\n"
    b.add(record(9, "/new", req, None, timestamp="2025-01-01T00:00:00Z"), req, None)
    page2 = s.call("burp_list", {"cursor": page["next_cursor"], "limit": 2})
    assert [r["id"] for r in page2["items"]] == ["demo:3", "demo:4"]
    assert (
        s.call("burp_list", {"since": "2026-01-01T00:00:00"})["error"]["code"]
        == "INVALID_TIME_RANGE"
    )
    assert (
        s.call("burp_list", {"cursor": page["next_cursor"], "host": "new"})["error"][
            "code"
        ]
        == "INVALID_ARGUMENT"
    )


def test_search_scope_binary_missing(setup):
    b, s = setup
    assert (
        len(
            s.call(
                "burp_list",
                {"body_contains": {"text": "owner", "direction": "response"}},
            )["items"]
        )
        == 5
    )
    result = s.call(
        "burp_list", {"body_contains": {"text": "not-here", "direction": "response"}}
    )
    assert not result["search_complete"] and result["counts"]["skipped"] == 2
    out = s.call("burp_get", {"request_id": "demo:6", "parts": ["response_body"]})
    assert out["messages"]["response"]["body"]["reason"] == "BINARY_MEDIA"
    assert "base64" not in json.dumps(out)
    out = s.call("burp_get", {"request_id": "demo:7", "parts": ["response_body"]})
    assert out["messages"]["response"]["state"] == "unavailable"
    for r in b.rows.values():
        r["in_scope"] = False
    assert s.call("burp_list", {})["empty_reason"] == "scope_exclusion"
    assert len(s.call("burp_list", {"scope_only": False})["items"]) == 7


def test_validation_does_not_echo_secrets(setup):
    b, s = setup
    invalid = [
        {"request_id": "secret-token", "parts": ["full", "request_body"]},
        {"request_id": "secret-token", "parts": ["request_body"], "offset": 5},
        {
            "request_id": "secret-token",
            "parts": ["request_headers"],
            "revision": 1,
            "offset": 3,
        },
    ]
    for args in invalid:
        out = s.call("burp_get", args)
        assert out["error"][
            "code"
        ] == "INVALID_ARGUMENT" and "secret-token" not in json.dumps(out)


def test_revision_expiry_and_empty_eof(setup):
    b, s = setup
    req = b"GET /empty HTTP/1.1\r\n\r\n"
    resp = b"HTTP/1.1 204 No Content\r\n\r\n"
    b.add(record(8, "/empty", req, resp), req, resp)
    out = s.call("burp_get", {"request_id": "demo:8", "parts": ["response_body"]})
    assert out["messages"]["response"]["body"]["complete_body"]
    assert (
        s.call(
            "burp_get",
            {
                "request_id": "demo:8",
                "revision": 2,
                "parts": ["response_body"],
                "offset": 1,
            },
        )["error"]["code"]
        == "REVISION_UNAVAILABLE"
    )
    assert (
        s.call(
            "burp_get_raw_range",
            {
                "request_id": "demo:8",
                "revision": 1,
                "direction": "response",
                "offset": len(resp),
                "length": 1,
            },
        )["byte_count"]
        == 0
    )


@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate"])
def test_compression_and_limits(setup, encoding):
    import brotli
    import zlib

    b, s = setup
    data = b"token=synthetic-secret&owner=alice"
    compressed = {
        "gzip": gzip.compress,
        "br": brotli.compress,
        "deflate": zlib.compress,
    }[encoding](data)
    req = b"GET / HTTP/1.1\r\n\r\n"
    resp = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: "
        + encoding.encode()
        + b"\r\n\r\n"
        + compressed
    )
    b.add(record(8, "/", req, resp), req, resp)
    out = s.call("burp_get", {"request_id": "demo:8", "parts": ["response_body"]})
    assert out["messages"]["response"]["body"]["text"] == data.decode()


def test_minimal_has_no_headers_and_smaller_than_raw(setup):
    b, s = setup
    listing = s.call("burp_list", {})
    assert all("headers" not in r for r in listing["items"])
    raw = sum(
        size(
            s.call(
                "burp_get", {"request_id": r["id"], "mode": "raw", "parts": ["full"]}
            )
        )
        for r in b.records()
    )
    assert size(listing) < raw


def test_expansion_limit_and_transfer_stub(setup):
    b, s = setup
    req = b"GET / HTTP/1.1\r\n\r\n"
    resp = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\n"
        + gzip.compress(b"x" * (9 * 1024 * 1024))
    )
    b.add(record(8, "/", req, resp), req, resp)
    out = s.call("burp_get", {"request_id": "demo:8", "parts": ["response_body"]})
    body = out["messages"]["response"]["body"]
    assert body["reason"] == "DECODE_LIMIT" and body["decoded_sha256"] is None
    resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n"
    b.add(record(9, "/", req, resp), req, resp)
    assert (
        s.call("burp_get", {"request_id": "demo:9", "parts": ["response_body"]})[
            "messages"
        ]["response"]["body"]["reason"]
        == "TRANSFER_ENCODING_UNVERIFIED"
    )


def test_large_request_and_snapshot_eviction(setup):
    b, s = setup
    body = json.dumps({"password": "synthetic-only", "content": "x" * 30000}).encode()
    req = b"POST /large HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + body
    resp = b"HTTP/1.1 200 OK\r\n\r\n"
    b.add(record(8, "/large", req, resp), req, resp)
    out = s.call(
        "burp_get",
        {"request_id": "demo:8", "parts": ["request_body"], "max_output_bytes": 65536},
    )
    assert out["messages"]["request"]["body"]["text"].encode() == body
    out = s.call(
        "burp_get",
        {
            "request_id": "demo:8",
            "parts": ["full"],
            "mode": "raw",
            "max_output_bytes": 65536,
        },
    )
    assert base64.b64decode(out["messages"]["request"]["base64"]) == req
    page = s.call("burp_list", {"limit": 1})
    del b.rows[("demo:2", 1)]
    assert (
        s.call("burp_list", {"cursor": page["next_cursor"]})["error"]["code"]
        == "CURSOR_EXPIRED"
    )


def test_source_time_order_not_response_order_and_unknown_last(setup):
    b, s = setup
    b.rows[("demo:1", 1)]["response_completed_at"] = "2026-01-01T00:01:00Z"
    b.rows[("demo:2", 1)]["response_completed_at"] = "2026-01-01T00:00:03Z"
    b.rows[("demo:3", 1)]["timestamp"] = None
    rows = s.call("burp_list", {"view": "full_metadata"})["items"]
    assert (
        rows[0]["id"] == "demo:1"
        and rows[1]["id"] == "demo:2"
        and rows[-1]["id"] == "demo:3"
    )
    assert rows[0]["metadata"]["response_completed_at"] == "2026-01-01T00:01:00Z"


def test_search_duplicate_header_and_encoded_query(setup):
    b, s = setup
    assert (
        len(
            s.call(
                "burp_list",
                {
                    "header_contains": {
                        "name": "X-Role",
                        "value_contains": "duplicate",
                        "direction": "request",
                    }
                },
            )["items"]
        )
        == 7
    )
    b.rows[("demo:3", 1)]["path"] = "/resource?owner=alice%2Bbob"
    assert len(s.call("burp_list", {"path_contains": "alice%2Bbob"})["items"]) == 1
    assert not s.call("burp_list", {"path_contains": "alice+bob"})["items"]
    assert not s.call("burp_list", {"method": "get"})["items"]

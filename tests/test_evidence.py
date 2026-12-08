import base64
import json

import pytest

from burp_traffic.bridge import TrafficError
from burp_traffic.demo import DemoBridge, record
from burp_traffic.evidence import JsonIndex
from burp_traffic.render import size
from burp_traffic.service import Service


def fixture(body, content_type="application/json"):
    bridge = DemoBridge()
    request = b"GET /evidence HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = (
        f"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\r\n".encode()
        + body.encode()
    )
    bridge.add(record(8, "/evidence", request, response), request, response)
    return bridge, Service(bridge), response


def extraction(service, **args):
    return service.call("burp_extract", {"request_id": "demo:8", "revision": 1, **args})


def test_duplicate_json_values_are_explicit_and_exact():
    text = '{"token":"first","token":"second","number":1.2300e+007,"big":123456789012345678901234567890,"escaped":"\\u0061"}'
    bridge, service, raw = fixture(text)
    ambiguous = extraction(service, selector="json", pointer="/token")
    assert ambiguous["error"]["code"] == "AMBIGUOUS_JSON_POINTER"
    assert ambiguous["error"]["occurrences"] == 2
    for occurrence, value in enumerate(('"first"', '"second"')):
        out = extraction(
            service, selector="json", pointer="/token", occurrence=occurrence
        )
        assert out["text"] == value
        assert out["occurrences"] == 2
    for pointer, value in (
        ("/number", "1.2300e+007"),
        ("/big", "123456789012345678901234567890"),
        ("/escaped", '"\\u0061"'),
    ):
        assert extraction(service, selector="json", pointer=pointer)["text"] == value
    full = service.call(
        "burp_get",
        {"request_id": "demo:8", "revision": 1, "parts": ["full"], "mode": "raw"},
    )
    assert base64.b64decode(full["messages"]["response"]["base64"]) == raw
    assert bridge.raws[("demo:8", 1, "response")] == raw


def test_index_pages_every_array_element_and_duplicate_parent():
    text = '{"a":{"secret":1},"a":{"secret":2},"rows":[{}, {"late":"synthetic-secret"}],"a/b":{"~key":true}}'
    _, service, _ = fixture(text)
    rows, offset = [], 0
    while True:
        out = extraction(
            service,
            selector="json_index",
            offset=offset,
            limit=2,
            max_output_bytes=1024,
        )
        assert size(out) <= 1024
        assert "synthetic-secret" not in json.dumps(out)
        rows.extend(out["items"])
        if out["next_offset"] is None:
            assert not out["complete"]
            break
        assert out["next_offset"] > offset
        offset = out["next_offset"]
    assert len(rows) == out["total_items"]
    assert "/rows/1/late" in [n["pointer"] for n in rows]
    assert len([n for n in rows if n["pointer"] == "/a/secret"]) == 2
    assert (
        extraction(service, selector="json", pointer="/a/secret")["error"]["code"]
        == "AMBIGUOUS_JSON_POINTER"
    )
    assert extraction(service, selector="json", pointer="/a~1b/~0key")["text"] == "true"


def test_large_unicode_value_pages_reconstruct_original_lexeme():
    text = json.dumps(
        {"value": '\\"\U0001f680\u0633\u0644\u0627\u0645' * 2000}, ensure_ascii=False
    )
    _, service, _ = fixture(text)
    offset, chunks = 0, []
    while True:
        out = extraction(
            service,
            selector="json",
            pointer="/value",
            offset=offset,
            max_output_bytes=1024,
        )
        assert size(out) <= 1024
        chunks.append(out["text"])
        if out["next_offset"] is None:
            break
        assert out["next_offset"] > offset
        offset = out["next_offset"]
    assert "".join(chunks) == text[out["source_start"] : out["source_end"]]
    assert not out["complete"]


def test_literal_search_overlaps_tail_and_budget_do_not_skip_hits():
    text = "prefix" * 10000 + "aaaa" + " tail-marker"
    _, service, _ = fixture(text, "text/plain")
    offset, hits = 0, []
    while True:
        out = extraction(
            service,
            selector="search",
            query="aa",
            context=0,
            limit=1,
            offset=offset,
            max_output_bytes=1024,
        )
        hits.extend(item["match_offset"] for item in out["items"])
        if out["next_offset"] is None:
            break
        offset = out["next_offset"]
    assert hits == [60000, 60001, 60002]
    assert extraction(service, selector="search", query="tail-marker")["items"][0][
        "text"
    ].endswith("tail-marker")
    too_large = extraction(
        service, selector="search", query="prefix", context=1000, max_output_bytes=1024
    )
    assert too_large["error"]["code"] == "OUTPUT_BUDGET_TOO_SMALL"


@pytest.mark.parametrize(
    "text",
    [
        '{"a":1,}',
        "[1,]",
        "[01]",
        '{"a":NaN}',
        "true false",
        '"unterminated',
        '{"a":}',
        "",
        "\ufeff{}",
    ],
)
def test_malformed_json_never_succeeds_with_partial_index(text):
    _, service, _ = fixture(text)
    out = extraction(service, selector="json_index")
    assert out["error"]["code"] == "JSON_UNAVAILABLE"
    assert "items" not in out


def test_json_index_limits_and_valid_scalar_roots():
    with pytest.raises(TrafficError, match="JSON_INDEX_LIMIT"):
        JsonIndex("[" * 98 + "0" + "]" * 98)
    for text in (
        "{}",
        "[]",
        "null",
        "true",
        "false",
        "1.02e-99",
        '"\\ud800"',
        '{"": [0, -1, 1.2, "x"]}',
    ):
        index = JsonIndex(text)
        assert index.nodes[0]["start"] == 0
        assert index.nodes[0]["end"] == len(text)
        for node in index.nodes:
            json.loads(text[node["start"] : node["end"]])


def test_binary_missing_and_expired_evidence_are_not_negative_matches():
    service = Service(DemoBridge())
    for ident, reason in (
        ("demo:6", "BINARY_MEDIA"),
        ("demo:7", "RAW_BYTES_UNAVAILABLE"),
    ):
        out = service.call(
            "burp_extract",
            {
                "request_id": ident,
                "revision": 1,
                "selector": "search",
                "query": "secret",
            },
        )
        assert out["body"]["reason"] == reason
        assert not out["complete"] and "items" not in out
    out = service.call(
        "burp_extract",
        {"request_id": "demo:3", "revision": 2, "selector": "json_index"},
    )
    assert out["error"]["code"] == "REVISION_UNAVAILABLE"
    out = service.call(
        "burp_extract",
        {
            "request_id": "demo:3",
            "revision": 1,
            "selector": "json",
            "pointer": "/owner",
        },
    )
    assert out["text"] == '"alice"'  # gzip fixture is decoded locally


def test_compare_preserves_header_duplicates_and_reports_unavailable_bodies():
    bridge, service, _ = fixture("{}")
    request = b"GET /evidence HTTP/1.1\r\n\r\n"
    response = b'HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nSet-Cookie: one=synthetic\r\nSet-Cookie: two=synthetic\r\n\r\n{"changed":true}'
    bridge.add(record(9, "/evidence", request, response), request, response)
    args = {
        "a": {"request_id": "demo:8", "revision": 1},
        "b": {"request_id": "demo:9", "revision": 1},
    }
    out = service.call("burp_compare", args)
    assert out["raw_equal"] is False and out["decoded_body_equal"] is False
    assert out["status"] == [200, 403]
    assert out["items"] == [
        {"header": "set-cookie", "a": [], "b": ["one=synthetic", "two=synthetic"]}
    ]
    missing = service.call(
        "burp_compare", {**args, "b": {"request_id": "demo:7", "revision": 1}}
    )
    assert missing["raw_equal"] is None and missing["decoded_body_equal"] is None
    assert missing["headers_available"] is False


def test_history_filters_before_paging_and_snapshot_coverage():
    bridge, service, _ = fixture("{}")
    # The desired path is not in the most recent 20 host records.
    for n in range(9, 40):
        req = b"GET /noise HTTP/1.1\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\n\r\n"
        bridge.add(record(n, "/noise", req, resp), req, resp)
    out = service.call("burp_list", {"path_exact": "/evidence", "limit": 1})
    assert [r["id"] for r in out["items"]] == ["demo:8"]
    page = service.call("burp_list", {"limit": 2})
    assert page["page_start"] == 0 and page["page_end"] == 2
    assert not page["coverage"]["whole_project_complete"]
    assert page["counts"]["matched_unavailable_response"] == 1
    bridge.last_coverage["evictions"] = 999
    next_page = service.call("burp_list", {"cursor": page["next_cursor"], "limit": 2})
    assert next_page["coverage"]["evictions"] == 0
    assert next_page["page_start"] == 2 and next_page["page_end"] == 4
    bridge.rows[("demo:8", 1)]["source"] = "repeater"
    assert (
        service.call("burp_list", {"source": "repeater"})["items"][0]["id"] == "demo:8"
    )


def test_compare_header_pages_never_omit_changes():
    bridge, service, _ = fixture("{}")
    request = b"GET / HTTP/1.1\r\n\r\n"
    headers = "".join(f"X-Test-{n}: synthetic-{n}\r\n" for n in range(40))
    response = (
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + headers + "\r\n{}"
    ).encode()
    bridge.add(record(9, "/", request, response), request, response)
    args = {
        "a": {"request_id": "demo:8", "revision": 1},
        "b": {"request_id": "demo:9", "revision": 1},
        "limit": 3,
        "max_output_bytes": 2048,
    }
    offset, changes = 0, []
    while True:
        out = service.call("burp_compare", {**args, "offset": offset})
        assert size(out) <= 2048 and out["decoded_body_equal"] is True
        changes.extend(out["items"])
        if out["next_offset"] is None:
            break
        assert out["next_offset"] > offset
        offset = out["next_offset"]
    assert len(changes) == out["total_items"] == 40

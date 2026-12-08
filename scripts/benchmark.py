"""Measure one synthetic workflow; serialized bytes are a proxy, not a token claim."""

import json
from pathlib import Path
import time
from burp_traffic.demo import DemoBridge, record
from burp_traffic.service import Service
from burp_traffic.render import size
from burp_traffic.server import DESCRIPTIONS, tool_models

ROOT = Path(__file__).resolve().parents[1]


def main():
    bridge = DemoBridge()
    service = Service(bridge)
    t = time.perf_counter()
    raw_args = [
        {"request_id": r["id"], "mode": "raw", "parts": ["full"]}
        for r in bridge.records()
    ]
    all_raw = [service.call("burp_get", a) for a in raw_args]
    raw_time = time.perf_counter() - t
    t = time.perf_counter()
    list_args = {"path_contains": "/api/resources/42"}
    listing = service.call("burp_list", list_args)
    selected_args = [
        {
            "request_id": r["id"],
            "revision": r["revision"],
            "parts": ["request_headers", "response_headers"],
            "headers": [
                "Authorization",
                "Cookie",
                "X-Role",
                "Content-Type",
                "Set-Cookie",
            ],
        }
        for r in listing["items"]
    ]
    selected = [service.call("burp_get", a) for a in selected_args]
    compact_time = time.perf_counter() - t
    assert {r["id"] for r in listing["items"]} == {"demo:3", "demo:4"}
    assert all("error" not in r for r in all_raw + selected)
    assert "synthetic-alice-token" in json.dumps(
        selected
    ) and "synthetic-bob-token" in json.dumps(selected)
    report = {
        "fixture": "seven synthetic exchanges, two identities; compressed JSON, binary and missing response",
        "task": "Find resource 42 exchanges and inspect exact authorization/cookie/custom headers and response status",
        "relevant_ids": ["demo:3", "demo:4"],
        "selection_rate": 2 / 7,
        "missed_evidence": [],
        "all_raw": {
            "calls": 7,
            "input_bytes": sum(map(size, raw_args)),
            "output_bytes": sum(map(size, all_raw)),
            "local_seconds": raw_time,
        },
        "selective": {
            "calls": 3,
            "input_bytes": size(list_args) + sum(map(size, selected_args)),
            "output_bytes": size(listing) + sum(map(size, selected)),
            "local_seconds": compact_time,
        },
        "schema_bytes": sum(
            size(m.model_json_schema())
            for m in __import__(
                "burp_traffic.service", fromlist=["MODELS"]
            ).MODELS.values()
        ),
        "token_counts": None,
        "note": "UTF-8 JSON payload bytes, not tokens. In-process fixture timings exclude MCP/network latency. Schemas counted once; SDK descriptions/envelopes add overhead. Compressed raw data can be smaller than decoded text; this benchmark does not promise universal savings.",
    }
    report["tool_catalogs"] = {
        profile: {
            "tools": len(models),
            "schema_bytes": sum(
                size(model.model_json_schema()) for model in models.values()
            ),
            "names_descriptions_schemas_bytes": size(
                [
                    {
                        "name": name,
                        "description": DESCRIPTIONS[name],
                        "inputSchema": model.model_json_schema(),
                    }
                    for name, model in models.items()
                ]
            ),
        }
        for profile in ("history", "full")
        for models in (tool_models(profile),)
    }
    request = b"GET /large-json HTTP/1.1\r\nHost: example.test\r\n\r\n"
    body = json.dumps(
        {
            "padding": "x" * 200000,
            "rows": [
                {"role": "user"},
                {"role": "admin", "token": "synthetic-late-token"},
            ],
        }
    ).encode()
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
    large_bridge = DemoBridge()
    large_bridge.add(record(8, "/large-json", request, response), request, response)
    large_service = Service(large_bridge)
    whole = large_service.call(
        "burp_get",
        {
            "request_id": "demo:8",
            "revision": 1,
            "parts": ["response_body"],
            "max_output_bytes": 1048576,
        },
    )
    field = large_service.call(
        "burp_extract",
        {
            "request_id": "demo:8",
            "revision": 1,
            "selector": "json",
            "pointer": "/rows/1/token",
        },
    )
    index = large_service.call(
        "burp_extract",
        {"request_id": "demo:8", "revision": 1, "selector": "json_index"},
    )
    assert field["text"] == '"synthetic-late-token"' and field["complete"]
    assert any(row["pointer"] == "/rows/1/token" for row in index["items"])
    assert whole["messages"]["response"]["body"]["complete_body"]
    report["late_json_value"] = {
        "task": "Retrieve a known token field in the second array item after 200000 padding characters",
        "full_body_output_bytes": size(whole),
        "selected_value_output_bytes": size(field),
        "index_then_value_output_bytes": size(index) + size(field),
        "index_complete": index["complete"],
        "selected_value_exact": True,
        "scope": "Selected field only; not a full review of the exchange",
    }
    out = ROOT / "examples"
    out.mkdir(exist_ok=True)
    (out / "synthetic-traffic.json").write_text(
        json.dumps(bridge.fixture(), indent=2), encoding="utf-8"
    )
    (out / "example-list.json").write_text(
        json.dumps(listing, indent=2), encoding="utf-8"
    )
    (out / "efficiency-report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

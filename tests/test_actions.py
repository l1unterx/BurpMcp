import base64
import json
import pytest
from burp_traffic.service import Service
from burp_traffic.demo import DemoBridge


class RecordingBridge:
    def __init__(self):
        self.calls = []
        self.result = {"state": "queued", "operation_id": "operation-1"}

    def call(self, path, data):
        self.calls.append((path, data))
        return self.result


def test_request_sources_and_unchanged_credentials():
    bridge = RecordingBridge()
    service = Service(bridge)
    raw = "GET /?key=actual-value HTTP/1.1\r\nAuthorization: Bearer actual-token\r\nCookie: sid=actual-cookie\r\n\r\n"
    for source in (
        {"request_id": "captured:1", "revision": 2},
        {"host": "example.test", "raw_text": raw},
        {"host": "example.test", "raw_base64": base64.b64encode(raw.encode()).decode()},
        {
            "host": "example.test",
            "http2_headers": [
                [":method", "GET"],
                [":path", "/"],
                ["authorization", "Bearer actual-token"],
            ],
        },
    ):
        assert (
            service.call(
                "burp_send_request", {"operation_id": "operation-1", "request": source}
            )["state"]
            == "queued"
        )
        assert bridge.calls[-1][0] == "/actions"
        assert all(
            bridge.calls[-1][1]["args"]["request"][k] == v for k, v in source.items()
        )


@pytest.mark.parametrize(
    "source",
    [
        {"request_id": "id"},
        {"request_id": "id", "revision": 1, "host": "example.test"},
        {"request_id": "id", "revision": 1, "raw_text": "secret-marker"},
        {"raw_text": "secret-marker"},
        {"host": "example.test", "raw_base64": "!!!secret-marker"},
        {"host": "example.test/path", "raw_text": "secret-marker"},
        {"host": "example.test", "http2_headers": [["x", "secret-marker\r\ny"]]},
        {"host": "example.test", "http2_headers": [["x", "a" * 262144]]},
    ],
)
def test_invalid_request_never_reaches_bridge_or_echoes_data(source):
    bridge = RecordingBridge()
    result = Service(bridge).call(
        "burp_send_request", {"operation_id": "operation-1", "request": source}
    )
    assert result["error"]["code"] == "INVALID_ARGUMENT"
    assert "secret-marker" not in json.dumps(result)
    assert not bridge.calls


@pytest.mark.parametrize(
    "tool,args",
    [
        ("burp_scope", {"action": "include", "url": "https://example.test/"}),
        ("burp_proxy_intercept", {"enabled": False}),
        ("burp_config", {"action": "set", "options_json": "{}"}),
        ("burp_task_engine", {"state": "RUNNING"}),
        ("burp_collaborator", {"action": "generate"}),
        (
            "burp_cookie_jar",
            {
                "action": "set",
                "name": "sid",
                "value": "secret-marker",
                "domain": "example.test",
            },
        ),
        ("burp_scan_task", {"action": "delete", "task_id": "task-1"}),
    ],
)
def test_all_mutations_require_operation_id(tool, args):
    bridge = RecordingBridge()
    service = Service(bridge)
    assert service.call(tool, args)["error"]["code"] == "INVALID_ARGUMENT"
    assert not bridge.calls
    assert (
        service.call(tool, {**args, "operation_id": "operation-1"})["state"] == "queued"
    )
    assert len(bridge.calls) == 1


def test_read_calls_budgets_and_demo_limitations():
    bridge = RecordingBridge()
    service = Service(bridge)
    service.call("burp_proxy_intercept", {})
    assert "enabled" not in bridge.calls[-1][1]["args"]
    bridge.result = {"options": "x" * 2000}
    assert (
        service.call("burp_config", {"max_output_bytes": 1024})["error"]["code"]
        == "PAYLOAD_TOO_LARGE"
    )
    assert (
        Service(DemoBridge()).call("burp_capabilities", {})["error"]["code"]
        == "CAPABILITY_UNAVAILABLE"
    )


def test_passive_audit_requires_retained_response_source():
    bridge = RecordingBridge()
    result = Service(bridge).call(
        "burp_scan",
        {
            "operation_id": "operation-1",
            "kind": "passive_audit",
            "request": {"host": "example.test", "raw_text": "GET / HTTP/1.1\r\n\r\n"},
        },
    )
    assert result["error"]["code"] == "INVALID_ARGUMENT"
    assert not bridge.calls

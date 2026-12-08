"""Adapter-level tests for burp_race argument validation, ceilings, and forwarding.

The concurrency behaviour itself is verified by the Java harness (extension/test/RaceHarness.java)
against a local mock server; these tests cover the Python contract: schema, server-mirrored
ceilings, cancel shape, and that valid calls forward to the Java bridge unchanged.
"""

from burp_traffic.service import Service


class RecordingBridge:
    def __init__(self):
        self.calls = []
        self.result = {"state": "queued", "operation_id": "race-0001"}

    def call(self, path, data):
        self.calls.append((path, data))
        return self.result


def race(args):
    return Service(RecordingBridge()).call("burp_race", args)


def err(result):
    return result.get("error", {}).get("code")


BASE = {
    "host": "example.test",
    "raw_text": "POST /buy HTTP/1.1\r\nHost: example.test\r\n\r\nqty=1",
}


def test_barrier_race_forwards_to_bridge():
    bridge = RecordingBridge()
    out = Service(bridge).call(
        "burp_race",
        {
            "operation_id": "race-0001",
            "request": BASE,
            "concurrency": 10,
            "iterations": 2,
            "requests_per_round": 10,
            "execution_mode": "barrier",
        },
    )
    assert out["state"] == "queued"
    assert bridge.calls[-1][0] == "/actions"
    sent = bridge.calls[-1][1]
    assert sent["tool"] == "burp_race"
    assert (
        sent["args"]["concurrency"] == 10
        and sent["args"]["execution_mode"] == "barrier"
    )


def test_concurrency_ceiling_rejected():
    assert (
        err(race({"operation_id": "race-0001", "request": BASE, "concurrency": 999}))
        == "INVALID_ARGUMENT"
    )


def test_total_requests_ceiling_rejected():
    # iterations * requests_per_round > 1000
    assert (
        err(
            race(
                {
                    "operation_id": "race-0001",
                    "request": BASE,
                    "iterations": 20,
                    "requests_per_round": 128,
                }
            )
        )
        == "INVALID_ARGUMENT"
    )


def test_mutations_and_invariants_forward():
    bridge = RecordingBridge()
    Service(bridge).call(
        "burp_race",
        {
            "operation_id": "race-0001",
            "request": BASE,
            "requests_per_round": 3,
            "mutations": [
                {"find": "qty=1", "replace": "qty=2"},
                {"find": "qty=1", "replace": "qty=3"},
            ],
            "invariants": [{"type": "marker_count_max", "marker": "success", "max": 1}],
        },
    )
    args = bridge.calls[-1][1]["args"]
    assert len(args["mutations"]) == 2
    assert args["invariants"][0]["type"] == "marker_count_max"


def test_invalid_invariant_rejected():
    # marker_count_max requires marker + max
    assert (
        err(
            race(
                {
                    "operation_id": "race-0001",
                    "request": BASE,
                    "invariants": [{"type": "marker_count_max"}],
                }
            )
        )
        == "INVALID_ARGUMENT"
    )


def test_cancel_shape_forwards_without_request():
    bridge = RecordingBridge()
    out = Service(bridge).call(
        "burp_race", {"operation_id": "race-0002", "cancel_operation_id": "race-0001"}
    )
    assert out["state"] == "queued"
    assert bridge.calls[-1][1]["args"]["cancel_operation_id"] == "race-0001"


def test_cancel_with_request_rejected():
    assert (
        err(
            race(
                {
                    "operation_id": "race-0002",
                    "request": BASE,
                    "cancel_operation_id": "race-0001",
                }
            )
        )
        == "INVALID_ARGUMENT"
    )


def test_missing_operation_id_rejected():
    assert err(race({"request": BASE})) == "INVALID_ARGUMENT"


def test_race_excluded_from_history_profile():
    from burp_traffic.server import tool_models

    assert "burp_race" in tool_models("full")
    assert "burp_race" not in tool_models("history")

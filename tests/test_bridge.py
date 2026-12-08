import base64
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time
from urllib.parse import urlsplit
import httpx
import pytest
from burp_traffic.bridge import Bridge, TrafficError
from burp_traffic.demo import DemoBridge
from burp_traffic.service import Service

ROOT = Path(__file__).resolve().parents[1]
# Burp's bundled Java runtime omits optional JDK modules (it has no jdk.httpserver, for example),
# and compiling against a full JDK cannot notice a dependency on one. Running the extension's
# harnesses on java.base alone does.
JAVA_BASE_ONLY = ["--limit-modules", "java.base"]


@pytest.fixture(scope="module")
def live_bridge(tmp_path_factory):
    work = tmp_path_factory.mktemp("bridge")
    config = work / "bridge.json"
    fixture = work / "synthetic.json"
    fixture.write_text(json.dumps(DemoBridge().fixture()), encoding="utf-8")
    jar = ROOT / "dist" / "burp-traffic-provider.jar"
    assert jar.exists(), "Run python scripts/build.py before integration tests"
    cp = os.pathsep.join([str(jar), str(ROOT / ".deps" / "montoya-api-2026.7.jar")])
    subprocess.run(
        [
            shutil.which("javac"),
            "-encoding",
            "UTF-8",
            "-cp",
            cp,
            "-d",
            str(work),
            str(ROOT / "extension/test/traffic/BridgeHarness.java"),
        ],
        check=True,
        capture_output=True,
    )
    process = subprocess.Popen(
        [
            shutil.which("java"),
            *JAVA_BASE_ONLY,
            "-cp",
            cp + os.pathsep + str(work),
            "traffic.BridgeHarness",
            str(config),
            str(fixture),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout.readline().strip() == "READY"
        yield config
    finally:
        if process.poll() is None:
            process.communicate("\n", timeout=10)
        assert not config.exists(), "Unload should remove this session configuration"


def test_real_bridge_pairing_ranges(live_bridge):
    b = Bridge(live_bridge)
    s = Service(b)
    assert b.status()["record_count"] == 7
    rows = s.call("burp_list", {"limit": 3})
    assert [r["id"] for r in rows["items"]] == ["demo:1", "demo:2", "demo:3"]
    raw = s.call("burp_get", {"request_id": "demo:1", "parts": ["full"], "mode": "raw"})
    assert (
        base64.b64decode(raw["messages"]["request"]["base64"])
        == DemoBridge().raws[("demo:1", 1, "request")]
    )
    text = s.call("burp_get", {"request_id": "demo:1", "parts": ["response_body"]})
    assert text["messages"]["response"]["body"]["truncated"]
    b.client.close()


def test_bridge_auth_host_origin_and_errors(live_bridge):
    cfg = json.loads(live_bridge.read_text())
    with httpx.Client(trust_env=False) as client:
        assert client.post(cfg["url"] + "/status", json={}).status_code == 401
        headers = {"Authorization": "Bearer " + cfg["token"]}
        assert (
            client.post(
                cfg["url"] + "/status",
                json={},
                headers={**headers, "Origin": "http://example.test"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                cfg["url"] + "/status",
                json={},
                headers={**headers, "Host": "example.test"},
            ).status_code
            == 403
        )
        assert client.get(cfg["url"] + "/status", headers=headers).status_code == 405
        r = client.post(
            cfg["url"] + "/record", json={"id": "secret-marker"}, headers=headers
        )
        assert "secret-marker" not in r.text
        assert (
            client.post(
                cfg["url"] + "/range",
                json={
                    "id": "demo:1",
                    "revision": 1,
                    "direction": "request",
                    "offset": -1,
                    "length": 3,
                },
                headers=headers,
            ).json()["error"]
            == "INVALID_ARGUMENT"
        )


def test_non_loopback_configuration_rejected(tmp_path):
    cfg = tmp_path / "bad.json"
    cfg.write_text(json.dumps({"url": "http://example.test:99", "token": "synthetic"}))
    with pytest.raises(TrafficError, match="INVALID_CONFIGURATION"):
        Bridge(cfg).status()


@pytest.mark.parametrize("harness", ["CaptureHarness", "ActionsHarness"])
def test_java_capture_and_actions(tmp_path, harness):
    cp = os.pathsep.join(
        [
            str(ROOT / "dist/burp-traffic-provider.jar"),
            str(ROOT / ".deps/montoya-api-2026.7.jar"),
        ]
    )
    subprocess.run(
        [
            shutil.which("javac"),
            "-encoding",
            "UTF-8",
            "-cp",
            cp,
            "-d",
            str(tmp_path),
            str(ROOT / "extension/test/traffic/CaptureHarness.java"),
            str(ROOT / "extension/test/traffic/ActionsHarness.java"),
        ],
        check=True,
        capture_output=True,
    )
    result = subprocess.run(
        [
            shutil.which("java"),
            *JAVA_BASE_ONLY,
            "-ea",
            "-cp",
            cp + os.pathsep + str(tmp_path),
            "traffic." + harness,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "checks passed" in result.stdout


def test_actions_use_authenticated_bridge(live_bridge):
    bridge = Bridge(live_bridge)
    try:
        result = Service(bridge).call("burp_capabilities", {})
        assert "burp_send_request" in result["tools"]
        assert result["edition"] == "synthetic"
        result = Service(bridge).call(
            "burp_send_to_tool",
            {
                "operation_id": "synthetic-1",
                "tool": "repeater",
                "request": {"request_id": "demo:1", "revision": 1},
            },
        )
        assert result["error"]["code"] == "CAPABILITY_UNAVAILABLE"
    finally:
        bridge.client.close()


def raw_exchange(url, data):
    """Send raw bytes; the bridge answers one request per connection, then closes it."""
    with socket.create_connection(
        ("127.0.0.1", urlsplit(url).port), timeout=10
    ) as sock:
        sock.sendall(data)
        response = b""
        while chunk := sock.recv(65536):
            response += chunk
    return response


def test_bridge_http_framing(live_bridge):
    cfg = json.loads(live_bridge.read_text())
    port = urlsplit(cfg["url"]).port
    fields = f"Host: 127.0.0.1:{port}\r\nAuthorization: Bearer {cfg['token']}\r\n"
    ok = raw_exchange(
        cfg["url"],
        f"POST /status HTTP/1.1\r\n{fields}Content-Length: 2\r\n\r\n{{}}".encode(),
    )
    assert ok.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"\r\nConnection: close\r\n" in ok
    assert json.loads(ok.split(b"\r\n\r\n", 1)[1])["record_count"] == 7
    continued = raw_exchange(
        cfg["url"],
        f"POST /status HTTP/1.1\r\n{fields}Expect: 100-continue\r\n"
        f"Content-Length: 2\r\n\r\n{{}}".encode(),
    )
    assert continued.startswith(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n")
    malformed = [
        b"NOT-HTTP\r\n\r\n",
        f"POST http://127.0.0.1:{port}/status HTTP/1.1\r\n{fields}\r\n".encode(),
        f"POST /status HTTP/1.1\r\n{fields}Transfer-Encoding: chunked\r\n\r\n"
        "2\r\n{}\r\n0\r\n\r\n".encode(),
        f"POST /status HTTP/1.1\r\n{fields}Content-Length: 2\r\n"
        "Content-Length: 2\r\n\r\n{}".encode(),
        f"POST /status HTTP/1.1\r\n{fields}X-Folded: a\r\n b\r\n"
        "Content-Length: 2\r\n\r\n{}".encode(),
        f"POST /status HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\n\r\n".encode(),
        f"POST /status HTTP/1.1\r\n{fields}Content-Length: -1\r\n\r\n".encode(),
    ]
    for request in malformed:
        response = raw_exchange(cfg["url"], request)
        assert response.startswith(b"HTTP/1.1 400 "), response[:40]
        assert response.endswith(b'{"error":"INVALID_ARGUMENT"}')
    huge_head = f"POST /status HTTP/1.1\r\n{fields}X-Pad: {'a' * 20000}\r\n\r\n"
    assert raw_exchange(cfg["url"], huge_head.encode()).startswith(b"HTTP/1.1 431 ")


def test_bridge_reports_oversized_bodies(live_bridge):
    bridge = Bridge(live_bridge)
    try:
        with pytest.raises(TrafficError, match="PAYLOAD_TOO_LARGE"):
            bridge.call("/record", {"id": "x" * 9000})
        # Over the 1 MiB action limit the bridge answers without reading the body, then
        # discards it, so the adapter receives the error rather than a reset connection.
        with pytest.raises(TrafficError, match="PAYLOAD_TOO_LARGE"):
            bridge.call("/actions", {"tool": "burp_status", "pad": "x" * (1 << 20)})
        assert bridge.status()["record_count"] == 7
    finally:
        bridge.client.close()


def test_idle_connections_do_not_stall_the_bridge(live_bridge):
    port = urlsplit(json.loads(live_bridge.read_text())["url"]).port
    idle = [socket.create_connection(("127.0.0.1", port), timeout=10) for _ in range(4)]
    bridge = Bridge(live_bridge)
    try:
        started = time.monotonic()
        for _ in range(100):
            assert bridge.status()["record_count"] == 7
        assert time.monotonic() - started < 5
    finally:
        bridge.client.close()
        for sock in idle:
            sock.close()

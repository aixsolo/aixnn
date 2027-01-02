import base64
import json
from pathlib import Path
import subprocess

import pytest
import requests

from aixnn_local_agent.agent_connector import (
    AgentConnectorClient,
    AgentConnectorHTTPError,
    AgentConnectorProtocolError,
    AgentConnectorTransportError,
)


class Response:
    def __init__(self, status_code=200, value=None):
        self.status_code = status_code
        self.value = value

    def json(self):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class Session:
    def __init__(self, response=None):
        self.headers = {}
        self.response = response or Response(value={"ok": True})
        self.calls = []
        self.closed = False

    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.response

    def close(self):
        self.closed = True


def test_methods_use_versioned_paths_and_bearer_header_without_exposing_token():
    token = "secret-token-that-must-not-leak"
    session = Session()
    client = AgentConnectorClient("https://muse.example/api/", token, session=session)

    assert client.health() == {"ok": True}
    assert client.connection() == {"ok": True}
    assert client.descriptor() == {"ok": True}
    assert client.roots() == {"ok": True}
    assert client.search("needle", root="work", limit=5) == {"ok": True}
    assert client.list("work", "") == {"ok": True}
    assert client.read("work", "a.txt", offset=2, limit=4, raw=True) == {"ok": True}
    assert client.write("work", "a.txt", "hello") == {"ok": True}
    assert client.mkdir("work", "new") == {"ok": True}
    assert client.exec("work", "echo hello", cwd="tmp") == {"ok": True}

    assert session.headers["Authorization"] == f"Bearer {token}"
    assert token not in repr(client)
    assert token not in str(AgentConnectorTransportError("request failed"))
    calls = session.calls
    assert calls[0] == (("GET", "https://muse.example/api/agent/v1/health"),
                        {"params": None, "json": None, "timeout": 15.0})
    assert calls[1] == (("GET", "https://muse.example/api/agent/v1/connection"),
                        {"params": None, "json": None, "timeout": 15.0})
    assert calls[2] == (("GET", "https://muse.example/api/agent/v1/descriptor"),
                        {"params": None, "json": None, "timeout": 15.0})
    assert calls[3] == (("GET", "https://muse.example/api/agent/v1/roots"),
                        {"params": None, "json": None, "timeout": 15.0})
    assert calls[4] == (("POST", "https://muse.example/api/agent/v1/search"),
                        {"params": None, "json": {"name": "needle", "root": "work", "limit": 5}, "timeout": 15.0})
    assert calls[5] == (("GET", "https://muse.example/api/agent/v1/list"),
                        {"params": {"root": "work", "path": ""}, "json": None, "timeout": 15.0})
    assert calls[6] == (("GET", "https://muse.example/api/agent/v1/read"),
                        {"params": {"root": "work", "path": "a.txt", "offset": 2, "limit": 4, "raw": "1"},
                         "json": None, "timeout": 15.0})
    assert calls[-1] == (("POST", "https://muse.example/api/agent/v1/exec"),
                         {"params": None, "json": {"root": "work", "command": "echo hello", "cwd": "tmp"}, "timeout": 15.0})


def test_http_and_transport_errors_are_explicit_and_do_not_include_body_or_token():
    token = "sensitive"
    session = Session(Response(401, {"error": token}))
    client = AgentConnectorClient("https://muse.example", token, session=session)
    with pytest.raises(AgentConnectorHTTPError, match=r"GET /agent/v1/health returned 401") as raised:
        client.health()
    assert token not in str(raised.value)

    def fail(*args, **kwargs):
        raise requests.ConnectionError(token)
    session.request = fail
    with pytest.raises(AgentConnectorTransportError, match=r"GET /agent/v1/health") as raised:
        client.health()
    assert token not in str(raised.value)


def test_response_json_is_minimally_validated():
    for value in ("text", 1, None):
        client = AgentConnectorClient("https://muse.example", "token", session=Session(Response(value=value)))
        with pytest.raises(AgentConnectorProtocolError):
            client.roots()

    client = AgentConnectorClient("https://muse.example", "token",
                            session=Session(Response(value=ValueError("bad json"))))
    with pytest.raises(AgentConnectorProtocolError):
        client.health()


def test_configuration_and_request_values_are_validated():
    for base_url in ("", "file:///tmp/muse", "https://muse.example?token=oops",
                     "https://user:password@muse.example"):
        with pytest.raises(ValueError):
            AgentConnectorClient(base_url, "token")
    client = AgentConnectorClient(" https://muse.example/ ", "token", session=Session())
    assert client._base_url == "https://muse.example"
    with pytest.raises(ValueError):
        AgentConnectorClient("https://muse.example", "")
    with pytest.raises(ValueError):
        client.search("")
    with pytest.raises(ValueError):
        client.read("work", "")
    with pytest.raises(TypeError):
        # Pass all 3 positional args so this actually exercises the content type guard.
        client.write("work", "a.txt", object())


def test_context_manager_closes_session():
    session = Session()
    with AgentConnectorClient("https://muse.example", "token", session=session):
        pass
    assert session.closed


def test_agent_connector_live_roundtrip_against_aixnn_cli(tmp_path):
    """End-to-end check between Python AgentConnectorClient and live Rust aixnn-cli local-agent."""
    # Repository root is 3 levels above clients/local-agent/tests/test_agent_connector.py.
    binary = Path(__file__).resolve().parents[3] / "headless-node" / "target" / "debug" / "aixnn-cli"
    if not binary.exists():
        pytest.skip(f"aixnn-cli binary not built at {binary}")

    proc = subprocess.Popen(
        [
            str(binary),
            "local-agent",
            "--root-dir",
            str(tmp_path),
            "--port",
            "0",
            "--ttl-secs",
            "120",
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        if not ready_line:
            stderr = proc.stderr.read() if proc.stderr else ""
            pytest.fail(f"aixnn-cli local-agent produced no readiness JSON (stderr={stderr!r})")
        ready = json.loads(ready_line)

        with AgentConnectorClient(ready["base_url"], ready["token"]) as client:
            assert client.health() == {"status": "ok"}
            assert client.connection()["connected"] is True
            desc = client.descriptor()
            assert desc["version"] == 1
            assert desc["exec"] == {"enabled": False, "approval": "required"}
            assert client.roots()["roots"][0]["id"] == "default"

            created = client.mkdir("workspace", "nested")
            assert created == {"created": True, "root": "workspace", "path": "nested"}

            written = client.write("workspace", "nested/hello.txt", "hello world")
            assert written == {"written": True, "root": "workspace", "path": "nested/hello.txt", "bytes": 11}

            # Exercise >64 KiB multi-chunk upload & download reassembly through CliDeviceFiles.
            large_bytes = bytes((i % 251 for i in range(140 * 1024)))
            large_b64 = base64.b64encode(large_bytes).decode("ascii")
            large_res = client.write("workspace", "nested/large.bin", large_b64, encoding="base64")
            assert large_res["written"] is True
            assert large_res["bytes"] == len(large_bytes)
            large_read = client.read("workspace", "nested/large.bin")
            assert base64.b64decode(large_read["content_base64"]) == large_bytes

            # Listed and searched paths must omit internal /srv/aixnn/ prefix and feed directly into read().
            listed = client.list("workspace", "nested")
            hello_entry = next(e for e in listed["entries"] if e["name"] == "hello.txt")
            assert not hello_entry["path"].startswith("/srv/aixnn")
            assert hello_entry["path"] == "nested/hello.txt"

            searched = client.search("hello.txt", root="workspace")
            found_path = searched["entries"][0]["path"]
            assert found_path == "nested/hello.txt"

            sliced = client.read("workspace", found_path, offset=6, limit=5, raw=True)
            assert sliced["content_base64"] == base64.b64encode(b"world").decode("ascii")
            assert sliced["bytes"] == 5
            assert sliced["total_bytes"] == 11
            assert sliced["truncated"] is False
            assert sliced["raw"] is True

            # No-clobber: second write to existing path must fail with 400 and keep original contents.
            with pytest.raises(AgentConnectorHTTPError) as clobber_err:
                client.write("workspace", "nested/hello.txt", "overwrite")
            assert clobber_err.value.status_code == 400
            assert (tmp_path / "nested" / "hello.txt").read_text(encoding="utf-8") == "hello world"

            # Path traversal and invalid root fail closed with 404.
            with pytest.raises(AgentConnectorHTTPError) as trav_err:
                client.read("workspace", "../outside")
            assert trav_err.value.status_code == 404
            with pytest.raises(AgentConnectorHTTPError) as root_err:
                client.list("other", "")
            assert root_err.value.status_code == 404

            # Exec remains fail-closed with 403 approval_required.
            with pytest.raises(AgentConnectorHTTPError) as exec_err:
                client.exec("workspace", "echo hi")
            assert exec_err.value.status_code == 403
    finally:
        proc.terminate()
        try:
            exit_code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait(timeout=5)
    assert exit_code == 0

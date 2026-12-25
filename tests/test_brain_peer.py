"""Who the console takes for the brain's agent: the kernel's word on the agent's own socket, never an address or a
header. The server is the one the unit starts, on a real Unix socket and a real port."""
import contextlib
import http.client
import importlib
import json
import os
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("uvicorn")
from fastapi import FastAPI, Request  # noqa: E402

from swirlgate import brain, brain_local, mcp_tokens  # noqa: E402
from swirlgate.web import serve  # noqa: E402
from tests.conftest import AGENT_UID  # noqa: E402
from tests.test_web_brain import agent_client, brain_env, code_for, pair, peer_client, sent  # noqa: E402,F401
from tests.web_util import env  # noqa: E402,F401

BEAT = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "heartbeat", "arguments": {}}}


def beat(client, token, **headers):
    return client.post("/mcp", json=BEAT, headers={"Authorization": f"Bearer {token}", **headers})


def refusals(conn):
    return [r["detail"] for r in conn.execute("SELECT detail FROM audit WHERE action = 'brain.refused' ORDER BY id")]


# --- the console's decision ----------------------------------------------------------------------------

@pytest.fixture
def paired(brain_env):                                             # noqa: F811
    admin, bc, conn, _ = brain_env
    return admin, conn, pair(bc, code_for(conn)).json()["token"]


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1", "192.168.50.7", f"uid:{AGENT_UID + 1}", "uid:0"])
def test_the_right_token_from_anybody_else_is_refused_and_audited(paired, peer):
    admin, conn, token = paired
    r = beat(peer_client(admin, peer), token)
    assert r.status_code == 401
    assert refusals(conn) == [f"a brain token over the network (from {peer})"]
    assert beat(agent_client(admin), token).status_code == 200


def test_the_agent_with_a_wrong_token_is_refused(paired):
    admin, conn, _ = paired
    assert beat(agent_client(admin), brain.PREFIX + "wrong").status_code == 401
    assert refusals(conn) == [f"unknown token (from uid:{AGENT_UID})"]


def test_a_plain_token_is_refused_on_the_agents_socket(paired):
    admin, conn, _ = paired
    token = mcp_tokens.create(conn, "laptop", "status", actor="admin")
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    auth = {"Authorization": f"Bearer {token}"}
    assert admin.post("/mcp", json=ping, headers=auth).status_code == 200
    assert agent_client(admin).post("/mcp", json=ping, headers=auth).status_code == 401
    assert agent_client(admin).post("/mcp", json=ping).status_code == 401
    assert refusals(conn) == [f"no brain token on the agent's socket (from uid:{AGENT_UID})"]     # one a minute


def test_a_forwarded_address_changes_nothing(paired):
    admin, conn, token = paired
    for name in ("X-Forwarded-For", "X-Real-IP", "Forwarded"):
        for value in (f"uid:{AGENT_UID}", "203.0.113.9"):
            assert beat(peer_client(admin, "127.0.0.1"), token, **{name: value}).status_code == 401
            assert beat(agent_client(admin), token, **{name: value}).status_code == 200


@pytest.mark.parametrize("method,path", [("GET", "/mcp"), ("GET", "/"), ("GET", "/login"), ("POST", "/login"), ("GET", "/healthz"),
                                         ("GET", "/static/style.css"), ("GET", "/docs/"), ("POST", "/brain/pair"), ("POST", "/mcp/"),
                                         ("PUT", "/mcp"), ("GET", "/nope")])
def test_the_agents_socket_leads_to_mcp_and_nothing_else(paired, method, path):
    admin, conn, token = paired
    r = agent_client(admin).request(method, path, headers={"Authorization": f"Bearer {token}"}, follow_redirects=False)
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"}


def test_a_host_header_cannot_dress_another_path_up_as_mcp(paired):
    admin, conn, token = paired
    r = agent_client(admin).post("/login", headers={"Host": "localhost/mcp?"}, follow_redirects=False)
    assert r.status_code == 404


# --- the server the unit starts --------------------------------------------------------------------------

def whoami_app() -> FastAPI:
    app = FastAPI()

    @app.post("/mcp")
    async def whoami(request: Request):
        await request.body()
        return {"host": request.client.host, "scheme": request.url.scheme}
    return app


@pytest.fixture
def directory():
    d = tempfile.mkdtemp(prefix="swag-")           # short: a Unix socket's path has room for about a hundred characters
    yield Path(d)
    shutil.rmtree(d)


@contextlib.contextmanager
def console(monkeypatch, *extra):
    """`serve.main` with its real command line, in a thread. Yields (server, port)."""
    module = importlib.import_module("uvicorn.main")
    monkeypatch.setattr(module, "Server", module.Server)                          # main() replaces it: put back after
    monkeypatch.setitem(serve.uvicorn_config.HTTP_PROTOCOLS, serve.NAME, "")
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    monkeypatch.setenv("UVICORN_PROXY_HEADERS", "true")
    made = []

    class Kept(serve.Server):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            made.append(self)
    monkeypatch.setattr(serve, "Server", Kept)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    def run():
        with contextlib.suppress(SystemExit):
            serve.main(["--factory", f"{__name__}:whoami_app", "--port", str(port), "--log-level", "warning", *extra])
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    for _ in range(200):
        if made and made[0].started and (made[0].agent_socket is None or len(made[0].servers) == 2):
            break
        time.sleep(0.05)
    assert made and made[0].started
    try:
        yield made[0], port
    finally:
        made[0].should_exit = True
        thread.join(10)
        assert not thread.is_alive()


def ask_tcp(port, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("POST", "/mcp", body=b"{}", headers=headers)
        return json.loads(c.getresponse().read())
    finally:
        c.close()


def ask_unix(path) -> bytes:
    """Everything the console sends back; b"" when it hangs up without a word."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(path))
        out = b""
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            s.sendall(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n"
                      b"Content-Length: 2\r\n\r\n{}")
            while piece := s.recv(4096):
                out += piece
        return out


def test_the_callers_address_is_the_connections_whatever_the_arguments_say(monkeypatch):
    with console(monkeypatch, "--proxy-headers", "--forwarded-allow-ips", "*") as (server, port):
        assert server.config.proxy_headers is False
        said = ask_tcp(port, **{"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"})
        assert said == {"host": "127.0.0.1", "scheme": "http"}


def test_the_agent_is_served_on_its_socket_and_named_by_its_user(monkeypatch, directory):
    monkeypatch.setattr(brain_local, "agent_uid", os.getuid)
    path = directory / "agent.sock"
    before = directory.stat().st_ino
    with console(monkeypatch, "--agent-socket", str(path)) as (server, port):
        assert path.is_socket() and path.stat().st_mode & 0o777 == 0o666
        answer = ask_unix(path)
        assert answer.startswith(b"HTTP/1.1 200") and f'"host":"uid:{os.getuid()}"'.encode() in answer
        assert ask_tcp(port)["host"] == "127.0.0.1"                                # beside the port, not instead
    assert not path.exists() and directory.stat().st_ino == before                 # the file goes, its directory stays


@pytest.mark.parametrize("agent", [lambda: os.getuid() + 1, lambda: None])
def test_anybody_else_is_disconnected_before_a_byte_is_read(monkeypatch, directory, agent):
    monkeypatch.setattr(brain_local, "agent_uid", agent)
    read = []
    monkeypatch.setattr(serve.Protocol, "data_received", lambda self, data: read.append(data))
    path = directory / "agent.sock"
    with console(monkeypatch, "--agent-socket", str(path)) as (server, _):
        assert ask_unix(path) == b"" and read == []
        assert not server.server_state.connections


def test_a_socket_left_behind_is_replaced(monkeypatch, directory):
    monkeypatch.setattr(brain_local, "agent_uid", os.getuid)
    path = directory / "agent.sock"
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(path))
    with console(monkeypatch, f"--agent-socket={path}"):
        assert ask_unix(path).startswith(b"HTTP/1.1 200")


@pytest.mark.parametrize("where", ["file", "missing/agent.sock", "x" * 200])
def test_a_socket_that_cannot_be_opened_leaves_the_console_serving(monkeypatch, directory, caplog, where):
    (directory / "file").write_text("not a socket\n")
    with console(monkeypatch, "--agent-socket", str(directory / where)) as (server, port):
        assert ask_tcp(port)["host"] == "127.0.0.1" and server.agent_socket is None
    assert (directory / "file").read_text() == "not a socket\n"


def test_without_the_argument_there_is_no_second_listener(monkeypatch):
    with console(monkeypatch) as (server, _):
        assert server.agent_socket is None and len(server.servers) == 1


def test_the_unit_keeps_the_sockets_directory_across_a_restart():
    """The agent's unit binds the directory into its own view when it starts."""
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service").read_text().splitlines()
    assert {"RuntimeDirectory=swirlgate-console", "RuntimeDirectoryMode=0755", "RuntimeDirectoryPreserve=yes"} <= set(unit)
    assert str(brain_local.SOCKET.parent) == "/run/swirlgate-console"

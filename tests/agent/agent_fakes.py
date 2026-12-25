"""Fakes for the agent's tests: the console's Unix socket, a terminal, a systemctl. Nothing here reaches any address."""
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
from pathlib import Path

import pytest

# Not a real token: the fixtures that look like secrets are made of obviously fake text.
FAKE_TOKEN = "swirlgate_brain_FAKE-TOKEN-FOR-TESTS"


class FakeFirewall:
    """Answers /mcp on a Unix socket the way swirlgate does, with knobs a test turns."""

    def __init__(self, directory):
        self.path = Path(directory) / "agent.sock"
        self.token = FAKE_TOKEN
        self.requests = []                 # (path, headers dict, body dict)
        self.status = None                 # force this HTTP status with `status_body` (empty by default)
        self.status_body = b""
        self.delay = 0.0                   # sleep this long before answering
        self.tool_results = {}             # tool name -> result dict (the whole MCP result)
        self.rpc_errors = {}               # tool name -> JSON-RPC error message
        self.release = threading.Event()
        fw = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, status, obj=None):
                body = b"" if obj is None else json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                fw.requests.append((self.path, dict(self.headers), body))
                if fw.delay:
                    fw.release.wait(fw.delay)
                if fw.status is not None:
                    self.send_response(fw.status)
                    self.send_header("Content-Length", str(len(fw.status_body)))
                    self.end_headers()
                    return self.wfile.write(fw.status_body)
                if self.path != "/mcp":
                    return self.answer(404)
                if self.headers.get("Authorization") != "Bearer " + fw.token:
                    return self.answer(401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "no"}})
                method, id_ = body.get("method"), body.get("id")
                params = body.get("params") or {}
                if method == "tools/list":
                    return self.answer(200, {"jsonrpc": "2.0", "id": id_, "result": {"tools": [
                        {"name": "heartbeat", "description": "alive", "inputSchema": {"type": "object"}}]}})
                tool = params.get("name")
                if tool in fw.rpc_errors:
                    return self.answer(200, {"jsonrpc": "2.0", "id": id_,
                                             "error": {"code": -32602, "message": fw.rpc_errors[tool]}})
                result = fw.tool_results.get(tool)
                if result is None:
                    result = {"content": [{"type": "text", "text": "{}"}], "structuredContent": {"mode": "management",
                              "time": "2026-11-26T10:00:00Z"}, "isError": False}
                return self.answer(200, {"jsonrpc": "2.0", "id": id_, "result": result})

        class Quiet(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

            def handle_error(self, request, client_address):      # a client that hangs up (a timeout) is no news
                pass

        self.server = Quiet(str(self.path), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()

    def stop(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def firewall(monkeypatch):
    """The console's socket, in a directory only its owner can write. The channel is told that the agent is somebody
    else, as it is on a box. Not under `tmp_path`: a Unix socket's path has room for about a hundred characters."""
    from swirlagent import channel
    directory = tempfile.mkdtemp(prefix="swfw-")
    fw = FakeFirewall(directory)
    monkeypatch.setenv("SWIRLAGENT_CONSOLE_SOCKET", str(fw.path))
    monkeypatch.setattr(channel, "_own_uid", lambda: os.geteuid() + 1)
    yield fw
    fw.stop()
    shutil.rmtree(directory)


@pytest.fixture
def unit_token(tmp_path, monkeypatch):
    """The unit's credentials directory with the pairing's token in it."""
    d = tmp_path / "credentials"
    d.mkdir()
    (d / "token").write_text(FAKE_TOKEN + "\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(d))
    return d / "token"


class FakeTerminal:
    """Stands in for the operator's terminal: records what is said."""

    def __init__(self):
        self.lines = []

    def say(self, text):
        self.lines.append(text)

    def said(self):
        return "\n".join(self.lines)


class FakeSystemctl:
    def __init__(self, active="active"):
        self.calls = []
        self.active = active

    def __call__(self, *args):
        self.calls.append(args)
        if args[:1] == ("is-active",):
            return 0 if self.active == "active" else 3, self.active
        return 0, ""


# what swirlgate/brain_reports.py answers once the brain has written PER_HOUR reports in the last hour
REPORT_LIMIT = ("at most 30 reports an hour: this one was not taken; fold what you have into one report and try "
                "again later")


class FakeTools:
    """A channel that answers `call(tool, args)` from a dict of results; a value that is an exception is raised.
    Everything called is kept in `calls` as (tool, args)."""

    def __init__(self, results, down=None):
        self.results = dict(results)
        self.calls = []
        self.down = down                    # an exception to raise for every call

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if self.down is not None:
            raise self.down
        out = self.results.get(tool, {"stored": True, "queued": True})
        if isinstance(out, Exception):
            raise out
        return out

    def told(self, tool):
        return [a for t, a in self.calls if t == tool]


def heartbeat_answer(state="online", online_since="2026-11-27T07:00:00Z", offline_at=None, mode="management"):
    """The firewall's heartbeat answer (swirlgate/brain.py `_heartbeat`): `online_since` only while
    online, `offline_at` when the brain last went offline (None: never)."""
    return {"mode": mode, "time": "2026-11-27T07:00:00Z", "state": state,
            "online_since": online_since if state == "online" else None, "offline_at": offline_at}

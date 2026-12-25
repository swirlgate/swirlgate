"""The console does not announce the server software, and /healthz does not announce the version."""
import re
import socket
import threading
import time
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("uvicorn")
import uvicorn  # noqa: E402
from uvicorn.main import main as uvicorn_cli  # noqa: E402

from swirlgate import __version__  # noqa: E402
from swirlgate.web import serve  # noqa: E402
from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.web_util import FakePriv, env  # noqa: E402,F401

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service"


def unit_arguments() -> list[str]:
    line = next(l for l in UNIT.read_text().splitlines() if l.startswith("ExecStart="))
    argv = line.removeprefix("ExecStart=").split()
    return serve._take_agent_socket(argv[argv.index("swirlgate.web.serve") + 1:])[0]


def test_the_unit_starts_uvicorn_without_the_server_header():
    ctx = uvicorn_cli.make_context("uvicorn", unit_arguments())
    assert ctx.params["server_header"] is False
    assert ctx.params["access_log"] is False and ctx.params["port"] == 8443       # the rest of the line still parses


def test_a_real_uvicorn_with_that_setting_sends_no_server_header(tmp_path):
    running = tmp_path / "swirlgate.toml"
    running.write_text("")
    app = create_app(tmp_path / "console", Staging(tmp_path / "console", running=running, priv=FakePriv()),
                     sys_root=tmp_path, docs_dir=tmp_path / "none")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    ctx = uvicorn_cli.make_context("uvicorn", unit_arguments())
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                           server_header=ctx.params["server_header"]))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started
        r = urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5)
        assert r.status == 200 and "server" not in {k.lower() for k in r.headers}
        assert r.read() == b'{"ok":true}'
    finally:
        server.should_exit = True
        thread.join(10)


def test_healthz_answers_ok_and_no_version_to_anyone(env):
    client, *_ = env
    anon = client.__class__(client.app, base_url="https://swirlgate.test")
    for c in (client, anon):
        r = c.get("/healthz")
        assert r.status_code == 200 and r.json() == {"ok": True} and __version__ not in r.text


def test_no_page_before_sign_in_carries_the_version(env):
    client, *_ = env
    anon = client.__class__(client.app, base_url="https://swirlgate.test")
    for path in ("/login", "/setup"):
        assert not re.search(r"\b" + re.escape(__version__) + r"\b", anon.get(path, follow_redirects=True).text), path
    assert f"swirlgate {__version__}" in client.get("/").text

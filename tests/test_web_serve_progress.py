"""A connection to the console has to make progress: a request that never arrives or never ends is closed."""
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("uvicorn")
import uvicorn  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402

from swirlgate import brain_local  # noqa: E402
from swirlgate.web import serve  # noqa: E402

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service"


@pytest.fixture
def port(monkeypatch):
    monkeypatch.setattr(serve, "HEAD_SECONDS", 0.6)
    monkeypatch.setattr(serve, "BODY_IDLE_SECONDS", 0.6)
    app = FastAPI()

    @app.get("/ok")
    def ok():
        return {"ok": True}

    @app.post("/take")
    async def take(request: Request):
        return {"bytes": len(await request.body())}

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        number = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=number, log_level="warning",
                                           http=serve.Protocol, timeout_keep_alive=30))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started
    yield number
    server.should_exit = True
    thread.join(10)


def connect(port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(5)
    return s


def closed_within(s: socket.socket, seconds: float) -> bool:
    """True when the server ends the connection (EOF or reset) inside `seconds` without sending anything."""
    s.settimeout(seconds)
    try:
        return s.recv(1) == b""
    except ConnectionResetError:
        return True
    except TimeoutError:
        return False


def answer(s: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data or not data.rstrip().endswith(b"}"):
        piece = s.recv(4096)
        if not piece:
            break
        data += piece
    return data


def test_a_connection_that_sends_nothing_is_closed(port):
    with connect(port) as s:
        assert closed_within(s, 3)


def test_half_a_head_is_closed_and_more_of_it_buys_no_time(port):
    with connect(port) as s:
        s.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\n")
        started = time.monotonic()
        for _ in range(3):
            time.sleep(0.3)
            try:
                s.sendall(b"X-More: 1\r\n")
            except OSError:
                break
        assert closed_within(s, 3) and time.monotonic() - started < 3


def test_a_body_that_stops_is_closed(port):
    with connect(port) as s:
        s.sendall(b"POST /take HTTP/1.1\r\nHost: x\r\nContent-Length: 1048576\r\n\r\nabc")
        assert closed_within(s, 3)


def test_a_slow_body_that_keeps_moving_is_taken(port):
    with connect(port) as s:
        s.sendall(b"POST /take HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n")
        for _ in range(8):                           # 8 x 0.25 s: longer in all than either limit
            time.sleep(0.25)
            s.sendall(b"a")
        assert b'{"bytes":8}' in answer(s)


def test_an_ordinary_request_and_a_second_one_on_the_same_connection(port):
    with connect(port) as s:
        s.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b'{"ok":true}' in answer(s)
        time.sleep(1.0)                              # idle between requests is uvicorn's keep-alive, not these limits
        s.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b'{"ok":true}' in answer(s)


def test_a_connection_left_open_after_an_answer_and_half_a_next_head_is_closed(port):
    with connect(port) as s:
        s.sendall(b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b'{"ok":true}' in answer(s)
        s.sendall(b"GET /ok HTT")
        assert closed_within(s, 3)


class Loop:
    """A loop that only remembers what it was asked to call later."""
    def __init__(self):
        self.later = []

    def call_later(self, seconds, callback, *args):
        self.later.append((seconds, callback, args))

    def turn(self):
        seconds, callback, args = self.later.pop(0)
        callback(*args)


def watched(monkeypatch, sizes, files=None):
    released = []
    sizes = iter(sizes)
    files = files if files is not None else [10]
    monkeypatch.setattr(serve, "open_files", lambda: files[0])
    monkeypatch.setattr(serve, "resident", lambda: next(sizes))
    monkeypatch.setattr(serve, "release", lambda: released.append(True))
    monkeypatch.setattr(serve, "_watched", None)
    loop = Loop()
    serve.watch(loop)
    return loop, released


MB = 1024 * 1024


def test_a_process_that_grew_hands_its_free_pages_back(monkeypatch):
    loop, released = watched(monkeypatch, [100 * MB, 100 * MB + serve.GROWTH_BYTES, 110 * MB, 115 * MB])
    loop.turn()                                   # grown by the whole step: released, and 110 MB is what it needs now
    assert released == [True]
    loop.turn()                                   # 5 MB above that: left alone
    assert released == [True]
    assert [seconds for seconds, _, _ in loop.later] == [serve.WATCH_SECONDS]      # and the watch goes on


def test_a_size_measured_under_a_crowd_is_not_what_the_process_needs(monkeypatch):
    crowd = [serve.QUIET_FILES + 1]
    loop, released = watched(monkeypatch, [100 * MB, 400 * MB, 400 * MB, 105 * MB, 105 * MB + serve.GROWTH_BYTES - 1],
                             crowd)
    loop.turn()                                   # large while the crowd holds it: a release that frees nothing
    assert released == [True]
    crowd[0] = 10
    loop.turn()                                   # the crowd is gone and the size is still there: asked again,
    assert released == [True, True]               # and the 105 MB it came down to is what the process needs
    loop.turn()                                   # one byte under a whole step above that: left alone
    assert released == [True, True]


def test_the_watch_goes_on_when_a_look_fails(monkeypatch):
    loop, _ = watched(monkeypatch, [100 * MB])    # the second size read finds nothing left and raises
    with pytest.raises(StopIteration):
        loop.turn()
    assert [seconds for seconds, _, _ in loop.later] == [serve.WATCH_SECONDS]


def test_a_process_that_did_not_grow_is_left_alone_and_a_smaller_one_is_the_new_measure(monkeypatch):
    loop, released = watched(monkeypatch, [100 * MB, 120 * MB, 60 * MB, 60 * MB + serve.GROWTH_BYTES, 70 * MB])
    loop.turn()                                   # +20 MB: under the step
    loop.turn()                                   # smaller than before: measured from there
    assert released == []
    loop.turn()                                   # a whole step above the smaller size
    assert released == [True]


def test_the_watch_starts_once_for_a_loop(monkeypatch):
    loop, _ = watched(monkeypatch, [100 * MB] * 3)
    serve.watch(loop)
    serve.watch(loop)
    assert len(loop.later) == 1


def test_the_server_starts_the_watch_with_its_first_connection(port, monkeypatch):
    started = []
    monkeypatch.setattr(serve, "watch", lambda loop: started.append(loop))
    s = connect(port)                             # nothing sent: accepting the connection is enough
    time.sleep(0.2)
    s.close()
    assert len(started) == 1


def test_the_size_and_the_release_work_on_this_machine():
    assert serve.resident() > MB
    assert serve.open_files() >= 3
    serve.release()                               # must not raise, with or without the C library's call


def test_the_unit_starts_the_console_through_this_module(monkeypatch):
    line = next(l for l in UNIT.read_text().splitlines() if l.startswith("ExecStart="))
    argv = line.removeprefix("ExecStart=").split()
    assert argv[:3] == ["/usr/bin/python3", "-m", "swirlgate.web.serve"]
    seen = {}
    monkeypatch.setattr(sys.modules["uvicorn.main"], "Server", uvicorn.Server)       # main() puts its own there
    monkeypatch.setattr(serve.uvicorn_main, "main", lambda args, prog_name: seen.update(args=args))
    monkeypatch.setitem(serve.uvicorn_config.HTTP_PROTOCOLS, serve.NAME, "untouched")
    serve.main(argv[3:])
    ours = argv.index("--agent-socket")
    assert argv[ours + 1] == str(brain_local.SOCKET)
    assert seen["args"] == [*argv[3:ours], *argv[ours + 2:], "--no-proxy-headers", "--http", serve.NAME,
                            "--ssl-ciphers", serve.CIPHERS]
    assert uvicorn.Config(FastAPI(), http=serve.NAME).http == serve.NAME
    from uvicorn.importer import import_from_string
    assert import_from_string(serve.uvicorn_config.HTTP_PROTOCOLS[serve.NAME]) is serve.Protocol

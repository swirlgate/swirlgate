"""What the agent tells systemd: ready once, alive after each pass of its loop, nothing without a socket."""
import socket
from pathlib import Path

import pytest
from swirlagent import channel, daemon, sdnotify
from test_agent_daemon import FakeChannel, Clock, run

UNIT = (Path(__file__).resolve().parents[2] / "packaging/agent/swirlagent.service").read_text()


class Listener:
    def __init__(self, address):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(address)
        self.sock.setblocking(False)

    def heard(self):
        out = []
        while True:
            try:
                out.append(self.sock.recv(4096).decode())
            except BlockingIOError:
                return out


@pytest.fixture
def systemd(tmp_path, monkeypatch):
    path = str(tmp_path / "n")
    listener = Listener(path)
    monkeypatch.setenv("NOTIFY_SOCKET", path)
    yield listener
    listener.sock.close()


def test_ready_once_and_alive_after_every_pass(tmp_path, systemd):
    _, ch = run(tmp_path, seconds=60)
    heard = systemd.heard()
    assert heard[0] == "READY=1" and heard.count("READY=1") == 1
    assert heard[1:] == ["WATCHDOG=1"] * len(ch.beats) and len(ch.beats) == 5


def test_a_console_that_does_not_answer_is_not_a_hung_agent(tmp_path, systemd):
    _, ch = run(tmp_path, behaviour=lambda t: channel.ChannelDown("no route"), seconds=120)
    assert systemd.heard().count("WATCHDOG=1") == len(ch.beats)


@pytest.mark.parametrize("stuck", ["heartbeat", "job"])
def test_nothing_is_said_while_a_pass_has_not_ended(tmp_path, systemd, stuck):
    """Inside the call that could hang, systemd has heard that the agent is ready and no more."""
    during = []

    def look(*_):
        during.append(systemd.heard())
        return {"mode": "management"}
    clock = Clock()
    ch = FakeChannel(clock, look if stuck == "heartbeat" else None)
    jobs = [daemon.Job("slow", 60, look)] if stuck == "job" else []
    d = daemon.Daemon(ch, jobs=jobs, state_path=tmp_path / "state.json", clock=clock, wait=lambda s: d.stop(),
                      signals=False)
    d.run()
    assert during == [["READY=1"]] and systemd.heard() == ["WATCHDOG=1"]


def test_an_abstract_socket(monkeypatch, tmp_path):
    name = f"swirlagent-test-{tmp_path.name}-{id(tmp_path)}"
    listener = Listener("\0" + name)
    monkeypatch.setenv("NOTIFY_SOCKET", "@" + name)
    assert sdnotify.send(sdnotify.READY) and listener.heard() == ["READY=1"]
    listener.sock.close()


@pytest.mark.parametrize("value", [None, "", "relative/path", "/nowhere/at/all"])
def test_no_socket_no_message_and_no_error(tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    else:
        monkeypatch.setenv("NOTIFY_SOCKET", value)
    assert sdnotify.send(sdnotify.ALIVE) is False
    _, ch = run(tmp_path, seconds=20)
    assert ch.beats == [0, 15]


def test_the_units_watchdog_outlasts_the_longest_honest_silence():
    lines = dict(x.split("=", 1) for x in UNIT.splitlines() if "=" in x and not x.startswith("#"))
    assert (lines["Type"], lines["NotifyAccess"], lines["Restart"]) == ("notify", "main", "always")
    slowest_beat = 2 * channel.CONNECT_TIMEOUT + 2 * channel.READ_TIMEOUT
    assert int(lines["WatchdogSec"]) >= max(*daemon.BACKOFF, daemon.BEAT_OFFLINE) + slowest_beat + 30

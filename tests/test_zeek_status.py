import subprocess

import pytest

from swirlgate import apply, doctor
from swirlgate.addons import zeek_status

STATUS = """Name         Type    Host             Status    Pid    Started
logger-1     logger  localhost        running   1201   19 Nov 18:00:01
manager      manager localhost        running   1240   19 Nov 18:00:02
proxy-1      proxy   localhost        running   1280   19 Nov 18:00:03
worker-iot   worker  localhost        crashed
worker-srv   worker  localhost        running   1333   19 Nov 18:00:05
"""


def test_parse_status():
    nodes = zeek_status.parse_status(STATUS)
    assert [n["name"] for n in nodes] == ["logger-1", "manager", "proxy-1", "worker-iot", "worker-srv"]
    assert nodes[3] == {"name": "worker-iot", "type": "worker", "status": "crashed", "pid": None}
    assert nodes[4]["pid"] == 1333


def test_status_lists_log_sizes_not_contents(tmp_path):
    (tmp_path / "conn.log").write_text('{"secret": 1}\n')
    (tmp_path / "dns.log").write_text("")
    (tmp_path / "stderr.txt").write_text("x")

    def run(argv):
        return subprocess.CompletedProcess(argv, 0, STATUS, "")
    out = zeek_status.status(run, tmp_path)
    assert out["logs"] == [{"name": "conn", "bytes": 14}, {"name": "dns", "bytes": 0}]
    assert "secret" not in str(out) and len(out["nodes"]) == 5


def test_not_installed(tmp_path):
    def run(argv):
        raise FileNotFoundError(argv[0])
    assert zeek_status.status(run, tmp_path / "nope") == {"nodes": [], "logs": []}


def test_zeekctl_never_runs_as_root_once_zeek_has_a_user(monkeypatch):
    monkeypatch.setattr(zeek_status.pwd, "getpwnam", lambda name: object())
    assert zeek_status.command() == ["setpriv", "--reuid=swirlgate-zeek", "--regid=swirlgate-zeek", "--init-groups",
                                     "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all",
                                     zeek_status.ZEEKCTL, "status"]

    def missing(name):
        raise KeyError(name)
    monkeypatch.setattr(zeek_status.pwd, "getpwnam", missing)
    assert zeek_status.command() == [zeek_status.ZEEKCTL, "status"]


@pytest.mark.parametrize("system_run", [apply.system_run, doctor._system_run])
def test_a_command_that_drops_its_user_gets_no_input_and_no_terminal(monkeypatch, system_run):
    seen = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: seen.append(kw))
    system_run(["setpriv", "--reuid=x", "true"])
    system_run(["true"])
    assert seen[0]["stdin"] == subprocess.DEVNULL and seen[0]["start_new_session"] is True
    assert "stdin" not in seen[1] and "start_new_session" not in seen[1]

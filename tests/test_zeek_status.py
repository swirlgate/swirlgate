import subprocess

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

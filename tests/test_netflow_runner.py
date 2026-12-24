"""The runner: one pmacctd per instance reading its rendered config, a dead child stops the set,
SIGTERM stops it cleanly.

No pmacctd is started here: `spawn` is the seam, and a fake answers what poll() is told to.
"""
import json
import os
import signal
from pathlib import Path
import threading

from swirlgate import netflow

INSTANCES = [{"network": "lan", "interface": "lan1",
              "filter": "ip and (not (src net 192.168.10.0/24) or not (dst net 192.168.10.0/24))",
              "config": "/run/swirlgate/netflow/lan.conf"},
             {"network": "srv", "interface": "br-srv",
              "filter": "ip and (not (src net 192.168.10.0/24 or src net 192.168.20.0/24) "
                        "or not (dst net 192.168.10.0/24 or dst net 192.168.20.0/24))",
              "config": "/run/swirlgate/netflow/srv.conf"}]


class Fake:
    """A pmacctd that never runs: alive until the poll number the test set for it."""

    def __init__(self, argv, dies_after=None):
        self.argv = argv
        self.dies_after = dies_after
        self.polls = 0                # polls while still alive: once dead, poll() stops counting
        self.dead = False
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self):
        if self.dead:
            return 1
        self.polls += 1
        if self.dies_after is not None and self.polls > self.dies_after:
            self.dead = True
            return 1
        return None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        self.waited = True
        return 0


def fakes(dies=None):
    """A `spawn` that records every argv and hands back fakes; `made` fills up as they start."""
    made = []

    def spawn(argv):
        f = Fake(argv, dies_after=(dies or {}).get(len(made)))
        made.append(f)
        return f
    return spawn, made


def test_one_pmacctd_per_instance_reading_its_own_rendered_config(tmp_path):
    spawn, made = fakes()
    run_dir = tmp_path / "netflow"
    code = netflow.supervise(INSTANCES, run_dir, spawn=spawn, stopping=lambda: True)
    assert code == 0
    assert [f.argv for f in made] == [
        ["/usr/sbin/pmacctd", "-z", "-f", "/run/swirlgate/netflow/lan.conf", "-F", str(run_dir / "lan.pid")],
        ["/usr/sbin/pmacctd", "-z", "-f", "/run/swirlgate/netflow/srv.conf", "-F", str(run_dir / "srv.pid")]]
    # everything fixed here — v9, 16384 flows, maxlife 300, no sampling — is in that file, so
    # there is nothing here that a restart could get wrong.
    assert all(len(f.argv) == 6 for f in made)
    assert all(f.terminated and f.waited and not f.killed for f in made)


def test_the_pidfile_directory_exists_before_the_children_start(tmp_path):
    """pmacctd writes its pidfile as it starts, and the status verb reads it afterwards: a missing
    directory is a pmacctd that fails to start, not a cosmetic problem."""
    seen = []

    def spawn(argv):
        seen.append((tmp_path / "netflow").is_dir())
        return Fake(argv)

    netflow.supervise(INSTANCES, tmp_path / "netflow", spawn=spawn, stopping=lambda: True)
    assert seen == [True, True]


def test_a_child_dying_stops_the_rest_and_fails(tmp_path):
    spawn, made = fakes(dies={1: 1})           # the second pmacctd dies on its second poll
    code = netflow.supervise(INSTANCES, tmp_path, spawn=spawn, poll=0.001)
    assert code == 1
    assert made[1].polls == 2
    # the healthy one is sent SIGTERM, which flushes what it has; the one that already died is only
    # waited for
    assert made[0].terminated and made[0].waited
    assert not made[1].terminated and made[1].waited


def test_a_stop_request_stops_the_set_and_reports_success(tmp_path):
    spawn, made = fakes()
    code = netflow.supervise(INSTANCES, tmp_path, spawn=spawn, poll=0.001,
                             stopping=lambda: bool(made) and made[0].polls >= 2)
    assert code == 0
    assert all(f.terminated for f in made)


def test_run_reads_the_json_makes_the_directory_and_takes_sigterm(tmp_path):
    doc = {"collector": "192.0.2.10:2055", "instances": INSTANCES}
    source = tmp_path / "netflow.json"
    source.write_text(json.dumps(doc))
    spawn, made = fakes()
    # a real SIGTERM to this process, which is what systemd sends: the handler runs in the main
    # thread and the wait loop notices it.
    threading.Timer(0.05, os.kill, args=(os.getpid(), signal.SIGTERM)).start()
    assert netflow.run(source, tmp_path / "netflow", spawn=spawn, poll=0.01) == 0
    assert (tmp_path / "netflow").is_dir()
    assert [f.argv[1:4] for f in made] == [["-z", "-f", i["config"]] for i in INSTANCES]
    assert all(f.terminated for f in made)


def test_a_set_with_nothing_in_it_fails_instead_of_spinning(tmp_path):
    before = signal.getsignal(signal.SIGTERM)
    source = tmp_path / "netflow.json"
    source.write_text(json.dumps({"collector": "192.0.2.10:2055", "instances": []}))
    spawn, made = fakes()
    assert netflow.run(source, tmp_path, spawn=spawn, poll=0.001) == 1
    assert made == []
    # the handlers are put back whether the set was empty or the run ended normally
    assert signal.getsignal(signal.SIGTERM) is before


def test_the_runner_is_only_started_with_run(tmp_path):
    assert netflow.main(["start"]) == 2
    assert netflow.main([]) == 2


def test_a_child_that_will_not_start_leaves_nothing_running(tmp_path):
    started = []

    def spawn(argv):
        if len(started) == 1:
            raise OSError("No such file or directory: /usr/sbin/pmacctd")
        f = Fake(argv)
        started.append(f)
        return f

    try:
        netflow.supervise(INSTANCES, tmp_path, spawn=spawn, poll=0.001)
    except OSError:
        pass
    else:
        raise AssertionError("the runner hid the failure")
    assert len(started) == 1 and started[0].terminated and started[0].waited


def test_an_instance_naming_a_config_swirlgate_did_not_render_stops_the_set():
    """The JSON is root-owned and rendered by swirlgate, but the runner is what turns a path into a
    pmacctd reading it: a hand-edited file must not send pmacctd to /etc, and half a set starting
    would be worse than none."""
    bad = [dict(INSTANCES[0], config="/etc/pmacct/pmacctd.conf")]
    started = []
    code = netflow.supervise(bad, Path("/tmp/unused"), poll=0.001,
                             spawn=lambda argv: started.append(argv) or Fake(argv))
    assert code == 1 and started == []


def test_an_instance_missing_a_key_refuses_as_loudly_as_a_wrong_one():
    """A half-written instance in the JSON is a corrupt file, not a crash the unit swallows."""
    started = []
    code = netflow.supervise([{"network": "lan"}], Path("/tmp/unused"), poll=0.001,
                             spawn=lambda argv: started.append(argv) or Fake(argv))
    assert code == 1 and started == []


def test_a_network_name_that_is_not_a_name_cannot_escape_the_rendered_directory():
    bad = [{"network": "../../etc/pmacct/pmacctd", "interface": "lan1",
            "config": "/run/swirlgate/netflow/../../etc/pmacct/pmacctd.conf"}]
    started = []
    code = netflow.supervise(bad, Path("/tmp/unused"), poll=0.001,
                             spawn=lambda argv: started.append(argv) or Fake(argv))
    assert code == 1 and started == []

"""The netflow status helper: pmacctd's stats lines into the numbers the console shows.

The journal text is what pmacctd 1.7.8-2+b2 wrote when run on Debian 13 (recorded in dev/NOTES-pmacctd.md),
not what the documentation says it might.

The PID in a pidfile is only believed when the process behind it is a pmacctd core, because the verb
that signals it runs as root; `exe` is the seam that says what a PID belongs to.
"""
import json
import pytest
import os
import subprocess

from swirlgate import netflow_status

JOURNAL = """INFO ( default/core ): Reading configuration file '/run/swirlgate/netflow/home.conf'.
INFO ( default/core ): [br-home,0] link type is: 1
INFO ( default_nfprobe/nfprobe ): Exporting flows to [192.0.2.10]:2055
INFO ( default/core ): Reading configuration file '/run/swirlgate/netflow/srv.conf'.
NOTICE ( default/core ): +++
NOTICE ( default/core ): stats [br-home,0] time=1795253471 received_packets=18966 dropped_packets=0
NOTICE ( default/core ): stats [br-srv,0] time=1795253471 received_packets=431 dropped_packets=7
NOTICE ( default/core ): ---
"""

DOWN_LINES = ["ERROR ( default/core ): [br-home] pm_pcap_open(): No such device exists. Exiting.",
              "WARN ( default/core ): no more plugins active. Shutting down."]

INSTANCES = [{"network": "home", "interface": "br-home", "filter": "x",
              "config": "/run/swirlgate/netflow/home.conf"},
             {"network": "srv", "interface": "br-srv", "filter": "x",
              "config": "/run/swirlgate/netflow/srv.conf"}]


class Run:
    """A box that answers systemctl, kill and journalctl; every call is recorded."""

    def __init__(self, journal=JOURNAL, active=True, kill_rc=0, journal_rc=0):
        self.journal, self.active, self.kill_rc = journal, active, kill_rc
        self.journal_rc = journal_rc
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if self.active else 3, "", "")
        if argv[0] == "/usr/bin/kill":
            return subprocess.CompletedProcess(argv, self.kill_rc, "", "")
        if argv[0] == "journalctl":
            # -n 3 is the "last words" read, the wider one is the counter read
            if argv[argv.index("-n") + 1] == "3":
                return subprocess.CompletedProcess(argv, 0, "\n".join(DOWN_LINES) + "\n", "")
            return subprocess.CompletedProcess(argv, self.journal_rc, self.journal, "truncated")
        return subprocess.CompletedProcess(argv, 0, "", "")


def tree(tmp_path, instances=INSTANCES, pids=("401", "402")):
    source = tmp_path / "run/swirlgate/netflow.json"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(json.dumps({"collector": "192.0.2.10:2055", "instances": instances}))
    run_dir = tmp_path / "run/swirlgate/netflow"
    run_dir.mkdir(exist_ok=True)
    for inst, pid in zip(instances, pids):
        (run_dir / f"{inst['network']}.pid").write_text(f"{pid}\n")
    return source, run_dir


def live_core(pid: int) -> str:
    """The seam's answer for a PID that really is a pmacctd core."""
    return netflow_status.PMACCTD


def status(tmp_path, run, **kwargs):
    source, run_dir = tree(tmp_path)
    kwargs.setdefault("exe", live_core)
    return netflow_status.status(run, source, run_dir, pause=lambda s: None, **kwargs)


def test_each_instance_is_poked_and_its_own_line_is_read(tmp_path):
    run = Run()
    out = status(tmp_path, run)
    assert out["configured"] is True and out["active"] is True
    assert out["collector"] == "192.0.2.10:2055"
    got = {i["network"]: i["stats"] for i in out["instances"]}
    assert got["home"]["received_by_interface"] == 18966 and got["home"]["dropped_by_interface"] == 0
    assert got["srv"]["received_by_interface"] == 431 and got["srv"]["dropped_by_interface"] == 7
    # one poke per core, through the pidfile pmacctd was told to write
    assert ["/usr/bin/kill", "-USR1", "401"] in run.calls
    assert ["/usr/bin/kill", "-USR1", "402"] in run.calls


def test_pmacctd_does_not_say_how_many_flows_it_exported(tmp_path):
    """A figure the exporter does not give stays None: deriving one from another counter would be
    a number nobody can check, and a collector that counts flows needs real ones."""
    stats = status(tmp_path, Run())["instances"][0]["stats"]
    assert stats["flows_exported"] is None and stats["records"] is None
    assert stats["packets"] is None and stats["export_failures"] is None


def test_the_newest_line_wins_after_a_restart(tmp_path):
    run = Run(journal=JOURNAL + "\nNOTICE ( default/core ): stats [br-home,0] time=1795253999 "
                               "received_packets=22222 dropped_packets=0\n")
    out = status(tmp_path, run)
    assert {i["network"]: i["stats"]["received_by_interface"] for i in out["instances"]} == \
        {"home": 22222, "srv": 431}


def test_a_unit_that_is_down_shows_its_last_words(tmp_path):
    run = Run(active=False)
    out = status(tmp_path, run)
    assert out["active"] is False
    assert all(i["error"] == "swirlgate-netflow is not running" for i in out["instances"])
    assert out["lines"] == DOWN_LINES
    assert not any(a[0] == "/usr/bin/kill" for a in run.calls)      # nothing was poked


def test_an_instance_whose_core_never_wrote_a_pidfile_says_so(tmp_path):
    source = tmp_path / "run/swirlgate/netflow.json"
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps({"collector": "192.0.2.10:2055", "instances": INSTANCES}))
    (tmp_path / "run/swirlgate/netflow").mkdir()
    (tmp_path / "run/swirlgate/netflow/home.pid").write_text("401\n")
    out = netflow_status.status(Run(), source, tmp_path / "run/swirlgate/netflow", pause=lambda s: None,
                                exe=live_core)
    by_net = {i["network"]: i for i in out["instances"]}
    assert by_net["srv"]["error"] == "pmacctd wrote no pidfile for this network"
    assert by_net["home"]["stats"]["received_by_interface"] == 18966
    assert out["lines"] == DOWN_LINES                              # the broken one gets the log


def test_a_core_that_refuses_the_signal_says_so(tmp_path):
    out = status(tmp_path, Run(kill_rc=1))
    assert all(i["error"] == "that pmacctd core did not answer" for i in out["instances"])


def test_no_stats_line_yet_is_said_plainly(tmp_path):
    """pmacctd has started but nothing has been counted: the page says so instead of showing zero."""
    out = status(tmp_path, Run(journal="INFO ( default_nfprobe/nfprobe ): Exporting flows to "
                                       "[192.0.2.10]:2055\n"))
    assert all(i["stats"] is None and i["error"] == "pmacctd has not written a stats line yet"
               for i in out["instances"])


def test_words_pmacctd_might_change_leaves_the_numbers_out_rather_than_guessing(tmp_path):
    out = status(tmp_path, Run(journal="Flows exported: 118\nPackets dropped by interface: 0\n"))
    assert all(i["stats"] is None for i in out["instances"])


def test_no_json_means_no_netflow_to_report(tmp_path):
    run = Run()
    out = netflow_status.status(run, tmp_path / "run/swirlgate/netflow.json",
                                tmp_path / "run/swirlgate/netflow", pause=lambda s: None)
    assert out == {"configured": False, "active": False, "collector": None, "instances": []}
    assert run.calls == []


def test_a_journal_that_did_not_answer_is_not_blamed_on_pmacctd(tmp_path):
    """journalctl can fail for a moment over a rotated journal, and every instance then has
    nothing to show. That is the read failing, not the feed being silent."""
    out = status(tmp_path, Run(journal_rc=1))
    assert all(i["stats"] is None and i["error"] == "the journal did not answer for this unit"
               for i in out["instances"])


def test_a_pmacctd_upgraded_under_a_running_core_is_still_the_same_core(tmp_path):
    """apt replaces /usr/sbin/pmacctd while the old core is still running; its exe then reads
    '(deleted)'. Refusing that would take the counters away until the unit restarts, for no reason."""
    run = Run()
    out = status(tmp_path, run, exe=lambda pid: netflow_status.PMACCTD + " (deleted)")
    assert all(i["stats"] is not None for i in out["instances"])
    assert sum(1 for a in run.calls if a[0] == "/usr/bin/kill") == 2


def test_a_missing_kill_binary_is_said_rather_than_crashing_the_helper(tmp_path):
    class NoKill(Run):
        def __call__(self, argv):
            if argv[0] == "/usr/bin/kill":
                self.calls.append(argv)
                raise FileNotFoundError("/usr/bin/kill is not on this box")
            return super().__call__(argv)

    out = status(tmp_path, NoKill())
    assert all(i["error"] == "that pmacctd core did not answer" for i in out["instances"])


def test_a_pidfile_naming_something_else_is_never_signalled(tmp_path):
    """A core that was SIGKILLed leaves its pidfile behind and PIDs are reused; this verb runs as
    root, and SIGUSR1 kills most daemons, so the PID has to say what it is first."""
    run = Run()
    out = status(tmp_path, run, exe=lambda pid: "/usr/sbin/rsyslogd")
    assert all(i["error"] == "that pidfile does not name a running pmacctd core"
               for i in out["instances"])
    assert not any(a[0] == "/usr/bin/kill" for a in run.calls)


def test_pid_zero_is_never_signalled(tmp_path):
    """`kill -USR1 0` means "this whole process group", which is the helper killing itself."""
    run = Run()
    source, run_dir = tree(tmp_path, pids=("0", "0"))
    out = netflow_status.status(run, source, run_dir, pause=lambda s: None, exe=live_core)
    assert all(i["error"] == "that pidfile does not name a running pmacctd core"
               for i in out["instances"])
    assert not any(a[0] == "/usr/bin/kill" for a in run.calls)


def test_only_an_ascii_pid_is_a_pid():
    for text in ("٤٠١", "4 0 1", "", "  ", "-1", "401\n402"):
        assert netflow_status.core_pid(text, exe=lambda pid: netflow_status.PMACCTD) is None
    assert netflow_status.core_pid("401\n", exe=lambda pid: netflow_status.PMACCTD) == 401
    assert netflow_status.core_pid("401", exe=lambda pid: "/bin/true") is None
    assert netflow_status.core_pid("401", exe=lambda pid: (_ for _ in ()).throw(PermissionError)) is None


def test_the_parser_only_wants_the_two_counters_pmacctd_gives():
    stats = netflow_status.parse_stats(JOURNAL, "br-srv")
    assert stats is not None and stats["dropped_by_interface"] == 7
    assert netflow_status.parse_stats(JOURNAL, "br-nothing") is None


@pytest.mark.parametrize("make", [
    lambda pid: pid.symlink_to("elsewhere"),
    lambda pid: os.mkfifo(pid),
    lambda pid: pid.mkdir(),
], ids=["link", "fifo", "directory"])
def test_a_pidfile_that_is_not_a_regular_file_is_not_read(tmp_path, make):
    """The directory belongs to the unprivileged pmacctd and the reader is root."""
    (tmp_path / "elsewhere").write_text("401\n")
    make(tmp_path / "home.pid")
    with pytest.raises(OSError):
        netflow_status._read_pidfile(tmp_path / "home.pid")


def test_only_the_start_of_a_huge_pidfile_is_read(tmp_path):
    (tmp_path / "home.pid").write_text("1" * 100000)
    assert len(netflow_status._read_pidfile(tmp_path / "home.pid")) == 32

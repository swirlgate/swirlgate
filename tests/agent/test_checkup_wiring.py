"""The daemon job (after the first good heartbeat, every 6 hours, a retry after a failure) and
`swirlagent checkup` with its exit codes, against the fake firewall."""
import json
import stat

import pytest

from agent_fakes import FAKE_TOKEN, FakeSystemctl, FakeTerminal, firewall  # noqa: F401
from swirlagent import checkup, cli, daemon, paths
from test_agent_daemon import Clock, FakeChannel
from test_checkup_rules import results


def mcp(data):
    return {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data, "isError": False}


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    return tmp_path


def paired(box, firewall, **changes):
    (box / "etc/token").unlink(missing_ok=True)
    (box / "etc/token").write_text(FAKE_TOKEN + "\n")
    (box / "etc/token").chmod(0o400)
    (box / "etc/pairing.json").write_text(json.dumps({"url": firewall.url, "key_pin": firewall.fingerprint,
                                                      "name": "brain-example"}))
    firewall.tool_results = {t: mcp(d) for t, d in results(**changes).items()}


# --- the daemon job ------------------------------------------------------------------------------------

def test_the_default_jobs_are_the_checkup_every_six_hours_after_a_heartbeat():
    [job] = daemon.default_jobs()
    assert job.name == "checkup" and job.interval == 6 * 3600 and job.after_beat and job.retry == 300


def test_a_job_that_waits_for_a_heartbeat_does_not_run_while_the_firewall_is_down_and_runs_right_after(tmp_path):
    ran = []
    clock_of = {}

    def behaviour(t):
        return daemon.ChannelDown("no route") if t < 100 else {"mode": "management"}

    job = daemon.Job("j", 1000, lambda ch: ran.append(clock_of["c"].now), after_beat=True)
    clock = Clock()
    clock_of["c"] = clock
    ch = FakeChannel(clock, behaviour)

    def wait(s):
        clock.now += s
        if clock.now > 400:
            d.stop()

    d = daemon.Daemon(ch, jobs=[job], state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now,
                      wait=wait, signals=False)
    d.run()
    assert ran == [105]                                  # the first answered beat, not before; then 1000 s later


def test_a_job_runs_again_after_its_interval_and_after_a_failure_sooner_when_it_has_a_retry(tmp_path):
    clock_of, ran = {}, []

    def flaky(ch):
        ran.append(clock_of["c"].now)
        if len(ran) == 1:
            raise daemon.ChannelDown("no route")

    clock = Clock()
    clock_of["c"] = clock
    ch = FakeChannel(clock)

    def wait(s):
        clock.now += s
        if clock.now > 2500:
            d.stop()

    job = daemon.Job("j", 1000, flaky, after_beat=True, retry=300)
    d = daemon.Daemon(ch, jobs=[job], state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now,
                      wait=wait, signals=False)
    d.run()
    assert ran[0] == 0 and 300 <= ran[1] <= 315            # the retry, not 1000 s later
    assert 1000 <= ran[2] - ran[1] <= 1015                 # then the interval


def test_the_checkup_job_calls_the_tools_through_the_channel_and_tells_the_firewall(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from agent_fakes import FakeTools
    ch = FakeTools(results(updates=lambda d: d.update(reboot_required=True)))
    daemon.default_jobs()[0].run(ch)
    assert [t for t, _ in ch.calls][-2:] == ["report", "notify"]
    assert (tmp_path / "checkup.json").exists()


# --- swirlagent checkup ---------------------------------------------------------------------------------

def checkup_cmd(*args):
    term = FakeTerminal()
    rc = cli.main(["checkup", *args], term=term, ctl=FakeSystemctl())
    return rc, term


def test_exit_0_for_a_healthy_box_and_the_report_goes_out(box, firewall):
    paired(box, firewall)
    rc, term = checkup_cmd()
    assert rc == 0 and "Nothing found" in term.said()
    tools = [b["params"]["name"] for p, h, b in firewall.requests if b.get("method") == "tools/call"]
    assert tools == [*checkup.TOOLS, "report"]


def test_the_routine_log_line_is_not_printed_on_a_terminal_and_comes_after_the_list_otherwise(box, firewall, capsys,
                                                                                              monkeypatch):
    """The line `checkup findings=… sent=…` is the daemon's, for the journal; a human's list stays clean."""
    paired(box, firewall, updates=lambda d: d.update(reboot_required=True))
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    checkup_cmd()
    assert "checkup findings=" not in capsys.readouterr().err
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)
    checkup_cmd()
    assert "checkup findings=" in capsys.readouterr().err


def test_exit_1_for_a_warning_and_2_for_something_urgent(box, firewall):
    paired(box, firewall, updates=lambda d: d.update(reboot_required=True))
    rc, term = checkup_cmd()
    assert rc == 1 and "[warn] A reboot is needed" in term.said()
    paired(box, firewall, uplink=lambda d: d["uplinks"][0].update(address_present=False))
    rc, term = checkup_cmd()
    assert rc == 2 and term.said().splitlines()[0].startswith("[urgent] Uplink 'wan' has link but no address")


def test_exit_0_for_notes_only(box, firewall):
    paired(box, firewall, actions=lambda d: d.update(live=[{"id": 1}]))
    assert checkup_cmd()[0] == 0


def test_the_second_run_does_not_notify_again_and_unpair_forgets(box, firewall):
    paired(box, firewall, updates=lambda d: d.update(reboot_required=True))
    checkup_cmd()
    first = [b["params"]["name"] for p, h, b in firewall.requests if b.get("method") == "tools/call"]
    assert first.count("notify") == 1 and first.count("report") == 1
    assert stat.S_IMODE(paths.checkup_file().stat().st_mode) == 0o640
    firewall.requests.clear()
    checkup_cmd()
    second = [b["params"]["name"] for p, h, b in firewall.requests if b.get("method") == "tools/call"]
    assert "notify" not in second and second.count("report") == 1
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0) == 0
    assert not paths.checkup_file().exists()


def test_no_send_prints_only(box, firewall):
    paired(box, firewall, updates=lambda d: d.update(reboot_required=True))
    rc, term = checkup_cmd("--no-send")
    tools = [b["params"]["name"] for p, h, b in firewall.requests if b.get("method") == "tools/call"]
    assert rc == 1 and "report" not in tools and not paths.checkup_file().exists() and "Not sent" in term.said()


def test_exit_3_when_it_cannot_run(box, firewall):
    rc, term = checkup_cmd()
    assert rc == 3 and "not paired" in term.said()
    paired(box, firewall)
    firewall.status = 500
    rc, term = checkup_cmd()
    assert rc == 3 and "could not run" in term.said()


def test_the_cli_says_when_the_firewall_refused_the_reads_and_claims_nothing(box, firewall):
    """Offline, every read is refused: no "Told the firewall", no "Resolved", exit 3."""
    paired(box, firewall, updates=lambda d: d.update(reboot_required=True))
    checkup_cmd()
    known = paths.checkup_file().read_text()
    firewall.rpc_errors = {t: "the brain is offline" for t in (*checkup.TOOLS, "report", "notify", "brain_config")}
    rc, term = checkup_cmd()
    assert rc == 3 and "The firewall refused the reads: the brain is offline" in term.said()
    assert "Told the firewall" not in term.said() and "Resolved" not in term.said()
    assert paths.checkup_file().read_text() == known


def test_the_cli_says_which_part_was_not_taken():
    d = checkup.Delta([], [], False, told={"reported": False, "notified": False})
    assert cli._told(d) == ("Nothing was told to the firewall. Not taken: report (refused or not delivered: "
                            "swirlagent's log says why).")
    d = checkup.Delta([checkup.Finding("warn", "x", "x")], [], False, told={"reported": True, "notified": False})
    assert cli._told(d).startswith("Told the firewall (report). Not taken: notification")
    d = checkup.Delta([], [], False, told={"reported": True, "notified": False})
    assert cli._told(d) == "Told the firewall (report)."

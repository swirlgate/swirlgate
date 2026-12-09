"""The `report` and `notify` calls through a fake channel: the body's shape, no notify when
nothing is new, `notify` not granted -> the report still goes out."""
import pytest

from agent_fakes import REPORT_LIMIT, FakeTools
from swirlagent import checkup, daemon, reports
from swirlagent.channel import ChannelDown, ToolRefused
from test_checkup_rules import results

STATE = "checkup.json"


def trouble():
    return results(
        storage=lambda d: d["filesystems"][0].update(used_pct=97.0),
        updates=lambda d: d.update(pending=4, security=1, reboot_required=True),
        backup={"configured": False},
        actions=lambda d: d.update(live=[{"id": 1}]))


def test_the_report_has_the_worst_severity_a_counting_title_and_urgent_first(tmp_path):
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=tmp_path / STATE)
    [report] = ch.told("report")
    assert report["kind"] == "checkup" and report["severity"] == "urgent"
    assert report["title"] == "Checkup: 1 urgent, 3 warnings, 2 notes"
    lines = report["body"].splitlines()
    assert len(lines) == 6 and lines[0].startswith("[urgent] Filesystem / is 97% full")
    assert "Fix: free space" in lines[0] and [x.split("]")[0] for x in lines] == ["[urgent", "[warn", "[warn", "[warn", "[info", "[info"]


def test_a_report_always_goes_out_even_when_everything_is_fine(tmp_path):
    ch = FakeTools(results())
    checkup.cycle(ch, state_path=tmp_path / STATE)
    [report] = ch.told("report")
    assert report["severity"] == "info" and report["title"] == "Checkup: nothing found" and report["body"]
    assert ch.told("notify") == []


def test_notify_carries_only_what_is_new_urgent_first_at_the_worst_new_severity(tmp_path):
    p = tmp_path / STATE
    checkup.save_known(checkup.run(FakeTools(results(backup={"configured": False}))), p)
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=p)
    [n] = ch.told("notify")
    assert n["severity"] == "urgent" and n["title"] == "Checkup: 1 urgent, 2 warnings, 2 notes new"
    assert "backup" not in n["text"].lower() and n["text"].splitlines()[0].startswith("[urgent]")
    assert len(n["text"]) <= 1000 and len(n["title"]) <= 112


def test_the_first_checkup_after_pairing_notifies_everything(tmp_path):
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=tmp_path / STATE)
    assert len(ch.told("notify")) == 1 and len(ch.told("notify")[0]["text"].splitlines()) == 6


def test_the_same_trouble_again_is_reported_but_not_notified(tmp_path):
    p = tmp_path / STATE
    checkup.cycle(FakeTools(trouble()), state_path=p)
    ch = FakeTools(trouble())
    checkup.cycle(ch, state_path=p)
    assert len(ch.told("report")) == 1 and ch.told("notify") == []


def test_what_got_fixed_is_in_the_next_report_once_and_never_notified(tmp_path):
    p = tmp_path / STATE
    checkup.cycle(FakeTools(trouble()), state_path=p)
    fixed = results(backup={"configured": False})
    ch = FakeTools(fixed)
    checkup.cycle(ch, state_path=p)
    assert "Resolved since the last checkup:" in ch.told("report")[0]["body"]
    assert "Filesystem / is 97% full" in ch.told("report")[0]["body"] and ch.told("notify") == []
    ch = FakeTools(fixed)
    checkup.cycle(ch, state_path=p)
    assert "Resolved" not in ch.told("report")[0]["body"]


def test_a_notify_that_is_not_granted_still_leaves_the_report_and_the_memory(tmp_path):
    p = tmp_path / STATE
    ch = FakeTools({**trouble(), "notify": ToolRefused("unknown or not permitted tool: notify")})
    checkup.cycle(ch, state_path=p)
    assert len(ch.told("report")) == 1 and len(ch.told("notify")) == 1
    assert checkup.load_known(p) is not None


def test_a_channel_down_at_notify_is_an_error_and_nothing_is_remembered(tmp_path):
    p = tmp_path / STATE
    ch = FakeTools({**trouble(), "notify": ChannelDown("no route")})
    with pytest.raises(ChannelDown):
        checkup.cycle(ch, state_path=p)
    assert not p.exists() and len(ch.told("report")) == 1


@pytest.mark.parametrize("error", [ToolRefused(REPORT_LIMIT), ChannelDown("no route")])
def test_a_refused_or_undelivered_report_does_not_fail_the_checkup(tmp_path, error):
    p = tmp_path / STATE
    ch = FakeTools({**trouble(), "report": error})
    checkup.cycle(ch, state_path=p)
    assert p.exists() and len(ch.told("notify")) == 1             # the notification still goes out
    assert reports.waiting() == {"urgent": 0, "other": 1}         # the report waits for later
    assert checkup.tell(FakeTools({"report": error}), *checkup.cycle(FakeTools(results()), send=False)) == \
        {"reported": False, "notified": False}


def test_the_checkup_job_does_not_fail_on_the_hourly_report_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    ch = FakeTools({**trouble(), "report": ToolRefused(REPORT_LIMIT)})
    daemon.checkup_job().run(ch)
    daemon.checkup_job().run(ch)                                   # the next run: held back, not asked again
    assert len(ch.told("report")) == 1 and reports.held()


def test_a_long_list_is_cut_to_the_firewalls_limits(tmp_path):
    def many(d):
        d["checks"] = [{"name": f"check-{i}", "level": "fail", "detail": "x" * 300, "fix": "y" * 300} for i in range(60)]
    ch = FakeTools(results(doctor=many))
    checkup.cycle(ch, state_path=tmp_path / STATE)
    [report], [n] = ch.told("report"), ch.told("notify")
    assert len(report["body"]) <= 8000 and len(report["title"]) <= 120 and "…and " in report["body"]
    assert len(n["text"]) <= 1000 and len(n["title"]) <= 112


def test_a_dry_run_tells_and_remembers_nothing(tmp_path):
    p = tmp_path / STATE
    ch = FakeTools(trouble())
    c, d = checkup.cycle(ch, send=False, state_path=p)
    assert ch.told("report") == [] and ch.told("notify") == [] and not p.exists() and d.first and c.worst == "urgent"


def test_a_checkup_that_could_read_nothing_but_the_mode_is_not_done(tmp_path):
    """When pairing came before the Permissions were saved, a checkup that could read nothing but the mode sends
    nothing and is not remembered as done: it raises NotDone, so the daemon's job asks again in RETRY seconds."""
    p = tmp_path / STATE
    refused = {t: ToolRefused(f"tool '{t}' needs the group 'health', which the management mode does not grant")
               for t in checkup.TOOLS if t != "mode_get"}
    ch = FakeTools({**trouble(), **refused, "mode_get": {"mode": "management"}})
    with pytest.raises(checkup.NotDone) as e:
        checkup.cycle(ch, state_path=p)
    assert not p.exists() and e.value.checkup is not None and e.value.checkup.read_little

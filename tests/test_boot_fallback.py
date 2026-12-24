"""A config this code cannot render must not leave the box without a network after a boot: the newest confirmed
config in the history that it can render runs instead, loudly, for that boot only. Everything runs against a temp
root with the fake module and runner of test_apply."""
import json

import pytest

from swirlgate import apply, notify
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner

NEWER = GOOD + '\n[system]\nflux_capacitor = true\n'          # a key this code does not know
NEWEST = OTHER + '\n[system]\nflux_capacitor = true\n'
MODS = [FakeModule()]


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append((a, k)) or True)
    return out


def box(tmp_path, running, history):
    """A box whose /etc holds `running` and whose history holds {name: text}."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(running)
    p.history.mkdir(parents=True)
    for name, text in history.items():
        (p.history / name).write_text(text)
    return p


def lan(p):
    f = p.root / "run/swirlgate/lan.conf"
    return f.read_text() if f.exists() else None


def test_early_boot_renders_nothing_and_says_why_without_failing(tmp_path):
    """The reason goes to the journal as a note; the one unit that ends red for it is boot-state's."""
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    notes = []
    out = apply.boot(p, MODS, notes=notes)
    assert out == []
    assert len(notes) == 1 and "could not be rendered" in notes[0] and "flux_capacitor" in notes[0]
    assert lan(p) is None
    assert "flux_capacitor" in p.boot_failed.read_text()


def test_boot_state_runs_the_newest_confirmed_config_that_renders(tmp_path, sent):
    p = box(tmp_path, NEWEST, {"20251101-100000.toml": GOOD,
                               "20251201-100000.toml": OTHER,
                               "20251202-100000.toml": NEWER,         # newer than the others, still not readable
                               "20251203-100000.toml": NEWEST})       # the very file in /etc
    apply.boot(p, MODS)
    run = Runner()
    failures = apply.boot_state(p, run, MODS)
    assert lan(p) == "address=192.168.20.1/24\n"                      # OTHER: the newest the code renders
    fb = apply.read_state(p)["boot_fallback"]
    assert fb["used"] == "20251201-100000.toml" and "flux_capacitor" in fb["why"]
    assert any("20251201-100000.toml" in f and "instead" in f for f in failures)      # loud: the unit fails
    assert apply.read_state(p)["state"] == "idle"
    assert not p.boot_failed.exists()
    assert sent and sent[0][0][:3] == ("system", "urgent", "Booted on an earlier configuration")


def test_the_owners_file_and_the_history_are_left_alone(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    assert p.running.read_text() == NEWER
    assert sorted(x.name for x in p.history.iterdir()) == ["20251201-100000.toml"]
    assert (p.history / "20251201-100000.toml").read_text() == GOOD


def test_a_file_cut_short_falls_back_the_same_way(tmp_path, sent):
    p = box(tmp_path, GOOD[:40] + "\n[[port", {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    assert p.boot_failed.exists()
    apply.boot_state(p, Runner(), MODS)
    assert lan(p) == "address=192.168.10.1/24\n"


def test_nothing_to_fall_back_to_is_said_as_urgent(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251202-100000.toml": NEWER, "junk.toml": GOOD})
    apply.boot(p, MODS)
    failures = apply.boot_state(p, Runner(), MODS)
    assert apply.read_state(p)["boot_fallback"]["used"] is None
    assert any("no confirmed configuration" in f for f in failures)
    assert sent[0][0][1] == "urgent"
    assert lan(p) is None


def test_a_good_boot_never_falls_back_whatever_the_history_holds(tmp_path, sent):
    p = box(tmp_path, GOOD, {"20251201-100000.toml": OTHER})
    assert apply.boot(p, MODS) == []
    assert apply.boot_state(p, Runner(), MODS) == []
    assert lan(p) == "address=192.168.10.1/24\n"
    assert "boot_fallback" not in apply.read_state(p) and not sent


def test_a_staged_change_is_not_replaced_by_the_fallback(tmp_path, sent):
    """The owner's change on trial is gone after a reboot as it always was; /etc is fine, so no fallback."""
    p = box(tmp_path, GOOD, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    assert lan(p) == "address=192.168.10.1/24\n" and "boot_fallback" not in apply.read_state(p)


def test_the_next_good_boot_clears_the_record(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    p.running.write_text(GOOD)                                # the owner mended the file
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    assert "boot_fallback" not in apply.read_state(p)


def test_a_new_change_from_the_fallback_is_applied_rolled_back_and_confirmed(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    out = apply.apply(OTHER, p, Runner(), modules=MODS)       # the owner stages a change on purpose
    assert out["state"] == "pending" and lan(p) == "address=192.168.20.1/24\n"
    assert apply.read_state(p)["boot_fallback"]["used"] == "20251201-100000.toml"     # the banner stays meanwhile
    apply.rollback(p, Runner(), modules=MODS)                 # it goes back to what the box was running
    assert lan(p) == "address=192.168.10.1/24\n"
    assert apply.read_state(p)["boot_fallback"]["used"]
    apply.apply(OTHER, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    assert p.running.read_text() == OTHER and "boot_fallback" not in apply.read_state(p)


def test_reactivate_ends_the_fallback_when_etc_reads_again(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    p.running.write_text(GOOD)                                # the version that reads it is installed back
    apply.reactivate(p, Runner(), modules=MODS)
    assert "boot_fallback" not in apply.read_state(p)


def test_reactivate_with_the_file_still_unreadable_keeps_the_fallback(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    out = apply.reactivate(p, Runner(), modules=MODS)         # the package's own step after an upgrade
    assert out["state"] == "idle" and apply.read_state(p)["boot_fallback"]["used"]


def test_a_state_file_from_before_has_no_record_and_loads(tmp_path):
    p = box(tmp_path, GOOD, {})
    p.state_dir.mkdir(parents=True, exist_ok=True)
    p.state_file.write_text(json.dumps({"state": "idle", "confirmed": 1}))
    apply.boot(p, MODS)
    assert apply.boot_state(p, Runner(), MODS) == []


def test_postrm_purge_removes_the_marker():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "packaging/debian/postrm").read_text()
    assert "/run/swirlgate-boot-failed" in text


def test_a_fallback_leaves_exactly_one_failing_step_and_the_no_history_case_still_fails(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    assert apply.boot(p, MODS) == []                          # swirlgate-render succeeds
    assert apply.boot_state(p, Runner(), MODS)                # swirlgate-boot-state names the problem
    q = box(tmp_path / "bare", NEWER, {})
    assert apply.boot(q, MODS) == [] and apply.boot_state(q, Runner(), MODS)


def test_the_helper_prints_the_early_boot_reason_as_a_note_and_exits_zero(tmp_path, capsys):
    from swirlgate import priv
    p = box(tmp_path, NEWER, {})
    assert priv.main(["boot"], paths=p, run=Runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["failures"] == [] and "could not be rendered" in out["notes"][0]


def test_the_newest_entry_is_the_last_one_written_whatever_the_clock_said(tmp_path, sent, monkeypatch):
    """A confirm made while the clock was behind carries an older name than the entries before it; the order it was
    written in decides which one the boot falls back to."""
    p = box(tmp_path, NEWER, {})
    for text, when in ((GOOD, "20261201-100000"), (OTHER, "20250101-000000")):
        monkeypatch.setattr(apply.time, "strftime", lambda fmt, t=None, w=when: w + ".toml")
        apply.write_history(p, text)
    monkeypatch.undo()
    assert apply.history_names(p) == ["20261201-100000.toml", "20250101-000000.toml"]
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    assert apply.read_state(p)["boot_fallback"]["used"] == "20250101-000000.toml"
    assert lan(p) == "address=192.168.20.1/24\n"


def test_pruning_never_drops_the_newest_entry_for_its_name(tmp_path):
    p = box(tmp_path, GOOD, {})
    for i in range(6):
        (p.history / f"2026010{i + 1}-100000.toml").write_text(GOOD)
    name = apply.write_history(p, OTHER)
    (p.history / name).rename(p.history / "20200101-000000.toml")          # a name from a clock far behind
    idx = apply._history_index(p)
    idx["seq"]["20200101-000000.toml"] = idx["seq"].pop(name)
    (p.history / apply.HISTORY_INDEX).write_text(__import__("json").dumps({"next": idx["next"], "seq": idx["seq"]}))
    apply.prune_history(p, keep=2)
    assert "20200101-000000.toml" in apply.history_names(p)
    assert apply.history_names(p)[-1] == "20200101-000000.toml"


def test_a_second_confirm_in_the_same_second_does_not_overwrite_the_first(tmp_path):
    p = box(tmp_path, GOOD, {})
    a, b = apply.write_history(p, GOOD), apply.write_history(p, OTHER)
    assert a != b and (p.history / a).read_text() == GOOD and (p.history / b).read_text() == OTHER
    assert apply.history_names(p) == [a, b]


def test_the_fallback_is_recorded_before_anything_slow_runs(tmp_path, sent, monkeypatch):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    seen = {}

    def slow(*a, **k):
        seen["record"] = apply.read_state(p).get("boot_fallback")        # what a timeout here would leave behind
        raise TimeoutError("killed by the unit's start timeout")
    monkeypatch.setattr(apply, "activate", slow)
    failures = apply.boot_state(p, Runner(), MODS)
    assert seen["record"]["used"] == "20251201-100000.toml"
    assert apply.read_state(p)["state"] == "idle" and not p.boot_failed.exists()
    assert any("activating the fallback configuration failed" in f for f in failures)


def test_an_exception_in_one_step_still_leaves_a_consistent_state(tmp_path, sent, monkeypatch):
    p = box(tmp_path, GOOD, {})
    apply._write_state(p, state="pending")
    p.pending.write_text(OTHER)
    monkeypatch.setattr(apply, "sync_initramfs", lambda *a, **k: (_ for _ in ()).throw(OSError("read-only /boot")))
    with pytest.raises(OSError):
        apply.boot_state(p, Runner(), MODS)
    assert apply.read_state(p)["state"] == "idle" and not p.pending.exists()


def test_the_helper_answers_an_os_error_of_the_boot_state_verb_instead_of_a_traceback(tmp_path, capsys, monkeypatch):
    from swirlgate import priv
    p = box(tmp_path, GOOD, {})
    monkeypatch.setattr(apply, "boot_state", lambda *a, **k: (_ for _ in ()).throw(OSError("no space left")))
    assert priv.main(["boot-state"], paths=p, run=Runner()) == 2
    assert "no space left" in json.loads(capsys.readouterr().out)["error"]


def test_the_boot_unit_activates_only_what_brings_the_box_back_and_leaves_the_add_ons_for_a_unit_of_its_own(tmp_path, sent):
    from tests.test_upgrade_keeps_the_network import doc
    import tomli_w
    data = doc()
    data["suricata"] = {"enabled": True, "networks": ["home"]}
    good = tomli_w.dumps(data)
    p = box(tmp_path, good + "\n[nosuchsection]\nx = 1\n", {"20251201-100000.toml": good})
    apply.boot(p, None, run=Runner())
    run = Runner()
    apply.boot_state(p, run, None)
    joined = [" ".join(c) for c in run.calls]
    assert not any("suricata" in c and "-T" in c for c in joined)             # the engine's own config test waits
    rest = [c for c in run.calls if c[:1] == ["systemd-run"]]
    assert rest and "boot-fallback-rest" in rest[0] and "--no-block" in rest[0]
    later = Runner()
    apply.finish_fallback(p, later, None)
    assert any("suricata" in " ".join(c) for c in later.calls)                # the rest comes up in its own unit


def test_the_rest_of_the_fallback_does_nothing_when_there_was_no_fallback(tmp_path):
    p = box(tmp_path, GOOD, {})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    run = Runner()
    assert apply.finish_fallback(p, run, MODS) == [] and run.calls == []


def test_a_fallback_boot_starts_the_sender_at_once_instead_of_waiting_for_its_timer(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    run = Runner()
    apply.boot_state(p, run, MODS)
    assert ["systemctl", "start", "--no-block", "swirlgate-notify.service"] in [list(c) for c in run.calls]


def test_a_normal_boot_does_not_start_the_sender(tmp_path, sent):
    p = box(tmp_path, GOOD, {})
    apply.boot(p, MODS)
    run = Runner()
    apply.boot_state(p, run, MODS)
    assert not [c for c in run.calls if "swirlgate-notify.service" in c]


def test_reactivate_over_a_file_that_still_cannot_be_read_says_why_the_fallback_stays(tmp_path, sent):
    p = box(tmp_path, NEWER, {"20251201-100000.toml": GOOD})
    apply.boot(p, MODS)
    apply.boot_state(p, Runner(), MODS)
    out = apply.reactivate(p, Runner(), modules=MODS)
    assert "flux_capacitor" in out["fallback_kept"]
    assert "flux_capacitor" in apply.read_state(p)["boot_fallback"]["reactivate_refused"]

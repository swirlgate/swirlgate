"""A configuration of the history that renders but whose activation is refused (the checks of its files) is not the
one the box runs: the next older one is tried, then the management network, and when nothing is accepted the state
says the box is locked."""
import json
import subprocess

import pytest

from swirlgate import apply, notify
from tests.test_issue_script import _fallback_lines
from tests.test_lifeline import LAN_MAC, WAN_MAC, box, doc, nics


class Refusing:
    """Records every command; `nft -c` fails for the first `refuse` of its calls."""

    def __init__(self, refuse):
        self.refuse = refuse
        self.calls = []
        self.checks = 0

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[:2] == ["nft", "-c"]:
            self.checks += 1
            if self.checks <= self.refuse:
                return subprocess.CompletedProcess(argv, 1, "", "Error: syntax error, unexpected junk")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def index(self, prefix):
        return next(i for i, c in enumerate(self.calls) if c[:len(prefix)] == prefix)

    def ran(self, prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def failed_boot(tmp_path, history, refuse):
    """A box whose /etc file is unreadable, with `history` (oldest first), and the boot that follows."""
    p = box(tmp_path, None, tuple(history))
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    run = Refusing(refuse)
    failures = apply.boot_state(p, run, None)
    return p, run, failures


def lan_file(p) -> str:
    f = p.root / "run/systemd/network/40-swirlgate-lan.network"
    return f.read_text() if f.exists() else ""


def test_the_newest_entry_that_is_refused_gives_way_to_the_next_older_one(tmp_path, sent):
    p, run, failures = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=1)
    state = apply.read_state(p)["boot_fallback"]
    names = apply.history_names(p)
    assert state["used"] == names[0] and "192.0.2.1/24" in lan_file(p) and "192.0.2.77" not in lan_file(p)
    assert [r["name"] for r in state["refused"]] == [names[1]] and "nft refused" in state["refused"][0]["why"]
    assert not state.get("locked")
    assert any(names[1] in f and "failed" in f for f in failures)


def test_nothing_on_the_box_is_touched_before_the_checks_of_a_candidate_passed(tmp_path, sent):
    p, run, _ = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=1)
    first_rename = run.index(["ip", "link"])
    assert run.index(["nft", "-c"]) < first_rename
    assert run.checks == 2 and sum(c[:2] == ["nft", "-c"] for c in run.calls[:first_rename]) == 2


def test_when_every_entry_is_refused_the_management_network_comes_up(tmp_path, sent):
    p, run, _ = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=2)
    state = apply.read_state(p)["boot_fallback"]
    assert state["used"] is None and state["lifeline"]["where"].endswith("at 192.0.2.77/24")
    assert len(state["refused"]) == 2 and not state.get("locked")
    assert "192.0.2.77/24" in lan_file(p) or any("192.0.2.77/24" in f.read_text()
                                                  for f in (p.root / "run/systemd/network").glob("*.network"))
    assert sent and sent[0][2] == "Booted with a management network only" and "2 other way" in sent[0][3]


def test_when_the_management_network_is_refused_too_the_state_says_the_box_is_locked(tmp_path, sent):
    p, run, failures = failed_boot(tmp_path, [doc(address="192.0.2.1/24")], refuse=2)
    state = apply.read_state(p)["boot_fallback"]
    assert state["locked"] is True and state["used"] is None and "lifeline" not in state
    assert [r["name"] for r in state["refused"]] == [apply.history_names(p)[0], "the management network"]
    assert not list((p.root / "run/systemd/network").glob("*.network")) if (p.root / "run/systemd/network").exists() else True
    assert sent[0][2] == "Booted locked: no configuration could be activated" and "locked" in sent[0][3]
    assert any("nft refused" in f for f in failures)
    assert run.ran(["systemctl", "daemon-reload"])           # the boot does not wait for an uplink that cannot come
    assert not run.ran(["systemd-run"])                         # no add-ons of a configuration that did not run


def test_the_walk_is_bounded_and_the_management_network_is_the_next_after_it(tmp_path, sent):
    history = [doc(address=f"192.0.2.{i}/24") for i in range(1, 9)]
    p, run, _ = failed_boot(tmp_path, history, refuse=apply.FALLBACK_TRIES)
    assert run.checks == apply.FALLBACK_TRIES + 1
    state = apply.read_state(p)["boot_fallback"]
    assert len(state["refused"]) == apply.FALLBACK_TRIES and state["lifeline"]


def test_an_activation_that_raises_after_its_checks_passed_counts_as_refused_too(tmp_path, sent, monkeypatch):
    real = apply.activate
    calls = []

    def activate(cfg, *a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("no space left on device")
        return real(cfg, *a, **k)
    monkeypatch.setattr(apply, "activate", activate)
    p, _, _ = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=0)
    state = apply.read_state(p)["boot_fallback"]
    assert state["used"] == apply.history_names(p)[0] and "no space left" in state["refused"][0]["why"]


def test_the_record_is_written_before_each_try(tmp_path, sent, monkeypatch):
    seen = []
    real = apply._activatable
    monkeypatch.setattr(apply, "_activatable",
                        lambda cfg, paths, *a: (seen.append((apply.read_state(paths)["boot_fallback"]["used"],
                                                             len(apply.read_state(paths)["boot_fallback"].get("refused", [])))),
                                                real(cfg, paths, *a))[1])
    p, _, _ = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=1)
    names = apply.history_names(p)
    assert seen == [(names[1], 0), (names[0], 1)]


def test_a_boot_that_accepts_the_newest_entry_records_no_refusal(tmp_path, sent):
    p, _, _ = failed_boot(tmp_path, [doc(address="192.0.2.1/24"), doc(address="192.0.2.77/24")], refuse=0)
    state = apply.read_state(p)["boot_fallback"]
    assert state["used"] == apply.history_names(p)[1] and "refused" not in state and "locked" not in state


def test_the_login_screen_says_the_box_is_locked_and_that_newer_entries_were_refused(tmp_path):
    out = _fallback_lines(tmp_path, {"used": None, "why": "x", "locked": True, "refused": [{"name": "a", "why": "b"}]})
    assert "locked" in out[1] and "refused" in out[1]
    out = _fallback_lines(tmp_path, {"used": "20251101-100000.toml", "refused": [{"name": "a", "why": "b"}]})
    assert "20251101-100000.toml" in out[1] and "newer ones were refused" in out[1]


def test_the_doctor_fails_for_a_locked_box_and_names_the_refusals(tmp_path):
    from swirlgate import doctor
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"state": "idle", "boot_fallback": {
        "used": None, "why": "x", "locked": True, "refused": [{"name": "20251101-100000.toml", "why": "nft refused"}]}}))
    c = doctor.check_boot_config(tmp_path)
    assert c.level == "fail" and "locked" in c.detail and "20251101-100000.toml" in c.detail


def test_the_login_screen_names_the_refused_entry_and_its_reason(tmp_path):
    long_why = "ApplyError: " + "nft refused the ruleset " * 20
    out = _fallback_lines(tmp_path, {"used": "20251101-100000.toml",
                                     "refused": [{"name": "20251201-100000.toml", "why": long_why}]})
    assert "20251201-100000.toml" in out[1] and "nft refused" in out[1] and len(out[1]) < 260
    out = _fallback_lines(tmp_path, {"used": None, "why": "x", "locked": True,
                                     "refused": [{"name": "20251201-100000.toml", "why": "nft refused"}]})
    assert "20251201-100000.toml" in out[1] and "nft refused" in out[1] and "locked" in out[1]


def test_the_doctor_names_the_refused_entry_and_its_reason_on_a_fallback(tmp_path):
    from swirlgate import doctor
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"state": "idle", "boot_fallback": {
        "used": "20251101-100000.toml", "why": "x",
        "refused": [{"name": "20251201-100000.toml", "why": "nft refused"}]}}))
    c = doctor.check_boot_config(tmp_path)
    assert "20251201-100000.toml" in c.detail and "nft refused" in c.detail


def _bad_etc_with(tmp_path, record):
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text("[system]\nbogus_key = 1\n")
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"state": "idle", "boot_fallback": record}))


def test_the_doctor_names_the_refused_entry_when_etc_itself_is_refused_on_a_fallback(tmp_path):
    from swirlgate import doctor
    _bad_etc_with(tmp_path, {"used": "20251101-100000.toml", "why": "x",
                             "refused": [{"name": "20251201-100000.toml", "why": "nft refused"}]})
    c = doctor.check_boot_config(tmp_path)
    assert c.level == "fail" and "bogus_key" in c.detail
    assert "20251201-100000.toml" in c.detail and "nft refused" in c.detail and "20251101-100000.toml" in c.detail


def test_the_doctor_names_the_refusals_when_etc_is_refused_on_a_locked_box(tmp_path):
    from swirlgate import doctor
    _bad_etc_with(tmp_path, {"used": None, "why": "x", "locked": True,
                             "refused": [{"name": "20251201-100000.toml", "why": "nft refused"}]})
    c = doctor.check_boot_config(tmp_path)
    assert "20251201-100000.toml" in c.detail and "nft refused" in c.detail and "locked" in c.detail
    assert "no confirmed config in the history is a way back" not in c.detail


def test_the_doctor_describes_the_file_as_it_is_now_and_the_boots_reason_apart(tmp_path):
    from swirlgate import doctor
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text("[system]\n")
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"state": "idle", "boot_fallback": {
        "used": "20251101-100000.toml", "why": "the running config is invalid: system.bogus_key: unknown key"}}))
    c = doctor.check_boot_config(tmp_path)
    assert c.detail.startswith("this boot could not use the config in /etc")
    assert "bogus_key" in c.detail and "reads with this version now" in c.detail


def _trial_of_an_earlier_boot(tmp_path):
    (tmp_path / "proc/sys/kernel/random").mkdir(parents=True)
    (tmp_path / "proc/sys/kernel/random/boot_id").write_text("boot-two\n")
    state = tmp_path / "var/lib/swirlgate/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"state": "pending", "boot_id": "boot-one", "deadline": 10 ** 10}))


def _unit_state(answer):
    def run(argv):
        return subprocess.CompletedProcess(argv, 0 if answer == "active" else 3, answer + "\n", "")
    return run


def test_the_doctor_fails_for_a_trial_of_an_earlier_boot_that_the_boot_unit_did_not_settle(tmp_path):
    from swirlgate import doctor
    _trial_of_an_earlier_boot(tmp_path)
    c = doctor.check_boot_config(tmp_path, _unit_state("failed"))
    assert c.level == "fail" and "swirlgate-boot-state" in c.detail and "nothing will roll" in c.detail
    assert "sudo systemctl restart swirlgate-boot-state" in c.fix and "sudo swirlgate rollback" in c.fix


def test_the_doctor_waits_while_the_boot_unit_is_still_running(tmp_path):
    from swirlgate import doctor
    _trial_of_an_earlier_boot(tmp_path)
    assert doctor.check_boot_config(tmp_path, _unit_state("activating")).level == "ok"


def test_a_trial_of_this_boot_is_not_flagged(tmp_path):
    from swirlgate import doctor
    _trial_of_an_earlier_boot(tmp_path)
    (tmp_path / "proc/sys/kernel/random/boot_id").write_text("boot-one\n")
    assert doctor.check_boot_config(tmp_path, _unit_state("active")).level == "ok"

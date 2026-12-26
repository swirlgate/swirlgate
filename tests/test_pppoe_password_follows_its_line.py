"""A PPPoE password stays with its line when a change alters which file the session reads: one file for a box with one
session, one per network for a box with several. The apply engine is real; the modules render nothing."""
import os
import subprocess

import pytest

from swirlgate import apply, config, pending_secrets, pppoe_secret
from swirlgate.apply import Paths
from tests.test_apply_ports_on_this_machine import FakeModule

ONE, TWO = "first-line-pw", "second-line-pw"
PORTS = "".join(f'[[port]]\nname = "lan{i}"\nmac = "02:00:00:00:00:0{i}"\n' for i in range(1, 5)) + '[[zone]]\nname = "wan"\n'


def pppoe(name: str, port: str, login: str | None = None) -> str:
    return (f'[[network]]\nname = "{name}"\nports = ["{port}"]\nproto = "pppoe"\nzone = "wan"\n'
            f'username = "{login or port}@isp.example"\n')


def conf(*nets: str) -> str:
    return PORTS + "".join(nets) + ("[multiwan]\n" if len(nets) > 1 else "")


WAN, WAN2 = pppoe("wan", "lan1"), pppoe("wan2", "lan2")


class Module(FakeModule):
    def render(self, cfg):
        return {}


class Box:
    def __init__(self, root):
        self.paths, self.rows, self.calls = Paths(root), [], []
        self.paths.running.parent.mkdir(parents=True)

    def run(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def runs(self, text: str) -> None:
        """`text` is the confirmed configuration."""
        self.paths.running.write_text(text)
        apply.record_confirmed(self.paths, text)

    def apply(self, text: str, **kw) -> dict:
        return apply.apply(text, self.paths, self.run, modules=[Module()], **kw)

    def confirm(self) -> dict:
        return apply.confirm(self.paths, self.run, audit=lambda a, d: self.rows.append((a, d)))

    def rollback(self) -> dict:
        return apply.rollback(self.paths, self.run, [Module()], audit=lambda a, d: self.rows.append((a, d)))

    def files(self) -> dict[str, str]:
        return {f.name: f.read_text().split('"')[1] for f in sorted(self.paths.running.parent.glob("pppoe*.secret"))}


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def single(box):
    box.runs(conf(WAN))
    pppoe_secret.write(box.paths.root, ONE)


def double(box):
    box.runs(conf(WAN, WAN2))
    pppoe_secret.write(box.paths.root, ONE, "wan")
    pppoe_secret.write(box.paths.root, TWO, "wan2")


def test_from_one_session_to_two_the_first_line_keeps_its_password(box):
    single(box)
    pppoe_secret.write(box.paths.root, TWO, "wan2")
    out = box.apply(conf(WAN, WAN2))
    assert box.files() == {"pppoe.secret": ONE, "pppoe-wan.secret": ONE, "pppoe-wan2.secret": TWO}
    assert "pppoe_warnings" not in out and out["failures"] == []
    assert (box.paths.running.parent / "pppoe-wan.secret").stat().st_mode & 0o777 == 0o600
    box.confirm()
    assert box.files() == {"pppoe-wan.secret": ONE, "pppoe-wan2.secret": TWO}      # nothing reads the old file any more
    assert pending_secrets.pending(box.paths.root) == []


def test_the_password_is_in_place_before_anything_is_restarted(box, monkeypatch):
    single(box)
    seen, real = [], apply.activate
    monkeypatch.setattr(apply, "activate", lambda *a, **k: seen.append(box.files()) or real(*a, **k))
    box.apply(conf(WAN, WAN2))
    assert seen == [{"pppoe.secret": ONE, "pppoe-wan.secret": ONE}]


def test_a_rollback_leaves_exactly_the_files_from_before(box):
    single(box)
    before = (box.paths.running.parent / "pppoe.secret").stat()
    box.apply(conf(WAN, WAN2))
    box.rollback()
    after = (box.paths.running.parent / "pppoe.secret").stat()
    assert box.files() == {"pppoe.secret": ONE} and (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert pending_secrets.pending(box.paths.root) == []


@pytest.mark.parametrize("kept, password", [(WAN, ONE), (WAN2, TWO)])
def test_from_two_sessions_to_one_the_remaining_line_keeps_its_password(box, kept, password):
    double(box)
    box.apply(conf(kept))
    assert box.files() == {"pppoe.secret": password, "pppoe-wan.secret": ONE, "pppoe-wan2.secret": TWO}
    box.confirm()
    assert box.files() == {"pppoe.secret": password}


def test_a_rollback_to_two_sessions_finds_both_passwords(box):
    double(box)
    box.apply(conf(WAN2))
    box.rollback()
    assert box.files() == {"pppoe-wan.secret": ONE, "pppoe-wan2.secret": TWO}


def test_a_leftover_file_does_not_win_over_the_password_in_use(box):
    """pppoe.secret from the time before the second session, never removed, with a password changed since."""
    double(box)
    old = pppoe_secret.write(box.paths.root, "out-of-date")
    os.utime(old, (1_000_000_000, 1_000_000_000))
    box.apply(conf(WAN))
    assert box.files()["pppoe.secret"] == ONE


def test_a_password_stored_for_the_new_form_already_is_not_overwritten(box):
    single(box)
    pppoe_secret.write(box.paths.root, "typed-later", "wan")
    box.apply(conf(WAN, WAN2))
    assert box.files()["pppoe-wan.secret"] == "typed-later"


@pytest.mark.parametrize("name, login", [("fibre", "lan1"), ("wan", "new")])
def test_a_line_is_known_by_its_login_and_else_by_its_name(box, name, login):
    single(box)
    out = box.apply(conf(pppoe(name, "lan1", login), WAN2))
    assert box.files()[f"pppoe-{name}.secret"] == ONE and "pppoe-wan2.secret" not in box.files()
    assert [w["network"] for w in out["pppoe_warnings"]] == ["wan2"]


def test_a_name_given_to_another_line_does_not_get_the_first_lines_password(box):
    single(box)
    out = box.apply(conf(pppoe("wan", "lan3", "other"), pppoe("fibre", "lan1")))
    assert box.files() == {"pppoe.secret": ONE, "pppoe-fibre.secret": ONE}
    assert [w["network"] for w in out["pppoe_warnings"]] == ["wan"]


def test_a_network_renamed_among_several_keeps_its_password(box):
    double(box)
    out = box.apply(conf(pppoe("fibre", "lan1"), WAN2))
    assert box.files()["pppoe-fibre.secret"] == ONE and "pppoe_warnings" not in out
    box.confirm()
    assert box.files() == {"pppoe-fibre.secret": ONE, "pppoe-wan2.secret": TWO}


def test_two_lines_with_the_login_of_the_first_are_not_both_given_its_password(box):
    single(box)
    out = box.apply(conf(WAN, pppoe("wan2", "lan2", "lan1")))
    assert "pppoe-wan2.secret" not in box.files() and [w["network"] for w in out["pppoe_warnings"]] == ["wan2"]


def test_passwords_typed_one_after_the_other_into_one_staged_change(box):
    """The first was typed while the staged copy had one session, so it went to the one file."""
    box.runs(PORTS)
    pppoe_secret.write(box.paths.root, ONE)
    pppoe_secret.write(box.paths.root, TWO, "wan2")
    for name in ("", "wan2"):
        pending_secrets.note(box.paths.root, "pppoe", name, config.loads(PORTS)[0])
    out = box.apply(conf(WAN, WAN2))
    assert "pppoe_warnings" not in out
    box.confirm()
    assert box.files() == {"pppoe-wan.secret": ONE, "pppoe-wan2.secret": TWO}


def test_a_box_that_leaves_pppoe_keeps_its_file(box):
    single(box)
    box.apply(PORTS)
    box.confirm()
    assert box.files() == {"pppoe.secret": ONE}


def test_a_discard_during_the_trial_does_not_lose_track_of_the_old_file(box):
    single(box)
    box.apply(conf(WAN, WAN2))
    assert pending_secrets.sweep(box.paths) == [] and box.files()["pppoe-wan.secret"] == ONE
    box.confirm()
    assert "pppoe.secret" not in box.files()


def test_a_copy_that_fails_is_said_and_the_apply_goes_on(box, monkeypatch):
    single(box)

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(pppoe_secret, "carry", full)
    out = box.apply(conf(WAN, WAN2))
    assert out["state"] == "pending" and "No space left on device" in out["failures"][0]


# --- the warning -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("nets, network, command", [
    ((WAN,), "wan", "sudo swirlgate pppoe-password"),
    ((WAN, WAN2), "wan2", "sudo swirlgate pppoe-password --network wan2")])
def test_an_uplink_without_a_password_is_named_with_the_command_before_the_change(box, monkeypatch, nets, network, command):
    if len(nets) > 1:
        single(box)
    else:
        box.runs(PORTS)
    order, real = [], apply.activate
    monkeypatch.setattr(apply, "activate", lambda *a, **k: order.append("activate") or real(*a, **k))
    out = box.apply(conf(*nets), tell=order.append)
    assert out["pppoe_warnings"] == apply.read_state(box.paths)["pppoe_silent"] == [{"network": network, "command": command}]
    assert len(order) == 2 and network in order[0] and order[0].endswith(command) and order[1] == "activate"
    box.confirm()
    assert "pppoe_silent" not in apply.read_state(box.paths)


def test_no_password_is_in_the_answer_the_state_the_list_or_a_command(box):
    single(box)
    said = []
    out = box.apply(conf(WAN, WAN2), tell=said.append)
    var = "".join(f.read_text() for f in (box.paths.root / "var").rglob("*") if f.is_file())
    for text in (str(out), str(said), str(box.calls), var, str(box.rows), str(box.confirm()), str(box.rows)):
        assert ONE not in text


def test_the_status_verb_says_what_an_apply_of_the_staged_copy_would_lack(box, tmp_path, capsys):
    import json

    from swirlgate import priv
    single(box)
    staged = tmp_path / "staged.toml"

    def status() -> dict:
        assert priv.main(["pppoe-status"], paths=box.paths, run=box.run, staged=staged) == 0
        return json.loads(capsys.readouterr().out)
    assert "staged_without" not in status()
    staged.write_text(conf(WAN, WAN2))
    assert status()["staged_without"] == [{"network": "wan2", "command": "sudo swirlgate pppoe-password --network wan2"}]
    pppoe_secret.write(box.paths.root, TWO, "wan2")
    assert status()["staged_without"] == [] and "pppoe-wan.secret" not in box.files()        # it looks and copies nothing

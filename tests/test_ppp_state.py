"""The PPPoE hooks only leave notes, and the root step that reads them (swirlgate/ppp_state.py) takes them for the hostile
input they may be, makes the box match them, and loses no change."""
import json
import os
import re
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from swirlgate import apply, multiwan, ppp_state, uplink_dns
from tests.test_doctor import put
from tests.test_remove_keeps_network_up import stub
from tests.test_suricata_logrotate_divert import DivertBox

REPO = Path(__file__).resolve().parent.parent
PPP = REPO / "packaging/ppp"
NOTES = "run/swirlgate/uplink-dns"
MARKER = f"{NOTES}/{ppp_state.MARKER}"
PLAIN = "nameserver 192.0.2.1\nsearch lab.example\noptions edns0\n"
UPNP = "systemctl --no-block restart swirlgate-upnp.service"
CHRONY = "systemctl --no-block restart swirlgate-chrony-onoffline.service"


class Box:
    def __init__(self, root: Path, resolved: bool = False):
        self.root, self.calls, self.pauses, self.resolved = root, [], [], resolved
        (root / NOTES).mkdir(parents=True)
        put(root, "run/swirlgate/pppoe.options", "plugin pppoe.so\nifname ppp-wan\nmtu 1492\n")
        put(root, "etc/resolv.conf", PLAIN)

    @property
    def resolv(self) -> str:
        return (self.root / "etc/resolv.conf").read_text()

    def note(self, name="ppp-wan", text="nameserver 198.51.100.1\nnameserver 198.51.100.2\n"):
        put(self.root, f"{NOTES}/{name}.new", text)
        os.replace(self.root / NOTES / f"{name}.new", self.root / NOTES / name)
        put(self.root, MARKER, "")

    def down(self, name="ppp-wan"):
        (self.root / NOTES / name).unlink()
        put(self.root, MARKER, "")

    def system(self, argv):
        if argv[1] == "is-active":
            return 0 if self.resolved else 3
        self.calls.append(" ".join(argv))
        return 0

    def step(self) -> list[str]:
        """One start of the service: what it asked systemd for."""
        self.calls.clear()
        assert ppp_state.main(self.root, self.system, self.pauses.append) == 0
        return list(self.calls)


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


# --- a session comes and goes -------------------------------------------------------------------------------------------

def test_a_session_up_and_down_again(box):
    box.note()
    assert box.step() == [CHRONY] and not (box.root / MARKER).exists()
    assert "nameserver 198.51.100.1\nnameserver 198.51.100.2\n" in (box.root / "run/swirlgate/uplink-resolv.conf").read_text()
    lines = [ln for ln in box.resolv.splitlines() if not ln.startswith("# PPP: ")]
    assert lines == ["nameserver 198.51.100.1", "nameserver 198.51.100.2", "search lab.example", "options edns0"]
    assert box.step() == []                                          # nothing changed, nothing asked for
    box.down()
    assert box.step() == [CHRONY] and box.resolv == PLAIN
    assert [p.name for p in (box.root / "etc").iterdir()] == ["resolv.conf"]
    assert "nameserver" not in (box.root / "run/swirlgate/uplink-resolv.conf").read_text().split("\n", 1)[1]


def test_one_run_for_many_changes_and_many_runs_for_one_end_the_same(box):
    for last in ("198.51.100.7", "198.51.100.8", "198.51.100.9"):
        box.note(text=f"nameserver {last}\n")
        box.down()
        box.note(text=f"nameserver {last}\n")
    assert box.step() == [CHRONY]
    once = box.resolv
    assert "nameserver 198.51.100.9\n" in once and "198.51.100.8" not in once
    for _ in range(3):
        assert box.step() == [] and box.resolv == once
    box.down()
    box.step()
    assert box.resolv == PLAIN


def test_new_servers_at_a_redial_keep_the_file_from_before_the_first_session(box):
    box.note()
    box.step()
    box.note(text="nameserver 198.51.100.9\n")
    assert box.step() == [CHRONY] and "nameserver 198.51.100.9\n" in box.resolv and "198.51.100.1\n" not in box.resolv
    box.down()
    box.step()
    assert box.resolv == PLAIN


def test_a_session_that_was_given_no_server_leaves_the_file_alone(box):
    box.note(text="")
    assert box.step() == [CHRONY] and box.resolv == PLAIN


def test_what_debians_hook_began_is_finished_here(box):
    """An upgrade while a session is up: the file and its kept copy are the ones Debian's hook made."""
    put(box.root, "etc/resolv.conf.pppd-backup.ppp-wan", PLAIN)
    put(box.root, "etc/resolv.conf", "# PPP: This file was written by /etc/ppp/ip-up.d/0000usepeerdns.\n"
        "nameserver 198.51.100.1\n# PPP: End of section rewritten by 0000usepeerdns.\nsearch lab.example\noptions edns0\n")
    box.note(text="nameserver 198.51.100.1\n")
    box.step()
    assert box.resolv.count("198.51.100.1") == 1 and "0000usepeerdns" not in box.resolv
    assert (box.root / "etc/resolv.conf.pppd-backup.ppp-wan").read_text() == PLAIN
    box.down()
    box.step()
    assert box.resolv == PLAIN


def test_a_box_that_went_down_with_its_session_up_gets_its_file_back_at_boot(box):
    box.note()
    box.step()
    for p in (box.root / "run/swirlgate").rglob("*"):
        if p.is_file():
            p.unlink()
    assert box.step() == [] and box.resolv == PLAIN


def test_another_owner_of_the_file_is_left_alone(tmp_path):
    box = Box(tmp_path, resolved=True)
    box.note()
    assert box.step() == [CHRONY] and box.resolv == PLAIN


def test_with_several_uplinks_the_box_asks_its_own_resolver(box):
    put(box.root, "run/swirlgate/dnsmasq.conf", "x\n")
    box.note()
    box.step()                                                       # one uplink: the provider's servers
    put(box.root, "run/swirlgate/multiwan-settings.json", "{}")
    box.note()
    box.step()
    assert box.resolv == multiwan.RESOLV_MARK + "\nnameserver 127.0.0.1\nsearch lab.example\noptions edns0\n"
    kept = box.root / multiwan.RESOLV_KEEP.relative_to("/")
    assert kept.read_text() == PLAIN                                 # the box's own file, not the session's
    (box.root / "run/swirlgate/multiwan-settings.json").unlink()
    box.note()
    box.step()                                                       # one uplink again, before the section's own cleanup
    assert "nameserver 198.51.100.1" in box.resolv and "127.0.0.1" not in box.resolv
    box.down()
    box.step()
    assert box.resolv == PLAIN


def test_the_port_mapping_engine_is_restarted_only_when_its_own_session_came_up(box):
    put(box.root, "run/swirlgate/pppoe-wan2.options", "ifname ppp-wan2\n")
    put(box.root, "run/swirlgate/miniupnpd.conf", "ext_ifname=ppp-wan2\nlistening_ip=192.0.2.1/24\n")
    box.note("ppp-wan")
    assert box.step() == [CHRONY]
    box.note("ppp-wan2")
    assert box.step() == [UPNP, CHRONY]
    box.note("ppp-wan")
    assert box.step() == [CHRONY]
    box.down("ppp-wan2")
    assert box.step() == [CHRONY]                                    # down: there is no device to map on
    (box.root / "run/swirlgate/miniupnpd.conf").unlink()
    box.note("ppp-wan2")
    assert box.step() == [CHRONY]


@pytest.mark.parametrize("deaf", ["swirlgate-chrony-onoffline.service", "swirlgate-upnp.service"])
def test_a_service_that_could_not_be_told_is_told_by_the_next_run(box, deaf):
    put(box.root, "run/swirlgate/miniupnpd.conf", "ext_ifname=ppp-wan\n")
    sessions = {"ppp-wan": ppp_state.Session(("198.51.100.1",), "1.1")}
    asked = []
    assert ppp_state.tell(sessions, box.root, lambda argv: asked.append(argv[-1]) or int(argv[-1] == deaf)) is False
    assert sorted(asked) == ["swirlgate-chrony-onoffline.service", "swirlgate-upnp.service"]
    asked.clear()
    assert ppp_state.tell(sessions, box.root, lambda argv: asked.append(argv[-1]) or 0) is True
    assert asked == [deaf]                                           # and the one that heard is left alone
    asked.clear()
    assert ppp_state.tell(sessions, box.root, lambda argv: asked.append(argv[-1]) or 0) is True and asked == []


def test_a_record_that_cannot_be_written_or_read_only_repeats_what_was_said(box, monkeypatch):
    sessions = {"ppp-wan": ppp_state.Session((), "1.1")}
    put(box.root, "run/swirlgate/uplink-sessions.json", '["not", "ours"]')

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ppp_state.fsio, "atomic_write", full)
    for _ in range(2):
        assert ppp_state.tell(sessions, box.root, box.system) is True
    assert box.calls == [CHRONY, CHRONY]


def test_flapping_sessions_do_not_run_into_a_start_limit():
    for unit in ("swirlgate-chrony-onoffline.service", "swirlgate-upnp.service", "swirlgate-uplink-dns.service"):
        head = (REPO / "packaging/systemd" / unit).read_text().split("[Service]")[0]
        assert "\nStartLimitIntervalSec=0\n" in head, unit


# --- no change is lost ---------------------------------------------------------------------------------------------------

def test_a_change_that_lands_during_the_run_is_in_the_end_state(box):
    box.note()

    def system(argv):
        if argv[-1].startswith("swirlgate-chrony") and "198.51.100.1\n" in box.resolv:
            box.note(text="nameserver 198.51.100.9\n")                # after this round read the notes
        return box.system(argv)
    assert ppp_state.main(box.root, system, box.pauses.append) == 0
    assert "nameserver 198.51.100.9\n" in box.resolv and box.pauses == [1]
    assert not (box.root / MARKER).exists()


def test_a_marker_that_cannot_be_taken_away_slows_the_step_down_and_ends_it(box):
    put(box.root, f"{MARKER}/x", "")
    box.step()
    assert box.pauses == [1] * ppp_state.ROUNDS


def test_a_notes_directory_closed_by_pppd_slows_the_step_down(box, monkeypatch):
    """The service is root without capabilities: a mode of 000 keeps it out. This test may run as a root that it does not."""
    box.note()
    notes = box.root / NOTES
    real = {n: getattr(Path, n) for n in ("unlink", "rmdir", "lstat")}

    def closed(name):
        def call(self, *a, **k):
            if self.parent == notes:
                raise PermissionError(13, "Permission denied")
            return real[name](self, *a, **k)
        return call
    for name in real:
        monkeypatch.setattr(Path, name, closed(name))
    monkeypatch.setattr(ppp_state.safefs, "open_dir", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    assert ppp_state.main(box.root, box.system, box.pauses.append) == 0
    assert box.pauses == [1] * ppp_state.ROUNDS and box.resolv == PLAIN


def test_a_step_that_fails_half_way_does_the_rest_and_is_tried_again(box, monkeypatch, capsys):
    box.note()
    real, full = uplink_dns.step, [True]

    def step(root):
        if full:
            raise OSError(28, "No space left on device")
        real(root)
    monkeypatch.setattr(uplink_dns, "step", step)
    assert ppp_state.main(box.root, box.system, box.pauses.append) == 1
    assert "nameserver 198.51.100.1\n" in box.resolv and box.calls == [CHRONY]
    assert box.pauses == [1] * ppp_state.ROUNDS and capsys.readouterr().out.count("No space left") == 1
    full.clear()                                                     # what Restart= starts has no marker to go by
    assert not (box.root / MARKER).exists() and box.step() == []
    assert "nameserver 198.51.100.1\n" in (box.root / "run/swirlgate/uplink-resolv.conf").read_text()
    unit = (REPO / "packaging/systemd/swirlgate-uplink-dns.service").read_text()
    assert "\nRestart=on-failure\nRestartSec=10\n" in unit


@pytest.mark.parametrize("why,again", [(28, 1), (5, 1), (1, 0), (13, 0), (30, 0)])
def test_a_resolver_file_that_cannot_be_written_is_tried_again_unless_somebody_forbids_it(box, monkeypatch, why, again):
    box.note()
    monkeypatch.setattr(ppp_state, "_replace", lambda *a: (_ for _ in ()).throw(OSError(why, "no")))
    assert ppp_state.main(box.root, box.system, box.pauses.append) == again
    assert box.calls == [CHRONY]


def test_a_service_that_does_not_hear_makes_the_run_fail(box):
    box.note()
    assert ppp_state.main(box.root, lambda argv: 1, box.pauses.append) == 1


def test_a_resolver_file_that_is_a_link_into_run_is_left_alone(box):
    put(box.root, "run/other/resolv.conf", PLAIN)
    (box.root / "etc/resolv.conf").unlink()
    (box.root / "etc/resolv.conf").symlink_to(box.root / "run/other/resolv.conf")
    box.note()
    assert box.step() == [CHRONY] and box.resolv == PLAIN
    assert [p.name for p in (box.root / "run/other").iterdir()] == ["resolv.conf"]


def test_the_marker_goes_before_the_notes_are_read(box, monkeypatch):
    box.note()
    real, there = ppp_state.read, []
    monkeypatch.setattr(ppp_state, "read", lambda root: there.append((box.root / MARKER).exists()) or real(root))
    box.step()
    assert there and not any(there)


def test_the_path_unit_looks_at_the_marker_and_runs_the_step_once_at_boot():
    text = (REPO / "packaging/systemd/swirlgate-uplink-dns.path").read_text().splitlines()
    assert f"PathExists={ppp_state.DIR}/{ppp_state.MARKER}" in text and f"PathChanged={ppp_state.DIR}" in text
    assert "Wants=swirlgate-uplink-dns.service" in text
    service = (REPO / "packaging/systemd/swirlgate-uplink-dns.service").read_text().splitlines()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.ppp_state" in service and "StartLimitIntervalSec=0" in service
    assert "CapabilityBoundingSet=" in service and "ReadWritePaths=/etc /run/swirlgate" in service


# --- hostile notes -------------------------------------------------------------------------------------------------------

def _link(note: Path, root: Path):
    put(root, "etc/secret", "nameserver 198.51.100.66\n")
    note.symlink_to(root / "etc/secret")


def _hard_link(note: Path, root: Path):
    put(root, "etc/secret", "nameserver 198.51.100.66\n")
    note.hardlink_to(root / "etc/secret")


@pytest.mark.parametrize("make", [
    _link, _hard_link, lambda note, root: os.mkfifo(note), lambda note, root: note.mkdir(),
    lambda note, root: note.write_text("nameserver 198.51.100.66\n" * 400_000),
], ids=["link", "hard link", "fifo", "directory", "10 MiB"])
def test_a_note_that_is_no_small_plain_file_is_not_read(box, make, capsys):
    make(box.root / NOTES / "ppp-wan", box.root)
    assert box.step() == [] and box.resolv == PLAIN
    assert uplink_dns.servers(box.root) == [] and uplink_dns.per_uplink(box.root) == []
    said = [ln for ln in capsys.readouterr().out.splitlines() if "ignored" in ln]
    assert len(said) == 1 and "ppp-wan" in said[0]


@pytest.mark.parametrize("name", ["ppp-other", "eth0", "ppp-wan\nnameserver 198.51.100.66", "..."])
def test_a_note_named_after_no_rendered_session_counts_for_nothing(box, name, capsys):
    (box.root / NOTES / name).write_text("nameserver 198.51.100.66\n")
    assert box.step() == [] and box.resolv == PLAIN and uplink_dns.servers(box.root) == []
    said = capsys.readouterr().out
    assert "198.51.100.66" not in said and said.count("ignored") == (0 if name.startswith(".") else 1)


def test_a_note_is_believed_from_root_and_from_pppds_user_alone(box, monkeypatch, capsys):
    """Root's is that of a session an older version started."""
    note = box.root / NOTES / "ppp-wan"
    note.write_text("nameserver 198.51.100.1\n")
    pppd, real = 64123, os.fstat

    def owned_by(uid):
        def fstat(fd):
            st = real(fd)
            if st.st_ino != note.stat().st_ino:
                return st
            return os.stat_result([uid if i == 4 else v for i, v in enumerate(st)])
        monkeypatch.setattr(ppp_state.safefs.os, "fstat", fstat)
        return ppp_state.read(box.root)[0].keys()
    monkeypatch.setattr(ppp_state.pwd, "getpwnam", lambda name: {ppp_state.USER: type("P", (), {"pw_uid": pppd})}[name])
    assert owned_by(pppd) == owned_by(0) == {"ppp-wan"}
    assert owned_by(64124) == set()

    def unknown(name):
        raise KeyError(name)
    monkeypatch.setattr(ppp_state.pwd, "getpwnam", unknown)
    assert owned_by(pppd) == set() and owned_by(0) == {"ppp-wan"}


def test_only_addresses_are_taken_and_two_at_most(box, capsys):
    box.note(text="nameserver $(reboot)\nnameserver 127.0.0.1\nnameserver 0.0.0.0\nnameserver 224.0.0.1\nserver=/x/198.51.100.66\n"
                  "nameserver 198.51.100.66 # x\nnameserver fe80::1%eth0\n\x00\xff\n"
                  "nameserver 198.51.100.1\nnameserver 198.51.100.1\nnameserver 198.51.100.2\nnameserver 198.51.100.3\n")
    assert box.step() == [CHRONY]
    assert re.findall(r"^nameserver (.*)$", box.resolv, re.M) == ["198.51.100.1", "198.51.100.2"]
    assert uplink_dns.servers(box.root) == ["198.51.100.1", "198.51.100.2"]
    assert capsys.readouterr().out.count("ignored") == 1


def test_a_notes_directory_that_is_a_link_is_not_followed(box):
    (box.root / NOTES).rmdir()
    put(box.root, "elsewhere/ppp-wan", "nameserver 198.51.100.66\n")
    (box.root / NOTES).symlink_to(box.root / "elsewhere")
    assert ppp_state.read(box.root)[0] == {}


def test_an_apply_deletes_nothing_below_the_notes_and_keeps_the_record(box):
    put(box.root, f"{NOTES}/dir/passwd", "x")
    put(box.root, "run/swirlgate/stale", "x")
    box.note()
    box.step()
    managed = {str(p.relative_to(box.root)) for p in apply.Paths(root=box.root).managed()}
    assert "run/swirlgate/stale" in managed
    assert not any(p.startswith(NOTES) or p == str(ppp_state.SEEN.relative_to("/")) for p in managed)
    assert list(json.loads((box.root / ppp_state.SEEN.relative_to("/")).read_text())["chrony"]) == ["ppp-wan"]


# --- the hooks and the package -------------------------------------------------------------------------------------------

def test_a_note_another_users_hook_left_half_way_does_not_stop_the_next_one(tmp_path):
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / ".ppp-wan.tmp").write_text("nameserver 198")
    (notes / ".ppp-wan.tmp").chmod(0o444)                            # as good as another user's: it cannot be written to
    hook = tmp_path / "hook"
    hook.write_text((PPP / "swirlgate-uplink-dns-up").read_text().replace("d=/run/swirlgate/uplink-dns", f"d={notes}"))
    r = subprocess.run(["sh", str(hook)], env={**os.environ, "PPP_IFACE": "ppp-wan", "DNS1": "198.51.100.1", "DNS2": ""}, timeout=30)
    assert r.returncode == 0 and (notes / "ppp-wan").read_text() == "nameserver 198.51.100.1\n"
    assert sorted(p.name for p in notes.iterdir()) == [".changed", "ppp-wan"]


def test_the_hooks_call_no_systemd_and_no_interpreter_and_write_only_their_notes():
    assert sorted(p.name for p in PPP.iterdir()) == ["swirlgate-forwarding", "swirlgate-uplink-dns-down", "swirlgate-uplink-dns-up"]
    for hook in PPP.iterdir():
        assert hook.stat().st_mode & 0o111
        code = "\n".join(ln for ln in hook.read_text().splitlines()[1:] if not ln.lstrip().startswith("#"))
        assert not re.search(r"systemctl|python|perl|busctl|chronyc|/etc|\beval\b", code)
        assert set(re.findall(r"/(?:run|proc|var|usr)/[\w/.-]*", code)) <= {
            "/run/swirlgate/uplink-dns", "/run/swirlgate/uplink-dns/", "/run/swirlgate/uplink-dns/.changed", "/proc/sys/net/ipv4/conf/"}


def test_the_hooks_make_the_marker_last(tmp_path):
    for hook in ("up", "down"):
        lines = (PPP / f"swirlgate-uplink-dns-{hook}").read_text().splitlines()
        assert lines[-1].startswith(": > ") and lines[-1].rstrip('"').endswith(ppp_state.MARKER)
        script = "\n".join(lines).replace("/run/swirlgate", str(tmp_path / "run/swirlgate"))
        subprocess.run(["sh", "-c", script], env={"PATH": "/usr/bin:/bin", "PPP_IFACE": "ppp-wan", "DNS1": "198.51.100.1"}, check=True)
        assert (tmp_path / MARKER).exists() and (tmp_path / NOTES / "ppp-wan").exists() == (hook == "up")
        (tmp_path / MARKER).unlink()


GONE = ["ip-up.d/swirlgate-resolv", "ip-down.d/swirlgate-resolv", "ip-up.d/swirlgate-upnp", "ip-up.d/swirlgate-chrony",
        "ip-down.d/swirlgate-chrony"]


def test_the_package_drops_the_hooks_it_no_longer_has():
    build = (REPO / "packaging/build-deb.sh").read_text()
    for script in ("preinst", "postinst", "postrm"):
        text = (REPO / "packaging/debian" / script).read_text()
        (names,) = re.findall(r"^for hook in (.*); do\n    dpkg-maintscript-helper rm_conffile \"/etc/ppp/\$hook\"", text, re.M)
        assert names.split() == GONE, script
    assert not any(name in build for name in GONE)


@pytest.fixture
def divert(tmp_path):
    b = DivertBox(tmp_path)
    b.record_units()
    for d in ("up", "down"):
        put(b.root, f"etc/ppp/ip-{d}.d/0000usepeerdns", f"debian {d}")
    return b


def _hooks(b) -> dict[str, str]:
    return {str(p.relative_to(b.root / "etc/ppp")): p.read_text() for p in (b.root / "etc/ppp").rglob("0000*")}


ASIDE = {f"ip-{d}.d/0000usepeerdns.swirlgate.disabled": f"debian {d}" for d in ("up", "down")}
BACK = {f"ip-{d}.d/0000usepeerdns": f"debian {d}" for d in ("up", "down")}


def _configure(b):
    text = (REPO / "packaging/debian/postinst").read_text()
    block = text[text.index("    # Debian's ppp hooks write"):text.index("    systemctl enable swirlgate-render.service")]
    b.run("postinst-ppp", text="#!/bin/sh\nset -e\n" + block)


@pytest.mark.parametrize("why", ["remove", "purge"])
def test_debians_hooks_stand_aside_and_come_back_when_swirlgate_goes(divert, why):
    _configure(divert)
    assert _hooks(divert) == ASIDE
    _configure(divert)
    assert _hooks(divert) == ASIDE and len(divert.diverted()) == 2
    assert not any(re.fullmatch(r"[A-Za-z0-9_-]+", Path(p).name) for p in ASIDE)     # the names run-parts runs
    divert.run("postrm", "upgrade", "0.0.99")
    assert _hooks(divert) == ASIDE
    divert.run("postrm", why)
    assert _hooks(divert) == BACK and divert.diverted() == []


@pytest.mark.parametrize("older", ["0.0.62", "0.0.63~pre1", "0.0.63~pre12"])
def test_a_downgrade_gives_debians_hooks_back_to_a_version_that_may_count_on_them(divert, older):
    _configure(divert)
    for same_or_newer in ("0.0.63", "0.0.64~pre1"):
        divert.run("prerm", "upgrade", same_or_newer)
        assert _hooks(divert) == ASIDE
    divert.run("prerm", "upgrade", older)
    assert _hooks(divert) == BACK
    _configure(divert)                                               # a version that diverts them does it again
    assert _hooks(divert) == ASIDE


def _sessions(b, **pids) -> None:
    """systemctl with these active units (`wan`: one of several) and their main processes; the calls are still logged."""
    lines = "".join(f"swirlgate-pppoe@{n}.service loaded active running x\\n" for n in pids)
    cases = "".join(f"*swirlgate-pppoe@{n}.service) echo {pid} ;; " for n, pid in pids.items())
    stub(b.bin, "systemctl", f'''echo "systemctl $*" >> {b.log}
case "$*" in list-units*) printf '{lines}' ;; "show -p MainPID"{cases}esac
''')


def test_a_downgrade_gives_root_every_note_and_names_the_sessions_to_start_again(divert, capfd):
    """An older version believes notes of root's alone: one left to pppd's user takes that uplink's DNS servers away."""
    notes = divert.root / NOTES
    for name in ("ppp-wan", "ppp-wan2", ".ppp-wan.tmp", ".changed"):
        put(divert.root, f"{NOTES}/{name}", "nameserver 198.51.100.1\n")
    stub(divert.bin, "chown", f'echo "chown $*" >> {divert.log}\n')
    # wan3's line is down: no note, and its pppd is not root either. wan4 was started by a version whose pppd is.
    _sessions(divert, wan=41, wan2=42, wan3=43, wan4=44)
    stub(divert.bin, "stat", 'case "$3" in */proc/44) echo 0 ;; *) echo 117 ;; esac\n')

    def prerm(version):
        script = divert.script("prerm")
        r = subprocess.run(["sh", str(script), "upgrade", version], capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": f"{divert.bin}:/usr/bin:/bin"})
        assert r.returncode == 0, r.stderr
        return r.stderr
    assert "PPPoE" not in prerm("0.0.66") and (notes / ".ppp-wan.tmp").exists()
    said = prerm("0.0.65")
    assert [c for c in divert.calls() if c.startswith("chown")] == [f"chown -h root:root {notes}/ppp-wan", f"chown -h root:root {notes}/ppp-wan2"]
    assert not (notes / ".ppp-wan.tmp").exists()
    assert said.count("swirlgate: this older version does not read") == 1
    assert said.rstrip().endswith("sudo systemctl restart swirlgate-pppoe@wan.service swirlgate-pppoe@wan2.service swirlgate-pppoe@wan3.service")
    _sessions(divert, wan4=44)
    assert "PPPoE" not in prerm("0.0.65")                            # nobody has to do anything


def test_a_purge_leaves_nothing_open_to_the_number_pppds_user_had(divert):
    log, uid, other = divert.root / "var/log/ppp-ipupdown.log", 64123, 64125
    put(divert.root, "var/log/ppp-ipupdown.log", "x\n")
    log.chmod(0o640)
    USER_OBJ, USER, GROUP_OBJ, MASK, OTHER, NONE = 1, 2, 4, 16, 32, 0xFFFFFFFF

    def acl(*named):
        entries = [(USER_OBJ, 6, NONE), *[(USER, 6, n) for n in named], (GROUP_OBJ, 4, NONE), (MASK, 6, NONE), (OTHER, 0, NONE)]
        return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    stub(divert.bin, "getent", f'[ "$2" = swirlgate-ppp ] && echo "swirlgate-ppp:x:{uid}:{uid}::/nonexistent:/usr/sbin/nologin"\n')
    stub(divert.bin, "stat", "echo swirlgate-ppp\n")
    for name in ("chown", "chmod"):
        stub(divert.bin, name, f'echo "{name} $*" >> {divert.log}\n')
    try:
        os.setxattr(log, "system.posix_acl_access", acl(other, uid))
    except OSError:
        pytest.skip("no access lists on this file system")
    calls = divert.run("postrm", "purge")
    assert os.getxattr(log, "system.posix_acl_access") == acl(other)                  # somebody else's entry stays
    assert calls.index("chown root:root /dev/ppp") < calls.index("chmod 600 /dev/ppp") < calls.index("deluser --system swirlgate-ppp")
    os.setxattr(log, "system.posix_acl_access", acl(uid))
    divert.run("postrm", "purge")
    assert "system.posix_acl_access" not in os.listxattr(log) and log.stat().st_mode & 0o777 == 0o640


def test_the_dropped_hooks_go_on_an_upgrade_from_a_pre_release_too():
    for script in ("preinst", "postinst", "postrm"):
        assert 'rm_conffile "/etc/ppp/$hook" 0.0.63 -- "$@"' in (REPO / "packaging/debian" / script).read_text()


@pytest.mark.parametrize("why", ["remove", "purge"])
def test_the_file_from_before_a_session_comes_back_when_swirlgate_goes_under_it(divert, why):
    session = "# PPP: written by swirlgate\nnameserver 198.51.100.1\n"
    put(divert.root, "etc/resolv.conf", session)
    put(divert.root, "etc/resolv.conf.pppd-backup.ppp-old", "nameserver 192.0.2.9\n")
    os.utime(divert.root / "etc/resolv.conf.pppd-backup.ppp-old", (2_000_000_000, 2_000_000_000))    # the change time counts
    time.sleep(0.02)
    put(divert.root, "etc/resolv.conf.pppd-backup.ppp-wan", PLAIN)
    divert.run("postrm", "upgrade", "0.0.99")
    assert (divert.root / "etc/resolv.conf").read_text() == session
    divert.run("postrm", why)
    assert (divert.root / "etc/resolv.conf").read_text() == PLAIN
    divert.run("postrm", "purge")                                    # nothing of a session in it: left alone
    assert (divert.root / "etc/resolv.conf").read_text() == PLAIN


# One start of the step in a process of its own, as systemd runs it, that gets a SIGTERM just before its n-th write.
CUT = """
import os, signal, sys, tempfile
from pathlib import Path
from swirlgate import ppp_state
at, seen = int(sys.argv[2]), [0]
def cut(real):
    def call(*a, **k):
        seen[0] += 1
        if seen[0] == at:
            os.kill(os.getpid(), signal.SIGTERM)
        return real(*a, **k)
    return call
for where, name in ((os, "replace"), (os, "fsync"), (tempfile, "mkstemp")):
    setattr(where, name, cut(getattr(where, name)))
code = ppp_state.main(Path(sys.argv[1]), lambda argv: 3 if argv[1] == "is-active" else 0)
print(seen[0])
sys.exit(code)
"""


def _step_cut(root: Path, at: int) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", CUT, str(root), str(at)], cwd=REPO, capture_output=True, text=True, timeout=30)


def test_a_step_stopped_at_any_write_leaves_a_removal_nothing_of_the_session(divert):
    """Whatever the step is at when the package goes: the file is the one from before, and nothing lies beside it."""
    etc, at, writes = divert.root / "etc", 0, 1
    before = sorted(p.name for p in etc.iterdir())
    put(divert.root, "run/swirlgate/pppoe.options", "ifname ppp-wan\n")
    while at < writes:
        at += 1
        put(divert.root, "etc/resolv.conf", PLAIN)
        put(divert.root, f"{NOTES}/ppp-wan", "nameserver 198.51.100.1\n")
        (divert.root / "run/swirlgate/uplink-resolv.conf").unlink(missing_ok=True)
        done = _step_cut(divert.root, at)
        assert done.returncode == 0, (at, done.returncode, done.stderr)
        writes = int(done.stdout.split()[-1])
        assert (etc / "resolv.conf").read_text().startswith("# PPP: ")
        divert.run("postrm", "remove")
        assert (etc / "resolv.conf").read_text() == PLAIN, at
        assert sorted(p.name for p in etc.iterdir()) == sorted([*before, "resolv.conf"]), at
    assert writes > 8                                                # the kept copy and the file, among others


def test_a_step_that_is_asked_to_end_starts_no_other_round(box):
    box.note()

    def system(argv):
        put(box.root, MARKER, "")                                    # a change in every round
        os.kill(os.getpid(), signal.SIGTERM)
        return box.system(argv)
    before = signal.getsignal(signal.SIGTERM)
    assert ppp_state.main(box.root, system, box.pauses.append) == 0
    assert box.pauses == [] and "nameserver 198.51.100.1\n" in box.resolv
    assert signal.getsignal(signal.SIGTERM) is before


def test_a_stop_reaches_the_step_and_not_the_systemctl_it_waits_for():
    service = (REPO / "packaging/systemd/swirlgate-uplink-dns.service").read_text().splitlines()
    assert "KillMode=mixed" in service


def test_a_copy_kept_of_the_file_that_is_there_goes_with_the_package(divert):
    """The step was killed, or the power went, after it had made the copy and before it wrote the session's file."""
    put(divert.root, "etc/resolv.conf", PLAIN)
    put(divert.root, "etc/resolv.conf.pppd-backup.ppp-wan", PLAIN)
    put(divert.root, "etc/resolv.conf.pppd-backup.ppp-wan2", "nameserver 192.0.2.9\n")
    divert.run("postrm", "remove")
    assert (divert.root / "etc/resolv.conf").read_text() == PLAIN
    assert [p.name for p in (divert.root / "etc").glob("resolv.conf.*")] == ["resolv.conf.pppd-backup.ppp-wan2"]


# The step dies at its n-th rename, as in a power cut: nothing tidies the temporary file away.
POWER_CUT = """
import os, sys
from pathlib import Path
from swirlgate import ppp_state
at, seen, real = int(sys.argv[2]), [0], os.replace
def replace(src, dst):
    if Path(dst).name.startswith("resolv.conf"):
        seen[0] += 1
        if seen[0] == at:
            os._exit(9)
    return real(src, dst)
os.replace = replace
ppp_state.main(Path(sys.argv[1]), lambda argv: 3 if argv[1] == "is-active" else 0)
"""


@pytest.mark.parametrize("why", ["remove", "purge"])
@pytest.mark.parametrize("at,left", [(1, ".resolv.conf.pppd-backup.ppp-wan."), (2, ".resolv.conf.")])
def test_a_temporary_file_a_power_cut_left_goes_with_the_package(divert, at, left, why):
    etc = divert.root / "etc"
    put(divert.root, "etc/resolv.conf", PLAIN)
    put(divert.root, "run/swirlgate/pppoe.options", "ifname ppp-wan\n")
    put(divert.root, f"{NOTES}/ppp-wan", "nameserver 198.51.100.1\n")
    cut = subprocess.run([sys.executable, "-c", POWER_CUT, str(divert.root), str(at)], cwd=REPO, timeout=30)
    assert cut.returncode == 9
    (temp,) = etc.glob(".resolv.conf*")
    assert re.fullmatch(re.escape(left) + r"[a-z0-9_]{8}\.tmp", temp.name)
    divert.run("postrm", "upgrade", "0.0.99")
    assert temp.exists()
    divert.run("postrm", why)
    assert (etc / "resolv.conf").read_text() == PLAIN
    assert [p.name for p in etc.iterdir() if "resolv.conf" in p.name] == ["resolv.conf"]


def test_a_temporary_file_goes_when_there_is_no_resolv_conf_and_other_names_stay(divert):
    others = [".resolv.conf.tmp", ".resolv.conf.swp", ".resolv.conf.mine.tmp", ".resolv.conf.ABCDEFGH.tmp",
              ".hosts.abcd_123.tmp", "resolv.conf.abcd_123.tmp"]
    for name in [".resolv.conf.abcd_123.tmp", *others]:
        put(divert.root, f"etc/{name}", "x")
    divert.run("postrm", "remove")
    left = {p.name for p in (divert.root / "etc").iterdir()}
    assert ".resolv.conf.abcd_123.tmp" not in left and left >= set(others)


def test_a_file_the_owner_wrote_over_the_sessions_is_not_replaced(divert):
    put(divert.root, "etc/resolv.conf", "nameserver 192.0.2.77\n")
    put(divert.root, "etc/resolv.conf.pppd-backup.ppp-wan", PLAIN)
    divert.run("postrm", "remove")
    assert (divert.root / "etc/resolv.conf").read_text() == "nameserver 192.0.2.77\n"


@pytest.mark.parametrize("state,record", [("disabled", "masked"), ("enabled", "left"), ("masked", "left"), ("", "left")])
def test_the_debug_shell_is_masked_once_and_unmasked_only_by_who_masked_it(divert, state, record):
    text = (REPO / "packaging/debian/postinst").read_text()
    block = text[text.index("    # systemd's debug-shell.service"):text.index("    systemctl enable swirlgate-render.service")]
    stub(divert.bin, "systemctl", f'echo "systemctl $*" >> {divert.log}\n[ "$1" != is-enabled ] || echo "{state}"\nexit 0\n')

    def configure():
        return [c for c in divert.run("postinst-shell", text="#!/bin/sh\nset -e\n" + block) if " mask " in c]
    assert configure() == (["systemctl mask debug-shell.service"] if record == "masked" else [])
    assert (divert.root / "var/lib/swirlgate/debug-shell").read_text() == record + "\n"
    assert configure() == []                                         # an owner's unmask holds at the next upgrade
    assert not any("debug-shell" in c for c in divert.run("postrm", "remove"))
    unmasked = [c for c in divert.run("postrm", "purge") if "unmask debug-shell" in c]
    assert len(unmasked) == (record == "masked")

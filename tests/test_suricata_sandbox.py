"""Suricata and its rule updater run without root: what the two units must keep, and what the root step that
prepares their files does and refuses to do."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

from swirlgate import suricata_prep

UNITS = Path(__file__).resolve().parent.parent / "packaging" / "systemd"
ENGINE = "swirlgate-suricata.service"
UPDATE = "swirlgate-suricata-update.service"
PREP = "swirlgate-suricata-prep.service"


def settings(unit):
    """The unit's `Key=value` lines; a key given more than once keeps every value."""
    out = {}
    for line in (UNITS / unit).read_text().splitlines():
        if line and not line.startswith(("#", "[")) and "=" in line:
            key, value = line.split("=", 1)
            out.setdefault(key, []).append(value)
    return out


@pytest.mark.parametrize("unit, caps", [(ENGINE, {"CAP_NET_ADMIN", "CAP_NET_RAW"}), (UPDATE, set())])
def test_neither_unit_runs_as_root_or_can_become_it(unit, caps):
    s = settings(unit)
    assert s["User"] == ["suricata"] and s["Group"] == ["suricata"]
    assert s["NoNewPrivileges"] == ["yes"] and s["ProtectSystem"] == ["strict"]
    # one line each, so a second one cannot quietly add to the set
    assert len(s["CapabilityBoundingSet"]) == 1 and set(s["CapabilityBoundingSet"][0].split()) == caps
    assert s["AmbientCapabilities"] == s["CapabilityBoundingSet"]
    # Wants, never Requires: a "dependency" failure is not retried by Restart=
    assert PREP in " ".join(s["Wants"]) and PREP in " ".join(s["After"])
    assert PREP not in " ".join(s.get("Requires", []))


def test_the_preparation_comes_after_the_ram_log_mounts():
    assert "swirlgate-boot-state.service" in " ".join(settings(PREP)["After"])


def test_the_engine_writes_its_logs_only_and_does_not_see_the_updaters_files():
    s = settings(ENGINE)
    assert s["ReadWritePaths"] == ["/var/log/suricata"]
    assert s["InaccessiblePaths"] == ["-/var/lib/suricata/update"]
    # no line runs outside the sandbox
    assert not [v for k in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload")
                for v in s.get(k, []) if v.lstrip("-").startswith(("+", "!"))]


def test_only_the_reload_request_of_the_updater_is_privileged():
    s = settings(UPDATE)
    assert s["ReadWritePaths"] == ["/var/lib/suricata"]
    assert s["ExecStart"] == ["/usr/bin/suricata-update --no-reload"]
    privileged = [v for k in ("ExecStartPre", "ExecStartPost") for v in s[k] if v.startswith("+")]
    assert len(privileged) == 1 and "systemctl reload swirlgate-suricata.service" in privileged[0]
    # root does not open a file the user controls (a FIFO there would hang it): it asks whether one is there
    assert "sha256sum" not in privileged[0] and "cat " not in privileged[0]
    assert int(s["TimeoutStartSec"][0]) > 0


@pytest.fixture
def chowns(monkeypatch):
    """Changing an owner needs root: record what would be changed instead."""
    seen = []

    def chown(name, uid, gid, dir_fd=None, follow_symlinks=True):
        assert follow_symlinks is False and dir_fd is not None
        seen.append(os.path.join(os.readlink(f"/proc/self/fd/{dir_fd}"), name))

    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: seen.append(os.readlink(f"/proc/self/fd/{fd}")))
    return seen


def test_prepare_takes_over_what_an_earlier_version_left_to_root(tmp_path, chowns):
    log, update = tmp_path / "var/log/suricata", tmp_path / "var/lib/suricata/update"
    log.mkdir(parents=True)
    update.mkdir(parents=True)
    update.chmod(0o755)
    (log / "eve.json").write_text("{}\n")
    (update / "et-pro.yaml").write_text("x")
    local = tmp_path / "etc/swirlgate/suricata.local.rules"
    local.parent.mkdir(parents=True)
    local.write_text("alert\n")
    local.chmod(0o600)
    pid = tmp_path / "run/swirlgate-suricata.pid"
    pid.parent.mkdir()
    pid.write_text("1")

    suricata_prep.prepare(os.getuid() + 1, os.getgid() + 1, tmp_path)

    assert {str(log), str(log / "eve.json"), str(update), str(update / "et-pro.yaml")} <= set(chowns)
    assert not any(str(p).startswith(str(tmp_path / "etc")) for p in chowns)   # the administrator's stays theirs
    assert stat.S_IMODE(local.stat().st_mode) == 0o644 and local.read_text() == "alert\n"
    assert stat.S_IMODE(update.stat().st_mode) == 0o750
    assert not pid.exists()


def test_prepare_creates_what_is_missing_and_is_quiet_when_done(tmp_path, chowns):
    suricata_prep.prepare(os.getuid(), os.getgid(), tmp_path)
    assert (tmp_path / "var/log/suricata").is_dir() and (tmp_path / "var/lib/suricata/update").is_dir()
    assert (tmp_path / "etc/swirlgate/suricata.local.rules").is_file()
    suricata_prep.prepare(os.getuid(), os.getgid(), tmp_path)
    assert chowns == []


def test_a_planted_link_is_never_followed(tmp_path, chowns):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "shadow").write_text("secret")
    os.link(outside / "shadow", tmp_path / "second-name")
    log = tmp_path / "var/log/suricata"
    log.mkdir(parents=True)
    (log / "dir-link").symlink_to(outside)
    (log / "file-link").symlink_to(outside / "shadow")
    os.link(outside / "shadow", log / "hard-link")

    suricata_prep.prepare(os.getuid() + 1, os.getgid() + 1, tmp_path)

    assert not any(p.startswith(str(outside)) or p.endswith("hard-link") for p in chowns)


def test_a_file_that_vanishes_during_the_walk_is_passed_over(tmp_path, chowns, monkeypatch):
    log = tmp_path / "var/log/suricata"
    log.mkdir(parents=True)
    for name in ("eve.json", "gone-before-stat", "gone-before-chown"):
        (log / name).write_text("x")
    stat_, chown_ = os.stat, os.chown

    def vanishing_stat(name, *a, **kw):
        if name == "gone-before-stat":
            (log / name).unlink(missing_ok=True)
        return stat_(name, *a, **kw)

    def vanishing_chown(name, *a, **kw):
        if name == "gone-before-chown":
            raise FileNotFoundError(name)
        chown_(name, *a, **kw)

    monkeypatch.setattr(os, "stat", vanishing_stat)
    monkeypatch.setattr(os, "chown", vanishing_chown)
    suricata_prep.own_tree(log, os.getuid() + 1, os.getgid() + 1)
    assert str(log / "eve.json") in chowns


def test_a_linked_update_directory_is_left_alone(tmp_path, chowns, capsys):
    elsewhere = tmp_path / "other-disk"
    elsewhere.mkdir()
    (elsewhere / "cache").write_text("x")
    elsewhere.chmod(0o755)
    lib = tmp_path / "var/lib/suricata"
    lib.mkdir(parents=True)
    (lib / "update").symlink_to(elsewhere)

    suricata_prep.prepare(os.getuid() + 1, os.getgid() + 1, tmp_path)

    assert not any(p.startswith(str(elsewhere)) for p in chowns)
    assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o755
    assert capsys.readouterr().err.count("is a link") == 1


def test_a_step_that_fails_is_said_and_the_rest_still_done(tmp_path, chowns, capsys):
    (tmp_path / "var/log").mkdir(parents=True)
    (tmp_path / "var/log/suricata").write_text("a file where the directory belongs")
    assert suricata_prep.prepare(os.getuid() + 1, os.getgid() + 1, tmp_path) is None
    assert "/var/log/suricata" in capsys.readouterr().err
    assert str(tmp_path / "var/lib/suricata") in chowns


def test_only_a_user_that_cannot_be_made_fails_the_unit(monkeypatch):
    def refuse(*a, **kw):
        raise OSError("cannot lock /etc/passwd")
    monkeypatch.setattr(suricata_prep, "ensure_user", refuse)
    with pytest.raises(OSError):
        suricata_prep.main()


# What each unit's sandbox is made of, line for line: taking one away or widening it has to be done here too.
BOTH = {"NoNewPrivileges": ["yes"], "ProtectSystem": ["strict"], "ProtectHome": ["yes"], "PrivateTmp": ["yes"],
        "PrivateDevices": ["yes"], "ProtectKernelTunables": ["yes"], "ProtectKernelModules": ["yes"],
        "ProtectKernelLogs": ["yes"], "ProtectControlGroups": ["yes"], "ProtectClock": ["yes"],
        "ProtectHostname": ["yes"], "RestrictNamespaces": ["yes"], "RestrictRealtime": ["yes"],
        "RestrictSUIDSGID": ["yes"], "LockPersonality": ["yes"], "SystemCallArchitectures": ["native"],
        "SystemCallFilter": ["@system-service", "~@privileged @resources"], "UMask": ["0027"]}
ONLY = {ENGINE: {"RestrictAddressFamilies": ["AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6"],
                 "MemoryDenyWriteExecute": ["no"]},
        UPDATE: {"RestrictAddressFamilies": ["AF_INET AF_INET6 AF_UNIX AF_NETLINK"],
                 "MemoryDenyWriteExecute": ["yes"]}}


@pytest.mark.parametrize("unit", [ENGINE, UPDATE])
def test_the_sandbox_is_all_there(unit):
    s = settings(unit)
    want = BOTH | ONLY[unit]
    assert {k: s.get(k) for k in want} == want


def test_an_upgrade_restarts_a_running_engine_and_says_when_it_could_not():
    postinst = (UNITS.parent / "debian" / "postinst").read_text()
    lines = [ln.strip() for ln in postinst.splitlines() if "try-restart swirlgate-suricata.service" in ln]
    assert len(lines) == 1 and '|| echo "swirlgate: could not restart' in lines[0]
    assert postinst.index("systemctl daemon-reload") < postinst.index(lines[0])


FAKES = {
    "id": "echo 0",
    "python3": 'echo "python3 $*" >> "$LOG"; exit ${PREP_RC:-0}',
    "setpriv": 'echo "setpriv $*" >> "$LOG"; while [ "${1#--}" != "$1" ]; do shift; done; AS=user "$@"',
    "suricata-update": 'echo "as=${AS:-root} suricata-update $*" >> "$LOG"; '
                       '[ "$1" != list-enabled-sources ] || echo old/source',
    "rm": 'echo "as=${AS:-root} rm $*" >> "$LOG"',
    "systemctl": "exit 0",
}


def helper_as_root(tmp_path, **extra):
    """The sources helper believing it is root: every command it runs is a stub that records who ran it."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in FAKES.items():
        (bindir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bindir / name).chmod(0o755)
    (tmp_path / "list").write_text("oisf/trafficid\n")
    log = tmp_path / "log"
    log.write_text("")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "LOG": str(log), "SWIRLGATE_SOURCES_LIST": str(tmp_path / "list"),
           "SWIRLGATE_SECRETS_DIR": str(tmp_path), "SWIRLGATE_UPDATE_SOURCES_DIR": str(tmp_path), **extra}
    r = subprocess.run(["sh", str(UNITS.parent / "lib" / "suricata-sources")], env=env, capture_output=True,
                       text=True, stdin=subprocess.DEVNULL, timeout=30)
    return r, log.read_text().splitlines()


def test_as_root_the_sources_helper_prepares_and_then_works_as_the_user(tmp_path):
    r, log = helper_as_root(tmp_path)
    assert r.returncode == 0, r.stderr
    assert log[0] == "python3 -I -m swirlgate.suricata_prep"
    ran = [ln for ln in log if ln.startswith("as=")]
    assert any("enable-source oisf/trafficid" in ln for ln in ran)
    assert any("disable-source old/source" in ln for ln in ran)
    assert all(ln.startswith("as=user ") for ln in ran), ran
    assert all("--reuid=suricata --regid=suricata --clear-groups" in ln for ln in log if ln.startswith("setpriv"))


def test_as_root_the_sources_helper_stops_when_there_is_no_user(tmp_path):
    r, log = helper_as_root(tmp_path, PREP_RC="1")
    assert r.returncode != 0 and log == ["python3 -I -m swirlgate.suricata_prep"]

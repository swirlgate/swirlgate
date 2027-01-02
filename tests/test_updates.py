"""swirlgate/updates.py: the status half of the Updates page (verb `updates-status`).

Every apt call is a fake `run`; the file parts are a fake tree under tmp_path. Package names are
generic and the origins have Debian's own shapes.
"""
import gzip
import json
import subprocess
import time
from pathlib import Path

from swirlgate import updates

SIM = """Reading package lists...
Building dependency tree...
The following NEW packages will be installed:
  libnew-dep
The following packages have been kept back:
  linux-image-amd64 firmware-bnx2
The following packages will be upgraded:
  example-tool openssh-client
2 upgraded, 1 newly installed, 0 to remove and 2 not upgraded.
Inst libnew-dep (1.2 Example:stable [amd64])
Conf libnew-dep (1.2 Example:stable [amd64])
Inst example-tool [1.0] (1.1 Example:stable [amd64])
Conf example-tool (1.1 Example:stable [amd64])
Inst openssh-client [9.6p1-1] (9.9p1-1 Debian-Security:13/trixie-security [amd64])
Conf openssh-client (9.9p1-1 Debian-Security:13/trixie-security [amd64])
"""


class Runner:
    """A fake apt/systemctl: canned output per command prefix, and a lock probe result."""

    def __init__(self, sim=SIM, held="firmware-bnx2\n",
                 active="inactive\ninactive\ninactive", lock=0, sim_rc=0, sim_err="", dpkg_status="", dpkg_rc=0):
        self.calls = []
        self.sim, self.held, self.active, self.lock, self.sim_rc, self.sim_err = \
            sim, held, active, lock, sim_rc, sim_err
        self.dpkg_status, self.dpkg_rc = dpkg_status, dpkg_rc

    def __call__(self, argv):
        self.calls.append(argv)
        joined = " ".join(argv)
        if "dpkg-query" in argv:
            return subprocess.CompletedProcess(argv, self.dpkg_rc, self.dpkg_status, "dpkg-query: error" if self.dpkg_rc else "")
        if argv[0] == "apt-get" and "-s" in argv:
            return subprocess.CompletedProcess(argv, self.sim_rc, self.sim, self.sim_err)
        if joined.startswith("apt-mark showhold"):
            return subprocess.CompletedProcess(argv, 0, self.held, "")
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, self.active + "\n", "")
        if argv[0] == "flock":
            return subprocess.CompletedProcess(argv, self.lock, "", "flock: failed to lock" if self.lock else "")
        if argv[0] == "systemd-run":
            return subprocess.CompletedProcess(argv, 0, "Running as unit: swirlgate-upgrade.service\n", "")
        if argv[:2] == ["apt-get", "-q"]:
            return subprocess.CompletedProcess(argv, 0, "Get:1 http://deb.debian.org stable InRelease\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


def put(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_pending_from_the_simulation():
    pend, kept, new = updates.parse_simulation(SIM)
    assert [(p["name"], p["from"], p["to"], p["security"]) for p in pend] == [
        ("libnew-dep", None, "1.2", False),
        ("example-tool", "1.0", "1.1", False),
        ("openssh-client", "9.6p1-1", "9.9p1-1", True)]
    assert kept == ["linux-image-amd64", "firmware-bnx2"]
    assert new == ["libnew-dep"]


def test_security_comes_from_the_origin_not_the_version():
    pend, _kept, _new = updates.parse_simulation(
        "Inst ntpsec [1.2] (1.3 Debian:13/trixie [amd64])\n"
        "Inst glibc [2.40] (2.41-12ubuntu1.1 Debian-Security:13/trixie-security [amd64])\n")
    assert [p["security"] for p in pend] == [False, True]


def test_status_parts_together(tmp_path):
    root = tmp_path
    lists = put(root, "var/lib/apt/lists/partial_Release", "")
    release = put(root, "var/lib/apt/lists/Release", "")
    import os
    old = (time.time() - 3 * 86400,) * 2
    os.utime(lists, old)
    os.utime(release, old)
    put(root, "run/reboot-required", "")
    put(root, "run/reboot-required.pkgs", "update-notifier-common:linux-image-amd64\n")
    put(root, "var/lib/swirlgate/upgrade/last.json",
        json.dumps({"started": 100, "finished": 160, "outcome": "ok", "packages": ["example-tool"]}))
    st = updates.status(Runner(), root)
    assert st["errors"] == []
    assert st["security_count"] == 1 and len(st["pending"]) == 3
    assert st["kept_back"] == ["linux-image-amd64", "firmware-bnx2"]
    assert st["held"] == ["firmware-bnx2"]
    assert 2 * 86400 < st["lists_age"] < 4 * 86400
    assert st["reboot"] == {"required": True, "packages": ["linux-image-amd64"]}
    assert st["busy"] == {"busy": False, "reasons": [], "active_units": []}
    assert st["last_manual"]["outcome"] == "ok"
    assert st["upgrade"] == {"running": False, "started": None, "interrupted": None}
    assert st["last_auto"] is None


def test_lists_age_is_none_without_lists(tmp_path):
    assert updates.lists_age(tmp_path, now=time.time()) is None


def test_busy_from_a_unit_and_from_the_dpkg_lock():
    b = updates.busy(Runner(active="inactive\nactive\ninactive", lock=1), Path("/"))
    assert b["busy"] and b["active_units"] == ["apt-daily-upgrade.service"]
    assert b["reasons"] == ["apt-daily-upgrade.service is running", "another process holds dpkg's lock"]


def test_busy_probe_that_could_not_run_says_so(tmp_path):
    b = updates.busy(Runner(lock=2), tmp_path)
    assert b["busy"] and "dpkg lock probe failed" in b["reasons"][0]


REAL_LOG = (Path(__file__).parent / "fixtures" / "unattended-upgrades-debian13.log").read_text()
LOG_PATH = "var/log/unattended-upgrades/unattended-upgrades.log"


def run_lines(*msgs, day="2026-12-05", start="06:25:20,212"):
    """One run in Debian 13's real shape; a msg is (level, text)."""
    out = [f"{day} {start} INFO Starting unattended upgrades script"]
    out += [f"{day} 06:25:21,000 {lv} {msg}" for lv, msg in msgs]
    return "\n".join(out) + "\n"


def test_the_real_log_gives_the_newest_run_with_an_outcome():
    """The sample is a real Debian 13 log: 69 lines. Its two newest runs (12-07 07:32 and 12-06 12:57) end right after
    "Initial whitelist" with no outcome; the newest with one is 12-07 01:04, which found nothing."""
    assert len(REAL_LOG.splitlines()) == 69
    assert updates.parse_auto_log(REAL_LOG) == {"started": "2026-12-07 01:04:45", "packages": [],
                                                "outcome": "nothing", "error": None}


def test_the_status_reads_the_real_log_from_disk(tmp_path):
    put(tmp_path, LOG_PATH, REAL_LOG)
    st = updates.status(Runner(), tmp_path)
    assert st["errors"] == [], st["errors"]
    assert st["last_auto"]["started"] == "2026-12-07 01:04:45" and st["last_auto"]["outcome"] == "nothing"


def test_the_upgraded_run_lists_its_three_packages():
    start = REAL_LOG.index("2026-12-05 06:25:20,210")
    end = REAL_LOG.index("2026-12-06 06:20:05,140")
    assert updates.parse_auto_log(REAL_LOG[start:end]) == {
        "started": "2026-12-05 06:25:20", "packages": ["libssl3t64", "openssl", "openssl-provider-legacy"],
        "outcome": "ok", "error": None}


def test_a_run_that_found_nothing():
    got = updates.parse_auto_log(run_lines(("INFO", "No packages found that can be upgraded unattended and no pending auto-removals")))
    assert got["outcome"] == "nothing" and got["packages"] == [] and got["error"] is None


def test_a_failed_run_is_an_error_with_the_reason_line():
    """unattended-upgrade 2.12 logs these three lines at ERROR level when dpkg fails (cache_commit paths)."""
    got = updates.parse_auto_log(run_lines(
        ("INFO", "Packages that will be upgraded: crowdsec"),
        ("INFO", "Writing dpkg log to /var/log/unattended-upgrades/unattended-upgrades-dpkg.log"),
        ("ERROR", "Installing the upgrades failed!"),
        ("ERROR", "error message: installed crowdsec package post-installation script subprocess returned error exit status 1"),
        ("ERROR", "dpkg returned a error! See /var/log/unattended-upgrades/unattended-upgrades-dpkg.log for details")))
    assert got["outcome"] == "error" and got["packages"] == ["crowdsec"]
    assert got["error"].startswith("error message: installed crowdsec package post-installation")


def test_other_error_level_lines_are_errors_too():
    for text in ("Cache has broken packages, exiting", "Lock could not be acquired (another package manager running?)",
                 "Apt returned an error, exiting"):
        got = updates.parse_auto_log(run_lines(("ERROR", text)))
        assert got["outcome"] == "error" and got["error"] == text


def test_a_warning_alone_is_not_an_outcome():
    assert updates.parse_auto_log(run_lines(("WARNING", "System is on battery power, stopping"))) is None


def test_a_started_run_that_never_finished_does_not_hide_the_one_before_it():
    older = run_lines(("INFO", "All upgrades installed"), day="2026-12-04")
    newer = run_lines(("INFO", "Initial whitelist (not strict): "), day="2026-12-05")
    got = updates.parse_auto_log(older + newer)
    assert got["started"] == "2026-12-04 06:25:20" and got["outcome"] == "ok"
    assert updates.parse_auto_log(newer) is None


def test_an_empty_log_and_garbage_give_none():
    assert updates.parse_auto_log("") is None
    assert updates.parse_auto_log("not a log\n\n") is None


def test_a_log_in_another_layout_gives_none():
    """A "<date> <time>+<tz> <message>" line is not the layout Debian's unattended-upgrades writes; it gives None."""
    assert updates.parse_auto_log("2026-11-22 06:20:11+03 starting package upgrade process (Debian 13)\n"
                                  "2026-11-22 06:20:14+03 no packages found that can be upgraded unattended\n") is None


def test_one_error_line_is_one_short_line():
    got = updates.parse_auto_log(run_lines(("ERROR", "error message: " + "x" * 400)))
    assert got["outcome"] == "error" and len(got["error"]) <= 200


def test_the_rotated_log_is_read_when_the_current_one_has_no_run_with_an_outcome(tmp_path):
    rotated = run_lines(("INFO", "All upgrades installed"), day="2026-11-29")
    gz = tmp_path / (LOG_PATH + ".1.gz")
    gz.parent.mkdir(parents=True, exist_ok=True)
    gz.write_bytes(gzip.compress(rotated.encode()))
    put(tmp_path, LOG_PATH, run_lines(("INFO", "Initial whitelist (not strict): "), day="2026-12-01"))
    assert updates.read_auto(tmp_path)["started"] == "2026-11-29 06:25:20"
    # a current log with an outcome wins over the rotated one
    put(tmp_path, LOG_PATH, REAL_LOG)
    assert updates.read_auto(tmp_path)["started"] == "2026-12-07 01:04:45"
    # no current file at all (just rotated, nothing written yet) reads the rotated one; no files at all gives None
    (tmp_path / LOG_PATH).unlink()
    assert updates.read_auto(tmp_path)["outcome"] == "ok"
    gz.unlink()
    assert updates.read_auto(tmp_path) is None


def test_a_broken_rotated_file_is_not_a_crash(tmp_path):
    gz = tmp_path / (LOG_PATH + ".1.gz")
    gz.parent.mkdir(parents=True, exist_ok=True)
    gz.write_bytes(b"this is not gzip")
    assert updates.read_auto(tmp_path) is None
    gz.write_bytes(gzip.compress(b"2026-11-29 06:25:20,212 INFO All upgr")[:-6])      # cut off
    assert updates.read_auto(tmp_path) is None


def test_the_log_is_read_from_its_tail_only(tmp_path):
    put(tmp_path, LOG_PATH, "x" * (updates.AUTO_READ_MAX * 2) + "\n" + run_lines(("INFO", "All upgrades installed")))
    assert updates.read_auto(tmp_path)["outcome"] == "ok"


def test_interrupted_run_is_reported_with_its_start(tmp_path):
    put(tmp_path, "var/lib/swirlgate/upgrade/current.json", json.dumps({"started": 1763810000, "state": "running"}))
    st = updates.status(Runner(), tmp_path)
    assert st["upgrade"] == {"running": False, "started": 1763810000, "interrupted": 1763810000}
    # and while the unit is up it is running, not interrupted
    st2 = updates.status(Runner(active="inactive\ninactive\nactive\n"), tmp_path)
    assert st2["upgrade"] == {"running": True, "started": 1763810000, "interrupted": None}
    assert st2["busy"]["busy"] and st2["busy"]["active_units"] == ["swirlgate-upgrade.service"]


def test_every_part_fails_on_its_own(tmp_path):
    st = updates.status(Runner(sim="", sim_rc=100, sim_err="E: Unable to lock the download directory",
                               held=""),
                        tmp_path)
    assert st["pending"] == [] and st["held"] == [] and st["lists_age"] is None
    assert len(st["errors"]) == 1 and "Unable to lock" in st["errors"][0]
    assert st["errors"][0].startswith("pending: ")
    # the rest still answered
    assert st["reboot"] == {"required": False, "packages": []}
    assert st["busy"]["busy"] is False


def test_error_lines_are_one_line_and_short(tmp_path):
    st = updates.status(Runner(sim="", sim_rc=1, sim_err="E: bad\nsecond line\n" + "y" * 500), tmp_path)
    assert len(st["errors"]) == 1 and len(st["errors"][0]) <= 200 and "\n" not in st["errors"][0]


def test_held_packages_parse(tmp_path):
    st = updates.status(Runner(held="a\nb c\n"), tmp_path)
    assert st["held"] == ["a", "b", "c"]


# ------------------------------------------------------------------------------ refresh / run

def test_refresh_refuses_while_busy():
    r = updates.refresh(Runner(active="inactive\nactive\ninactive"), Path("/"))
    assert r == {"ok": False, "refused": "apt is busy: apt-daily-upgrade.service is running"}


def test_refresh_runs_apt_get_update(tmp_path):
    run = Runner()
    assert updates.refresh(run, tmp_path) == {"ok": True}
    assert ["apt-get", "-q", "update"] in run.calls


def test_refresh_timeout_is_an_answer_not_an_exception():
    class Hanging(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                raise subprocess.TimeoutExpired(argv, 120)
            return super().__call__(argv)
    assert updates.refresh(Hanging(), Path("/")) == {
        "ok": False, "error": "apt-get update did not finish within 120 s"}


def test_refresh_reports_apt_failure_short():
    class Bad(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, 100, "", "E: The repository has no Release file")
            return super().__call__(argv)
    assert updates.refresh(Bad(), Path("/")) == {
        "ok": False, "error": "E: The repository has no Release file"}


def test_start_upgrade_refuses_while_busy_saying_why():
    r = updates.start_upgrade(Runner(active="active\ninactive\ninactive"), Path("/"))
    assert r["started"] is False and r["refused"].startswith("apt is busy: apt-daily.service is running")
    r2 = updates.start_upgrade(Runner(lock=1), Path("/"))
    assert r2["started"] is False and "dpkg's lock" in r2["refused"]


def test_start_upgrade_uses_a_transient_unit_and_answers_at_once():
    run = Runner()
    r = updates.start_upgrade(run, Path("/"))
    assert r == {"started": True, "unit": "swirlgate-upgrade.service"}
    argv = [c for c in run.calls if c[0] == "systemd-run"][0]
    assert argv == ["systemd-run", "--unit=swirlgate-upgrade", "--collect", "--no-block",
                    "--property=Type=oneshot", "--property=TimeoutStartSec=3600",
                    "/usr/lib/swirlgate/upgrade"]


def test_the_run_unit_treats_no_signal_as_success_and_is_unloaded_when_it_ends():
    """`systemctl show -p Result swirlgate-upgrade` says `success` after a killed run only because the unit is gone:
    --collect unloads it even when it failed, and systemd answers `success` for a unit it no longer has. The unit
    sets nothing that turns a signal into success (no SuccessExitStatus, no KillMode=none, no RemainAfterExit),
    and keeps --collect: without it a failed run leaves the name loaded and the next systemd-run is refused."""
    run = Runner()
    updates.start_upgrade(run, Path("/"))
    argv = [c for c in run.calls if c[0] == "systemd-run"][0]
    props = [a for a in argv if a.startswith("--property=")]
    assert props == ["--property=Type=oneshot", "--property=TimeoutStartSec=3600"] and "--collect" in argv
    script = (Path(__file__).resolve().parent.parent / "packaging/lib/upgrade").read_text()
    assert "SuccessExitStatus" not in script


def test_start_upgrade_reports_systemd_run_failing():
    class Bad(Runner):
        def __call__(self, argv):
            if argv[0] == "systemd-run":
                return subprocess.CompletedProcess(argv, 1, "", "Failed to create transient scope")
            return super().__call__(argv)
    r = updates.start_upgrade(Bad(), Path("/"))
    assert r == {"started": False, "error": "Failed to create transient scope"}


# ------------------------------------------------------------------- packaging/lib/upgrade (the script)

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "upgrade"


def run_script(tmp_path, apt_body="", hooks=None, reboot=False, before="", after=None, held="", dpkg_fail=False,
               env_extra=None, units=None, dpkg_body=""):
    """Run the upgrade script against a fake apt and a fake hook tree in tmp_path.

    `before` / `after` are what the fake dpkg-query lists ("name version" lines) on its first and on its later
    calls (the script asks before the upgrade and again when it finishes; `dpkg_fail`: it exits 1 instead); `held` is
    the fake `apt-mark showhold`; `units` is the body of the fake helper for the add-ons' services (it is called
    with `active` before the run and `settle <file>` after it; the default does nothing). The fakes log their arguments and LC_ALL to `tmp_path/calls.log`."""
    state = tmp_path / "state"
    hooks_dir = tmp_path / "hooks"
    for name, body in (hooks or {}).items():
        p = hooks_dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)
    fake_apt = tmp_path / "apt"
    fake_apt.write_text(f'#!/bin/sh\necho "apt LC_ALL=$LC_ALL $*" >> {tmp_path}/calls.log\n' + apt_body + "\n")
    fake_apt.chmod(0o755)
    marker = tmp_path / "reboot-required"
    if reboot:
        marker.write_text("")
    (tmp_path / "dpkg-before").write_text(before)
    (tmp_path / "dpkg-after").write_text(before if after is None else after)
    fake_dpkg = tmp_path / "dpkg-query"
    fake_dpkg.write_text(f'#!/bin/sh\necho "dpkg-query LC_ALL=$LC_ALL $*" >> {tmp_path}/calls.log\n'
                         + ("exit 1\n" if dpkg_fail else "") + f'if [ -e {tmp_path}/dpkg-asked ]; then cat {tmp_path}/dpkg-after; '
                         f'else : > {tmp_path}/dpkg-asked; cat {tmp_path}/dpkg-before; fi\n')
    fake_dpkg.chmod(0o755)
    fake_mark = tmp_path / "apt-mark"
    fake_mark.write_text(f"#!/bin/sh\necho \"apt-mark LC_ALL=$LC_ALL $*\" >> {tmp_path}/calls.log\nprintf '%s' '{held}'\n")
    fake_mark.chmod(0o755)
    fake_dpkg_tool = tmp_path / "dpkg"
    fake_dpkg_tool.write_text(f'#!/bin/sh\necho "dpkg $*" >> {tmp_path}/calls.log\n' + (dpkg_body or "true") + "\n")
    fake_dpkg_tool.chmod(0o755)
    fake_units = tmp_path / "units-helper"
    fake_units.write_text(f'#!/bin/sh\necho "$*" >> {tmp_path}/units.log\n' + (units or "true") + "\n")
    fake_units.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "SWIRLGATE_UPGRADE_UNITS": str(fake_units),
           "SWIRLGATE_UPGRADE_STATE": str(state), "SWIRLGATE_UPGRADE_HOOKS": str(hooks_dir),
           "SWIRLGATE_UPGRADE_APT": str(fake_apt), "SWIRLGATE_UPGRADE_REBOOT": str(marker),
           "SWIRLGATE_UPGRADE_DPKGQ": str(fake_dpkg), "SWIRLGATE_UPGRADE_DPKG": str(fake_dpkg_tool), "SWIRLGATE_UPGRADE_MARK": str(fake_mark),
           **(env_extra or {})}
    r = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
    return r, state


def test_script_ok_writes_last_json_and_no_current(tmp_path):
    apt = ('echo "Setting up example-tool (1.1)"\n'
           'echo "Setting up openssh-client (9.9p1-1)"\n')
    r, state = run_script(tmp_path, apt_body=apt)
    assert r.returncode == 0, r.stderr
    assert not (state / "current.json").exists()
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "ok" and doc["apt_exit"] == 0
    assert doc["packages"] == ["example-tool", "openssh-client"]  # sorted (LC_ALL=C sort -u)
    assert doc["reboot_required"] is False
    assert doc["finished"] >= doc["started"]


def test_script_refreshes_the_lists_before_the_upgrade(tmp_path):
    # the fake apt records its subcommands: update first, then upgrade
    calls = tmp_path / "calls"
    apt = f'echo "$*" >> {calls}\ncase " $* " in *" upgrade "*) echo "Setting up swirlgate (2)";; esac\nexit 0'
    r, state = run_script(tmp_path, apt_body=apt)
    assert r.returncode == 0, r.stderr
    lines = calls.read_text().splitlines()
    assert len(lines) == 2 and lines[0].split()[-1] == "update" and "upgrade" in lines[1].split()
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "ok" and doc["packages"] == ["swirlgate"]      # the upgrade call was the one that matched


def test_script_upgrades_from_the_old_lists_when_the_refresh_fails(tmp_path):
    calls = tmp_path / "calls"
    apt = f'echo "$*" >> {calls}\ncase "$*" in *update*) echo "mirror down" >&2; exit 100;; esac\necho "Setting up x (1)"'
    r, state = run_script(tmp_path, apt_body=apt)
    assert r.returncode == 0, r.stderr
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "lists not refreshed" and doc["packages"] == ["x"]       # never "ok" after a failed refresh
    assert doc["refresh_ok"] is False and doc["refresh_error"] == "apt-get update exited 100"
    log = (state / "last.log").read_text()
    assert "mirror down" in log and "apt-get update reported a failure" in log


def test_script_pre_hook_failure_names_it_and_upgrades_nothing(tmp_path):
    hooks = {"pre/00-snapshot": "exit 1"}
    r, state = run_script(tmp_path, apt_body='echo "Setting up x (1)"', hooks=hooks)
    assert r.returncode == 1
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "failed: 00-snapshot"
    assert doc["packages"] == []
    assert (state / "last.log").read_text() == ""       # apt never ran: an empty log, still root-only
    assert (state / "last.log").stat().st_mode & 0o777 == 0o600
    assert not (state / "current.json").exists()


def test_script_hooks_run_in_order_and_only_executables(tmp_path):
    order = tmp_path / "order"
    hooks = {"pre/b-second": f"echo b >> {order}", "pre/a-first": f"echo a >> {order}",
             "pre/not-executable": "echo never"}
    r, state = run_script(tmp_path, hooks=hooks)
    assert r.returncode == 0, r.stderr
    assert order.read_text().split() == ["a", "b"]      # sorted; the non-executable is skipped
    assert json.loads((state / "last.json").read_text())["outcome"] == "ok"


def test_script_apt_failure_is_the_outcome_with_its_exit_code(tmp_path):
    r, state = run_script(tmp_path, apt_body="echo 'E: Unable to fetch'; exit 100")
    assert r.returncode == 1
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "failed: apt-get upgrade" and doc["apt_exit"] == 100
    assert "Unable to fetch" in (state / "last.log").read_text()


def test_script_post_hook_failure_stops_after_apt(tmp_path):
    r, state = run_script(tmp_path, apt_body='echo "Setting up x (2)"',
                          hooks={"post/90-boot-check": "exit 1"})
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "failed: 90-boot-check"
    assert doc["packages"] == ["x"]                     # apt did run; the record says so


def test_script_log_is_the_last_200_lines_without_progress_counters(tmp_path):
    body = r"""printf '(Reading database ... 5%%\r(Reading database ... 10%%\r(Reading database ... 100%%\n'
echo '(Reading database ... 70202 files and directories currently installed.)'
seq 1 300"""
    r, state = run_script(tmp_path, apt_body=body)
    assert r.returncode == 0, r.stderr
    lines = (state / "last.log").read_text().split()
    assert len(lines) == 200 and lines[0] == "101" and lines[-1] == "300"
    (tmp_path / "b").mkdir()
    r, state = run_script(tmp_path / "b", apt_body=body.replace("seq 1 300", "seq 1 5"))
    assert "Reading database" not in (state / "last.log").read_text()


def test_script_says_a_reboot_is_now_required(tmp_path):
    r, state = run_script(tmp_path, reboot=True)
    assert json.loads((state / "last.json").read_text())["reboot_required"] is True


def test_script_leaves_current_json_while_it_runs(tmp_path):
    """A run that dies leaves current.json: that is what status reports as interrupted."""
    seen = tmp_path / "seen"
    # the pre hook reads current.json while the script is still running, then stops it
    hooks = {"pre/00-peek": f'cp {tmp_path}/state/current.json {seen}; exit 1'}
    r, state = run_script(tmp_path, hooks=hooks)
    assert r.returncode == 1
    assert json.loads(seen.read_text())["state"] == "running"


# ------------------------------------------------------------------- swirlgate upgrade's wait

class UnitRunner(Runner):
    """systemctl is-active answers `active` for the first n polls, then `inactive`."""

    def __init__(self, active_polls=1, **kw):
        super().__init__(**kw)
        self.polls = 0
        self.active_polls = active_polls

    def __call__(self, argv):
        if argv[:2] == ["systemctl", "is-active"] and argv[2:] == ["swirlgate-upgrade.service"]:
            self.polls += 1
            state = "active" if self.polls <= self.active_polls else "inactive"
            return subprocess.CompletedProcess(argv, 0, state, "")
        return super().__call__(argv)


def test_wait_polls_until_the_unit_is_down_then_reads_the_record(tmp_path):
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json",
        json.dumps({"started": 1, "finished": 9, "outcome": "ok", "packages": ["example-tool"],
                    "reboot_required": True, "apt_exit": 0}))
    put(tmp_path, "var/lib/swirlgate/upgrade/last.log", "line 1\nline 2\n")
    slept = []
    run = UnitRunner(active_polls=2)
    out = updates.wait(run, tmp_path, sleep=slept.append)
    assert run.polls == 3 and len(slept) == 2
    assert out["finished"] and out["result"]["outcome"] == "ok"
    assert "line 2" in out["log"]


def test_wait_reports_a_run_that_left_no_record(tmp_path):
    out = updates.wait(UnitRunner(active_polls=0), tmp_path, sleep=lambda s: None)
    assert out["finished"] is False and "left no record" in out["error"]


def test_wait_gives_up_after_its_deadline(tmp_path):
    out = updates.wait(UnitRunner(active_polls=99), tmp_path, until=0.0, sleep=lambda s: None)
    assert out["finished"] is False and "still running" in out["error"]


def test_cli_upgrade_start_and_wait(tmp_path, monkeypatch, capsys):
    from swirlgate import apply
    from swirlgate import cli
    root = tmp_path
    put(root, "var/lib/swirlgate/upgrade/last.json",
        json.dumps({"started": int(time.time()) + 5, "finished": int(time.time()) + 9, "outcome": "ok",
                    "packages": ["example-tool"], "reboot_required": True, "apt_exit": 0, "result": "upgraded",
                    "upgraded": [{"name": "example-tool", "from": "1.0", "to": "1.1"}]}))
    put(root, "var/lib/swirlgate/upgrade/last.log", "Setting up example-tool (1.1)\n")
    run = UnitRunner(active_polls=1)
    monkeypatch.setattr(apply, "system_run", run)
    monkeypatch.setattr(updates, "STATE_DIR", str(root / "var/lib/swirlgate/upgrade"))
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb needs root
    assert cli.main(["upgrade"]) == 0
    text = capsys.readouterr().out
    assert "started swirlgate-upgrade.service" in text
    assert "outcome: ok\n" in text and "upgraded 1 package at " in text and "example-tool" in text
    assert "a reboot is needed now" in text


def test_cli_upgrade_refused_while_busy(tmp_path, monkeypatch, capsys):
    from swirlgate import apply
    from swirlgate import cli
    monkeypatch.setattr(apply, "system_run", Runner(active="inactive\ninactive\nactive"))
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb needs root
    assert cli.main(["upgrade"]) == 2
    assert "apt is busy: swirlgate-upgrade.service is running" in capsys.readouterr().err


def test_cli_updates_prints_the_status(tmp_path, monkeypatch, capsys):
    from swirlgate import apply
    from swirlgate import cli
    monkeypatch.setattr(apply, "system_run", Runner())
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb needs root
    monkeypatch.setattr(updates, "read_reboot", lambda root: {"required": True, "packages": ["linux-image-amd64"]})
    assert cli.main(["updates"]) == 0
    out = capsys.readouterr().out
    assert "3 updates pending (1 security)" in out
    assert "example-tool: 1.0 -> 1.1" in out
    assert "openssh-client: 9.6p1-1 -> 9.9p1-1 [security]" in out
    assert "kept back: linux-image-amd64 firmware-bnx2" in out
    assert "a reboot is needed (linux-image-amd64)" in out


# ------------------------------------------------------------------------ the owner's reboot

def test_reboot_refused_while_busy():
    r = updates.reboot(Runner(active="inactive\ninactive\nactive"), Path("/"))
    assert r["ok"] is False and "swirlgate-upgrade.service is running" in r["refused"]
    r2 = updates.reboot(Runner(lock=1), Path("/"))
    assert r2["ok"] is False and "dpkg's lock" in r2["refused"]


def test_reboot_runs_systemctl_reboot_once():
    run = Runner()
    assert updates.reboot(run, Path("/")) == {"ok": True}
    assert ["systemctl", "reboot"] in run.calls


def test_reboot_reports_a_failure_short():
    class Bad(Runner):
        def __call__(self, argv):
            if argv == ["systemctl", "reboot"]:
                return subprocess.CompletedProcess(argv, 1, "", "Call failed.")
            return super().__call__(argv)
    assert updates.reboot(Bad(), Path("/")) == {"ok": False, "error": "Call failed."}


# ------------------------------------------------------------------- the owner's shut down

def test_poweroff_refused_while_busy():
    run = Runner(active="inactive\ninactive\nactive")
    r = updates.poweroff(run, Path("/"))
    assert r["ok"] is False and "swirlgate-upgrade.service is running" in r["refused"]
    assert ["systemctl", "poweroff"] not in run.calls
    run2 = Runner(lock=1)
    r2 = updates.poweroff(run2, Path("/"))
    assert r2["ok"] is False and "dpkg's lock" in r2["refused"]
    assert ["systemctl", "poweroff"] not in run2.calls


def test_poweroff_when_apt_is_idle():
    run = Runner()
    assert updates.poweroff(run, Path("/")) == {"ok": True}
    assert ["systemctl", "poweroff"] in run.calls


def test_a_oneshot_unit_that_is_activating_counts_as_busy():
    """apt-daily-upgrade and swirlgate-upgrade are oneshot: `activating` while they run."""
    b = updates.busy(Runner(active="inactive\nactivating\ninactive"), Path("/"))
    assert b["busy"] and b["active_units"] == ["apt-daily-upgrade.service"]


def test_one_failing_source_among_answering_ones_is_a_warning_not_a_failed_refresh(tmp_path):
    """An expired Release makes apt-get update exit 100 although the other sources were fetched."""
    out = ("Hit:1 http://deb.debian.org/debian trixie InRelease\nHit:2 http://security.debian.org trixie-security "
           "InRelease\nGet:3 http://127.0.0.1:18088 ./ InRelease [1 kB]\n")
    err = ("E: Release file for http://127.0.0.1:18088/./InRelease is expired (invalid since 391d 2h). Updates for "
           "this repository will not be applied.\n")

    class Expired(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, 100, out, err)
            return super().__call__(argv)
    r = updates.refresh(Expired(), tmp_path)
    assert r["ok"] is True and "a source failed" in r["warning"] and "is expired" in r["warning"]
    every_down = subprocess.CompletedProcess([], 100, "Err:1 http://deb.debian.org/debian trixie InRelease\n",
                                             "W: Some index files failed to download.\n")
    assert updates.update_outcome(every_down)[0] is False
    assert updates.update_outcome(subprocess.CompletedProcess([], 0, out, "")) == (True, "")


def test_lists_age_counts_a_refresh_that_found_nothing_new(tmp_path):
    """Apt stamps each list with the server's date and a refresh of unchanged lists touches no file, so the
    newest list's age alone would not drop after "Check now". The refresh's own stamp, and Debian's daily run's
    (apt.systemd.daily's update-stamp), say when the lists were last checked."""
    import os
    lists = put(tmp_path, "var/lib/apt/lists/deb.debian.org_debian_dists_trixie_InRelease", "")
    old = time.time() - 12205
    os.utime(lists, (old, old))
    assert updates.lists_age(tmp_path) > 12000
    assert updates.refresh(Runner(), tmp_path) == {"ok": True}
    assert updates.lists_age(tmp_path) < 60
    stamp = tmp_path / updates.REFRESH_STAMP
    os.utime(stamp, (old - 86400, old - 86400))                   # an older stamp never makes the lists look older
    assert 12000 < updates.lists_age(tmp_path) < 12400
    daily = put(tmp_path, updates.PERIODIC_STAMP, "")
    os.utime(daily, (time.time() - 600, time.time() - 600))
    assert 500 < updates.lists_age(tmp_path) < 700


def test_a_failed_refresh_leaves_no_stamp(tmp_path):
    class Down(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, 100, "Err:1 http://deb.debian.org/debian trixie InRelease\n",
                                                   "W: Some index files failed to download.\n")
            return super().__call__(argv)
    assert updates.refresh(Down(), tmp_path)["ok"] is False
    assert not (tmp_path / updates.REFRESH_STAMP).exists()
    assert updates.lists_age(tmp_path) is None                    # still no lists: a stamp alone is no age


def test_a_refresh_that_exits_0_with_every_source_down_is_no_refresh(tmp_path):
    """Apt can exit 0 with connection failures reported only as `W:` lines; such a run must not leave a
    "fresh" stamp when nothing was fetched."""
    out = "Err:1 http://127.0.0.1:9 ./ InRelease\n  Connection failed [IP: 127.0.0.1 9]\n"
    err = ("W: Failed to fetch http://127.0.0.1:9/./InRelease  Connection failed [IP: 127.0.0.1 9]\n"
           "W: Some index files failed to download. They have been ignored, or old ones used instead.\n")

    class Down(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, 0, out, err)
            return super().__call__(argv)
    r = updates.refresh(Down(), tmp_path)
    assert r["ok"] is False and r["error"].startswith("no package source answered")
    assert not (tmp_path / updates.REFRESH_STAMP).exists()
    partly = "Hit:1 http://deb.debian.org/debian trixie InRelease\n" + out

    class Partly(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, 0, partly, err)
            return super().__call__(argv)
    r = updates.refresh(Partly(), tmp_path)
    assert r["ok"] is True and "a source failed" in r["warning"] and (tmp_path / updates.REFRESH_STAMP).exists()


# the real status lines: `dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\\n'` with a package whose postinst failed
DPKG_STATUS = """ii  adduser 3.152
iF  crowdsec 1.8.3
rc  old-leftover 1.0-1
un  never-installed 
iU  unpacked-pkg 2.0
iW  waiting-pkg 1.1
it  pending-pkg 1.2
iH  half-pkg 0.9
hi  held-pkg 4.1
"""


def test_unfinished_packages_are_the_five_states_not_rc_or_held():
    got = updates.parse_unfinished(DPKG_STATUS)
    assert got == [{"name": "crowdsec", "version": "1.8.3", "state": "half-configured"},
                   {"name": "unpacked-pkg", "version": "2.0", "state": "unpacked"},
                   {"name": "waiting-pkg", "version": "1.1", "state": "triggers-awaited"},
                   {"name": "pending-pkg", "version": "1.2", "state": "triggers-pending"},
                   {"name": "half-pkg", "version": "0.9", "state": "half-installed"}]


def test_unfinished_parser_survives_odd_lines():
    assert updates.parse_unfinished("") == []
    assert updates.parse_unfinished("iF\n\ngarbage\niF  \n") == []
    assert updates.parse_unfinished("iF  nover\n") == [{"name": "nover", "version": "", "state": "half-configured"}]


def test_status_names_the_unfinished_package(tmp_path):
    st = updates.status(Runner(dpkg_status=DPKG_STATUS), tmp_path)
    assert st["errors"] == [] and [p["name"] for p in st["unfinished"]][0] == "crowdsec"
    assert updates.status(Runner(), tmp_path)["unfinished"] == []


def test_the_query_is_made_in_the_c_locale():
    r = Runner()
    updates.status(r, Path("/nonexistent-root"))
    q = next(c for c in r.calls if "dpkg-query" in c)
    assert q[:2] == ["env", "LC_ALL=C"] and "${db:Status-Abbrev} ${Package} ${Version}" in q[-1]


def test_a_box_that_is_busy_is_not_asked(tmp_path):
    """dpkg is mid-state by design while any apt run goes, so nothing is called unfinished then."""
    st = updates.status(Runner(dpkg_status=DPKG_STATUS, active="inactive\ninactive\nactive"), tmp_path)
    assert st["busy"]["busy"] and st["unfinished"] == []


def test_a_failed_query_is_one_status_error_and_the_rest_answers(tmp_path):
    st = updates.status(Runner(dpkg_rc=2), tmp_path)
    assert any(e.startswith("unfinished:") for e in st["errors"]) and st["unfinished"] == [] and st["pending"]


def test_cli_updates_says_first_that_a_package_is_unfinished(monkeypatch, capsys):
    from swirlgate import apply, cli
    monkeypatch.setattr(apply, "system_run", Runner(dpkg_status="ii  adduser 3.152\niF  crowdsec 1.8.3\n"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["updates"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == ("error: dpkg has not finished: crowdsec 1.8.3 (half-configured). Every update run fails until "
                        "it is finished: run `sudo dpkg --configure -a`")
    assert "updates pending" in lines[1]


def _syncs(tmp_path, **kw):
    """Run the script with a `sync` that logs what it was asked to flush and whether the file had content."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "sync.log"
    fake = bin_dir / "sync"
    fake.write_text(f'#!/bin/sh\nif [ -d "$1" ]; then echo "dir $1" >> {log}; elif [ -s "$1" ]; then '
                    f'echo "data $1" >> {log}; else echo "empty $1" >> {log}; fi\n')
    fake.chmod(0o755)
    r, state = run_script(tmp_path, env_extra={"PATH": f"{bin_dir}:/usr/bin:/bin"}, **kw)
    return r, state, log.read_text().splitlines()


def test_script_records_reach_the_disk_before_the_rename(tmp_path):
    """The run record is written whole to a side file, flushed with its content in it, renamed, and the directory
    flushed: a power cut leaves the old file or the new one, never an empty one."""
    r, state, log = _syncs(tmp_path)
    assert r.returncode == 0, r.stderr
    assert f"data {state}/current.json.new" in log
    assert f"data {state}/last.json.new" in log
    assert log.count(f"dir {state}") >= 2
    assert not any(line.startswith("empty") for line in log)
    assert not list(state.glob("*.new"))


def test_script_current_record_is_complete_when_it_is_first_flushed(tmp_path):
    seen = tmp_path / "seen"
    hooks = {"pre/00-peek": f'cp {tmp_path}/state/current.json {seen}; exit 1'}
    r, state, log = _syncs(tmp_path, hooks=hooks)
    assert r.returncode == 1
    assert log[0] == f"data {state}/current.json.new"
    assert json.loads(seen.read_text())["state"] == "running"


def _apt_says(out, err="", rc=0):
    class Says(Runner):
        def __call__(self, argv):
            if argv[:2] == ["apt-get", "-q"]:
                return subprocess.CompletedProcess(argv, rc, out, err)
            return super().__call__(argv)
    return Says()


def test_a_refresh_that_apt_ignored_because_of_the_clock_is_a_warning_and_no_stamp(tmp_path):
    out = "Get:1 http://deb.debian.org/debian trixie InRelease [140 kB]\nN: Not live until Tue, 02 Jan 2035 00:00:00 UTC\n"
    r = updates.refresh(_apt_says(out), tmp_path)
    assert r["ok"] is True and "may not be refreshed" in r["warning"] and "Not live until Tue, 02 Jan 2035" in r["warning"]
    assert "clock" in r["warning"] and "timedatectl" in r["warning"]
    assert not (tmp_path / updates.REFRESH_STAMP).exists()


def test_the_other_wording_for_a_release_dated_ahead_is_found_too(tmp_path):
    out = "Hit:1 http://deb.debian.org/debian trixie InRelease\n"
    err = "E: Release file for http://deb.debian.org/debian/dists/trixie/InRelease is not valid yet (invalid for another 2d 1h).\n"
    r = updates.refresh(_apt_says(out, err, rc=100), tmp_path)
    assert r["ok"] is True and "is not valid yet" in r["warning"] and "a source failed" not in r["warning"]


def test_every_source_down_and_a_wrong_clock_says_both(tmp_path):
    out = "Err:1 http://deb.debian.org/debian trixie InRelease\n"
    err = "N: Not live until Tue, 02 Jan 2035 00:00:00 UTC\nW: Some index files failed to download.\n"
    r = updates.refresh(_apt_says(out, err), tmp_path)
    assert r["ok"] is False and "clock" in r["error"]


def test_a_refresh_with_the_right_clock_is_unchanged(tmp_path):
    assert updates.refresh(Runner(), tmp_path) == {"ok": True}
    assert (tmp_path / updates.REFRESH_STAMP).exists()


def test_running_asks_systemd_about_the_upgrade_unit_and_nothing_else():
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n" if state else "", "")

    for state, want in (("active", "running"), ("activating", "running"), ("inactive", "idle"),
                        ("failed", "idle"), ("", "unknown")):
        assert updates.running(run) == {"state": want}
    assert set(map(tuple, calls)) == {("systemctl", "is-active", "swirlgate-upgrade.service")}


# --- a run that ended with an error after it changed packages

OLD_NEW = "swirlgate 0.1.0~rc1\nopenssh-client 9.6p1-1\n"
UPDATED = "swirlgate 0.1.0~rc2\nopenssh-client 9.6p1-1\nlibnew-dep 2.0\n"

PARTIAL = ('echo "Unpacking libnew-dep (2.0) over (1.0) ..."\necho "Setting up libnew-dep (2.0)"\n'
           'echo "E: Failed to fetch http://repo.example.org/pool/swirlgate_2_amd64.deb  404  Not Found"\nexit 100')
HALF = ('case "$1" in --audit) if [ ! -e {t}/configured ]; then echo "The following packages are only half configured, '
        'probably due to problems"; echo "configuring them the first time."; echo " swirlgate  the firewall"; '
        'echo " libnew-dep"; fi;; --configure) {configure};; esac')


def test_script_post_hooks_run_after_a_partial_upgrade_and_are_told_what_happened(tmp_path):
    seen = tmp_path / "seen"
    hooks = {"post/10-check": f'echo "$SWIRLGATE_UPGRADE_PHASE $SWIRLGATE_UPGRADE_APT_EXIT $SWIRLGATE_UPGRADE_CHANGED" > {seen}'}
    r, state = run_script(tmp_path, apt_body=PARTIAL, before=OLD_NEW, after=UPDATED, hooks=hooks)
    assert r.returncode == 1
    assert seen.read_text() == "post 100 yes\n"
    doc = json.loads((state / "last.json").read_text())
    assert doc["outcome"] == "failed: apt-get upgrade" and doc["apt_exit"] == 100


def test_script_post_hooks_do_not_run_when_the_failed_apt_changed_nothing(tmp_path):
    seen = tmp_path / "seen"
    hooks = {"post/10-check": f"echo ran > {seen}"}
    r, state = run_script(tmp_path, apt_body="echo 'E: Unable to fetch some archives'; exit 100", before=OLD_NEW,
                          hooks=hooks)
    assert r.returncode == 1 and not seen.exists()


def test_script_pre_hooks_are_told_their_phase(tmp_path):
    seen = tmp_path / "seen"
    hooks = {"pre/00-peek": f'echo "$SWIRLGATE_UPGRADE_PHASE ${{SWIRLGATE_UPGRADE_CHANGED:-}}" > {seen}'}
    run_script(tmp_path, apt_body="true", hooks=hooks)
    assert seen.read_text() == "pre no\n"


def test_script_a_package_left_unconfigured_is_configured_once_and_named_when_it_stays(tmp_path):
    dpkg = HALF.format(t=tmp_path, configure="exit 1")
    r, state = run_script(tmp_path, apt_body=PARTIAL, before=OLD_NEW, after=UPDATED, dpkg_body=dpkg)
    doc = json.loads((state / "last.json").read_text())
    assert doc["configure_tried"] is True and doc["left_unconfigured"] == ["libnew-dep", "swirlgate"]
    calls = (tmp_path / "calls.log").read_text()
    assert calls.count("dpkg --configure -a") == 1


def test_script_a_package_that_the_second_configure_finishes_is_not_left(tmp_path):
    dpkg = HALF.format(t=tmp_path, configure=f": > {tmp_path}/configured")
    r, state = run_script(tmp_path, apt_body=PARTIAL, before=OLD_NEW, after=UPDATED, dpkg_body=dpkg)
    doc = json.loads((state / "last.json").read_text())
    assert doc["configure_tried"] is True and doc["left_unconfigured"] == []


def test_script_a_clean_run_does_not_run_dpkg_configure(tmp_path):
    r, state = run_script(tmp_path, apt_body='echo "Setting up libnew-dep (2.0)"', before=OLD_NEW, after=UPDATED)
    doc = json.loads((state / "last.json").read_text())
    assert doc["configure_tried"] is False and doc["left_unconfigured"] == []
    assert "--configure" not in (tmp_path / "calls.log").read_text()



TWO_RUNS = (Path(__file__).parent / "fixtures" / "unattended-upgrades-debian13-two-runs.log").read_text()
DOWNLOAD_ONLY = "".join(TWO_RUNS.splitlines(keepends=True)[:6])


def test_a_run_that_only_removed_packages_is_a_run_and_the_download_before_it_is_none():
    """A real log: apt-daily.service's download run, which logs no outcome, then the nightly one, whose list of packages
    to upgrade is empty and which removed two."""
    assert updates.parse_auto_log(TWO_RUNS) == {"started": "2026-12-06 06:25:52", "packages": [], "outcome": "ok", "error": None}
    assert updates.parse_auto_log(DOWNLOAD_ONLY) is None


def test_a_rotated_log_with_only_download_runs_does_not_hide_the_run_in_the_one_before_it(tmp_path):
    put(tmp_path, LOG_PATH, DOWNLOAD_ONLY)
    for n, text in ((1, DOWNLOAD_ONLY), (2, TWO_RUNS), (3, REAL_LOG)):
        (tmp_path / f"{LOG_PATH}.{n}.gz").write_bytes(gzip.compress(text.encode()))
    assert updates.read_auto(tmp_path)["started"] == "2026-12-06 06:25:52"


def test_debians_daily_runs_write_their_log_in_english():
    root = Path(__file__).resolve().parents[1] / "packaging"
    for unit in ("apt-daily", "apt-daily-upgrade"):
        assert "Environment=LC_ALL=C.UTF-8" in (root / f"systemd/{unit}.service.d/50-swirlgate.conf").read_text()
        assert unit in (root / "build-deb.sh").read_text()

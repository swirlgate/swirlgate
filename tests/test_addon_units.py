"""The add-on services around a package run: started again when a failed run left them stopped, restarted when
they run a program the package replaced (swirlgate/addons/units.py), the hook that does the second part after every
dpkg run, and the upgrade script's use of both."""
import io
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

from swirlgate.addons import REGISTRY, units
from tests.test_updates import run_script
from tests.test_updates_record import OLD_NEW

ROOT = Path(__file__).resolve().parents[1]


class Systemd:
    """A fake `systemctl`: which units are active, which of them run a replaced program (a process whose
    /proc/<pid>/exe says "(deleted)"), and what it was told to do."""

    def __init__(self, tmp_path, active=(), stale=(), fail=(), skipped=()):
        self.active, self.fail, self.calls = set(active), set(fail), []
        self.skipped = set(skipped)         # units whose Condition...= is not met: `systemctl start` exits 0 and starts nothing
        self.since = {u: 1000 + i for i, u in enumerate(sorted(set(active)))}     # ActiveEnterTimestampMonotonic
        self.proc, self.cgroups = tmp_path / "proc", tmp_path / "cgroup"
        for i, unit in enumerate(sorted(set(active))):
            pid = str(100 + i)
            (self.cgroups / "system.slice" / unit).mkdir(parents=True)
            (self.cgroups / "system.slice" / unit / "cgroup.procs").write_text(pid + "\n")
            (self.proc / pid).mkdir(parents=True)
            target = "/opt/zeek/bin/zeek" + (" (deleted)" if unit in stale else "")
            (self.proc / pid / "exe").symlink_to(target)

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            on = argv[-1] in self.active
            return SimpleNamespace(returncode=0 if on else 3, stdout="active\n" if on else "inactive\n", stderr="")
        if argv[:2] == ["systemctl", "show"] and "ActiveEnterTimestampMonotonic" in argv:
            return SimpleNamespace(returncode=0, stdout=f"{self.since.get(argv[-1], 0)}\n", stderr="")
        if argv[:2] == ["systemctl", "show"]:
            return SimpleNamespace(returncode=0, stdout=f"/system.slice/{argv[-1]}\n", stderr="")
        if argv[:2] in (["systemctl", "start"], ["systemctl", "restart"]) and argv[-1] in self.fail:
            return SimpleNamespace(returncode=1, stdout="", stderr="Job failed.\nSee journalctl.\n")
        if argv[:2] in (["systemctl", "start"], ["systemctl", "restart"]) and argv[-1] not in self.skipped:
            self.active.add(argv[-1])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def settle(self, was):
        return units.settle(was, self, self.proc, self.cgroups)

    def did(self, verb):
        return [c[-1] for c in self.calls if c[:2] == ["systemctl", verb]]


def test_the_services_are_the_add_ons_own_and_the_packages_never_a_timer():
    got = units.addon_units()
    assert "swirlgate-zeek.service" in got and "swirlgate-suricata.service" in got
    assert "crowdsec.service" in got and "crowdsec-firewall-bouncer.service" in got
    assert "swirlgate-openvpn.service" in got and "swirlgate-brain-proxy.service" in got
    assert not [u for u in got if not u.endswith(".service")] and len(got) == len(set(got))
    assert all(u in got for a in REGISTRY.values() for u in a.units)


def test_a_service_the_run_left_stopped_is_started_again(tmp_path):
    sd = Systemd(tmp_path, active={"swirlgate-suricata.service"})
    got = sd.settle(["crowdsec.service", "swirlgate-suricata.service"])
    assert got == ["started crowdsec.service"]
    assert sd.did("start") == ["crowdsec.service"] and sd.did("restart") == []
    # the package's own restarts may have used up the unit's start limit
    assert sd.did("reset-failed") == ["crowdsec.service"]


def test_a_service_that_was_not_running_before_is_not_started(tmp_path):
    sd = Systemd(tmp_path)
    assert sd.settle([]) == [] and sd.did("start") == []


def test_a_service_that_runs_a_replaced_program_is_restarted(tmp_path):
    sd = Systemd(tmp_path, active={"swirlgate-zeek.service", "swirlgate-suricata.service"},
                 stale={"swirlgate-zeek.service"})
    assert sd.settle([]) == ["restarted swirlgate-zeek.service"]
    assert sd.did("restart") == ["swirlgate-zeek.service"]


def test_only_the_add_ons_services_are_touched(tmp_path):
    sd = Systemd(tmp_path)
    assert sd.settle(["sshd.service", "swirlgate-web.service"]) == [] and sd.did("start") == []


def test_a_unit_whose_condition_is_not_met_is_not_reported_as_started(tmp_path):
    sd = Systemd(tmp_path, skipped={"swirlgate-zeek.service"})
    got = sd.settle(["swirlgate-zeek.service", "crowdsec.service"])
    assert got[0].startswith("not running swirlgate-zeek.service") and "condition" in got[0]
    assert got[1] == "started crowdsec.service"
    assert not [g for g in got if g.startswith("started swirlgate-zeek")]


def test_a_start_that_fails_is_a_line_and_the_rest_goes_on(tmp_path):
    sd = Systemd(tmp_path, fail={"crowdsec.service"})
    got = sd.settle(["crowdsec.service", "swirlgate-openvpn.service"])
    assert got == ["failed crowdsec.service: Job failed. See journalctl.", "started swirlgate-openvpn.service"]


def test_a_unit_without_a_control_group_or_processes_is_not_stale(tmp_path):
    sd = Systemd(tmp_path, active={"swirlgate-zeek.service"})
    (sd.cgroups / "system.slice/swirlgate-zeek.service/cgroup.procs").write_text("")
    assert sd.settle([]) == []
    (sd.cgroups / "system.slice/swirlgate-zeek.service/cgroup.procs").write_text("9999\n")      # a pid that is gone
    assert sd.settle([]) == []


def test_the_command_line_prints_a_line_per_unit_and_never_fails(tmp_path):
    sd = Systemd(tmp_path, active={"swirlgate-zeek.service"})
    out = io.StringIO()
    assert units.main(["active"], sd, out) == 0 and out.getvalue() == "swirlgate-zeek.service\n"
    was = tmp_path / "was"
    was.write_text("crowdsec.service\n")
    out = io.StringIO()
    assert units.main(["settle", str(was)], sd, out) == 0 and out.getvalue() == "started crowdsec.service\n"
    out = io.StringIO()
    assert units.main(["settle", str(tmp_path / "missing")], sd, out) == 0 and out.getvalue() == ""
    assert units.main(["nonsense"], sd, io.StringIO()) == 2


def test_the_module_runs_as_a_program_without_systemd_and_prints_nothing_it_cannot_say(tmp_path):
    r = subprocess.run(["python3", "-m", "swirlgate.addons.units", "bogus"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 2 and "usage" in r.stderr


def test_a_restart_during_the_run_is_seen_by_the_time_the_unit_became_active_again(tmp_path):
    """The apt hook restarts a service whose program was replaced while the run is still going; by the time the
    run settles, the program is the new one, so the only trace is that the unit started over."""
    sd = Systemd(tmp_path, active={"swirlgate-zeek.service", "swirlgate-suricata.service"})
    before = units.stamps(sd)
    assert sorted(before) == ["swirlgate-suricata.service 1000", "swirlgate-zeek.service 1001"]
    assert units.moved(before, sd) == []
    sd.since["swirlgate-zeek.service"] += 50                     # restarted by the hook
    assert units.moved(before, sd) == ["restarted swirlgate-zeek.service"]
    assert sd.settle(["swirlgate-zeek.service"]) == []           # nothing replaced is left for settle to find


def test_moved_names_only_units_that_ran_before_and_still_run(tmp_path):
    sd = Systemd(tmp_path, active={"swirlgate-zeek.service"})
    sd.since["swirlgate-zeek.service"] = 7
    assert units.moved(["swirlgate-suricata.service 5", "swirlgate-zeek.service 7"], sd) == []   # never restarted
    assert units.moved(["swirlgate-zeek.service"], sd) == []                  # a time that could not be read then
    sd.active.clear()
    assert units.moved(["swirlgate-zeek.service 3"], sd) == []                # stopped now: settle's business
    assert units.moved(["not-an-addon.service 3"], sd) == []


def test_the_commands_stamps_and_moved_exist_and_stamps_takes_no_argument():
    r = subprocess.run(["python3", "-m", "swirlgate.addons.units", "stamps", "x"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 2 and "stamps" in r.stderr


def test_the_hook_runs_after_every_dpkg_run_and_cannot_fail_it():
    text = (ROOT / "packaging/apt/53swirlgate-addon-services").read_text()
    assert "DPkg::Post-Invoke" in text and "restart-stale" in text and "|| true" in text
    build = (ROOT / "packaging/build-deb.sh").read_text()
    assert "53swirlgate-addon-services" in build and build.count("53swirlgate-addon-services") == 3   # install, conffiles


# ------------------------------------------------------------------------------------------ the upgrade script

CROWDSEC_FAILED = ('echo "Setting up libnew-dep (2.0)"\n'
                   'echo "dpkg: error processing package crowdsec (--configure):"\n'
                   'echo "Errors were encountered while processing:"\n'
                   'echo " crowdsec"\necho " crowdsec-firewall-bouncer-nftables"\n'
                   'echo "E: Sub-process /usr/bin/dpkg returned an error code (1)"\nexit 100')
UPDATED = "swirlgate 0.1.0~rc1\nopenssh-client 9.6p1-1\nlibnew-dep 2.0\n"
HELPER = 'case "$1" in active) echo crowdsec.service; echo swirlgate-zeek.service;; settle) echo "started crowdsec.service";; esac'


def record(state):
    return json.loads((state / "last.json").read_text())


def test_a_failed_run_names_the_packages_dpkg_could_not_finish_and_starts_the_service_again(tmp_path):
    r, state = run_script(tmp_path, apt_body=CROWDSEC_FAILED, before=OLD_NEW, after=UPDATED, units=HELPER)
    assert r.returncode == 1
    doc = record(state)
    assert doc["result"] == "failed" and doc["outcome"] == "failed: apt-get upgrade"
    assert doc["failed_packages"] == ["crowdsec", "crowdsec-firewall-bouncer-nftables"]
    assert doc["not_fetched"] == [] and doc["restarted"] == ["crowdsec.service"]
    assert [u["name"] for u in doc["upgraded"]] == ["libnew-dep"]            # what did go through is still listed
    calls = (tmp_path / "units.log").read_text().splitlines()
    assert calls[0] == "active" and calls[-1].startswith("settle ")
    assert "swirlgate: add-on service: started crowdsec.service" in (state / "last.log").read_text()
    assert not list(state.glob("*.lst")) and not (state / "units.out").exists()


def test_the_remembered_list_is_what_the_service_helper_gets_after_the_run(tmp_path):
    helper = 'case "$1" in active) echo crowdsec.service;; settle) cat "$2" > ' + str(tmp_path) + '/given;; esac'
    run_script(tmp_path, apt_body=CROWDSEC_FAILED, before=OLD_NEW, units=helper)
    assert (tmp_path / "given").read_text() == "crowdsec.service\n"


def test_a_good_run_settles_too_and_reports_what_it_restarted(tmp_path):
    helper = 'case "$1" in settle) echo "restarted swirlgate-zeek.service";; esac'
    r, state = run_script(tmp_path, apt_body='echo "Setting up libnew-dep (2.0)"', before=OLD_NEW, after=UPDATED,
                          units=helper)
    assert r.returncode == 0
    doc = record(state)
    assert doc["outcome"] == "ok" and doc["restarted"] == ["swirlgate-zeek.service"] and doc["failed_packages"] == []


def test_a_restart_the_hook_did_during_the_run_is_in_the_record(tmp_path):
    helper = ('case "$1" in stamps) echo "swirlgate-zeek.service 1001";; '
              'moved) cat "$2" > ' + str(tmp_path) + '/given; echo "restarted swirlgate-zeek.service";; esac')
    r, state = run_script(tmp_path, apt_body='echo "Setting up libnew-dep (2.0)"', before=OLD_NEW, after=UPDATED,
                          units=helper)
    assert r.returncode == 0
    assert (tmp_path / "given").read_text() == "swirlgate-zeek.service 1001\n"       # the times from before the run
    assert record(state)["restarted"] == ["swirlgate-zeek.service"]
    assert "swirlgate: add-on service: restarted swirlgate-zeek.service" in (state / "last.log").read_text()
    assert not list(state.glob("*.lst"))


def test_a_unit_that_the_hook_and_settle_both_restarted_is_named_once(tmp_path):
    helper = 'case "$1" in moved|settle) echo "restarted swirlgate-zeek.service";; esac'
    r, state = run_script(tmp_path, apt_body="true", before=OLD_NEW, units=helper)
    assert record(state)["restarted"] == ["swirlgate-zeek.service"]


def test_a_helper_that_fails_or_prints_rubbish_does_not_fail_the_run(tmp_path):
    r, state = run_script(tmp_path, apt_body='echo "Setting up libnew-dep (2.0)"', before=OLD_NEW, after=UPDATED,
                          units='echo "failed x: nope"; echo "garbage"; exit 3')
    assert r.returncode == 0
    doc = record(state)
    assert doc["outcome"] == "ok" and doc["restarted"] == []
    assert "failed x: nope" in (state / "last.log").read_text()


FETCH_FAILED = ('echo "Get:1 https://deb.example.org ./ openssh-client 9.9p1-1"\n'
                'echo "Setting up openssh-client (9.9p1-1)"\n'
                'echo "Err:2 https://vendor.example.org ./ vendor-x 2.0-1"\n'
                'echo "E: Failed to fetch https://vendor.example.org/pool/vendor-x_2.0-1_arm64.deb  403  Forbidden"\n'
                'exit 100')


def test_a_package_that_could_not_be_downloaded_is_named_and_does_not_hide_the_others(tmp_path):
    after = "swirlgate 0.1.0~rc1\nopenssh-client 9.9p1-1\n"
    r, state = run_script(tmp_path, apt_body=FETCH_FAILED, before=OLD_NEW, after=after)
    assert r.returncode == 1
    doc = record(state)
    assert doc["not_fetched"] == ["vendor-x"] and doc["failed_packages"] == []
    assert doc["upgraded"] == [{"name": "openssh-client", "from": "9.6p1-1", "to": "9.9p1-1"}]
    assert doc["result"] == "failed" and doc["apt_exit"] == 100


def test_apt_is_asked_to_go_on_without_a_package_it_cannot_fetch(tmp_path):
    run_script(tmp_path, apt_body="true", before=OLD_NEW)
    upgrade = [c for c in (tmp_path / "calls.log").read_text().splitlines() if " upgrade " in c + " "]
    assert upgrade and all("--fix-missing" in c for c in upgrade)
    assert "dist-upgrade" not in (tmp_path / "calls.log").read_text()


def test_a_pre_hook_that_stops_the_run_leaves_the_services_alone(tmp_path):
    r, state = run_script(tmp_path, apt_body="true", hooks={"pre/00-x": "exit 1"}, units=HELPER)
    assert r.returncode == 1
    assert not (tmp_path / "units.log").exists()
    assert record(state)["restarted"] == []


def test_the_record_of_an_older_script_reads_without_the_new_fields():
    from swirlgate import updates
    old = {"started": 1795000000, "finished": 1795000042, "outcome": "failed: apt-get upgrade", "packages": [],
           "reboot_required": False, "apt_exit": 100, "result": "failed", "upgraded": [], "held": [], "kept_back": [],
           "refresh_ok": True, "refresh_error": "", "error": "E: x", "versions_known": True}
    rec = updates.read_record(old)
    assert rec["failed_packages"] == [] and rec["not_fetched"] == [] and rec["restarted"] == []
    legacy = updates.read_record({k: old[k] for k in ("started", "finished", "outcome", "packages",
                                                      "reboot_required", "apt_exit")})
    assert legacy["failed_packages"] == [] and legacy["restarted"] == []
    odd = updates.read_record(dict(old, failed_packages="crowdsec", not_fetched=[1, "a"], restarted={"a": 1}))
    assert odd["failed_packages"] == [] and odd["not_fetched"] == ["a"] and odd["restarted"] == []


def test_the_terminal_says_which_package_and_what_to_run():
    from swirlgate import updates
    rec = updates.read_record({"started": 1795000000, "finished": 1795000042, "outcome": "failed: apt-get upgrade",
                               "packages": [], "reboot_required": False, "apt_exit": 100, "result": "failed",
                               "upgraded": [{"name": "libnew-dep", "from": None, "to": "2.0"}],
                               "failed_packages": ["crowdsec"], "not_fetched": ["vendor-x"],
                               "restarted": ["crowdsec.service"], "error": "E: Sub-process returned an error"})
    text = "\n".join(updates.describe_run(rec))
    assert "dpkg could not finish: crowdsec; finish it with: sudo dpkg --configure -a" in text
    assert "not downloaded" in text and "vendor-x" in text and "libnew-dep" in text
    assert "started again or restarted: crowdsec.service" in text


def test_a_package_dpkg_names_twice_in_two_spellings_is_listed_once(tmp_path):
    body = ('echo "Errors were encountered while processing:"\n'
            'printf " pkg-one\\r\\n"\necho " pkg-one"\necho " pkg-one,"\necho " pkg-two"\n'
            'echo "E: Sub-process /usr/bin/dpkg returned an error code (1)"\nexit 100')
    r, state = run_script(tmp_path, apt_body=body, before=OLD_NEW, after=UPDATED, units=HELPER)
    assert record(state)["failed_packages"] == ["pkg-one", "pkg-two"]

"""The order swirlgate.crowdsec_sync drives CrowdSec in (no root, no systemd: a fake runner)."""
import json
import subprocess

from swirlgate import crowdsec_sync as cs


KEY = "k3yFromTheLocalApi0123456789abcdefghijklmnop="
OLD_KEY = "an0ldKeyThatTheFileAlreadyHolds0123456789ab"
PLACEHOLDER = "<API_KEY>"
VENDOR_NAME = "cs-firewall-bouncer-1766000000"


class Fake:
    def __init__(self, fail=(), table=True, active=True, inspect='{"items": []}', parsers=(), starting=False,
                 bouncers=("swirlgate-firewall-bouncer",), bouncer_active=None):
        self.calls, self.fail, self.table, self.active, self.inspect = [], set(fail), table, active, inspect
        self.bouncer_active = active if bouncer_active is None else bouncer_active
        self.bouncers = list(bouncers)   # the names the local API lists
        self.parsers = set(parsers)
        self.starting = starting        # the engine is `activating` (is-active exits 3)

    def __call__(self, argv):
        self.calls.append(argv)
        key = " ".join(argv)
        rc, out = 0, ""
        if key.startswith("nft list table"):
            rc = 0 if self.table else 1
        elif key.startswith("nft -f"):
            self.table = True
        elif key.startswith("nft delete table"):
            self.table = False
        elif "is-active" in argv:
            if self.starting and argv[-1] == cs.ENGINE:
                rc, out = 3, "activating\n"
            elif argv[-1] == cs.BOUNCER:
                rc, out = (0, "active\n") if self.bouncer_active else (3, "inactive\n")
            else:
                rc, out = (0, "active\n") if self.active else (3, "inactive\n")
        elif argv[:3] == ["cscli", "allowlists", "inspect"]:
            rc, out = (0, self.inspect) if self.inspect is not None else (1, "")
        elif argv[:3] == ["cscli", "bouncers", "list"]:
            out = json.dumps([{"name": n} for n in self.bouncers])
        elif argv[:3] == ["cscli", "--error", "bouncers"] and argv[3] == "delete":
            self.bouncers.remove(argv[4])
        elif argv[:3] == ["cscli", "--error", "bouncers"] and argv[3] == "add":
            self.bouncers.append(argv[4])
            out = KEY + "\n"
        elif argv[:3] == ["cscli", "parsers", "list"]:
            out = json.dumps({"parsers": [{"name": n, "status": "enabled"} for n in sorted(self.parsers)]})
        elif argv[:4] == ["cscli", "--error", "parsers", "remove"]:
            self.parsers.discard(argv[-1])
        if any(key.startswith(f) for f in self.fail):
            rc = 1
        return subprocess.CompletedProcess(argv, rc, out, "")

    def has(self, *argv):
        return list(argv) in self.calls

    def index(self, *argv):
        return self.calls.index(list(argv))


def setup(tmp_path, community="off", allow=(), registered=False, console_management=False, key=OLD_KEY):
    marker = tmp_path / "on"; marker.write_text("")
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"community": community, "allow": list(allow),
                                 "console_management": console_management}))
    creds = tmp_path / "creds.yaml"; creds.write_text("url: x\n" if registered else "")
    yaml = tmp_path / "bouncer.yaml"
    yaml.write_text(f"api_url: http://127.0.0.1:8080/\napi_key: {key}\nnftables:\n  ipv4:\n    enabled: true\n")
    yaml.chmod(0o600)
    return dict(marker=marker, state_file=state, credentials=creds, bouncer_yaml=yaml)


def test_section_gone_stops_both_and_deletes_the_table(tmp_path):
    run = Fake()
    assert cs.sync(run, marker=tmp_path / "none") == []
    assert run.index("systemctl", "stop", cs.BOUNCER) < run.index("systemctl", "stop", cs.ENGINE)
    assert run.has("nft", "delete", "table", "inet", "swirlgate_crowdsec")


def test_section_gone_and_no_table_is_quiet(tmp_path):
    run = Fake(table=False)
    assert cs.sync(run, marker=tmp_path / "none") == []
    assert not any(c[:2] == ["nft", "delete"] for c in run.calls)


def test_a_new_table_restarts_the_bouncer(tmp_path):
    """A bouncer whose table vanished never recovers by itself."""
    run = Fake(table=False)
    assert cs.sync(run, **setup(tmp_path)) == []
    assert run.index("nft", "-f", str(cs.TABLE_FILE)) < run.index("systemctl", "restart", cs.BOUNCER)


def test_an_existing_table_and_running_units_restart_nothing(tmp_path):
    run = Fake()
    assert cs.sync(run, **setup(tmp_path)) == []
    assert not any(c[:2] == ["systemctl", "restart"] for c in run.calls)


def test_engine_files_changed_restart_the_engine_only(tmp_path):
    run = Fake()
    assert cs.sync(run, engine_changed=True, **setup(tmp_path)) == []
    assert run.has("systemctl", "restart", cs.ENGINE) and not run.has("systemctl", "restart", cs.BOUNCER)


def test_register_with_the_central_api_only_when_asked_and_not_yet(tmp_path):
    for community, registered, expect in [("off", False, False), ("share", False, True),
                                          ("receive", False, True), ("share", True, False)]:
        run = Fake()
        cs.sync(run, **setup(tmp_path, community, registered=registered))
        assert run.has("cscli", "--error", "capi", "register") is expect, (community, registered)


def test_a_failed_registration_is_reported_and_the_rest_still_runs(tmp_path):
    run = Fake(fail=["cscli --error capi register"])
    problems = cs.sync(run, **setup(tmp_path, "share"))
    assert len(problems) == 1 and "Central API" in problems[0]
    assert run.has("nft", "-f", str(cs.TABLE_FILE))


LOOP = [{"value": v} for v in cs.LOOPBACK]


def test_allowlist_is_reconciled(tmp_path):
    run = Fake(inspect=json.dumps({"items": [{"value": "198.51.100.7"}, {"value": "203.0.113.0/28"}, *LOOP]}))
    cs.sync(run, **setup(tmp_path, allow=["198.51.100.7", "192.0.2.0/24"]))
    assert run.has("cscli", "--error", "allowlists", "add", "swirlgate", "192.0.2.0/24")
    assert run.has("cscli", "--error", "allowlists", "remove", "swirlgate", "203.0.113.0/28")


def test_missing_allowlist_is_created_then_filled(tmp_path):
    run = Fake(inspect=None)
    cs.sync(run, **setup(tmp_path, allow=["192.0.2.0/24"]))
    assert run.index("cscli", "--error", "allowlists", "create", "swirlgate", "-d", "managed by swirlgate") < \
        run.index("cscli", "--error", "allowlists", "add", "swirlgate", "127.0.0.0/8", "192.0.2.0/24", "::1")


def test_table_load_failure_stops_there(tmp_path):
    run = Fake(fail=["nft -f"])
    assert cs.sync(run, **setup(tmp_path)) == ["loading the nftables table inet swirlgate_crowdsec failed"]
    assert not any(c[0] == "cscli" and "allowlists" in c for c in run.calls)


def test_an_engine_restart_forgets_the_kept_capi_answer(tmp_path):
    """An Apply that restarts the engine (community off -> share) must not leave the
    page showing the Central API state from before the change."""
    cache = tmp_path / "crowdsec-capi.json"
    cache.write_text('{"at": 1, "capi": {"state": "error", "detail": "403"}, "enrolled": false}')
    run = Fake()
    assert cs.sync(run, engine_changed=True, cache=cache, **setup(tmp_path)) == []
    assert run.has("systemctl", "restart", cs.ENGINE)
    assert not cache.exists()


def test_an_engine_that_was_not_running_is_restarted_and_the_cache_forgotten(tmp_path):
    cache = tmp_path / "crowdsec-capi.json"
    cache.write_text("{}")
    run = Fake(active=False)
    assert cs.sync(run, cache=cache, **setup(tmp_path)) == []
    assert run.has("systemctl", "restart", cs.ENGINE) and not cache.exists()


def test_a_removed_section_forgets_the_kept_capi_answer(tmp_path):
    cache = tmp_path / "crowdsec-capi.json"
    cache.write_text("{}")
    run = Fake()
    assert cs.sync(run, marker=tmp_path / "none", cache=cache) == []
    assert not cache.exists()


def test_no_engine_restart_keeps_the_capi_answer(tmp_path):
    """Nothing restarted, nothing removed: the kept answer stays (its own 5 minutes decide)."""
    cache = tmp_path / "crowdsec-capi.json"
    cache.write_text('{"at": 1, "capi": {"state": "ok", "detail": "ok"}, "enrolled": true}')
    run = Fake()
    assert cs.sync(run, cache=cache, **setup(tmp_path)) == []
    assert not any(c[:2] == ["systemctl", "restart"] and c[2] == cs.ENGINE for c in run.calls)
    assert cache.is_file()


def test_allowlist_values_shapes():
    assert cs.allowlist_values('{"items": [{"value": "a"}, {"Value": "b"}]}') == {"a", "b"}
    assert cs.allowlist_values('["a", "b"]') == {"a", "b"}
    assert cs.allowlist_values("not json") == set() and cs.allowlist_values("") == set()


def test_nothing_is_set_in_crowdsec_for_console_management(tmp_path):
    """CrowdSec 1.8 made `cscli console enable|disable console_management` a no-op, so the sync
    never runs it — the bouncer's origins filter is the switch (modules/crowdsec.py)."""
    for want in (False, True):
        run = Fake()
        assert cs.sync(run, **setup(tmp_path, console_management=want)) == []
        assert not any(c[:3] == ["cscli", "--error", "console"] for c in run.calls), want
        assert not any(c[:2] == ["systemctl", "restart"] for c in run.calls), want


def test_a_changed_bouncer_file_empties_the_sets_and_restarts_the_bouncer(tmp_path):
    """Bans let in by the old filter go; the restart is the bouncer's full pull under the new one."""
    run = Fake()
    assert cs.sync(run, bouncer_changed=True, **setup(tmp_path)) == []
    flush4 = run.index("nft", "flush", "set", "inet", "swirlgate_crowdsec", "ban_v4")
    assert run.has("nft", "flush", "set", "inet", "swirlgate_crowdsec", "ban_v6")
    assert flush4 < run.index("systemctl", "restart", cs.BOUNCER)
    assert not run.has("systemctl", "restart", cs.ENGINE)


def test_main_passes_the_bouncer_flag(monkeypatch):
    seen = {}
    monkeypatch.setattr(cs, "sync", lambda **kw: seen.update(kw) or [])
    assert cs.main(["--bouncer"]) == 0
    assert seen == {"engine_changed": False, "bouncer_changed": True}


def test_the_two_etc_overrides_are_managed(tmp_path):
    """Rendered outside /run (CrowdSec reads them only there); a removed section must take them along."""
    from pathlib import Path
    from swirlgate import apply
    from swirlgate.modules import crowdsec as cs_module
    paths = apply.Paths(tmp_path)
    files = {Path("/etc/crowdsec/config.yaml.local"): cs_module.HEADER + "x: 1\n",
             Path("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local"): cs_module.HEADER + "y: 1\n",
             Path("/run/swirlgate/crowdsec/on"): ""}
    changed, _ = apply.install(files, paths)
    assert changed == set(files)
    _, removed = apply.install({}, paths)
    assert removed == set(files)


# --- the hub's stock private-address whitelist stays out ---------------------------------------

STOCK = "crowdsecurity/whitelists"
REMOVE = ["cscli", "--error", "parsers", "remove", "--force", STOCK]


def test_apply_removes_the_stock_whitelist_and_restarts_the_engine(tmp_path):
    """The stock whitelist covers private ranges: a WAN in one would have every scan line parsed, then whitelisted."""
    run = Fake(parsers=[STOCK, "crowdsecurity/iptables-logs"])
    assert cs.sync(run, **setup(tmp_path)) == []
    assert run.index(*REMOVE) < run.index("systemctl", "restart", cs.ENGINE)   # the engine drops it too
    assert run.parsers == {"crowdsecurity/iptables-logs"}


def test_apply_without_the_stock_whitelist_removes_and_restarts_nothing(tmp_path):
    run = Fake(parsers=["crowdsecurity/iptables-logs"])
    assert cs.sync(run, **setup(tmp_path)) == []
    assert not any(c[:4] == ["cscli", "--error", "parsers", "remove"] for c in run.calls)
    assert not run.has("systemctl", "restart", cs.ENGINE)


def test_a_failed_removal_is_reported_and_the_rest_still_runs(tmp_path):
    run = Fake(parsers=[STOCK], fail=["cscli --error parsers remove"])
    problems = cs.sync(run, **setup(tmp_path, allow=["192.0.2.0/24"]))
    assert len(problems) == 1 and STOCK in problems[0]
    assert any(c[:4] == ["cscli", "--error", "allowlists", "add"] for c in run.calls)


def test_loopback_is_always_in_the_allowlist(tmp_path):
    """The narrow part of the stock whitelist that stays: the console logs 127.0.0.1 through an SSH tunnel."""
    run = Fake()
    assert cs.sync(run, **setup(tmp_path)) == []
    assert run.has("cscli", "--error", "allowlists", "add", "swirlgate", "127.0.0.0/8", "::1")
    run = Fake(inspect=json.dumps({"items": LOOP}))
    assert cs.sync(run, **setup(tmp_path)) == []
    assert not any(c[:3] == ["cscli", "--error", "allowlists"] for c in run.calls)


def test_the_hub_timer_path_takes_it_out_again_and_reloads():
    """crowdsec-hubupdate's ExecStartPost: a hub upgrade can bring the parser back, so the timer path removes it and reloads."""
    run = Fake(parsers=[STOCK])
    assert cs.hub(run) == []
    assert run.index(*REMOVE) < run.index("systemctl", "reload", cs.ENGINE)
    assert STOCK not in run.parsers


def test_the_hub_path_with_nothing_to_remove_does_not_reload():
    run = Fake(parsers=["crowdsecurity/sshd-logs"])
    assert cs.hub(run) == []
    assert not run.has(*REMOVE) and not any("reload" in c for c in run.calls)


def test_the_hub_path_before_an_engine_start_never_reloads():
    run = Fake(parsers=[STOCK])
    assert cs.hub(run, reload=False) == []
    assert run.has(*REMOVE) and not any(c[:1] == ["systemctl"] for c in run.calls)


def test_the_hub_path_reports_a_parser_list_it_cannot_read():
    run = Fake(fail=["cscli parsers list"])
    assert len(cs.hub(run)) == 1 and not run.has(*REMOVE)


def test_main_hub_flags(monkeypatch):
    seen = []
    monkeypatch.setattr(cs, "hub", lambda **kw: seen.append(kw) or [])

    def no_sync(**kw):
        raise AssertionError("sync ran")
    monkeypatch.setattr(cs, "sync", no_sync)
    assert cs.main(["--hub"]) == 0 and cs.main(["--hub", "--no-reload"]) == 0
    assert seen == [{"reload": True}, {"reload": False}]


def test_installed_parsers_shapes():
    assert cs.installed_parsers('{"parsers": [{"name": "a"}, {"Name": "b"}]}') == {"a", "b"}
    assert cs.installed_parsers('["a"]') == {"a"}
    assert cs.installed_parsers("") == set() and cs.installed_parsers("nope") == set()
    assert cs.installed_parsers('{"parsers": null}') == set()


def test_the_drop_ins_and_the_setup_script_keep_it_out():
    """The places the hub can bring it back from: install, the hub timer, every engine start."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "packaging"
    hub = (root / "systemd/crowdsec-hubupdate.service.d/50-swirlgate.conf").read_text()
    assert "ExecStartPost=-/usr/bin/python3 -m swirlgate.crowdsec_sync --hub\n" in hub
    engine = (root / "systemd/crowdsec.service.d/50-swirlgate.conf").read_text()
    assert "ExecStartPre=-/usr/bin/python3 -m swirlgate.crowdsec_sync --hub --no-reload\n" in engine
    lines = (root / "lib/crowdsec-setup").read_text().splitlines()
    at = next(n for n, l in enumerate(lines) if "crowdsec_sync --hub --no-reload" in l and not l.startswith("#"))
    assert at > next(n for n, l in enumerate(lines) if "collections install" in l)


def test_the_hub_timer_retries_a_refused_run():
    """One CDN 403 at night must not leave the hub a day old: three retries, 15 minutes apart, then stop."""
    import configparser
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "packaging/systemd/crowdsec-hubupdate.service.d/50-swirlgate.conf"
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string(path.read_text())
    assert unit["Service"]["Restart"] == "on-failure"
    assert unit["Service"]["RestartSec"] == "15min"
    assert unit["Unit"]["StartLimitBurst"] == "4"  # the first run and three retries
    assert unit["Unit"]["StartLimitIntervalSec"] == "1h"  # 3 x 15 min fits, the next day's run is not limited


# --- an Apply restarts the engine only when a file it reads changed in content -----------------

from pathlib import Path

from swirlgate import apply, config
from swirlgate.modules import crowdsec as cs_module
from tests.conftest import EXAMPLE

SYNC = ["python3", "-m", "swirlgate.crowdsec_sync"]
BASE = '[crowdsec]\ncommunity = "off"\nsources = ["sshd", "console"]\n'


class ApplyRun:
    """apply's runner: the crowdsec module's sync command runs the real sync() against `units` (the Fake
    above) under the test's root, so what is counted is what CrowdSec's units would see."""

    def __init__(self, paths, units):
        self.paths, self.units, self.calls = paths, units, []

    def __call__(self, argv):
        self.calls.append(argv)
        if argv == SYNC + ["--bouncer-key"]:
            _, problem = cs.ensure_bouncer(self.units, self.paths.root / "bouncer.yaml")
            return subprocess.CompletedProcess(argv, 1 if problem else 0, "", problem or "")
        if argv[:3] == SYNC:
            problems = cs.sync(self.units, engine_changed="--engine" in argv, bouncer_changed="--bouncer" in argv,
                               marker=self.paths.real(cs_module.MARKER), state_file=self.paths.real(cs_module.STATE),
                               credentials=self.paths.root / "creds.yaml", bouncer_yaml=self.paths.root / "bouncer.yaml",
                               cache=self.paths.real(Path(cs.crowdsec_status.CAPI_CACHE)))
            return subprocess.CompletedProcess(argv, 1 if problems else 0, "", "\n".join(problems))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def syncs(self):
        return [c for c in self.calls if c[:3] == SYNC and c != SYNC + ["--bouncer-key"]]


def restarts(units, unit):
    return sum(1 for c in units.calls if c == ["systemctl", "restart", unit])


def _apply(tmp_path, extra, units, base=None):
    paths = apply.Paths(tmp_path)
    cfg, errors = config.loads((base or EXAMPLE.read_text()) + extra)
    assert errors == [], errors
    run = ApplyRun(paths, units)
    if not (tmp_path / "bouncer.yaml").exists():
        (tmp_path / "bouncer.yaml").write_text(f"api_key: {OLD_KEY}\n")
    assert apply.activate(cfg, paths, run, modules=[cs_module.MODULE]) == []
    return run


def test_a_no_op_apply_restarts_nothing(tmp_path):
    """The same config applied again, and one that changes only what CrowdSec does not read (the
    host name): none of CrowdSec's files differ in content, so the sync helper is not even run."""
    _apply(tmp_path, BASE, Fake())                  # the first apply: every file is new
    units = Fake()
    assert _apply(tmp_path, BASE, units).syncs() == []
    other = EXAMPLE.read_text().replace('hostname = "gw-test"', 'hostname = "gw-other"')
    assert other != EXAMPLE.read_text()
    assert _apply(tmp_path, BASE, units, base=other).syncs() == []
    # all that runs is the bouncer's registration check: reads only, nothing restarted or written
    assert [c for c in units.calls if c[:3] != ["cscli", "bouncers", "list"] and c[:3] != ["systemctl", "is-active", "--quiet"]] == []


def test_a_changed_acquisition_restarts_the_engine_once(tmp_path):
    _apply(tmp_path, BASE, Fake())
    units = Fake()
    run = _apply(tmp_path, BASE.replace('["sshd", "console"]', '["sshd"]'), units)   # console.yaml goes
    assert run.syncs() == [SYNC + ["--engine"]]
    assert restarts(units, cs.ENGINE) == 1
    assert restarts(units, cs.BOUNCER) == 0


def test_a_changed_bouncer_file_restarts_only_the_bouncer(tmp_path):
    """console_management changes the bouncer's origins filter (and the table and state.json), none of
    which the engine reads: the bouncer restarts, the engine does not."""
    share = BASE.replace('"off"', '"share"')
    _apply(tmp_path, share, Fake())
    units = Fake()
    run = _apply(tmp_path, share + "console_management = true\n", units)
    assert run.syncs() == [SYNC + ["--bouncer"]]
    assert restarts(units, cs.BOUNCER) == 1
    assert restarts(units, cs.ENGINE) == 0


def test_an_allowlist_change_restarts_nothing(tmp_path):
    """The allowlist lives in the local API's database: cscli changes it live, the engine keeps running."""
    _apply(tmp_path, BASE, Fake())
    units = Fake()
    run = _apply(tmp_path, BASE + 'allow = ["198.51.100.7"]\n', units)
    assert run.syncs() == [SYNC]
    assert any(c[:4] == ["cscli", "--error", "allowlists", "add"] for c in units.calls)
    assert restarts(units, cs.ENGINE) == 0 and restarts(units, cs.BOUNCER) == 0


def test_an_engine_that_is_still_starting_is_not_restarted_again(tmp_path):
    """`systemctl is-active` exits 3 for `activating`; that is not "not running", and restarting the engine
    in the middle of its start would cost one more Central API login."""
    run = Fake(starting=True)
    assert cs.sync(run, **setup(tmp_path)) == []
    assert restarts(run, cs.ENGINE) == 0


def test_an_upgrade_runs_the_hub_step_when_crowdsec_is_on():
    """On an upgrade a no-op apply runs no sync and the engine does not restart, so the
    package's postinst runs the hub step itself, only when the [crowdsec] section is applied."""
    from pathlib import Path
    post = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    i = post.index("if [ -e /run/swirlgate/crowdsec/on ]; then")
    assert "python3 -I -m swirlgate.crowdsec_sync --hub" in post[i:i + 300]
    assert post.index("swirlgate-priv reactivate") < i           # after the re-render


# --- the bouncer's registration ------------------------------------------------------------------

def api_key_of(path):
    return next(l.split(": ", 1)[1] for l in path.read_text().splitlines() if l.startswith("api_key:"))


def adds(run):
    return [c for c in run.calls if c[:4] == ["cscli", "--error", "bouncers", "add"]]


def test_a_placeholder_key_is_registered_and_written_once(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=())
    assert cs.sync(run, **kw) == []
    assert adds(run) == [["cscli", "--error", "bouncers", "add", cs.BOUNCER_NAME, "-o", "raw"]]
    assert api_key_of(kw["bouncer_yaml"]) == KEY
    assert "nftables:" in kw["bouncer_yaml"].read_text()                  # the rest of the file is kept
    assert oct(kw["bouncer_yaml"].stat().st_mode & 0o777) == "0o600"
    # the key reaches the bouncer: it is restarted after the write, never before
    assert run.index("cscli", "--error", "bouncers", "add", cs.BOUNCER_NAME, "-o", "raw") < run.index("systemctl", "restart", cs.BOUNCER)
    run2 = Fake(bouncers=run.bouncers)
    assert cs.sync(run2, **kw) == [] and adds(run2) == []                 # the second Apply leaves it


def test_a_working_pair_is_left_alone_across_two_applies(tmp_path):
    kw = setup(tmp_path)
    for _ in range(2):
        run = Fake()
        assert cs.sync(run, **kw) == []
        assert adds(run) == [] and not any(c[2:4] == ["bouncers", "delete"] for c in run.calls)
        assert not any(c[:2] == ["systemctl", "restart"] for c in run.calls)
    assert api_key_of(kw["bouncer_yaml"]) == OLD_KEY


def test_a_name_the_api_lists_with_a_placeholder_file_ends_with_a_working_pair(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake()                                    # the API lists the name already
    assert cs.sync(run, **kw) == []
    assert run.index("cscli", "--error", "bouncers", "delete", cs.BOUNCER_NAME) < run.index(
        "cscli", "--error", "bouncers", "add", cs.BOUNCER_NAME, "-o", "raw")
    assert run.bouncers == [cs.BOUNCER_NAME] and api_key_of(kw["bouncer_yaml"]) == KEY


def test_an_empty_or_missing_key_line_counts_as_no_key(tmp_path):
    for text in ("api_key:\n", "api_key: ''\n", "nftables: {}\n"):
        kw = setup(tmp_path)
        kw["bouncer_yaml"].write_text(text)
        assert cs.sync(Fake(bouncers=()), **kw) == []
        assert api_key_of(kw["bouncer_yaml"]) == KEY


def test_a_real_key_no_registration_backs_and_a_dead_unit_ends_with_a_working_pair(tmp_path):
    """Our name absent, the section on, the unit not running (it loops on a refused key): made again."""
    kw = setup(tmp_path)
    run = Fake(bouncers=(), bouncer_active=False)
    assert cs.sync(run, **kw) == []
    assert len(adds(run)) == 1 and api_key_of(kw["bouncer_yaml"]) == KEY
    assert run.index("cscli", "--error", "bouncers", "add", cs.BOUNCER_NAME, "-o", "raw") < run.index("systemctl", "restart", cs.BOUNCER)


def changes(run):
    return [c for c in run.calls if c[:2] in (["systemctl", "restart"], ["systemctl", "stop"]) or c[:3] == ["cscli", "--error", "bouncers"]
            or c[:2] == ["nft", "flush"]]


def test_a_vendor_named_registration_with_a_real_key_and_an_active_unit_is_left_alone(tmp_path):
    kw = setup(tmp_path)
    for _ in range(2):
        run = Fake(bouncers=(VENDOR_NAME,))
        assert cs.sync(run, **kw) == [] and changes(run) == []
    assert api_key_of(kw["bouncer_yaml"]) == OLD_KEY


def test_a_vendor_named_registration_with_the_section_off_is_left_alone(tmp_path, monkeypatch):
    """Nothing runs the bouncer yet, so nothing proves the vendor's key wrong: the install step leaves it."""
    kw = setup(tmp_path)
    for active in (True, False):
        run = Fake(bouncers=(VENDOR_NAME,), bouncer_active=active)
        monkeypatch.setattr(cs, "_run", run)
        monkeypatch.setattr(cs, "BOUNCER_YAML", kw["bouncer_yaml"])
        monkeypatch.setattr(cs, "MARKER", tmp_path / "off")
        assert cs.main(["--bouncer-key"]) == 0 and changes(run) == []
    assert api_key_of(kw["bouncer_yaml"]) == OLD_KEY


def test_a_vendor_named_registration_whose_unit_is_dead_with_the_section_on_is_made_again(tmp_path):
    kw = setup(tmp_path)
    run = Fake(bouncers=(VENDOR_NAME,), bouncer_active=False)
    assert cs.sync(run, **kw) == []
    assert cs.BOUNCER_NAME in run.bouncers and api_key_of(kw["bouncer_yaml"]) == KEY


def test_a_real_key_with_nothing_registered_and_the_section_off_is_made_again(tmp_path, monkeypatch):
    kw = setup(tmp_path)
    run = Fake(bouncers=(), bouncer_active=False)
    monkeypatch.setattr(cs, "_run", run)
    monkeypatch.setattr(cs, "BOUNCER_YAML", kw["bouncer_yaml"])
    monkeypatch.setattr(cs, "MARKER", tmp_path / "off")
    assert cs.main(["--bouncer-key"]) == 0 and api_key_of(kw["bouncer_yaml"]) == KEY


def test_a_failed_registration_is_reported_and_the_bouncer_is_not_started(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=(), fail=("cscli --error bouncers add",), table=False)
    problems = cs.sync(run, **kw)
    assert any("registering the firewall bouncer" in p for p in problems)
    assert not any(c[:3] == ["systemctl", "restart", cs.BOUNCER] for c in run.calls)
    assert api_key_of(kw["bouncer_yaml"]) == PLACEHOLDER


def test_a_bouncer_list_that_does_not_answer_is_reported_and_nothing_is_started(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(fail=("cscli bouncers list",), table=False)
    problems = cs.sync(run, **kw)
    assert any("bouncer list" in p for p in problems)
    assert not any(c[:3] == ["systemctl", "restart", cs.BOUNCER] for c in run.calls)
    assert adds(run) == []


def test_a_stale_registration_that_cannot_be_deleted_is_reported(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(fail=("cscli --error bouncers delete",))
    problems = cs.sync(run, **kw)
    assert any("stale" in p for p in problems) and adds(run) == []


def test_the_missing_bouncer_file_is_reported(tmp_path):
    kw = setup(tmp_path)
    kw["bouncer_yaml"].unlink()
    assert any("not installed" in p for p in cs.sync(Fake(), **kw))


def test_the_key_is_in_no_command_and_no_message(tmp_path, capsys):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=())
    problems = cs.sync(run, **kw)
    assert not any(KEY in " ".join(c) for c in run.calls)
    assert not any(KEY in p for p in problems)
    # a failure after the key was made (the unit does not start) says nothing of it either
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=(), fail=("systemctl restart " + cs.BOUNCER,))
    problems = cs.sync(run, **kw)
    assert problems and not any(KEY in p for p in problems)
    assert KEY not in capsys.readouterr().err


def test_a_key_that_is_not_a_key_is_not_written(tmp_path):
    kw = setup(tmp_path, key=PLACEHOLDER)

    class Odd(Fake):
        def __call__(self, argv):
            r = super().__call__(argv)
            if argv[:4] == ["cscli", "--error", "bouncers", "add"]:
                return subprocess.CompletedProcess(argv, 0, "Error: boom\nsecond line\n", "")
            return r
    problems = cs.sync(Odd(bouncers=()), **kw)
    assert any("registering the firewall bouncer" in p for p in problems)
    assert api_key_of(kw["bouncer_yaml"]) == PLACEHOLDER and "boom" not in " ".join(problems)


def test_bouncer_key_mode_restarts_the_running_bouncer_only_when_it_made_a_key(tmp_path, monkeypatch):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=())
    monkeypatch.setattr(cs, "_run", run)
    monkeypatch.setattr(cs, "BOUNCER_YAML", kw["bouncer_yaml"])
    monkeypatch.setattr(cs, "MARKER", kw["marker"])
    assert cs.main(["--bouncer-key"]) == 0
    assert api_key_of(kw["bouncer_yaml"]) == KEY and run.has("systemctl", "restart", cs.BOUNCER)
    run.calls.clear()
    assert cs.main(["--bouncer-key"]) == 0
    assert not any(c[:2] == ["systemctl", "restart"] for c in run.calls)


def test_bouncer_key_mode_with_the_section_off_starts_nothing(tmp_path, monkeypatch):
    kw = setup(tmp_path, key=PLACEHOLDER)
    run = Fake(bouncers=())
    monkeypatch.setattr(cs, "_run", run)
    monkeypatch.setattr(cs, "BOUNCER_YAML", kw["bouncer_yaml"])
    monkeypatch.setattr(cs, "MARKER", tmp_path / "off")
    assert cs.main(["--bouncer-key"]) == 0
    assert api_key_of(kw["bouncer_yaml"]) == KEY and not any(c[0] == "systemctl" for c in run.calls)


def test_an_apply_that_changes_no_crowdsec_file_still_mends_a_bouncer_without_a_key(tmp_path):
    _apply(tmp_path, BASE, Fake())
    (tmp_path / "bouncer.yaml").write_text(f"api_key: {PLACEHOLDER}\n")
    units = Fake(bouncers=())
    run = _apply(tmp_path, BASE, units)
    assert run.syncs() == [] and SYNC + ["--bouncer-key"] in run.calls
    assert api_key_of(tmp_path / "bouncer.yaml") == KEY and len(adds(units)) == 1


def test_an_apply_whose_bouncer_registration_fails_reports_it(tmp_path):
    _apply(tmp_path, BASE, Fake())
    (tmp_path / "bouncer.yaml").write_text(f"api_key: {PLACEHOLDER}\n")
    paths = apply.Paths(tmp_path)
    cfg, _ = config.loads(EXAMPLE.read_text() + BASE)
    run = ApplyRun(paths, Fake(bouncers=(), fail=("cscli --error bouncers add",)))
    out = apply.activate(cfg, paths, run, modules=[cs_module.MODULE])
    assert any("registering the firewall bouncer" in p for p in out)


def test_a_missing_cscli_is_one_plain_line_not_a_traceback(monkeypatch, capsys):
    def gone(**kw):
        raise FileNotFoundError(2, "No such file or directory", "cscli")
    monkeypatch.setattr(cs, "sync", gone)
    assert cs.main(["--engine", "--bouncer"]) == 1
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1 and err[0].startswith("the CrowdSec add-on is not installed")
    assert "addon-install crowdsec" in err[0]


def test_another_missing_program_is_named_in_one_line(monkeypatch, capsys):
    def gone(**kw):
        raise FileNotFoundError(2, "No such file or directory", "nft")
    monkeypatch.setattr(cs, "sync", gone)
    assert cs.main([]) == 1
    assert capsys.readouterr().err.strip() == "nft is not installed"

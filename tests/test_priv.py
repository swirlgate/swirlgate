import json
import io
import os
import subprocess
from pathlib import Path

from swirlgate import priv
from swirlgate.apply import Paths
from tests.test_apply import GOOD, Runner  # noqa: F401  (shared fixtures/config text)


def test_unknown_verb_and_extra_args_are_refused(tmp_path, capsys):
    assert priv.main(["format-disk"], Paths(tmp_path), Runner()) == 2
    assert priv.main(["apply", "/etc/shadow"], Paths(tmp_path), Runner()) == 2
    assert priv.main([], Paths(tmp_path), Runner()) == 2


def test_apply_reads_only_the_fixed_staged_file(tmp_path, capsys):
    staged = tmp_path / "staged.toml"
    assert priv.main(["apply"], Paths(tmp_path), Runner(), staged=staged) == 2
    assert "missing" in json.loads(capsys.readouterr().out)["error"]


def test_oversized_staged_file_is_refused(tmp_path, capsys):
    staged = tmp_path / "staged.toml"
    staged.write_text("#" * (priv.MAX_CONFIG + 1))
    assert priv.main(["apply"], Paths(tmp_path), Runner(), staged=staged) == 2


def test_invalid_staged_config_is_refused(tmp_path, capsys):
    staged = tmp_path / "staged.toml"
    staged.write_text('[[zone]]\nname = "Bad Name"\n')
    assert priv.main(["apply"], Paths(tmp_path), Runner(), staged=staged) == 2
    assert "zone[0].name" in json.loads(capsys.readouterr().out)["error"]


def test_state_when_fresh(tmp_path, capsys):
    assert priv.main(["state"], Paths(tmp_path), Runner()) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "idle"}


def test_updates_status_is_read_only_data(tmp_path, capsys):
    """One JSON line with every part, exit 0 even when a part failed (the page still renders)."""
    run = Runner(fail={"apt-get -s": "E: Unable to lock the download directory"})
    assert priv.main(["updates-status"], Paths(tmp_path), run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["pending"] == [] and out["security_count"] == 0
    assert out["errors"] == ["pending: E: Unable to lock the download directory"]
    assert ["apt-get", "-s", "-q", "upgrade", "--with-new-pkgs"] in run.calls


def test_updates_refresh_refused_while_busy(tmp_path, capsys):
    class Busy(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl":
                return subprocess.CompletedProcess(argv, 0, "inactive\nactive\ninactive", "")
            return super().__call__(argv)
    run = Busy()
    assert priv.main(["updates-refresh"], Paths(tmp_path), run) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False and "apt-daily-upgrade.service is running" in out["refused"]
    assert not run.ran("apt-get -q update")


def test_updates_run_starts_the_transient_unit(tmp_path, capsys):
    class Idle(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl":
                return subprocess.CompletedProcess(argv, 0, "inactive\ninactive\ninactive", "")
            return super().__call__(argv)
    run = Idle()
    assert priv.main(["updates-run"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out)["started"] is True
    assert any(a[0] == "systemd-run" for a in run.calls)


def test_blocklist_update_runs_the_daily_unit(tmp_path, capsys):
    run = Runner()
    p = tmp_path / "var/lib/swirlgate/dns-block/state.json"
    p.parent.mkdir(parents=True)
    p.write_text('{"built_at": 5, "entries": 2, "feeds": {}}')
    assert priv.main(["blocklist-update"], Paths(tmp_path), run) == 0
    assert ["systemctl", "start", "swirlgate-blocklist.service"] in run.calls
    assert json.loads(capsys.readouterr().out)["entries"] == 2


def test_blocklist_update_wait_timeout_reports_still_running(tmp_path, capsys):
    class SlowRunner(Runner):
        def __call__(self, argv):
            if "swirlgate-blocklist" in " ".join(argv):
                raise subprocess.TimeoutExpired(argv, 380)
            return super().__call__(argv)
    p = tmp_path / "var/lib/swirlgate/dns-block/state.json"
    p.parent.mkdir(parents=True)
    p.write_text('{"built_at": 5, "entries": 2, "feeds": {}}')
    assert priv.main(["blocklist-update"], Paths(tmp_path), SlowRunner()) == 2
    out = json.loads(capsys.readouterr().out)
    assert "still running" in out["error"] and out["state"]["entries"] == 2


def test_blocklist_update_unit_failure_reports_and_keeps_state(tmp_path, capsys):
    run = Runner(fail={"systemctl start swirlgate-blocklist": "unit failed"})
    p = tmp_path / "var/lib/swirlgate/dns-block/state.json"
    p.parent.mkdir(parents=True)
    p.write_text('{"built_at": null, "entries": null, "feeds": {"a": {"error": "down"}}}')
    assert priv.main(["blocklist-update"], Paths(tmp_path), run) == 2
    out = json.loads(capsys.readouterr().out)
    assert "unit failed" in out["error"] and out["state"]["feeds"]["a"]["error"] == "down"


def test_doh_status_reports_a_down_unit_without_probing(tmp_path, capsys):
    run = Runner(fail={"systemctl is-active -q swirlgate-doh.service": "inactive"})
    assert priv.main(["doh-status"], Paths(tmp_path), run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["active"] is False and out["answered"] is False and "not running" in out["error"]
    assert not any("dnscrypt" in " ".join(a) for a in run.calls)


def test_addon_verbs_take_exactly_one_known_name(tmp_path, capsys):
    from tests.test_addons import Runner as AddonRunner
    run = AddonRunner()
    assert priv.main(["addon-install"], Paths(tmp_path), run) == 2
    assert priv.main(["addon-install", "suricata", "netcat"], Paths(tmp_path), run) == 2
    assert priv.main(["addon-install", "netcat"], Paths(tmp_path), run) == 2
    assert "no add-on named" in json.loads(capsys.readouterr().out.strip().splitlines()[-1])["error"]
    assert not any("apt-get" in " ".join(a) for a in run.calls)
    assert priv.main(["addon-install", "suricata"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out)["installed"] is True


def test_addons_lists_the_registry(tmp_path, capsys):
    from tests.test_addons import Runner as AddonRunner
    assert priv.main(["addons"], Paths(tmp_path), AddonRunner(installed=False)) == 0
    out = json.loads(capsys.readouterr().out)
    assert [a["name"] for a in out["addons"]] == ["ipsec", "suricata", "zeek", "crowdsec", "openvpn", "ups", "unbound",
                                                  "metrics", "nfs-client", "ai", "brain"] \
        and out["addons"][0]["installed"] is False
    assert out["addons"][1]["page"] == "/suricata"


def test_the_ai_addon_goes_through_the_same_verbs_without_apt(tmp_path, capsys):
    """Install / list / remove of the built-in add-on: the marker under the helper's root, no apt."""
    from tests.test_addons import Runner as AddonRunner
    run = AddonRunner()
    assert priv.main(["addon-install", "ai"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out) == {"name": "ai", "installed": True, "versions": {}}
    assert (tmp_path / "var/lib/swirlgate/addons/ai").is_file()
    assert priv.main(["addons"], Paths(tmp_path), run) == 0
    ai = json.loads(capsys.readouterr().out)["addons"][-2]
    assert ai["name"] == "ai" and ai["installed"] is True and ai["title"] == "AI" and ai["page"] == "/mcp-tokens"
    running = tmp_path / "etc/swirlgate/swirlgate.toml"
    running.parent.mkdir(parents=True)
    running.write_text('[brain]\nlink = "lan"\n')
    assert priv.main(["addon-remove", "ai"], Paths(tmp_path), run) == 2
    assert "the AI add-on is in use" in json.loads(capsys.readouterr().out)["error"]
    running.write_text("")
    assert priv.main(["addon-remove", "ai"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out)["installed"] is False
    # dpkg-query is the listing asking about the other add-ons; nothing was installed or enabled
    assert not any(c[0] == "systemctl" or "apt-get" in c for c in run.calls)


STATS = """NOTICE ( default/core ): +++
NOTICE ( default/core ): stats [br-home,0] time=1795253471 received_packets=18966 dropped_packets=0
NOTICE ( default/core ): stats [br-srv,0] time=1795253471 received_packets=431 dropped_packets=7
NOTICE ( default/core ): ---
"""


class ExportRunner(Runner):
    """Answers systemctl, kill and journalctl the way the box would."""

    def __init__(self):
        super().__init__()
        self.show = "ActiveState=failed\nSubState=failed\nNRestarts=5\n"

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[0] == "systemctl" and argv[1] == "is-active":
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, self.show, "")
        if argv[0] == "/usr/bin/kill":
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "journalctl":
            if argv[argv.index("-n") + 1] == "3":
                return subprocess.CompletedProcess(argv, 0, "Required --url=/-u option missing.\n", "")
            return subprocess.CompletedProcess(argv, 0, STATS, "")
        return subprocess.CompletedProcess(argv, 0, "", "")


def test_netflow_status_reports_each_instance_and_never_signals_a_stranger(tmp_path, capsys):
    """The verb's wiring through the helper, and the one thing it must never do: signal a PID it has
    not seen for itself. The PID files here name this test process, which is a running process but
    not a pmacctd core, so the honest answer is "not a pmacctd" and no signal at all. The counters
    themselves are tested in tests/test_netflow_status.py, where the PID's identity can be injected."""
    source = tmp_path / "run/swirlgate/netflow.json"
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps({"collector": "192.0.2.10:2055",
                                  "instances": [{"network": "home", "interface": "br-home", "filter": "x"},
                                                {"network": "srv", "interface": "br-srv", "filter": "x"}]}))
    run_dir = tmp_path / "run/swirlgate-netflow"
    run_dir.mkdir(parents=True)
    for net in ("home", "srv"):
        (run_dir / f"{net}.pid").write_text(f"{os.getpid()}\n")
    run = ExportRunner()
    assert priv.main(["netflow-status"], Paths(tmp_path), run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["active"] is True and out["collector"] == "192.0.2.10:2055"
    assert [i["network"] for i in out["instances"]] == ["home", "srv"]
    assert all(i["error"] == "that pidfile does not name a running pmacctd core"
               for i in out["instances"])
    assert not any(a[0] == "/usr/bin/kill" for a in run.calls)
    assert out["lines"]                                          # the reason, in the unit's own words


def test_journal_status_reads_the_units_state_and_its_last_words(tmp_path, capsys):
    run = ExportRunner()
    assert priv.main(["journal-status"], Paths(tmp_path), run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["active"] is False and out["state"] == "failed" and out["restarts"] == 5
    assert out["lines"] == ["Required --url=/-u option missing."]
    assert ["systemctl", "show", "systemd-journal-upload.service",
            "-p", "ActiveState,SubState,NRestarts"] in run.calls
    assert ["journalctl", "-u", "systemd-journal-upload.service", "-n", "3", "-o", "cat"] in run.calls


def test_zeek_scans_prints_the_timers_file_or_not_available(tmp_path, capsys):
    """The brain's `scans` reads the minute timer's 0640 file through this read-only verb."""
    from swirlgate import privsock, verbs
    assert "zeek-scans" in privsock.SIMPLE_VERBS and "zeek-scans" in verbs.READ_ONLY_VERBS
    assert priv.main(["zeek-scans"], Paths(tmp_path), Runner()) == 0
    assert json.loads(capsys.readouterr().out) == {"available": False}
    f = tmp_path / "var/lib/swirlgate/zeek-scans.json"
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps({"updated": 5, "window_s": 600, "origins": [{"origin": "192.0.2.140"}]}))
    assert priv.main(["zeek-scans"], Paths(tmp_path), Runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["available"] is True and out["origins"] == [{"origin": "192.0.2.140"}]


def test_the_console_may_ask_for_the_netflow_and_journal_status():
    from swirlgate import privsock
    assert {"netflow-status", "journal-status"} <= privsock.SIMPLE_VERBS


def test_counters_answers_with_the_parsed_counters(tmp_path, capsys):
    class NftPrivRunner(Runner):
        def __call__(self, argv):
            self.calls.append(argv)
            if argv[:2] == ["nft", "-j"]:
                from pathlib import Path
                fix = Path(__file__).resolve().parent / "fixtures"
                key = "nft_counters.json" if "counters" in argv else "nft_device_set.json"
                return subprocess.CompletedProcess(argv, 0, (fix / key).read_text(), "")
            return super().__call__(argv)
    run = NftPrivRunner()
    assert priv.main(["counters"], Paths(tmp_path), run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["networks"]["home"] == {"in": 1542213376, "out": 51214902}
    assert out["devices"][0]["mac"] == "02:00:00:00:10:06"
    assert run.ran("nft -j list counters") and run.ran("nft -j list set")


def test_crowdsec_status_asks_cscli_and_prints_the_fixed_fields(tmp_path, capsys):
    run = Runner()
    assert priv.main(["crowdsec-status"], Paths(tmp_path), run) == 0
    # no -a — the community decisions are counted from metrics, never fetched
    assert ["cscli", "decisions", "list", "-o", "json"] in run.calls
    out = json.loads(capsys.readouterr().out)
    assert isinstance(out.pop("capi_checked"), float)          # when the CAPI answer was read
    assert out == {"errors": [], "bans": [], "local_count": 0, "community_count": 0, "console_count": 0,
                   "lists": [], "alerts": [], "sources": [], "bouncers": [],
                   "capi": {"state": "ok", "detail": "", "enrolled": None}, "running": True}


def test_crowdsec_unban_checks_the_address_before_cscli(tmp_path, capsys):
    run = Runner()
    assert priv.main(["crowdsec-unban", "203.0.113.7"], Paths(tmp_path), run) == 0
    assert ["cscli", "--error", "decisions", "delete", "--ip", "203.0.113.7"] in run.calls
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert priv.main(["crowdsec-unban", "203.0.113.0/24"], Paths(tmp_path), run) == 2
    assert "not an IP address" in json.loads(capsys.readouterr().out)["error"]
    assert priv.main(["crowdsec-unban", "--ip"], Paths(tmp_path), run) == 2
    assert priv.main(["crowdsec-unban", "x", "y"], Paths(tmp_path), run) == 2
    assert not any("delete" in " ".join(a) for a in run.calls if a[0] == "cscli") \
        or run.calls[-1] == ["cscli", "--error", "decisions", "delete", "--ip", "203.0.113.7"]


def test_reboot_refused_while_busy(tmp_path, capsys):
    class Busy(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl":
                return subprocess.CompletedProcess(argv, 0, "inactive\ninactive\nactive", "")
            return super().__call__(argv)
    run = Busy()
    assert priv.main(["reboot"], Paths(tmp_path), run) == 2
    assert "swirlgate-upgrade.service is running" in json.loads(capsys.readouterr().out)["refused"]
    assert ["systemctl", "reboot"] not in run.calls


def test_reboot_when_apt_is_idle(tmp_path, capsys):
    class Idle(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl" and len(argv) > 2:
                return subprocess.CompletedProcess(argv, 0, "inactive\ninactive\ninactive", "")
            return super().__call__(argv)
    run = Idle()
    assert priv.main(["reboot"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert ["systemctl", "reboot"] in run.calls


def test_poweroff_refused_while_busy(tmp_path, capsys):
    class Busy(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl":
                return subprocess.CompletedProcess(argv, 0, "inactive\ninactive\nactive", "")
            return super().__call__(argv)
    run = Busy()
    assert priv.main(["poweroff"], Paths(tmp_path), run) == 2
    assert "swirlgate-upgrade.service is running" in json.loads(capsys.readouterr().out)["refused"]
    assert ["systemctl", "poweroff"] not in run.calls


def test_poweroff_when_apt_is_idle(tmp_path, capsys):
    class Idle(Runner):
        def __call__(self, argv):
            if argv[0] == "systemctl" and len(argv) > 2:
                return subprocess.CompletedProcess(argv, 0, "inactive\ninactive\ninactive", "")
            return super().__call__(argv)
    run = Idle()
    assert priv.main(["poweroff"], Paths(tmp_path), run) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert ["systemctl", "poweroff"] in run.calls


# --- the CrowdSec Console verbs ---------------------------------------------------------------

KEY = "Enr0llmentKey2026"


def applied(tmp_path, community="share"):
    """A box where [crowdsec] was applied: the marker and the state under this root's /run."""
    d = tmp_path / "run/swirlgate/crowdsec"
    d.mkdir(parents=True)
    (d / "on").write_text("")
    (d / "state.json").write_text(json.dumps({"community": community, "allow": [], "blocklists": True}))


def test_crowdsec_enroll_reads_the_key_from_stdin(tmp_path, monkeypatch, capsys):
    applied(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    run = Runner()
    assert priv.main(["crowdsec-enroll"], paths=Paths(root=tmp_path), run=run) == 0
    assert run.calls == [["cscli", "--error", "console", "enroll", "--overwrite",
                          "--disable", "console_management", KEY]]
    assert json.loads(capsys.readouterr().out) == {"enrolled": True}
    assert (tmp_path / "etc/swirlgate/sources/crowdsec/console.secret").read_text() == KEY + "\n"


def test_crowdsec_enroll_takes_no_key_on_argv(tmp_path):
    assert priv.main(["crowdsec-enroll", KEY], paths=Paths(root=tmp_path), run=Runner()) == 2


def test_crowdsec_enroll_refused_before_cscli(tmp_path, monkeypatch, capsys):
    """A short key and a box with no [crowdsec]: cscli is never reached, the key is never stored,
    and the answer says why without repeating the key."""
    run = Runner()
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert priv.main(["crowdsec-enroll"], paths=Paths(root=tmp_path), run=run) == 2
    assert json.loads(capsys.readouterr().out)["error"] == \
        "10-64 letters and digits, as the Console shows it"
    applied(tmp_path, "off")
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["crowdsec-enroll"], paths=Paths(root=tmp_path), run=run) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "enrollment goes through the Central API: set community to share or receive"
    assert run.calls == [] and not (tmp_path / "etc/swirlgate/sources/crowdsec/console.secret").exists()


def test_crowdsec_enroll_failure_never_shows_the_key(tmp_path, monkeypatch, capsys):
    applied(tmp_path)
    run = Runner(fail={"cscli": "invalid enrollment key Enr0llmentKey2026"})
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["crowdsec-enroll"], paths=Paths(root=tmp_path), run=run) == 2
    out = capsys.readouterr().out
    assert KEY not in out and "…" in json.loads(out)["error"]


def test_crowdsec_status_passes_an_injected_runner_through_uncapped(tmp_path, monkeypatch, capsys):
    """Only the real runner gets the 30 s per-call ceiling; a test's runner is used as it is."""
    from swirlgate import updates
    monkeypatch.setattr(updates, "capped", lambda t: (_ for _ in ()).throw(AssertionError("capped")))
    run = Runner()
    assert priv.main(["crowdsec-status"], Paths(tmp_path), run) == 0
    assert ["cscli", "metrics", "-o", "json"] in run.calls
    capsys.readouterr()


def test_crowdsec_status_caps_the_real_runner(tmp_path, monkeypatch, capsys):
    from swirlgate import apply, updates
    seen = []

    def fake_capped(t):
        seen.append(t)
        return Runner()
    monkeypatch.setattr(updates, "capped", fake_capped)
    assert priv.main(["crowdsec-status"], Paths(tmp_path), apply.system_run) == 0
    assert seen == [30]
    capsys.readouterr()


def test_crowdsec_status_keeps_the_server_answers_under_this_root(tmp_path):
    """The capi/console answer is cached in the file the verbs read — under paths.root, so a
    test writes a tmp dir, never the real /run. A second status() asks the servers nothing."""
    run = Runner()
    assert priv.main(["crowdsec-status"], Paths(tmp_path), run) == 0
    cache = tmp_path / "run/swirlgate/crowdsec-capi.json"
    assert cache.is_file() and json.loads(cache.read_text())["capi"]["state"] == "ok"
    assert cache.stat().st_mode & 0o077 == 0
    again = Runner()
    assert priv.main(["crowdsec-status"], Paths(tmp_path), again) == 0
    assert not any(c[1:3] in (["capi", "status"], ["console", "status"]) for c in again.calls)


def test_crowdsec_enroll_and_reload_drop_the_cached_answer(tmp_path, monkeypatch, capsys):
    """The page must show the new state right after them, not the answer from before."""
    applied(tmp_path)
    cache = tmp_path / "run/swirlgate/crowdsec-capi.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text('{"at": 1, "capi": {"state": "ok", "detail": "ok"}, "enrolled": false}')
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["crowdsec-enroll"], paths=Paths(root=tmp_path), run=Runner()) == 0
    assert not cache.exists()
    cache.write_text('{"at": 1, "capi": {"state": "ok", "detail": "ok"}, "enrolled": false}')
    assert priv.main(["crowdsec-reload"], paths=Paths(root=tmp_path), run=Runner()) == 0
    assert not cache.exists()


def test_crowdsec_reload_restarts_the_engine_s_view(tmp_path, capsys):
    run = Runner()
    assert priv.main(["crowdsec-reload"], paths=Paths(root=tmp_path), run=run) == 0
    assert run.calls == [["systemctl", "reload", "crowdsec.service"]]
    assert json.loads(capsys.readouterr().out) == {"reloaded": True}
    bad = Runner(fail={"systemctl reload": "Job for crowdsec.service failed\n"})
    assert priv.main(["crowdsec-reload"], paths=Paths(root=tmp_path), run=bad) == 2
    assert json.loads(capsys.readouterr().out)["error"] == "Job for crowdsec.service failed"



def test_blockfeed_status_carries_the_geoip_record(tmp_path, capsys):
    """One status read answers both questions the Block feeds page shows."""
    def put(rel: str, text: str):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    put("var/lib/swirlgate/block-feed/state.json",
        json.dumps({"drop": {"ok": 1, "entries": 3, "error": None}}))
    put("var/lib/swirlgate/geoip/state.json",
        json.dumps({"geoip": {"ok": 1, "entries": 900, "error": None}}))
    assert priv.main(["blockfeed-status"], Paths(tmp_path), Runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["feeds"]["drop"]["entries"] == 3 and out["geoip"]["geoip"]["entries"] == 900
    r = Runner()
    assert priv.main(["blockfeed-update"], Paths(tmp_path), r) == 0
    assert r.calls == [["python3", "-m", "swirlgate.blockfeed", "update", "--force"]]
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["geoip"]["geoip"]["entries"] == 900



def test_crowdsec_capi_check_asks_the_central_api_again_once_a_minute(tmp_path, capsys):
    """The page's "check now" — crowdsec-status with the kept answer skipped, unless it is under a
    minute old (an error is otherwise kept 10 minutes)."""
    run = Runner()
    assert priv.main(["crowdsec-status"], Paths(tmp_path), run) == 0
    again = Runner()
    assert priv.main(["crowdsec-capi-check"], Paths(tmp_path), again) == 0     # seconds later: throttled
    assert not any(c[1:3] == ["capi", "status"] for c in again.calls)
    cache = tmp_path / "run/swirlgate/crowdsec-capi.json"
    entry = json.loads(cache.read_text())
    entry["at"] -= 61
    cache.write_text(json.dumps(entry))
    later = Runner()
    assert priv.main(["crowdsec-capi-check"], Paths(tmp_path), later) == 0
    assert any(c[1:3] == ["capi", "status"] for c in later.calls)
    assert "capi_checked" in json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_a_link_in_place_of_the_staged_file_is_refused_and_nothing_of_its_target_is_printed(tmp_path, capsys):
    target = tmp_path / "root-only.txt"
    target.write_text('root:$6$hash-of-a-password:19000:0:99999:7:::\nname = "private line"\n')
    staged = tmp_path / "staged.toml"
    staged.symlink_to(target)
    assert priv.main(["apply"], Paths(tmp_path), Runner(), staged=staged) == 2
    out = capsys.readouterr().out
    assert "plain file" in out and "hash-of-a-password" not in out and "private line" not in out


def test_a_second_name_for_a_file_is_not_a_staged_config(tmp_path, capsys):
    target = tmp_path / "other.toml"
    target.write_text(GOOD)
    staged = tmp_path / "staged.toml"
    os.link(target, staged)
    assert priv.main(["apply"], Paths(tmp_path), Runner(), staged=staged) == 2


def test_the_pending_secret_sweep_does_not_read_a_linked_staged_copy(tmp_path):
    from swirlgate import pending_secrets
    target = tmp_path / "other.toml"
    target.write_text('[[notify]]\nname = "x"\nkind = "ntfy"\ntopic = "t"\n')
    staged = tmp_path / "staged.toml"
    staged.symlink_to(target)
    assert pending_secrets.load(staged) is None

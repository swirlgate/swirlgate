"""The tools a brain looks with (swirlgate/mcp.py) — shapes, caps, a helper that does not answer,
the groups. A fake `priv` stands in for the root helper; nothing here touches a machine."""
import ipaddress
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from swirlgate import audit, db, mcp
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE

BACKUP = '\n[backup]\ndir = "/srv/backup/swirlgate"\nkeep = 7\n'


class Priv:
    """verb → (code, answer); anything not set answers like a helper that failed."""

    def __init__(self, **answers):
        self.answers = {k.replace("_", "-"): v for k, v in answers.items()}
        self.calls = []

    def __call__(self, verb, *args, input=None):
        self.calls.append((verb, *args))
        return self.answers.get(verb, (2, {"error": "no answer"}))


def ctx(tmp_path, priv=None, extra="", conn=None):
    text = EXAMPLE.read_text() + extra
    return mcp.Context(running_text=lambda: text, priv=priv or Priv(), sys_root=tmp_path, conn=conn)


def call(name, c, **args):
    tool = next(t for t in mcp.TOOLS if t.name == name)
    return tool.run(c, args)


def test_updates_counts_and_flags(tmp_path):
    answer = {"pending": [{"name": "a", "security": True}, {"name": "b", "security": False},
                          {"name": "c", "security": True}], "kept_back": ["d"], "lists_age": 3600.4,
              "reboot": {"required": True, "packages": ["linux-image"]},
              "busy": {"busy": False, "reasons": [], "active_units": []},
              "last_auto": {"started": "2026-11-26 06:00", "packages": ["x"], "outcome": "ok", "error": None},
              "errors": []}
    out = call("updates", ctx(tmp_path, Priv(updates_status=(0, answer))))
    assert out == {"pending": 3, "security": 2, "pending_skipped": False, "kept_back": 1, "reboot_required": True, "lists_age_s": 3600,
                   "apt_busy": False, "last_auto": {"started": "2026-11-26 06:00", "outcome": "ok"}, "errors": 0}


def test_backup_not_configured(tmp_path):
    assert call("backup", ctx(tmp_path)) == {"configured": False}


def test_backup_counts_archives_and_their_age(tmp_path):
    d = tmp_path / "srv/backup/swirlgate"
    d.mkdir(parents=True)
    for i, name in enumerate(("swirlgate-gw-20261124.tar.gz", "swirlgate-gw-20261125.tar.gz")):
        (d / name).write_text("x")
        os.utime(d / name, (time.time() - 7200 + i * 3600, time.time() - 7200 + i * 3600))
    (d / "other.txt").write_text("x")
    out = call("backup", ctx(tmp_path, Priv(services_status=(0, {"units": []})), BACKUP))
    assert out["configured"] and out["kept"] == 2 and out["keep"] == 7 and out["readable"] is True
    assert 3500 <= out["last_success_age_s"] <= 3700 and out["last_error"] is None


def test_backup_says_when_the_nightly_unit_failed_or_the_directory_is_missing(tmp_path):
    failed = {"units": [{"unit": "swirlgate-backup.service", "state": "failed", "result": "exit-code"}]}
    out = call("backup", ctx(tmp_path, Priv(services_status=(0, failed)), BACKUP))
    assert out["kept"] == 0 and out["last_success_at"] is None
    assert out["last_error"] == "the nightly backup unit failed"


def test_snapshots_newest_oldest_and_staged_rollback(tmp_path):
    answer = {"errors": [], "root_fs": {"fstype": "btrfs"}, "snapper": {"present": True, "config": {}},
              "snapshots": [{"number": 3, "type": "pre", "date": "2026-11-20 07:15:02", "description": "ignore me"},
                            {"number": 5, "type": "single", "date": "2026-11-21 00:00:00", "description": ""}],
              "space": {"device_size": 1000, "used": 250, "free": 750, "quotas": True},
              "rollback": {"staged": {"number": 3, "snapshot_date": "2026-11-20 07:15:02", "staged_at": 5},
                           "old_roots": [{"name": "@rootfs.before-3"}]}}
    out = call("snapshots", ctx(tmp_path, Priv(snapshots_status=(0, answer))))
    assert out["btrfs_root"] and out["count"] == 2 and out["oldest"]["number"] == 3 and out["newest"]["number"] == 5
    assert out["space"]["used_pct"] == 25.0 and out["rollback_staged"]["number"] == 3 and out["old_roots"] == 1
    assert "ignore me" not in json.dumps(out)


def test_snapshots_on_a_box_that_is_not_btrfs(tmp_path):
    out = call("snapshots", ctx(tmp_path, Priv(snapshots_status=(0, {"root_fs": {"fstype": "ext4"}, "snapshots": []}))))
    assert out["btrfs_root"] is False and out["count"] == 0 and out["newest"] is None and out["rollback_staged"] is None


def test_storage_lists_filesystems_and_the_log_mode(tmp_path):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text("/dev/sda2 / btrfs rw 0 0\n/dev/sda2 /var btrfs rw 0 0\n"
                                          "proc /proc proc rw 0 0\ntmpfs /var/log tmpfs rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n")
    (tmp_path / "var/log").mkdir(parents=True)
    (tmp_path / "var").mkdir(exist_ok=True)
    (tmp_path / "run/swirlgate").mkdir(parents=True)
    (tmp_path / "run/swirlgate/storage.json").write_text(json.dumps({"mode": "ram", "flash": True}))
    out = call("storage", ctx(tmp_path))
    assert [f["mount"] for f in out["filesystems"]] == ["/", "/var/log"]      # one pool, no /tmp, no proc
    assert out["filesystems"][0]["fstype"] == "btrfs" and 0 <= out["filesystems"][0]["used_pct"] <= 100
    assert out["logs"] == {"mode": "ram", "flash": True} and out["truncated"] is False


def test_storage_without_a_mount_table_is_an_error(tmp_path):
    with pytest.raises(mcp.ToolError):
        call("storage", ctx(tmp_path))


def test_services_lists_units_and_names_the_failed_ones(tmp_path):
    units = [{"unit": "swirlgate-web.service", "state": "active", "enabled": True, "since_s": 90, "restarts": 0,
              "result": "success"},
             {"unit": "swirlgate-suricata.service", "state": "restarting", "enabled": True, "since_s": None, "restarts": 4},
             {"unit": "crowdsec.service", "state": "failed", "enabled": True, "since_s": None, "restarts": 0}]
    out = call("services", ctx(tmp_path, Priv(services_status=(0, {"units": units, "error": None}))))
    assert [u["state"] for u in out["units"]] == ["active", "restarting", "failed"]
    assert out["failed"] == ["swirlgate-suricata.service", "crowdsec.service"] and "result" not in out["units"][0]


def test_uplink_reads_links_routes_and_the_pppoe_session(tmp_path):
    (tmp_path / "sys/class/net/lan1").mkdir(parents=True)
    for name, value in (("operstate", "up"), ("carrier", "1"), ("address", "02:00:00:00:00:01")):
        (tmp_path / "sys/class/net/lan1" / name).write_text(value + "\n")
    (tmp_path / "proc/net").mkdir(parents=True)
    (tmp_path / "proc/net/route").write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "lan1\t00000000\t0140A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "lan1\t0040A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
    out = call("uplink", ctx(tmp_path))
    wan = next(u for u in out["uplinks"] if u["network"] == "wan")
    assert wan["link_up"] and wan["carrier"] and wan["address_present"] and wan["default_route"]
    assert [u["network"] for u in out["uplinks"]] == ["wan"]                  # inside networks are not uplinks


def test_uplink_pppoe_session(tmp_path):
    text = EXAMPLE.read_text().replace('address = "100.64.0.2/30"\ngateway = "100.64.0.1"\nzone = "wan"',
                                       'proto = "pppoe"\nusername = "user@example.net"\nzone = "wan"')
    assert 'proto = "pppoe"' in text
    priv = Priv(pppoe_status=(0, {"password_set": True, "device": "ppp-wan", "up": True, "address": "203.0.113.5"}))
    c = mcp.Context(running_text=lambda: text, priv=priv, sys_root=tmp_path)
    wan = call("uplink", c)["uplinks"][0]
    assert wan["pppoe"] == {"session_up": True, "password_set": True} and wan["address_present"] is True
    assert wan["default_route"] is False


@pytest.mark.parametrize("name", ["updates", "snapshots", "services"])
def test_a_helper_that_does_not_answer_is_a_tool_error(tmp_path, name):
    with pytest.raises(mcp.ToolError, match="did not answer"):
        call(name, ctx(tmp_path, Priv()))


def eve_time(seconds_ago):
    t = datetime.fromtimestamp(time.time() - seconds_ago, timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def alert(sid, ago, src="198.51.100.7", dst="192.0.2.10", severity=2, signature="ET SCAN test", category="Scan"):
    return {"timestamp": eve_time(ago), "src_ip": src, "dest_ip": dst, "signature_id": sid, "severity": severity,
            "signature": signature, "category": category}


def rows(alerts, complete=True, **extra):
    """The helper's `suricata-window` answer for these alerts: one row each (count 1), the read complete."""
    return {"available": True, "rows": [{**a, "count": a.get("count", 1)} for a in alerts], "complete": complete,
            "covered_s": 3600, "rows_cut": 0, "alerts_cut": 0, **extra}


CS = {"running": True, "local_count": 2, "community_count": 40000, "console_count": 1,
      "bans": [{"value": "198.51.100.7", "origin": "crowdsec", "type": "ban", "scenario": "ssh-bf", "until": "x",
                "created_at": "2026-11-26T10:00:00Z"},
               {"value": "203.0.113.9", "origin": "cscli", "type": "ban", "scenario": "manual", "until": "y",
                "created_at": "2026-11-26T11:00:00Z"}]}


def test_alerts_count_per_sid_in_the_window_and_mark_the_text_untrusted(tmp_path):
    alerts = [alert(2001, 60), alert(2001, 120, src="198.51.100.8"), alert(2002, 300, severity=1),
              alert(2003, 7200)]                                           # two hours old: outside the default hour
    priv = Priv(suricata_window=(0, rows(alerts)), crowdsec_status=(0, CS),
                zeek_status=(0, {"nodes": [{"status": "running"}, {"status": "crashed"}],
                                 "logs": [{"name": "conn", "bytes": 100}, {"name": "dns", "bytes": 50}]}))
    out = call("alerts", ctx(tmp_path, priv))
    s = out["suricata"]
    assert [(r["sid"], r["count"]) for r in s["by_sid"]] == [(2002, 1), (2001, 2)]      # severity first
    assert s["alerts"] == 3 and s["severity"] == {"high": 1, "medium": 2, "low": 0} and s["sample_full"] is False
    assert {a["address"] for a in s["by_sid"][1]["top_src"]} == {"198.51.100.7", "198.51.100.8"}
    assert s["by_sid"][1]["top_dst"] == [{"address": "192.0.2.10", "count": 2}]
    assert "suricata.by_sid[].signature" in out["untrusted"] and "suricata.by_sid[].category" in out["untrusted"]
    assert out["crowdsec"]["decisions_by_origin"] == {"crowdsec": 1, "cscli": 1, "community": 40000, "console": 1}
    assert [b["value"] for b in out["crowdsec"]["newest"]] == ["203.0.113.9", "198.51.100.7"]
    assert out["zeek"] == {"available": True, "nodes": 2, "running": 1, "log_files": 2, "log_bytes": 150}
    wide = call("alerts", ctx(tmp_path, priv), minutes=1440)["suricata"]
    assert wide["alerts"] == 4


def test_alerts_host_keeps_only_that_address(tmp_path):
    alerts = [alert(2001, 60), alert(2002, 60, src="198.51.100.9", dst="192.0.2.11")]
    priv = Priv(suricata_window=(0, rows(alerts)), crowdsec_status=(0, CS), zeek_status=(0, {"nodes": [], "logs": []}))
    out = call("alerts", ctx(tmp_path, priv), host="198.51.100.9")
    assert [r["sid"] for r in out["suricata"]["by_sid"]] == [2002]
    assert out["crowdsec"]["newest"] == [] and out["host"] == "198.51.100.9"
    one = call("alerts", ctx(tmp_path, priv), host="198.51.100.7")
    assert [b["value"] for b in one["crowdsec"]["newest"]] == ["198.51.100.7"]


def test_alerts_cap_the_sids_and_say_so(tmp_path):
    alerts = [alert(3000 + i, 30) for i in range(60)]
    priv = Priv(suricata_window=(0, rows(alerts)), crowdsec_status=(0, {"running": False}),
                zeek_status=(0, {"nodes": [], "logs": []}))
    s = call("alerts", ctx(tmp_path, priv))["suricata"]
    assert len(s["by_sid"]) == 50 and s["truncated"] is True and s["alerts"] == 60
    assert call("alerts", ctx(tmp_path, priv))["crowdsec"] == {"available": True, "running": False}


def test_alerts_say_when_the_helpers_read_did_not_reach_the_window_start(tmp_path):
    # an incomplete read is `truncated`, whatever the SID cap did
    priv = Priv(suricata_window=(0, rows([alert(2001, 10)], complete=False, covered_s=1500)),
                crowdsec_status=(2, {}), zeek_status=(2, {}))
    out = call("alerts", ctx(tmp_path, priv))
    s = out["suricata"]
    assert s["truncated"] is True and s["sample_full"] is True and out["crowdsec"]["available"] is False
    assert s["read"]["complete"] is False and s["read"]["covered_minutes"] == 25
    full = call("alerts", ctx(tmp_path, Priv(suricata_window=(0, rows([alert(2001, 10)])), crowdsec_status=(2, {}),
                                             zeek_status=(2, {}))))["suricata"]
    assert full["truncated"] is False and full["read"]["complete"] is True


def test_alerts_ask_the_helper_for_the_window_and_the_host(tmp_path):
    priv = Priv(suricata_window=(0, rows([])), crowdsec_status=(2, {}), zeek_status=(2, {}))
    call("alerts", ctx(tmp_path, priv), minutes=30, host="192.0.2.10")
    call("alerts", ctx(tmp_path, priv))
    assert ("suricata-window", "30", "192.0.2.10") in priv.calls and ("suricata-window", "60", "any") in priv.calls


def test_a_severe_rule_is_never_cut_by_fifty_louder_cheap_ones(tmp_path):
    # the SID cap keeps the most severe first; inside addresses lead the top lists
    loud = [{**alert(3000 + i, 30, severity=3), "count": 500} for i in range(60)]
    severe = alert(2019232, 40, src="198.51.100.200", dst="192.0.2.10", severity=1)
    louder = [{**alert(2019232, 40, src=f"198.51.100.{i}", severity=1), "count": 90} for i in range(1, 5)]
    inside = {**alert(2019232, 40, src="192.168.40.50", severity=1), "count": 2}
    priv = Priv(suricata_window=(0, rows([*loud, severe, *louder, inside])), crowdsec_status=(2, {}),
                zeek_status=(2, {}))
    s = call("alerts", ctx(tmp_path, priv))["suricata"]
    assert s["by_sid"][0]["sid"] == 2019232 and s["truncated"] is True
    assert s["by_sid"][0]["top_src"][0]["address"] == "192.168.40.50"


def test_crowdsec_says_when_the_helper_listed_fewer_bans_than_the_box_has(tmp_path):
    many = {**CS, "local_count": 450}
    priv = Priv(suricata_window=(2, {}), crowdsec_status=(0, many), zeek_status=(2, {}))
    assert call("alerts", ctx(tmp_path, priv), host="192.0.2.99")["crowdsec"]["bans_truncated"] is True
    assert call("alerts", ctx(tmp_path, Priv(crowdsec_status=(0, CS))))["crowdsec"]["bans_truncated"] is False


@pytest.mark.parametrize("args", [{"minutes": 0}, {"minutes": 1441}, {"minutes": "60"}, {"minutes": True},
                                  {"host": "not an address"}, {"host": 5}])
def test_alerts_arguments_are_checked(tmp_path, args):
    with pytest.raises(mcp.ToolError):
        call("alerts", ctx(tmp_path, Priv()), **args)


def test_alerts_with_no_helper_answering_is_a_tool_error(tmp_path):
    with pytest.raises(mcp.ToolError, match="did not answer"):
        call("alerts", ctx(tmp_path, Priv()))


# --- scans ------------------------------------------------------------------------------------

ZEEK = '\n[zeek]\nenabled = true\nnetworks = ["lan1"]\n'


def scans_file(updated, **over):
    row = {"origin": "192.0.2.140", "responders": 253, "ports": 101, "max_responder_ports": 101, "conns": 354,
           "failed": 350, "top_responders": ["192.0.2.10", "192.0.2.1", "not an address"], "capped": False}
    return {"available": True, "updated": updated, "window_s": 600, "truncated": False,
            "origins": [{**row, **over}, {"origin": "<b>", "conns": 1}]}


def scans_ctx(tmp_path, answer, extra=ZEEK, now=1_795_600_000):
    priv = Priv(zeek_scans=answer)
    c = ctx(tmp_path, priv, extra)
    c.clock = lambda: now
    return c, priv


def test_scans_lists_each_origin_with_its_counts_and_addresses_only(tmp_path):
    c, priv = scans_ctx(tmp_path, (0, scans_file(1_795_599_990)))
    out = call("scans", c)
    assert priv.calls == [("zeek-scans",)]
    assert out["available"] is True and out["window_s"] == 600 and out["age_s"] == 10 and out["untrusted"] == []
    [o] = out["origins"]                                            # a row whose origin is not an address: dropped
    assert o == {"origin": "192.0.2.140", "responders": 253, "ports": 101, "max_responder_ports": 101, "conns": 354,
                 "failed": 350, "top_responders": ["192.0.2.10", "192.0.2.1"], "capped": False, "last_at": None,
                 "window_s": 600, "updated": 1_795_599_990, "protected_responders": [],      # none here
                 "failed_minutes": []}                                                  # none given


def test_scans_without_zeek_is_an_answer_not_an_error(tmp_path):
    c, priv = scans_ctx(tmp_path, (0, scans_file(1_795_599_990)), extra="")
    out = call("scans", c)
    assert out == {"available": False, "origins": [],
                   "note": "Zeek is not running on any network ([zeek] is off in the running configuration)"}
    assert priv.calls == []                                         # the helper is not even asked
    for answer, now in (((0, {"available": False}), 1_795_600_000), ((0, scans_file(1_795_599_000)), 1_795_600_000)):
        out = call("scans", scans_ctx(tmp_path, answer, now=now)[0])
        assert out["available"] is False and out["note"].startswith("Zeek is not running on any network")
        assert out["origins"] == []                                 # no file yet, or one a stopped timer left


def test_scans_with_no_helper_answering_is_a_tool_error(tmp_path):
    with pytest.raises(mcp.ToolError, match="did not answer"):
        call("scans", scans_ctx(tmp_path, (2, {"error": "no answer"}))[0])


def test_scans_is_in_the_alerts_group_and_read_only():
    [tool] = [t for t in mcp.TOOLS if t.name == "scans"]
    assert tool.group == "alerts" and not tool.writes and tool.annotations == {"readOnlyHint": True}
    brain = lambda groups: Client(1, "b", "", kind="brain", groups=frozenset(groups), mode="management")
    assert "scans" in {t.name for t in mcp.tools_for(brain({"health", "alerts"}))}
    assert "scans" not in {t.name for t in mcp.tools_for(brain({"health", "config", "notify"}))}
    assert "scans" in {t.name for t in mcp.tools_for(Client(1, "x", "traffic"))}
    assert "scans" not in {t.name for t in mcp.tools_for(Client(1, "x", "config"))}
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scans"}}
    answer, _ = mcp.handle(msg, brain({"health"}), mcp.Context(lambda: "", Priv(), Path("/nonexistent")))
    assert "needs the group 'alerts'" in answer["error"]["message"]


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path)
    yield c
    c.close()


def fill_audit(conn, n, action="x.did"):
    for i in range(n):
        audit.record(conn, "admin", action, f"row {i}")


def test_events_default_newest_50_oldest_first_and_no_mcp_calls(tmp_path, conn):
    fill_audit(conn, 70)
    audit.record(conn, "mcp:t", "mcp.call.status", "first call this hour")
    audit.record(conn, "mcp:t", "mcp.refused.leases", "needs the group devices")
    out = call("events", ctx(tmp_path, conn=conn))
    assert len(out["events"]) == 50 and out["truncated"] is False
    ids = [e["id"] for e in out["events"]]
    assert ids == sorted(ids) and all(e["action"] != "mcp.call.status" for e in out["events"])
    assert out["events"][-1]["action"] == "mcp.refused.leases" and out["last_id"] == ids[-1]
    assert set(out["events"][0]) == {"id", "time", "local_time", "actor", "action", "detail"}
    assert out["untrusted"] == ["events[].detail"]


def test_events_since_id_pages_forward_and_caps_at_200(tmp_path, conn):
    fill_audit(conn, 250)
    c = ctx(tmp_path, conn=conn)
    first = call("events", c, since_id=0)
    assert len(first["events"]) == 200 and first["truncated"] is True
    second = call("events", c, since_id=first["last_id"])
    assert len(second["events"]) == 50 and second["truncated"] is False
    assert second["events"][0]["id"] == first["last_id"] + 1
    assert call("events", c, since_id=second["last_id"]) == {"events": [], "last_id": second["last_id"],
                                                             "truncated": False, "untrusted": ["events[].detail"]}


def test_events_last_id_moves_past_skipped_mcp_rows(tmp_path, conn):
    fill_audit(conn, 2)
    mark = call("events", ctx(tmp_path, conn=conn))["last_id"]
    fill_audit(conn, 3, "mcp.call.status")
    out = call("events", ctx(tmp_path, conn=conn), since_id=mark)
    assert out["events"] == [] and out["last_id"] == mark + 3


@pytest.mark.parametrize("since", [-1, "1", True, 1.5])
def test_events_since_id_is_checked(tmp_path, conn, since):
    with pytest.raises(mcp.ToolError):
        call("events", ctx(tmp_path, conn=conn), since_id=since)


def test_actions_live_and_recent_with_untrusted_reasons(tmp_path):
    live = [{"id": 2, "kind": "block", "target": "198.51.100.7", "created_at": 1, "expires_at": 9,
             "seconds_left": 300, "actor": "brain:b", "reason": "scan", "released_at": None, "released_by": None,
             "extra": "dropped"}]
    ended = [{"id": 1, "kind": "isolate", "target": "02:00:00:00:00:01", "seconds_left": 0, "actor": "admin",
              "reason": "", "created_at": 1, "expires_at": 2, "released_at": 2, "released_by": "admin"}] * 60
    out = call("actions", ctx(tmp_path, Priv(actions_status=(0, {"live": live, "recent": ended}))))
    assert out["live"][0]["seconds_left"] == 300 and "extra" not in out["live"][0]
    assert len(out["recent"]) == 50 and out["truncated"] is True
    assert out["untrusted"] == ["live[].reason", "recent[].reason"]


def test_counters_top_20_devices_and_the_sample_time(tmp_path):
    devices = [{"mac": f"02:00:00:00:00:{i:02x}", "bytes": 1000 + i, "packets": i} for i in range(30)]
    answer = {"networks": {"wan": {"in": 5, "out": 6}, "home": {"in": 7, "out": 8}}, "devices": devices}
    out = call("counters", ctx(tmp_path, Priv(counters=(0, answer))))
    assert len(out["devices"]) == 20 and out["devices"][0]["bytes"] == 1029 and out["truncated"] is True
    assert out["devices_total"] == 30 and abs(out["sampled_at"] - time.time()) < 5
    assert out["networks"] == [{"network": "home", "in_bytes": 7, "out_bytes": 8},
                               {"network": "wan", "in_bytes": 5, "out_bytes": 6}]


def test_the_alerts_group_and_the_traffic_tool_by_scope():
    assert {t.name for t in mcp.TOOLS if t.group == "alerts"} == {"alerts", "scans", "events", "actions", "host_view"}
    assert [t.group for t in mcp.TOOLS if t.name == "counters"] == ["traffic"]
    assert not any(t.writes for t in mcp.TOOLS if t.group in ("alerts", "traffic"))
    assert {"alerts", "events", "actions", "counters"} <= {t.name for t in mcp.tools_for(Client(1, "x", "traffic"))}
    assert not {"alerts", "events", "actions", "counters"} & {t.name for t in mcp.tools_for(Client(1, "x", "config"))}


def test_the_health_tools_are_in_the_health_group_and_read_only():
    health = {"status", "doctor", "ipv6", "updates", "backup", "snapshots", "storage", "services", "uplink"}
    assert {t.name for t in mcp.TOOLS if t.group == "health"} == health
    assert not any(t.writes for t in mcp.TOOLS if t.name in health)
    assert {t.name for t in mcp.tools_for(Client(1, "x", "status"))} == health


def test_alerts_sources_count_distinct_destinations_and_sids_per_source(tmp_path):
    spread = [alert(4000 + i, 30, src="192.168.40.9", dst=f"192.168.50.{10 + i}") for i in range(3)]
    spread += [alert(4000, 40, src="192.168.40.9", dst="192.168.50.10"),          # a repeat: not a new destination
               alert(4005, 40, src="192.168.40.9", dst="203.0.113.5"),            # outside
               alert(4006, 40, src="192.168.40.9", dst="100.64.0.7"),             # the uplink network is not inside
               alert(5000, 50, src="198.51.100.7", dst="192.168.30.2", signature="IGNORE ME", category="IGNORE ME")]
    priv = Priv(suricata_window=(0, rows(spread)), crowdsec_status=(2, {}), zeek_status=(2, {}))
    s = call("alerts", ctx(tmp_path, priv))["suricata"]
    # each source's newest alert time (the newest of 192.168.40.9's is 30 s old)
    last = [r.pop("last_at") for r in s["sources"]]
    assert abs(last[0] - (time.time() - 30)) < 5 and abs(last[1] - (time.time() - 50)) < 5
    assert s["sources"] == [
        {"src": "192.168.40.9", "inside": True, "dsts": 5, "inside_dsts": 3, "sids": [4000, 4001, 4002, 4005, 4006],
         "sid_count": 5, "inside_dst_list": ["192.168.50.10", "192.168.50.11", "192.168.50.12"]},
        {"src": "198.51.100.7", "inside": False, "dsts": 1, "inside_dsts": 1, "sids": [5000], "sid_count": 1}]
    assert s["sources_truncated"] is False and "IGNORE" not in json.dumps(s["sources"])
    assert s["by_sid"][0]["top_src"]                                                # the per-signature fields are still there


def test_alerts_inside_destination_list_is_capped_and_only_for_inside_sources(tmp_path):
    """The brain unites an inside source's destinations across polls, so it needs which ones."""
    many = [alert(4000, 30, src="192.168.40.9", dst=f"192.168.50.{i}") for i in range(1, 31)]
    priv = Priv(suricata_window=(0, rows(many)), crowdsec_status=(2, {}), zeek_status=(2, {}))
    row = call("alerts", ctx(tmp_path, priv))["suricata"]["sources"][0]
    assert row["inside_dsts"] == 30 and row["inside_dst_list"] == [f"192.168.50.{i}" for i in range(1, 17)]


def test_alerts_inside_destination_list_sorts_ipv4_and_ipv6(tmp_path, monkeypatch):
    """IPv4 and IPv6 addresses sort together without a TypeError."""
    monkeypatch.setattr(mcp, "inside_prefixes", lambda ctx, cfg: [(ipaddress.ip_network("192.168.0.0/16"), "home"),
                                                                 (ipaddress.ip_network("fd00::/8"), "home")])
    mixed = [alert(4000, 30, src="192.168.40.9", dst=d) for d in ("fd00::5", "192.168.50.2", "fd00::1")]
    priv = Priv(suricata_window=(0, rows(mixed)), crowdsec_status=(2, {}), zeek_status=(2, {}))
    row = call("alerts", ctx(tmp_path, priv))["suricata"]["sources"][0]
    assert row["inside_dst_list"] == ["192.168.50.2", "fd00::1", "fd00::5"]


def test_alerts_sources_are_capped_and_inside_spreaders_come_first(tmp_path):
    alerts = [alert(6000, 30, src=f"198.51.100.{i}", dst="203.0.113.1") for i in range(1, 61)]
    alerts.append(alert(6001, 30, src="192.168.40.9", dst="192.168.50.2"))
    priv = Priv(suricata_window=(0, rows(alerts)), crowdsec_status=(2, {}), zeek_status=(2, {}))
    s = call("alerts", ctx(tmp_path, priv))["suricata"]
    assert len(s["sources"]) == 50 and s["sources_truncated"] is True and s["sources"][0]["src"] == "192.168.40.9"


def test_no_tool_reads_the_journal():
    """Status → Logs is for an admin in the console: log text is a prompt-injection carrier, so no MCP
    tool (and so no brain tool, which are the same table) offers it or asks the `journal` verb."""
    import inspect
    import re
    names = {t.name for t in mcp.TOOLS}
    assert not {n for n in names if re.search(r"journal|logs?\b", n)}
    assert "journal" not in names
    assert 'priv("journal"' not in inspect.getsource(mcp)
    from swirlgate import brain, brain_act
    assert "journal" not in inspect.getsource(brain) + inspect.getsource(brain_act).replace("journal_status", "")


# --- neighbours ----------------------------------------------------------------------------------------

NEIGH_MAC = "02:00:5e:00:53:40"


def neigh(*rows):
    """A `neighbours` helper answer: rows of (dev, address, mac, state)."""
    return Priv(neighbours=(0, {"error": None, "neighbours": [{"dev": d, "address": a, "mac": m, "state": s}
                                                               for d, a, m, s in rows]}))


def test_neighbours_on_the_inside_networks_with_their_network_names(tmp_path):
    priv = neigh(("lan3", "192.168.40.9", NEIGH_MAC, "reachable"),
                 ("br-srv", "2001:db8::9", "02:00:5e:00:53:50", "stale"),
                 ("br-srv", "192.168.50.9", "02:00:5e:00:53:50", "stale"),
                 ("lan1", "100.64.0.1", "02:00:5e:00:53:01", "reachable"),       # the uplink's gateway: left out
                 ("wg0", "198.51.100.2", "02:00:5e:00:53:02", "reachable"),     # not a configured network
                 ("lan3", "192.168.40.10", "02:00:5E:00:53:4G", "stale"),       # not a MAC
                 ("lan3", "192.168.40.11", NEIGH_MAC, "failed"))                # not a state with a MAC
    out = call("neighbours", ctx(tmp_path, priv))
    assert out == {"neighbours": [
        {"address": "192.168.40.9", "mac": NEIGH_MAC, "network": "home", "state": "reachable"},
        {"address": "192.168.50.9", "mac": "02:00:5e:00:53:50", "network": "srv", "state": "stale"},
        {"address": "2001:db8::9", "mac": "02:00:5e:00:53:50", "network": "srv", "state": "stale"}],
        "truncated": False}
    assert priv.calls == [("neighbours",)]


def test_neighbours_address_keeps_one_address_and_is_checked(tmp_path):
    priv = neigh(("lan3", "192.168.40.9", NEIGH_MAC, "reachable"), ("lan3", "192.168.40.12", NEIGH_MAC, "stale"))
    assert [r["address"] for r in call("neighbours", ctx(tmp_path, priv), address="192.168.40.9")["neighbours"]] \
        == ["192.168.40.9"]
    for bad in ("192.168.40.0/24", "scanner-host", "2001:db8::1%eth0"):
        with pytest.raises(mcp.ToolError, match="address"):
            call("neighbours", ctx(tmp_path, priv), address=bad)


def test_neighbours_are_capped_and_a_helper_that_does_not_answer_is_a_tool_error(tmp_path):
    rows = [("lan3", f"2001:db8::{i:x}", NEIGH_MAC, "stale") for i in range(mcp.NEIGHBOURS_MAX + 1)]
    out = call("neighbours", ctx(tmp_path, neigh(*rows)))
    assert len(out["neighbours"]) == mcp.NEIGHBOURS_MAX and out["truncated"] is True
    with pytest.raises(mcp.ToolError, match="did not answer"):
        call("neighbours", ctx(tmp_path, Priv()))
    with pytest.raises(mcp.ToolError, match="did not answer"):
        call("neighbours", ctx(tmp_path, Priv(neighbours=(0, {"error": "ip neigh did not answer", "neighbours": []}))))


def test_neighbours_is_a_read_tool_of_the_devices_group():
    tool = next(t for t in mcp.TOOLS if t.name == "neighbours")
    assert tool.group == "devices" and not tool.writes and tool.annotations == {"readOnlyHint": True}
    assert {t.name for t in mcp.TOOLS if t.group == "devices"} == {"leases", "neighbours"}
    assert "neighbours" in {t.name for t in mcp.tools_for(Client(1, "x", "traffic"))}
    assert "neighbours" not in {t.name for t in mcp.tools_for(Client(1, "x", "config"))}


def test_every_tool_name_fits_the_agents_more_row_pattern():
    """The agent counts a "×N more" row only in its exact form, tool names included ([a-z0-9_]{1,32})."""
    import re
    from swirlgate import brain_act, mcp
    assert all(re.fullmatch(r"[a-z0-9_]{1,32}", t.name) for t in mcp.TOOLS)          # ipv6 has a digit
    assert all(re.fullmatch(r"[a-z_]{1,16}", r) for r in ("group", "arguments", "lifetime", "limit", "protected",
                                                           "engine", "helper", "not_own", "unknown", "cooldown",
                                                           "refusals"))
    assert brain_act.REFUSED_WINDOW == 60


def test_times_come_as_the_boxs_local_clock_with_its_offset(tmp_path, conn, monkeypatch):
    """An audit row's epoch time is shown on the box's local clock with its offset, not as UTC."""
    monkeypatch.setenv("TZ", "Etc/GMT-3")
    time.tzset()
    try:
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, 'user', 'brain.mode', 'x')",
                     (1795905646,))
        [e] = [e for e in call("events", ctx(tmp_path, conn=conn))["events"] if e["time"] == 1795905646]
        assert e["local_time"] == "2026-11-29 01:40:46 +0300"
        live = [{"id": 2, "kind": "block_ip", "target": "198.51.100.7", "created_at": 1795905646,
                 "expires_at": 1795907446, "seconds_left": 300, "actor": "brain:b", "reason": "", "released_at": None}]
        out = call("actions", ctx(tmp_path, Priv(actions_status=(0, {"live": live, "recent": []}))))
        assert out["live"][0]["created_local"] == "2026-11-29 01:40:46 +0300"
        assert out["live"][0]["expires_local"] == "2026-11-29 02:10:46 +0300" and "released_local" not in out["live"][0]
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_the_protected_match_looks_at_every_responder(monkeypatch):
    out_ = {"available": True, "updated": 1_795_599_990, "window_s": 600, "origins": [
        {"origin": "192.0.2.140", "responders": 41, "ports": 1, "max_responder_ports": 1, "conns": 81, "failed": 81,
         "top_responders": [f"192.0.2.{i}" for i in range(2, 12)], "capped": False, "last_at": 1_795_599_980,
         "responder_list": [f"192.0.2.{i}" for i in range(2, 42)] + ["192.0.2.200"],
         "failed_minutes": [[1_795_599_900, 81]]}]}
    monkeypatch.setattr(mcp, "protected_by_mac", lambda ctx, cfg, which="protected": set())
    from swirlgate.addons import suricata_alerts
    import ipaddress
    monkeypatch.setattr(suricata_alerts, "protected_networks", lambda cfg: [ipaddress.ip_network("192.0.2.200/32")])
    from swirlgate import config
    from tests.conftest import EXAMPLE
    cfg = config.loads(EXAMPLE.read_text())[0]
    ctx = type("C", (), {"clock": lambda self: 1_795_600_000.0, "running": lambda self: cfg})()
    monkeypatch.setattr(mcp, "_helper", lambda c, verb: out_)
    monkeypatch.setattr(mcp, "_zeek_on", lambda cfg: True)
    res = mcp._scans(ctx, {})
    [o] = res["origins"]
    assert o["protected_responders"] == ["192.0.2.200"] and o["failed_minutes"] == [[1_795_599_900, 81]]

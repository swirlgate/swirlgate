"""The Status page's Suricata and Zeek cards: the minute timer's incremental reader and summary."""
import json
import os
import stat
import subprocess
import time

from swirlgate import addon_summary as A

NOW = 1795600000.0


def alert(sev, t=NOW):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000%z", time.localtime(t))
    return json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": "192.0.2.5",
                       "alert": {"severity": sev, "signature": "ET TEST"}}) + "\n"


def stats(packets, drops, rules=53586):
    return json.dumps({"event_type": "stats", "stats": {"capture": {"kernel_packets": packets, "kernel_drops": drops},
                                                       "detect": {"engines": [{"rules_loaded": rules}]}}}) + "\n"


def test_only_what_was_appended_is_read_and_a_half_line_waits(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text("a\nb\nc")
    lines, cur = A.read_appended(f, {})
    assert lines == [b"a", b"b"]
    with f.open("a") as w:
        w.write("\nd\n")
    lines, cur = A.read_appended(f, cur)
    assert lines == [b"c", b"d"]
    f.unlink()
    f.write_text("e\n")                        # rotated: a new inode starts from the top
    assert A.read_appended(f, cur)[0] == [b"e"]


def test_suricata_counts_alerts_by_severity_for_a_day_and_the_drop_share(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text(alert(1, NOW - 2 * 86400) + alert(1) + alert(2) + alert(3) + alert(3) + stats(1000, 0))
    st: dict = {}
    out = A.suricata(st, NOW, eve, tmp_path)
    assert (out["alerts_24h"], out["high"], out["medium"], out["low"]) == (4, 1, 1, 2)
    assert out["drop_pct"] is None and out["rules"] == 53586 and out["running"] is False
    with eve.open("a") as w:
        w.write(stats(3000, 20) + alert(2))
    out = A.suricata(st, NOW + 60, eve, tmp_path)
    assert out["alerts_24h"] == 5 and out["drop_pct"] == 1.0
    assert A.suricata(st, NOW + 86400 + 3600, eve, tmp_path)["alerts_24h"] == 0   # a day later


def test_zeek_counts_the_last_hours_connections_and_the_devices_of_a_day(tmp_path):
    """Devices: local addresses seen in the last 24 h, from known_hosts.log and from every
    connection a local host starts. known_hosts alone logs a host once per day of Zeek's own
    store, so a device seen at 23:00 would drop out after midnight."""
    cur = tmp_path / "current"
    cur.mkdir()
    conn = lambda h, local=True: json.dumps({"ts": NOW, "id.orig_h": h, "local_orig": local}, separators=(",", ":")) + "\n"
    (cur / "conn.log").write_text(conn("192.0.2.5") * 3 + conn("192.0.2.7") + conn("198.51.100.1", False))
    (cur / "known_hosts.log").write_text(json.dumps({"ts": NOW, "host": "192.0.2.5"}) + "\n"
                                         + json.dumps({"ts": NOW, "host": "192.0.2.6"}) + "\n")
    st: dict = {}
    out = A.zeek(st, NOW, tmp_path, tmp_path)
    assert out["connections_1h"] == 5 and out["hosts_24h"] == 3 and out["log_bytes"] > 0   # .5 .6 .7, not the remote
    with (cur / "conn.log").open("a") as w:
        w.write(conn("192.0.2.5") * 3)
    assert A.zeek(st, NOW + 120, tmp_path, tmp_path)["connections_1h"] == 8
    later = A.zeek(st, NOW + 3600 + 180, tmp_path, tmp_path)
    assert later["connections_1h"] == 0 and later["hosts_24h"] == 3       # still within the day
    with (cur / "conn.log").open("a") as w:
        w.write(json.dumps({"ts": NOW + 86000, "id.orig_h": "192.0.2.5", "local_orig": True}) + "\n")
    assert A.zeek(st, NOW + 86400 + 60, tmp_path, tmp_path)["hosts_24h"] == 1   # only .5 was seen again


def test_the_summary_is_world_readable_and_carries_no_addresses(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text(alert(1))
    (tmp_path / "zeek/current").mkdir(parents=True)
    (tmp_path / "zeek/current/known_hosts.log").write_text(json.dumps({"ts": NOW, "host": "192.0.2.77"}) + "\n")
    summary, cursor = tmp_path / "s.json", tmp_path / "c.json"
    A.update(NOW, cursor, summary, eve, tmp_path / "zeek", tmp_path)
    assert stat.S_IMODE(os.stat(summary).st_mode) == 0o644 and stat.S_IMODE(os.stat(cursor).st_mode) == 0o600
    text = summary.read_text()
    assert "192.0.2" not in text                                    # rule names yes, addresses never
    data = A.read(summary)
    assert data["suricata"]["high"] == 1 and data["zeek"]["hosts_24h"] == 1
    assert A.read(tmp_path / "missing.json") == {}


def test_no_add_on_logs_no_sections(tmp_path):
    out = A.update(NOW, tmp_path / "c.json", tmp_path / "s.json", tmp_path / "none.json", tmp_path / "nz", tmp_path)
    assert "suricata" not in out and "zeek" not in out


def test_alerts_are_also_counted_per_rule_for_a_day(tmp_path):
    eve = tmp_path / "eve.json"
    a = lambda sid, sev, t=NOW: json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000%z", time.localtime(t)),
                                           "event_type": "alert", "alert": {"signature_id": sid, "severity": sev,
                                           "signature": f"RULE {sid}", "category": "Misc"}}) + "\n"
    eve.write_text(a(1, 3) * 3 + a(2, 1) + a(3, 2, NOW - 2 * 86400))
    st: dict = {}
    out = A.suricata(st, NOW, eve, tmp_path)
    assert [(r["sid"], r["count"], r["severity"]) for r in out["by_rule"]] == [(1, 3, 3), (2, 1, 1)]
    assert out["by_rule"][0]["signature"] == "RULE 1"
    assert A.suricata(st, NOW + 86400 + 3600, eve, tmp_path)["by_rule"] == []


def test_an_alert_without_a_severity_is_low_and_its_rule_s_severity_is_unknown(tmp_path):
    from swirlgate.addons.suricata_rules import severe
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000%z", time.localtime(NOW)),
                               "event_type": "alert", "alert": {"signature_id": 7, "signature": "SURICATA x",
                                                                "category": "Potentially Bad Traffic"}}) + "\n")
    out = A.suricata({}, NOW, eve, tmp_path)
    assert (out["alerts_24h"], out["low"]) == (1, 1)
    assert out["by_rule"][0]["severity"] is None and severe(out["by_rule"][0])


# --- the CrowdSec section ------------------------------------------------------------------

def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


CS_ANSWERS = {
    "cscli decisions list -o json": [
        {"origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "scope": "Ip", "value": "192.0.2.9"},
        {"origin": "cscli", "scope": "Ip", "value": "198.51.100.5"},
        {"origin": "console", "scope": "Ip", "value": "203.0.113.4"},
        {"origin": "CAPI", "scope": "Ip", "value": "203.0.113.7"}],                 # community: not local
    "cscli alerts list --since 24h --limit 0 -o json": [
        {"scenario": "crowdsecurity/ssh-bf", "events_count": 6, "created_at": iso(NOW - 60)},
        # cscli's nanosecond fractions
        {"scenario": "crowdsecurity/ssh-bf", "events_count": 4, "created_at": iso(NOW - 3600)[:-1] + ".123456789Z"},
        {"scenario": "crowdsecurity/http-probing", "created_at": iso(NOW - 7200)},
        {"scenario": "crowdsecurity/http-probing", "created_at": iso(NOW - 2 * 86400)}],   # older: out
    "cscli metrics -o json": {"decisions": {
        "firehol_greensnow": {"lists": {"ban": 1805}},
        "tor_exit_example": {"lists": {"ban": 41}},
        "ssh:bruteforce": {"CAPI": {"ban": 12608}},
        "crowdsecurity/ssh-bf": {"crowdsec": {"ban": 3}}}},
    "cscli bouncers list -o json": [{"name": "nftables", "last_pull": iso(NOW - 20)},
                                    {"name": "unused-bouncer"}],
}


class CsRun:
    """A fake `run`: systemctl and cscli answered from dicts, every argv kept; a prefix in `fail`
    makes that call exit 1."""

    def __init__(self, answers=None, engine="active", bouncer="active", fail=()):
        self.calls, self.engine, self.bouncer, self.fail = [], engine, bouncer, fail
        self.answers = CS_ANSWERS if answers is None else answers

    def __call__(self, argv):
        self.calls.append(list(argv))
        key = " ".join(argv)
        if key == "systemctl is-active crowdsec.service":
            return subprocess.CompletedProcess(argv, 0, self.engine + "\n", "")
        if key == "systemctl is-active crowdsec-firewall-bouncer.service":
            return subprocess.CompletedProcess(argv, 0, self.bouncer + "\n", "")
        if any(key.startswith(f) for f in self.fail):
            return subprocess.CompletedProcess(argv, 1, "", "unable to connect to the Local API\n")
        return subprocess.CompletedProcess(argv, 0, json.dumps(self.answers[key]) if key in self.answers else "", "")


def crowdsec_box(tmp_path, section=True):
    (tmp_path / "usr/bin").mkdir(parents=True, exist_ok=True)
    (tmp_path / "usr/bin/cscli").write_text("")
    (tmp_path / "etc/swirlgate").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text('[crowdsec]\ncommunity = "share"\n' if section else "")


def cs_update(tmp_path, run, eve=None):
    return A.update(NOW, tmp_path / "c.json", tmp_path / "s.json", eve or tmp_path / "none.json", tmp_path / "nz",
                    tmp_path, run=run)


def test_crowdsec_section_keeps_counts_only(tmp_path):
    crowdsec_box(tmp_path)
    out = cs_update(tmp_path, CsRun())["crowdsec"]
    assert out == {"running": True, "bouncer": True, "banned": 12608 + 1805 + 41 + 2 + 1,
                   "community": 12608 + 1805 + 41, "console": 1, "local": 2, "alerts_24h": 3,
                   "top_scenario": {"name": "crowdsecurity/ssh-bf", "count": 2}, "lists": 2, "error": None}
    text = (tmp_path / "s.json").read_text()
    assert "192.0.2" not in text and "198.51.100" not in text and "203.0.113" not in text   # no addresses


def test_crowdsec_engine_down_asks_no_cscli(tmp_path):
    crowdsec_box(tmp_path)
    r = CsRun(engine="inactive")
    out = cs_update(tmp_path, r)["crowdsec"]
    assert out["running"] is False and out["banned"] is None and "inactive" in out["error"]
    assert not any(c[0] == "cscli" for c in r.calls)     # with the engine down every cscli call retries for minutes


def test_crowdsec_bouncer_unit_down_is_not_enforcing(tmp_path):
    crowdsec_box(tmp_path)
    out = cs_update(tmp_path, CsRun(bouncer="inactive"))["crowdsec"]
    assert out["running"] is True and out["bouncer"] is False and out["banned"] == 14457


def test_crowdsec_bouncer_stale_pull_is_not_enforcing(tmp_path):
    crowdsec_box(tmp_path)
    stale = dict(CS_ANSWERS, **{"cscli bouncers list -o json": [{"name": "nftables", "last_pull": iso(NOW - 301)}]})
    out = cs_update(tmp_path, CsRun(stale))["crowdsec"]
    assert out["running"] is True and out["bouncer"] is False
    none = dict(CS_ANSWERS, **{"cscli bouncers list -o json": []})
    assert cs_update(tmp_path, CsRun(none))["crowdsec"]["bouncer"] is False


def test_crowdsec_one_failing_call_keeps_the_rest_and_the_other_sections(tmp_path):
    crowdsec_box(tmp_path)
    eve = tmp_path / "eve.json"
    eve.write_text(alert(1))
    out = cs_update(tmp_path, CsRun(fail=("cscli metrics",)), eve)
    c = out["crowdsec"]
    assert c["community"] is None and c["lists"] is None and c["banned"] is None
    assert c["local"] == 2 and c["alerts_24h"] == 3 and c["bouncer"] is True
    assert c["error"] == "metrics: unable to connect to the Local API"
    assert out["suricata"]["alerts_24h"] == 1


def test_crowdsec_a_run_that_raises_still_writes_the_summary(tmp_path):
    crowdsec_box(tmp_path)
    eve = tmp_path / "eve.json"
    eve.write_text(alert(1))

    def boom(argv):
        raise RuntimeError("unexpected")
    out = cs_update(tmp_path, boom, eve)
    assert out["crowdsec"]["running"] is False and out["suricata"]["alerts_24h"] == 1
    assert A.read(tmp_path / "s.json")["crowdsec"]["error"]


def test_crowdsec_absent_section_or_not_installed_no_section_no_call(tmp_path):
    crowdsec_box(tmp_path, section=False)
    r = CsRun()
    assert "crowdsec" not in cs_update(tmp_path, r) and r.calls == []
    crowdsec_box(tmp_path)
    (tmp_path / "usr/bin/cscli").unlink()                   # [crowdsec] on, the add-on not installed
    assert "crowdsec" not in cs_update(tmp_path, r) and r.calls == []


def test_crowdsec_never_makes_the_network_calls(tmp_path):
    crowdsec_box(tmp_path)
    r = CsRun()
    cs_update(tmp_path, r)
    assert r.calls == [["systemctl", "is-active", "crowdsec-firewall-bouncer.service"],
                       ["systemctl", "is-active", "crowdsec.service"],
                       ["cscli", "decisions", "list", "-o", "json"],
                       ["cscli", "alerts", "list", "--since", "24h", "--limit", "0", "-o", "json"],
                       ["cscli", "metrics", "-o", "json"],
                       ["cscli", "bouncers", "list", "-o", "json"]]
    flat = [" ".join(c) for c in r.calls]
    assert not any("capi" in c or "console status" in c or " -a" in c or "--all" in c for c in flat)
    from swirlgate.addons import crowdsec_status
    assert ("alerts", ["cscli", "alerts", "list", "-o", "json"]) in crowdsec_status.PARTS   # the page's call unchanged


def test_crowdsec_alert_count_does_not_stop_at_50(tmp_path):
    """cscli's default list limit is 50; the card asks with --limit 0, so 120 alerts in the window are 120."""
    crowdsec_box(tmp_path)
    many = [{"scenario": "crowdsecurity/ssh-bf", "created_at": iso(NOW - 60 * i)} for i in range(120)]
    many.append({"scenario": "crowdsecurity/ssh-bf", "created_at": iso(NOW - 2 * 86400)})   # outside: the guard
    answers = dict(CS_ANSWERS, **{"cscli alerts list --since 24h --limit 0 -o json": many})
    out = cs_update(tmp_path, CsRun(answers))["crowdsec"]
    assert out["alerts_24h"] == 120 and out["top_scenario"] == {"name": "crowdsecurity/ssh-bf", "count": 120}


# --- the inside scan, from conn.log ----------------------------------------------------------

SCANNER = "192.0.2.140"


def conn_rec(orig, resp, port, state="S0", t=NOW, resp_bytes=0, local_resp=True, local_orig=True):
    """One conn.log line as Zeek writes it (JSON, base/protocols/conn's field names)."""
    return json.dumps({"ts": t, "uid": "C1", "id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp,
                       "id.resp_p": port, "proto": "tcp", "conn_state": state, "local_orig": local_orig,
                       "local_resp": local_resp, "orig_bytes": 0, "resp_bytes": resp_bytes},
                      separators=(",", ":")) + "\n"


def zeek_logs(tmp_path, text):
    cur = tmp_path / "zeek/current"
    cur.mkdir(parents=True, exist_ok=True)
    with (cur / "conn.log").open("a") as w:
        w.write(text)


def run_scans(tmp_path, now=NOW):
    A.update(now, tmp_path / "c.json", tmp_path / "s.json", tmp_path / "none.json", tmp_path / "zeek", tmp_path)
    return json.loads((tmp_path / "zeek-scans.json").read_text())


def origin(data, addr):
    return next((o for o in data["origins"] if o["origin"] == addr), None)


def test_scans_a_sweep_of_the_24_is_one_origin_with_many_responders_mostly_failed(tmp_path):
    """A `nmap -sS` over the /24: closed ports answer RST (REJ), silent hosts nothing, an open
    port the scanner resets itself (RSTO, no data)."""
    sweep = "".join(conn_rec(SCANNER, f"192.0.2.{i}", 443, "S0" if i % 2 else "REJ") for i in range(1, 255) if i != 140)
    host = "".join(conn_rec(SCANNER, "192.0.2.10", p, "REJ") for p in range(1, 101)) + conn_rec(SCANNER, "192.0.2.10", 22, "RSTO")
    zeek_logs(tmp_path, sweep + host)
    data = run_scans(tmp_path)
    assert data["window_s"] == 600 and data["updated"] == int(NOW)
    o = origin(data, SCANNER)
    assert (o["responders"], o["conns"], o["failed"]) == (253, 354, 354)
    assert o["max_responder_ports"] == 101 and o["ports"] == 101            # 1-100 and 443 on .10
    assert o["top_responders"][0] == "192.0.2.10" and len(o["top_responders"]) == 10 and o["capped"] is False
    assert set(o) == {"origin", "responders", "ports", "max_responder_ports", "conns", "failed", "top_responders",
                      "capped", "last_at", "responder_list", "failed_minutes"}
    assert o["last_at"] == int(NOW)          # the newest connection's second, never later than now


def test_scans_last_at_is_the_newest_connections_second(tmp_path):
    """A scan that stopped keeps its counts in the window, but its last_at stays put.
    It is the newest connection's own second, not the end of its minute: a change made 30 s after the
    scan stopped, inside the same minute, must count as later than the evidence."""
    old = "".join(conn_rec(SCANNER, f"192.0.2.{i}", 443, t=NOW - 300 - i + 0.7) for i in range(1, 30))
    zeek_logs(tmp_path, old)
    o = origin(run_scans(tmp_path), SCANNER)
    assert o["last_at"] == int(NOW - 301 + 0.7) and o["last_at"] < (int((NOW - 301) // 60) + 1) * 60


def test_scans_a_minute_written_by_an_older_version_gives_no_time(tmp_path):
    """A minute recorded by an older version (the end of its minute, or the newest connection of any kind)
    may hold ordinary traffic: such a minute gives no time, so the agent cannot take it for evidence newer
    than a person's decision (it cannot tell, and the decision stands)."""
    minute = int((NOW - 120) // 60)
    state = {"scan": {SCANNER: {str(minute): {"c": 30, "f": 30, "r": {"192.0.2.9": [30, [443]]}, "x": False}}}}
    assert origin(A.scans(state, NOW), SCANNER)["last_at"] is None
    state["scan"][SCANNER][str(minute)]["t"] = minute * 60 + 7
    assert origin(A.scans(state, NOW), SCANNER)["last_at"] is None


def test_scans_normal_browsing_does_not_count_and_established_is_not_failed(tmp_path):
    """Connections to the internet are not about the house; to local hosts, an answered one (SF), an RSTO that
    carried data and an OTH with a reply are not failures."""
    web = "".join(conn_rec("192.0.2.5", f"198.51.100.{i}", 443, "S0", local_resp=False) for i in range(1, 60))
    nas = (conn_rec("192.0.2.5", "192.0.2.3", 445, "SF", resp_bytes=900) * 5
           + conn_rec("192.0.2.5", "192.0.2.3", 445, "RSTO", resp_bytes=1200)
           + conn_rec("192.0.2.5", "192.0.2.1", 53, "OTH", resp_bytes=80)
           + conn_rec("192.0.2.5", "192.0.2.1", 53, "OTH"))
    outside = conn_rec("203.0.113.9", "192.0.2.3", 22, "S0", local_orig=False) * 20
    zeek_logs(tmp_path, web + nas + outside)
    data = run_scans(tmp_path)
    o = origin(data, "192.0.2.5")
    assert (o["responders"], o["conns"], o["failed"], o["ports"]) == (2, 8, 1, 2)
    assert origin(data, "203.0.113.9") is None and len(data["origins"]) == 1      # non-local origins: ignored
    assert "198.51.100" not in json.dumps(data)


def test_scans_the_box_itself_is_never_an_origin(tmp_path):
    """Its DHCP offers and answers to many clients look like a sweep; its own address is no scanner."""
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text('[[network]]\nname = "lan"\naddress = "192.0.2.1/24"\n')
    zeek_logs(tmp_path, "".join(conn_rec("192.0.2.1", f"192.0.2.{i}", 68) for i in range(100, 140))
              + "".join(conn_rec(SCANNER, f"192.0.2.{i}", 80) for i in range(1, 20)))
    data = run_scans(tmp_path)
    assert origin(data, "192.0.2.1") is None and origin(data, SCANNER)["responders"] == 19


def test_scans_the_window_ages_out(tmp_path):
    zeek_logs(tmp_path, "".join(conn_rec(SCANNER, f"192.0.2.{i}", 80, t=NOW - 30) for i in range(1, 21)))
    assert origin(run_scans(tmp_path), SCANNER)["responders"] == 20
    zeek_logs(tmp_path, conn_rec(SCANNER, "192.0.2.50", 80, t=NOW + 300))
    assert origin(run_scans(tmp_path, NOW + 300), SCANNER)["responders"] == 21     # still inside 10 minutes
    assert origin(run_scans(tmp_path, NOW + 660), SCANNER)["responders"] == 1      # the first minute is gone
    assert run_scans(tmp_path, NOW + 1000)["origins"] == []
    zeek_logs(tmp_path, conn_rec(SCANNER, "192.0.2.51", 80, t=NOW))                # logged late: already outside
    assert run_scans(tmp_path, NOW + 1060)["origins"] == []


def test_scans_the_file_is_0640_holds_at_most_50_origins_busiest_first_and_goes_with_zeek(tmp_path):
    lines = "".join(conn_rec(f"192.0.2.{i}", "192.0.2.1", 53) for i in range(10, 70))
    lines += "".join(conn_rec(SCANNER, f"192.0.2.{i}", 22) for i in range(1, 30))
    zeek_logs(tmp_path, lines)
    data = run_scans(tmp_path)
    assert stat.S_IMODE(os.stat(tmp_path / "zeek-scans.json").st_mode) == 0o640
    assert len(data["origins"]) == 50 and data["truncated"] is True
    assert data["origins"][0]["origin"] == SCANNER
    assert "192.0.2" not in (tmp_path / "s.json").read_text()                 # the world-readable summary: still none
    (tmp_path / "zeek/current/conn.log").unlink()
    (tmp_path / "zeek/current").rmdir()
    A.update(NOW + 60, tmp_path / "c.json", tmp_path / "s.json", tmp_path / "none.json", tmp_path / "zeek", tmp_path)
    assert not (tmp_path / "zeek-scans.json").exists()                         # no Zeek, no file


def test_scans_a_full_port_scan_is_capped_not_unbounded(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "SCAN_PAIRS", 100)
    monkeypatch.setattr(A, "SCAN_RESPONDERS", 20)
    zeek_logs(tmp_path, "".join(conn_rec(SCANNER, "192.0.2.10", p, "REJ") for p in range(1, 400))
              + "".join(conn_rec(SCANNER, f"192.0.2.{i}", 80) for i in range(20, 60)))
    o = origin(run_scans(tmp_path), SCANNER)
    assert o["capped"] is True and o["max_responder_ports"] == 100 and o["responders"] == 20
    assert o["conns"] == 399 + 40 and o["failed"] == o["conns"]             # the counts stay exact


def test_ordinary_traffic_after_a_scan_does_not_move_its_time():
    """The scan stopped; lookups at the box, a DHCP release to it (UDP, no answer) and an HTTP GET
    that was answered came later. last_at stays the scan's own newest unanswered connection."""
    box = frozenset({"192.0.2.1"})
    scan: dict = {}
    for i in range(2, 40):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{i}", 443, "S0", t=NOW - 120)), NOW, box)
    for ev in (conn_rec(SCANNER, "192.0.2.1", 53, "SF", t=NOW - 20, resp_bytes=80),        # dig at the box
               conn_rec(SCANNER, "192.0.2.1", 67, "S0", t=NOW - 15),                     # DHCP release
               conn_rec(SCANNER, "192.0.2.201", 80, "SF", t=NOW - 10, resp_bytes=900)):  # an answered GET
        A._scan_add(scan, json.loads(ev), NOW, box)
    o = origin(A.scans({"scan": scan}, NOW), SCANNER)
    assert o["last_at"] == int(NOW - 120) and o["conns"] == 41
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.77", 22, "REJ", t=NOW - 5)), NOW, box)   # it scans again
    assert origin(A.scans({"scan": scan}, NOW), SCANNER)["last_at"] == int(NOW - 5)


def test_a_minute_record_without_a_failed_connection_has_no_time():
    minute = int((NOW - 120) // 60)
    quiet = {SCANNER: {str(minute): {"c": 3, "f": 0, "r": {"192.0.2.9": [3, [80]]}, "x": False, "v": 2}}}
    assert origin(A.scans({"scan": quiet}, NOW), SCANNER)["last_at"] is None


def test_a_scan_of_the_box_itself_has_its_time_its_services_do_not():
    """Nmap -sS at the box only: the box counts as the scan's responder and the scan has a time.
    Refused/unanswered connections to the box's own ports it does not serve are scan evidence; a DHCP release
    or a dropped lookup to it are not."""
    box = frozenset({"192.0.2.1"})
    scan: dict = {}
    for p in (21, 23, 25, 110, 139, 445, 3389, 5900, 8080, 9100):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.1", p, "REJ", t=NOW - 30)), NOW, box)
    assert origin(A.scans({"scan": scan}, NOW), SCANNER)["last_at"] == int(NOW - 30)
    for p in (67, 53, 123):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.1", p, "S0", t=NOW - 5)), NOW, box)
    assert origin(A.scans({"scan": scan}, NOW), SCANNER)["last_at"] == int(NOW - 30)

def test_every_responder_is_listed_and_the_failed_connections_per_minute():
    """Forty hosts probed twice and the protected host once: the protected host is not among the top ten
    responders, but every responder is listed (the firewall's match uses the list).
    The unanswered connections are counted per minute, so the agent counts what a scan did after a person's change."""
    scan: dict = {}
    for i in range(2, 42):
        for _ in range(2):
            A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{i}", 443, "S0", t=NOW - 130)), NOW)
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.200", 443, "REJ", t=NOW - 10)), NOW)
    o = origin(A.scans({"scan": scan}, NOW), SCANNER)
    assert "192.0.2.200" not in o["top_responders"] and "192.0.2.200" in o["responder_list"]
    m1, m2 = int((NOW - 130) // 60) * 60, int((NOW - 10) // 60) * 60
    # a fourth number, the inside hosts first reached in that minute (40, then 192.0.2.200)
    assert o["failed_minutes"] == [[m1, 80, int(NOW - 130), 40], [m2, 1, int(NOW - 10), 1]]


def test_lookups_at_the_box_are_not_counted_in_the_scan_minutes():
    """One stray unanswered connection to a peer and ten lookups at the box that the resolver dropped
    (UDP, S0 to port 53): only scan evidence counts in `failed_minutes` (1). The window's `failed`
    (the signal's share) still counts all 11."""
    box = frozenset({"192.0.2.1"})
    scan: dict = {}
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.77", 9100, "S0", t=NOW - 50)), NOW, box)
    for i in range(10):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.1", 53, "S0", t=NOW - 45 + i)), NOW, box)
    o = origin(A.scans({"scan": scan}, NOW, box), SCANNER)
    assert sum(m[1] for m in o["failed_minutes"]) == 1 and o["failed"] == 11
    assert sum(m[3] for m in o["failed_minutes"]) == 1        # the peer; the box's own address is no new host


def test_the_box_service_ports_come_from_the_running_configuration(tmp_path):
    """The box's service ports are the ports every device uses at its gateway plus what the configuration
    serves; a probe of a port the box does not serve (51820, 1194, 500/4500, 3128, 443 unless configured) gets
    a time."""
    assert A.box_service_ports(tmp_path) == A.BOX_SERVICE_PORTS            # no configuration: the fixed ones
    assert not {443, 51820, 1194, 500, 4500, 3128} & A.BOX_SERVICE_PORTS
    conf = tmp_path / "etc/swirlgate"
    conf.mkdir(parents=True)
    (conf / "swirlgate.toml").write_text('[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "vpn"\n'
                                         'listen_port = 51999\n\n[openvpn]\nport = 1195\n\n[brain]\n')
    served = A.box_service_ports(tmp_path)
    assert {51999, 1195, 3128} <= served and not {500, 4500, 1194, 9100, 10099} & served
    from swirlgate.modules import metrics
    assert A.METRICS_PORTS == metrics.PORTS
    box = frozenset({"192.0.2.1"})
    scan: dict = {}
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.1", 4500, "S0", t=NOW - 30)), NOW, box, served)
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.1", 51999, "S0", t=NOW - 5)), NOW, box, served)
    assert origin(A.scans({"scan": scan}, NOW, box), SCANNER)["last_at"] == int(NOW - 30)   # 4500 is not served


def test_no_number_of_lower_addresses_pushes_a_protected_host_out():
    """The responder list holds every responder: however many lower addresses are probed after a protected
    host, it is never pushed out of the list the firewall's protected match reads."""
    scan: dict = {}
    A._scan_add(scan, json.loads(conn_rec("10.20.0.9", "10.20.9.5", 445, t=NOW - 500)), NOW)
    for i in range(1100):
        A._scan_add(scan, json.loads(conn_rec("10.20.0.9", f"10.20.{i // 250}.{1 + i % 250}", 445,
                                              t=NOW - 400 + (i % 120))), NOW)
    o = origin(A.scans({"scan": scan}, NOW), "10.20.0.9")
    assert o["responders"] == len(o["responder_list"]) > 1024 and "10.20.9.5" in o["responder_list"]
    assert A.SCAN_LIST >= A.SCAN_RESPONDERS * (A.SCAN_WINDOW // 60)        # what the window can hold


def test_first_reached_is_counted_against_the_hour_not_the_window():
    """The same five hosts every minute, answered: counted once each in the hour, not again when their minute
    becomes the oldest of the window. A host not reached for an hour counts again."""
    box = frozenset({"192.0.2.1"})
    scan: dict = {}
    for k in range(25):
        t = NOW + 60 * k
        for j in range(5):
            A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{20 + j}", 445, "SF", t=t, resp_bytes=900)), t, box)
        scan = A._scan_trim(scan, t)
        o = origin(A.scans({"scan": scan}, t, box), SCANNER)
        reached = sum(m[3] for m in o["failed_minutes"])
        assert reached <= 5 and (reached == 0 if k >= 12 else True), k   # never more than the five, once
    t = NOW + 60 * 25 + 3700
    A._scan_add(scan, json.loads(conn_rec(SCANNER, "192.0.2.20", 445, "SF", t=t, resp_bytes=900)), t, box)
    scan = A._scan_trim(scan, t)
    assert [m[3] for m in origin(A.scans({"scan": scan}, t, box), SCANNER)["failed_minutes"]] == [1]


def test_the_scans_file_lists_at_most_its_total_of_responders(monkeypatch):
    monkeypatch.setattr(A, "SCAN_LIST_TOTAL", 50)
    scan: dict = {}
    for o, n in (("192.0.2.140", 40), ("192.0.2.141", 30)):
        for i in range(n):
            A._scan_add(scan, json.loads(conn_rec(o, f"198.18.{i // 200}.{i % 200 + 1}", 445, t=NOW - 30)), NOW)
    out = A.scans({"scan": scan}, NOW)
    a, b = origin(out, "192.0.2.140"), origin(out, "192.0.2.141")
    assert len(a["responder_list"]) == 40 and "responder_list_cut" not in a
    assert len(b["responder_list"]) == 10 and b["responder_list_cut"] is True


def test_the_hour_memory_outlives_a_quiet_origin():
    """An origin quiet for longer than the window keeps its memory for the hour, so its usual hosts
    are not 'first reached' again."""
    scan: dict = {}
    for j in range(10):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{20 + j}", 445, "SF", t=NOW, resp_bytes=900)), NOW)
    t = NOW + 11 * 60
    scan = A._scan_trim(scan, t)
    assert SCANNER in scan and len(scan[SCANNER][A.SEEN]) == 10
    for j in range(10):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{20 + j}", 445, "SF", t=t, resp_bytes=900)), t)
    assert sum(m[3] for m in origin(A.scans({"scan": scan}, t), SCANNER)["failed_minutes"]) == 0


def test_an_origin_whose_memory_went_counts_nothing_as_first_reached_for_the_hour(monkeypatch):
    """Past REACH_ORIGINS quiet origins the oldest keep only when their memory went; for the hour
    after, nothing they reach is 'first reached' (unknown, not new); their unanswered connections still count."""
    monkeypatch.setattr(A, "REACH_ORIGINS", 1)
    scan: dict = {}
    for o in ("192.0.2.140", "192.0.2.141"):
        for h in ("192.0.2.20", "192.0.2.21"):        # (two hosts each: an origin with one keeps no memory)
            A._scan_add(scan, json.loads(conn_rec(o, h, 445, "SF", t=NOW + (o[-1] == "1") * 30, resp_bytes=900)),
                        NOW + 60)
    t = NOW + 13 * 60                                       # both quiet past the window, .141 the more recent
    scan = A._scan_trim(scan, t)
    assert scan["192.0.2.140"] == {A.LOST: int(NOW // 60)} and A.SEEN in scan["192.0.2.141"]
    for i in range(12):
        A._scan_add(scan, json.loads(conn_rec("192.0.2.140", f"192.0.2.{50 + i}", 445, "SF", t=t, resp_bytes=900)), t)
    A._scan_add(scan, json.loads(conn_rec("192.0.2.140", "192.0.2.99", 445, "S0", t=t)), t)
    rows = origin(A.scans({"scan": scan}, t), "192.0.2.140")["failed_minutes"]
    assert sum(m[3] for m in rows) == 0 and sum(m[1] for m in rows) == 1


def test_the_memory_bound_costs_little_per_host():
    """Past REACH_KEEP hosts the oldest is dropped in O(1): 20,000 new hosts in a minute stay cheap."""
    import time as _t
    scan: dict = {}
    start = _t.process_time()
    for i in range(20000):
        A._scan_add(scan, {"local_orig": True, "local_resp": True, "id.orig_h": SCANNER,
                           "id.resp_h": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "id.resp_p": 445,
                           "ts": NOW - 5, "conn_state": "S0", "resp_bytes": 0}, NOW)
    assert len(scan[SCANNER][A.SEEN]) == A.REACH_KEEP and _t.process_time() - start < 2.0


def test_protected_hosts_are_listed_before_the_cut(tmp_path, monkeypatch):
    """The timer puts the protected hosts it knows (address, prefix, a protected MAC's reservation or lease)
    first in the list, so a cut keeps them, and the list says it was cut."""
    monkeypatch.setattr(A, "SCAN_LIST_TOTAL", 20)
    conf = tmp_path / "etc/swirlgate"
    conf.mkdir(parents=True)
    (conf / "swirlgate.toml").write_text('[actions]\nprotected = ["198.18.9.200", "02:00:5e:00:53:01"]\n\n'
                                         '[[host]]\nname = "nas"\nmac = "02:00:5e:00:53:01"\nip = "198.18.9.201"\n')
    nets = A.protected_networks(tmp_path)
    scan: dict = {}
    for i in range(40):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, f"198.18.0.{1 + i}", 445, t=NOW - 30)), NOW)
    for prot in ("198.18.9.200", "198.18.9.201"):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, prot, 445, t=NOW - 20)), NOW)
    o = origin(A.scans({"scan": scan}, NOW, frozenset(), nets), SCANNER)
    assert o["responder_list"][:2] == ["198.18.9.200", "198.18.9.201"] and o["responder_list_cut"] is True
    assert len(o["responder_list"]) == 20



def test_spoofed_one_packet_origins_push_no_known_device_out(tmp_path, monkeypatch, capsys):
    """A scanner spoofs 300 one-packet local sources: they keep no memory, and a device with a lease is
    never pushed out by unknown origins; a memory that is lost is written to the journal."""
    monkeypatch.setattr(A, "REACH_ORIGINS", 2)
    leases = tmp_path / "var/lib/swirlgate"
    leases.mkdir(parents=True)
    (leases / "dnsmasq.leases").write_text(f"1795609999 02:00:5e:00:53:8c {SCANNER} a *\n")
    known = A.known_addresses(tmp_path)
    assert SCANNER in known
    scan: dict = {}
    for h in range(5):
        A._scan_add(scan, json.loads(conn_rec(SCANNER, f"192.0.2.{20 + h}", 445, "SF", t=NOW, resp_bytes=900)), NOW)
    for i in range(300):                                   # spoofed: one unanswered packet each, later than the device
        A._scan_add(scan, json.loads(conn_rec(f"198.18.{i // 200}.{1 + i % 200}", "192.0.2.30", 445, t=NOW + 60)),
                    NOW + 60)
    for o in ("198.19.0.1", "198.19.0.2", "198.19.0.3"):   # unknown origins with real memories, later still
        for h in (20, 21):
            A._scan_add(scan, json.loads(conn_rec(o, f"192.0.2.{h}", 445, "SF", t=NOW + 90, resp_bytes=9)), NOW + 90)
    scan = A._scan_trim(scan, NOW + 13 * 60, known)
    assert len(scan[SCANNER][A.SEEN]) == 5                 # the known device kept its memory
    assert not any(o.startswith("198.18.") for o in scan)  # one-packet unknown origins: nothing kept
    assert sum(1 for o in scan if A.LOST in scan[o]) == 2 and "is lost" in capsys.readouterr().err


def test_zeek_log_size_counts_the_current_logs_behind_a_link(tmp_path):
    logs = tmp_path / "logs"
    spool = tmp_path / "spool" / "zeek"
    (logs / "2000-01-01").mkdir(parents=True)
    spool.mkdir(parents=True)
    (logs / "2000-01-01" / "conn.00:00:00-01:00:00.log.gz").write_bytes(b"x" * 100)
    (spool / "conn.log").write_text("l\n" * 5)
    (logs / "current").symlink_to(spool)
    out = A.zeek({}, NOW, logs, tmp_path)
    assert out["log_bytes"] == 110
    # a plain `current` directory under the logs is counted once
    (tmp_path / "plain" / "current").mkdir(parents=True)
    (tmp_path / "plain" / "current" / "conn.log").write_text("l\n" * 5)
    assert A.zeek({}, NOW, tmp_path / "plain", tmp_path)["log_bytes"] == 10


def test_a_size_under_a_kibibyte_is_not_printed_as_a_fraction():
    from swirlgate.web.app import TEMPLATES
    size = TEMPLATES.env.filters["bytes"]
    assert (size(0), size(10), size(1023), size(1024), size(1536)) == ("0 B", "10 B", "1023 B", "1.0 KiB", "1.5 KiB")


# --- the capture's missed-packet share over the last hour ---------------------------------------------

def stats_at(t, packets, drops):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000%z", time.localtime(t))
    return json.dumps({"timestamp": ts, "event_type": "stats",
                       "stats": {"capture": {"kernel_packets": packets, "kernel_drops": drops}}}) + "\n"


def run_stats(tmp_path, records, st=None, last=None):
    eve = tmp_path / "eve.json"
    with eve.open("a") as w:
        w.write("".join(stats_at(t, p, d) for t, p, d in records))
    st = {} if st is None else st
    return A.suricata(st, last or records[-1][0], eve, tmp_path), st


def test_the_capture_share_is_the_difference_over_the_window_not_since_start(tmp_path):
    out, _ = run_stats(tmp_path, [(NOW - 3000, 1_000_000, 50_000), (NOW - 1500, 2_000_000, 52_000),
                                  (NOW, 3_000_000, 54_000)])
    assert out["capture"] == {"at": int(NOW), "window_s": 3000, "packets": 2_000_000, "missed": 4000, "pct": 0.2}


def test_a_burst_an_hour_ago_still_shows_while_it_is_inside_the_window_and_then_goes(tmp_path):
    recs = [(NOW - 3500, 0, 0), (NOW - 3400, 1_000_000, 30_000)] + [(NOW - 3400 + 60 * i, 1_000_000 + 1000 * i, 30_000)
                                                                    for i in range(1, 50)]
    out, st = run_stats(tmp_path, recs)
    assert out["capture"]["missed"] == 30_000 and out["capture"]["pct"] > 2.5
    later = A.suricata(st, NOW + 4000, tmp_path / "eve.json", tmp_path)     # nothing new: the burst ages out of the window
    assert "capture" not in later


def test_a_restart_makes_no_negative_numbers(tmp_path):
    out, _ = run_stats(tmp_path, [(NOW - 120, 5_000_000, 100_000), (NOW - 60, 5_100_000, 100_100),
                                  (NOW, 20_000, 10)])      # Suricata restarted: its counters start again
    c = out["capture"]
    assert c["packets"] == 100_000 + 20_000 and c["missed"] == 100 + 10 and c["pct"] >= 0


def test_one_record_is_not_a_window_and_the_inline_mode_has_no_capture_counters(tmp_path):
    out, st = run_stats(tmp_path, [(NOW, 1000, 0)])
    assert "capture" not in out
    eve = tmp_path / "eve.json"
    with eve.open("a") as w:
        w.write(json.dumps({"event_type": "stats", "stats": {"ips": {"accepted": 10, "blocked": 1}}}) + "\n")
    out = A.suricata(st, NOW + 60, eve, tmp_path)
    assert "capture" not in out and "cap" not in st


def sur_with(at, packets=1_000_000, missed=7000, pct=0.7, window=3000):
    return {"capture": {"at": int(at), "window_s": window, "packets": packets, "missed": missed, "pct": pct}}


def test_capture_view_warns_above_the_threshold_only_with_enough_packets_and_a_fresh_reading():
    v = A.capture_view(sur_with(NOW - 5), NOW)
    assert v["warn"] and v["minutes"] == 50 and v["enough"]
    assert not A.capture_view(sur_with(NOW - 5, pct=A.CAPTURE_WARN_PCT), NOW)["warn"]       # the limit itself is fine
    assert not A.capture_view(sur_with(NOW - 5, packets=A.CAPTURE_MIN_PACKETS - 1, pct=50.0), NOW)["warn"]
    assert A.capture_view(sur_with(NOW - A.CAPTURE_FRESH - 1), NOW) is None
    assert A.capture_view({}, NOW) is None and A.capture_view(None, NOW) is None
    assert A.capture_view(sur_with(NOW, pct=-1), NOW) is None
    assert A.capture_view({"capture": {"at": NOW, "packets": "x"}}, NOW) is None

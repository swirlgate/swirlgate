"""The root job that counts for the exporter: each source, and what it does when a source is missing or odd."""
import json
import os
import re
import subprocess

from swirlgate import metrics, metrics_snapshot as S, multiwan
from swirlgate.modules import metrics as module
from swirlgate.watch import WATCH_PATH
from tests.metrics_util import METRICS, SQM, cfg_of

NOW = 1_900_000_000.0
# what the files below hold and no output may: addresses, MACs, names of devices, targets, messages
SECRETS = ("02:00:00:00:10", "192.0.2.", "198.51.100", "203.0.113", "kids-tablet", "nas", "no carrier", "9.9.9.9", "ff:aa")


def put(root, path, text):
    f = root / str(path).lstrip("/")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    return f


def qdisc(dev):
    """`tc -s -j qdisc show dev X` on a shaped uplink."""
    rows = [{"kind": "cake", "handle": "8001:", "dev": dev, "root": True, "refcnt": 2,
             "options": {"bandwidth": 12500000, "diffserv": "besteffort"}, "bytes": 123456, "packets": 900, "drops": 7,
             "overlimits": 5, "requeues": 0, "backlog": 3028, "qlen": 2, "tins": [{"sent_bytes": 1}]},
            {"kind": "ingress", "handle": "ffff:", "dev": dev, "bytes": 9, "drops": 0}]
    return json.dumps(rows)


def tc(argv):
    assert argv[:6] == ["tc", "-s", "-j", "qdisc", "show", "dev"]
    return subprocess.CompletedProcess(argv, 0, qdisc(argv[6]), "")


def multiwan_state(root, updated=NOW - 2):
    put(root, multiwan.SETTINGS, json.dumps({"probe": {"interval": 3}}))
    put(root, multiwan.STATE, json.dumps({"mode": "balance", "updated": updated, "uplinks": [
        {"name": "wan", "device": "up0", "state": "up", "address": "198.51.100.7", "share": 100, "bad": 0,
         "probe": {"ok": True, "target": "9.9.9.9", "method": "icmp", "rtt_ms": 12.5}},
        {"name": "wan2", "device": "up1", "state": "down", "reason": "no carrier", "address": None, "share": 0, "bad": 4,
         "probe": {"ok": False, "target": None, "rtt_ms": None}},
        {"name": "wan3", "device": "up2", "state": "unknown", "share": 0, "bad": 0, "probe": None}]}))


def full_box(tmp_path):
    root = tmp_path / "root"
    put(root, module.SOURCES, module.MODULE.render(cfg_of(METRICS + SQM))[module.SOURCES])
    multiwan_state(root)
    put(root, S.status.LEASE_FILE,
        f"{int(NOW) + 60} 02:00:00:00:10:01 192.0.2.10 kids-tablet ff:aa:01\n"
        f"0 02:00:00:00:10:02 192.0.2.59 nas *\n"
        f"{int(NOW) + 60} 02:00:00:00:10:03 192.0.2.99 * *\n"                 # a static lease outside the pool
        f"{int(NOW) - 60} 02:00:00:00:10:04 192.0.2.11 gone *\n"              # ran out
        f"{int(NOW) + 60} 02:00:00:00:10:05 192.0.2.140 guest-phone *\n"      # a network with no pool in the config
        "duid 00:01:00:01\nnot a lease at all\n")
    put(root, "proc/sys/net/netfilter/nf_conntrack_count", "812\n")
    put(root, "proc/sys/net/netfilter/nf_conntrack_max", "262144\n")
    put(root, "sys/fs/cgroup/system.slice/swirlgate-metrics.service/cgroup.events", "populated 1\nfrozen 0\n")
    w = put(root, WATCH_PATH, json.dumps({"ssh": "ok", "listen": "warn", "updates": "fail", "zeek": "skip"}))
    os.utime(w, (NOW - 600, NOW - 600))
    return root, tc, NOW


def values(samples):
    return {(n, tuple(sorted(labels.items()))): v for n, labels, v in samples}


def test_every_source_on_a_full_box(tmp_path):
    root, run, now = full_box(tmp_path)
    got = values(S.collect(root, run, now))
    up = lambda name, uplink: got.get((f"swirlgate_uplink_{name}", (("uplink", uplink),)))      # noqa: E731
    assert [up("up", u) for u in ("wan", "wan2", "wan3")] == [1, 0, None]             # not known yet: no sample
    assert [up("active", u) for u in ("wan", "wan2", "wan3")] == [1, 0, 0]
    assert up("probe_duration_seconds", "wan") == 0.0125 and up("probe_duration_seconds", "wan2") is None
    assert up("probe_failed_rounds", "wan2") == 4 and up("share_ratio", "wan") == 1
    for way, rate in (("upload", 100_000_000), ("download", 900_000_000)):
        who = (("direction", way), ("network", "wan"))
        assert got["swirlgate_cake_rate_bits_per_second", who] == rate
        assert got["swirlgate_cake_sent_bytes_total", who] == 123456
        assert got["swirlgate_cake_dropped_packets_total", who] == 7 and got["swirlgate_cake_backlog_bytes", who] == 3028
    assert got["swirlgate_conntrack_entries", ()] == 812 and got["swirlgate_conntrack_entries_limit", ()] == 262144
    lan = (("network", "lan"),)
    assert got["swirlgate_dhcp_leases", lan] == 3 and got["swirlgate_dhcp_pool_addresses", lan] == 50
    assert got["swirlgate_dhcp_pool_used_addresses", lan] == 2                         # .10 and .59; the pool is .10-.59
    assert got["swirlgate_addon_unit_up", (("addon", "metrics"), ("unit", "swirlgate-metrics.service"))] == 1
    assert got["swirlgate_addon_unit_up", (("addon", "metrics"), ("unit", "swirlgate-node-exporter.service"))] == 0
    checks = {k[1][0][1]: v for k, v in got.items() if k[0] == "swirlgate_doctor_check_status"}
    assert checks == {"ssh": 0, "listen": 1, "updates": 2} and got["swirlgate_doctor_age_seconds", ()] == 600


def test_one_uplink_is_judged_by_its_device(tmp_path):
    rows = [{"name": "wan", "device": "ppp-wan", "proto": "pppoe"}, {"name": "lte", "device": "up1", "proto": "dhcp"}]
    put(tmp_path, "sys/class/net/ppp-wan/operstate", "unknown\n")
    put(tmp_path, "sys/class/net/up1/operstate", "down\n")
    got = values(S.uplinks(tmp_path, rows, NOW))
    assert got["swirlgate_uplink_up", (("uplink", "wan"),)] == 1 == got["swirlgate_uplink_active", (("uplink", "wan"),)]
    assert got["swirlgate_uplink_up", (("uplink", "lte"),)] == 0


def test_an_uplink_state_nobody_writes_any_more_is_not_repeated(tmp_path):
    multiwan_state(tmp_path, updated=NOW - 4000)
    assert S.uplinks(tmp_path, [], NOW) == []


def test_a_shaper_that_is_not_there_has_no_figures(tmp_path):
    row = [{"network": "wan", "direction": "upload", "device": "up0", "mbit": 100}]

    def missing(argv):
        raise FileNotFoundError("tc")

    def slow(argv):
        raise subprocess.TimeoutExpired(argv, 5)
    answers = [missing, slow, lambda a: subprocess.CompletedProcess(a, 1, "", "Cannot find device"),
               lambda a: subprocess.CompletedProcess(a, 0, '[{"kind":"fq_codel"}]', ""),
               lambda a: subprocess.CompletedProcess(a, 0, "not json", "")]
    assert [S.cake(run, row) for run in answers] == [[]] * len(answers)


def test_an_empty_box_has_no_figures_and_no_error(tmp_path, capsys):
    put(tmp_path, module.SOURCES, json.dumps({"uplinks": [], "cake": [], "pools": [], "addons": []}))
    assert S.collect(tmp_path, tc, NOW) == [] and capsys.readouterr().err == ""


def test_one_odd_source_costs_its_own_figures_only(tmp_path, capsys):
    root, run, now = full_box(tmp_path)
    put(root, multiwan.STATE, json.dumps({"updated": NOW, "uplinks": ["not a row"]}))
    got = {n for n, _, _ in S.collect(root, run, now)}
    assert "swirlgate_uplink_up" not in got and "swirlgate_conntrack_entries" in got
    assert re.fullmatch(r"a source could not be read: \w+\n", capsys.readouterr().err)         # its type, never its text


def test_the_doctor_is_never_run(tmp_path, monkeypatch):
    from swirlgate import doctor
    monkeypatch.setattr(doctor, "run_all", lambda *a, **k: (_ for _ in ()).throw(AssertionError("doctor was run")))
    root, run, now = full_box(tmp_path)
    asked = []
    S.collect(root, lambda argv: asked.append(argv[0]) or run(argv), now)
    assert asked == ["tc", "tc"]


def test_an_addon_that_is_off_or_not_in_the_registry_has_no_gauge(tmp_path):
    assert S.addons(tmp_path, ["no-such"]) == []
    names = {labels["addon"] for _, labels, _ in S.addons(tmp_path, ["suricata", "brain-proxy"])}
    assert names == {"suricata", "brain-proxy"}


def test_what_is_written_is_what_the_exporter_reads(tmp_path):
    f = tmp_path / "run/snapshot.json"
    S.write([("swirlgate_conntrack_entries", {}, 5)], f)
    assert f.stat().st_mode & 0o777 == 0o644
    assert "\nswirlgate_conntrack_entries 5\n" in metrics.page(f)


def test_a_box_without_the_section_is_said_in_one_line(monkeypatch, capsys):
    monkeypatch.setattr(S, "collect", lambda: (_ for _ in ()).throw(FileNotFoundError("x")))
    assert S.main() == 1 and capsys.readouterr().err == "no snapshot: FileNotFoundError\n"

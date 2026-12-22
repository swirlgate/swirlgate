"""The suricata-drops check: the share of packets Suricata's capture missed over the last hour."""
import json

from swirlgate import doctor
from tests.test_doctor import IPS, MINIMAL, hardened_tree, put

NOW = 1795600000
IDS = '\n[suricata]\nenabled = true\nnetworks = ["home"]\n'


def summary(tmp_path, capture, at=NOW - 20):
    sur = {"running": True}
    if capture is not None:
        sur["capture"] = {"at": at} | capture
    put(tmp_path, "var/lib/swirlgate/addon-summary.json", json.dumps({"suricata": sur}))


def check(tmp_path, section=IDS):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + section)
    return doctor.check_suricata_drops(tmp_path, now=NOW)


def share(pct, packets=2_000_000, window=3000):
    return {"window_s": window, "packets": packets, "missed": int(packets * pct / 100), "pct": pct}


def test_off_is_skipped(tmp_path):
    c = check(tmp_path, "")
    assert c.name == "suricata-drops" and c.level == "skip" and "off" in c.detail


def test_no_config_is_skipped(tmp_path):
    assert doctor.check_suricata_drops(tmp_path, now=NOW).level == "skip"


def test_ips_mode_says_it_covers_ids_only(tmp_path):
    c = check(tmp_path, IPS)
    assert c.level == "skip" and "ids mode only" in c.detail


def test_no_statistics_yet_is_skipped(tmp_path):
    summary(tmp_path, None)
    assert check(tmp_path).level == "skip"
    summary(tmp_path, share(5.0), at=NOW - 3600)             # a reading an hour old: Suricata is not reporting
    c = check(tmp_path)
    assert c.level == "skip" and "no recent" in c.detail


def test_a_small_share_is_ok_and_names_the_window(tmp_path):
    summary(tmp_path, share(0.12))
    c = check(tmp_path)
    assert c.level == "ok" and "0.12%" in c.detail and "last 50 min" in c.detail


def test_the_threshold_itself_is_ok_and_above_it_warns_with_what_to_do(tmp_path):
    summary(tmp_path, share(0.5))
    assert check(tmp_path).level == "ok"
    summary(tmp_path, share(3.7))
    c = check(tmp_path)
    assert c.level == "warn" and "3.7%" in c.detail and "alerts may be missing" in c.detail
    assert "Watch fewer networks" in c.fix and "faster box" in c.fix and "when-suricata-misses-packets" in c.fix
    assert doctor.report([c])[1] == 0                         # a warning, never a failure


def test_too_few_packets_say_nothing(tmp_path):
    summary(tmp_path, share(40.0, packets=500))
    c = check(tmp_path)
    assert c.level == "ok" and "too few packets" in c.detail


def test_the_check_runs_in_run_all(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IDS)
    from tests.test_doctor import by_name, runner
    assert "suricata-drops" in by_name(doctor.run_all(tmp_path, runner(), is_root=True))

"""doctor's multi-uplink check: each uplink judged on its own, from the service's state."""
import json
import subprocess

from swirlgate import doctor, multiwan, multiwan_status
from swirlgate.modules import multiwan as module
from tests.test_multiwan_config import BASE, DHCP, PPPOE, TWO, net

NOW = 2_000_000_000.0


def uplink(name, state="up", reason="answering", share=50, since=NOW - 3600):
    return {"name": name, "device": name, "state": state, "since": since, "reason": reason, "address": "198.51.100.9",
            "weight": 1, "share": share, "probe": {"ok": state == "up", "target": "198.51.100.1", "method": "icmp",
                                                     "rtt_ms": 4.2}, "good": 5, "bad": 0,
            "connections": 12, "rx_bytes": 1_500_000, "tx_bytes": 90_000}


def box(tmp_path, text=TWO, ups=None, age=2, settings=True):
    cfg = tmp_path / doctor.CONFIG_FILE
    cfg.parent.mkdir(parents=True)
    cfg.write_text(text if "[dhcp." in text else text + "[dhcp.lan]\n")
    (tmp_path / "etc").mkdir(exist_ok=True)
    (tmp_path / "etc/resolv.conf").write_text("# swirlgate\nnameserver 127.0.0.1\n")
    run = tmp_path / "run/swirlgate"
    run.mkdir(parents=True)
    if settings:
        (run / "multiwan-settings.json").write_text(json.dumps({"probe": {"interval": 3}}))
    if ups is not None:
        (run / "multiwan.json").write_text(json.dumps({"mode": "balance", "updated": NOW - age, "all_down": False,
                                                       "errors": [], "uplinks": ups}))
    return tmp_path


def runner(active="active"):
    def run(argv):
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if active == "active" else 3, active + "\n", "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    return run


def test_without_the_section_there_is_nothing_to_judge(tmp_path):
    root = box(tmp_path, BASE + PPPOE + DHCP, settings=False)
    assert doctor.check_multiwan(root, runner(), NOW).level == "skip"
    assert doctor.check_multiwan(tmp_path / "nowhere", runner(), NOW).level == "skip"


def test_both_up_is_ok_and_names_the_shares(tmp_path):
    c = doctor.check_multiwan(box(tmp_path, ups=[uplink("wan1"), uplink("wan2")]), runner(), NOW)
    assert c.level == "ok" and "wan1 up, 50%" in c.detail and "wan2 up, 50%" in c.detail


def test_one_down_warns_naming_it_and_why(tmp_path):
    ups = [uplink("wan1", share=100), uplink("wan2", "down", "no carrier", 0)]
    c = doctor.check_multiwan(box(tmp_path, ups=ups), runner(), NOW)
    assert c.level == "warn" and "wan2 (no carrier)" in c.detail and "wan1" not in c.detail.split("down:")[1]
    assert "swirlgate uplinks" in c.fix and c.key.startswith("multiwan:wan2")


def test_every_uplink_down_is_a_failure(tmp_path):
    ups = [uplink("wan1", "down", "no carrier", 0), uplink("wan2", "down", "no answer from the probe targets", 0)]
    c = doctor.check_multiwan(box(tmp_path, ups=ups), runner(), NOW)
    assert c.level == "fail" and "wan1 (no carrier)" in c.detail and "wan2 (no answer" in c.detail


def test_a_service_that_is_not_running_or_a_state_that_is_old_warns(tmp_path):
    ups = [uplink("wan1"), uplink("wan2")]
    c = doctor.check_multiwan(box(tmp_path, ups=ups), runner("inactive"), NOW)
    assert c.level == "warn" and "not running" in c.detail
    old = doctor.check_multiwan(box(tmp_path / "old", ups=ups, age=600), runner(), NOW)
    assert old.level == "warn" and "stopped writing" in old.detail
    gone = doctor.check_multiwan(box(tmp_path / "gone"), runner(), NOW)
    assert gone.level == "warn" and "has not written" in gone.detail


def test_the_shaper_on_one_uplink_only_is_a_warning_naming_the_other(tmp_path):
    text = TWO.replace("[multiwan]", '[sqm]\nnetwork = "wan1"\ndownload = 900\nupload = 100\n[multiwan]')
    c = doctor.check_multiwan(box(tmp_path, text, ups=[uplink("wan1"), uplink("wan2")]), runner(), NOW)
    assert c.level == "warn" and "covers wan1 but not wan2" in c.detail and c.key.endswith(":sqm")


def test_the_status_table_reads_the_same_in_the_cli_and_the_console():
    st = {"enabled": True, "running": True, "stale": False, "mode": "balance", "all_down": False, "errors": [],
          "uplinks": [uplink("wan1"), uplink("wan2", "down", "no carrier", 0)]}
    text = multiwan_status.table(st, NOW)
    lines = text.splitlines()
    assert lines[0] == "mode: balance" and lines[1].split()[:3] == ["UPLINK", "STATE", "SINCE"]
    assert "wan1" in lines[2] and "60 min" in lines[2] and "198.51.100.1 icmp 4.2 ms" in lines[2] and "50%" in lines[2]
    assert "no carrier" in text and "1.5 MB" in text
    assert multiwan_status.table({"enabled": False}).startswith("multi-uplink routing is not on")


def test_status_flags_a_stale_file_and_a_unit_that_is_down(tmp_path):
    root = box(tmp_path, ups=[uplink("wan1")], age=1000)
    st = multiwan_status.status(root, runner("inactive"), NOW)
    assert st["enabled"] and st["stale"] and st["running"] is False and st["age"] == 1000
    assert "WARNING" in multiwan_status.table(st, NOW)
    assert multiwan_status.status(tmp_path / "off", runner(), NOW)["enabled"] is False


def test_per_uplink_dns_names_the_uplink_that_learnt_nothing(tmp_path):
    from swirlgate import uplink_dns
    root = box(tmp_path, BASE + "[dhcp.lan]\n" + PPPOE + DHCP + "[multiwan]\n")
    f = root / uplink_dns.SERVERS.relative_to("/")
    f.write_text("# x\nserver=203.0.113.53@ppp-wan1\n")
    c = doctor.check_dns_servers(root, runner())
    assert c.level == "warn" and "wan2 learnt no DNS server" in c.detail
    f.write_text("# x\nserver=203.0.113.53@ppp-wan1\nserver=198.51.100.53@up2\n")
    c = doctor.check_dns_servers(root, runner())
    assert c.level == "ok" and "wan1: 203.0.113.53" in c.detail and "wan2: 198.51.100.53" in c.detail


def test_several_pppoe_sessions_each_need_their_own_password(tmp_path):
    text = BASE + PPPOE + PPPOE.replace("wan1", "wan2").replace("up1", "up2") + "[multiwan]\n"
    root = box(tmp_path, text, ups=[uplink("wan1"), uplink("wan2")])
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn" and "no PPPoE password is stored for wan1, wan2" in c.detail
    assert "sudo swirlgate pppoe-password --network wan2" in c.fix
    (root / "etc/swirlgate").mkdir(parents=True, exist_ok=True)
    for n in ("wan1", "wan2"):
        (root / f"etc/swirlgate/pppoe-{n}.secret").write_text('password "x"\n')
    assert doctor.check_multiwan(root, runner(), NOW).level == "ok"


def test_the_boxs_own_lookups_must_go_to_its_own_resolver(tmp_path):
    root = box(tmp_path, ups=[uplink("wan1"), uplink("wan2")])
    assert doctor.check_multiwan(root, runner(), NOW).level == "ok"
    (root / "etc/resolv.conf").write_text("# PPP: x\nnameserver 203.0.113.53\nnameserver 203.0.113.54\n")
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn" and "ask 203.0.113.53 (/etc/resolv.conf), not its own resolver" in c.detail
    assert "restart swirlgate-multiwan" in c.fix


def test_with_no_dhcp_network_there_is_no_resolver_of_its_own_and_the_check_says_so(tmp_path):
    cfg_text = TWO.replace("[multiwan]", "[multiwan]")
    root = box(tmp_path, cfg_text, ups=[uplink("wan1"), uplink("wan2")])
    (root / doctor.CONFIG_FILE).write_text(cfg_text)
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn" and "no resolver of the box's own" in c.detail


def test_the_most_important_finding_comes_first(tmp_path):
    text = TWO.replace("[multiwan]", '[sqm]\nnetwork = "wan1"\ndownload = 9\nupload = 9\n[multiwan]')
    root = box(tmp_path, text, ups=[uplink("wan1", share=100), uplink("wan2", "down", "no carrier", 0)])
    (root / "etc/resolv.conf").write_text("nameserver 203.0.113.53\n")
    c = doctor.check_multiwan(root, runner("inactive"), NOW)
    parts = c.detail.split("; ")
    assert parts[0].startswith("down: wan2") and "not running" in parts[1] and any("shaper" in p for p in parts[2:])
    assert c.fix.startswith("swirlgate uplinks")


def test_the_table_says_its_figures_are_those_of_the_last_pass():
    st = {"enabled": True, "running": True, "stale": False, "mode": "balance", "all_down": False, "errors": [], "age": 2,
          "uplinks": [uplink("wan1")]}
    assert multiwan_status.table(st, NOW).splitlines()[0].startswith("mode: balance (the figures are those of the last pass, 2 s ago")
    assert multiwan_status.table(st | {"age": None}, NOW).splitlines()[0] == "mode: balance"


def test_the_first_fix_fits_the_state_the_check_shows(tmp_path):
    from swirlgate import doctor
    root = box(tmp_path, TWO, ups=[uplink("wan1", "down", "no carrier", 0), uplink("wan2", share=0)])
    import json as _j
    doc = _j.loads((root / "run/swirlgate/multiwan.json").read_text())
    doc.update(restricted_only=True, restricted_rules=2)
    (root / "run/swirlgate/multiwan.json").write_text(_j.dumps(doc))
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.fix.startswith("restricted: check the ordinary uplink") and c.detail.startswith("the box is on its restricted uplink")
    plain = box(tmp_path / "plain", TWO, ups=[uplink("wan1"), uplink("wan2", "down", "no carrier", 0)])
    assert doctor.check_multiwan(plain, runner(), NOW).fix.startswith("swirlgate uplinks")

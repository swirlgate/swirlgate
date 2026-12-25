"""swirlgate doctor: console-cert and console-name, on a fake root with real openssl certificates."""
import json
import os
import subprocess
from pathlib import Path

from swirlgate import acme_secret, console_cert, doctor

ACME = '[console]\ntls = "acme"\nname = "fw.example.net"\n'


def _cert(path: Path, cn: str, days: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", str(days), "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
                    "-keyout", str(path.with_suffix(".key")), "-out", str(path)], check=True, capture_output=True)


def _tree(root: Path, config: str, cn="fw.example.net", days=60, token=True, packages=True, last=None):
    (root / doctor.CONFIG_FILE).parent.mkdir(parents=True, exist_ok=True)
    (root / doctor.CONFIG_FILE).write_text(config)
    _cert(root / console_cert.CONSOLE_DIR / "tls.crt", cn, days)
    if token:
        acme_secret.write(root, "cloudflare", "abcdefghij-123")
    if last:
        (root / console_cert.STATE).write_text(json.dumps(last))

    def run(argv):
        if argv[0] == "openssl":
            return subprocess.run(argv, capture_output=True, text=True)
        if argv[0] == "dpkg-query":
            return subprocess.CompletedProcess(argv, 0 if packages else 1, "install ok installed" if packages else "", "")
        raise AssertionError(argv)
    return run


def test_skips_without_a_config_and_for_self_signed(tmp_path):
    assert doctor.check_console_cert(tmp_path, lambda a: None).level == "skip"
    (tmp_path / doctor.CONFIG_FILE).parent.mkdir(parents=True)
    (tmp_path / doctor.CONFIG_FILE).write_text("")
    assert doctor.check_console_cert(tmp_path, lambda a: None).level == "skip"
    assert doctor.check_console_name(tmp_path, lambda a: None).level == "skip"


def test_a_healthy_acme_box_is_ok(tmp_path):
    run = _tree(tmp_path, ACME, last={"ok": True, "action": "issued"})
    c = doctor.check_console_cert(tmp_path, run)
    assert c.level == "ok" and "fw.example.net" in c.detail


def test_expiry_under_14_days_warns_and_over_does_not(tmp_path):
    run = _tree(tmp_path, ACME, days=5)
    c = doctor.check_console_cert(tmp_path, run)
    assert c.level == "warn" and "ends in" in c.detail and "cert-renew" in c.fix
    ok = _tree(tmp_path / "b", ACME, days=20)
    assert doctor.check_console_cert(tmp_path / "b", ok).level == "ok"


def test_expired_certificate(tmp_path):
    run = _tree(tmp_path, ACME, days=30)
    far = __import__("time").time() + 40 * 86400
    c = doctor.check_console_cert(tmp_path, run, now=far)
    assert c.level == "warn" and "has expired" in c.detail


def test_acme_without_the_token_or_certbot_or_after_a_failure_warns(tmp_path):
    run = _tree(tmp_path / "a", ACME, token=False)
    c = doctor.check_console_cert(tmp_path / "a", run)
    assert c.level == "warn" and "token is not stored" in c.detail and "Set token" in c.fix
    run = _tree(tmp_path / "b", ACME, packages=False)
    c = doctor.check_console_cert(tmp_path / "b", run)
    assert c.level == "warn" and "apt install certbot python3-certbot-dns-cloudflare" in c.fix
    run = _tree(tmp_path / "c", ACME, last={"ok": False, "error": "Some challenges have failed."})
    c = doctor.check_console_cert(tmp_path / "c", run)
    assert c.level == "warn" and "Some challenges have failed." in c.detail and "Renew now" in c.fix


def test_a_served_certificate_that_is_not_for_the_name_warns(tmp_path):
    run = _tree(tmp_path / "acme", ACME, cn="box")
    c = doctor.check_console_cert(tmp_path / "acme", run)
    assert c.level == "warn" and "not valid for fw.example.net" in c.detail and "first one is issued" in c.fix
    cfg = '[console]\ntls = "file"\nname = "fw.example.net"\ncert = "/srv/c.pem"\nkey = "/srv/k.pem"\n'
    run = _tree(tmp_path / "file", cfg, cn="other.example.net")
    c = doctor.check_console_cert(tmp_path / "file", run)
    assert c.level == "warn" and "other.example.net" in c.detail and "lists the name" in c.fix


def test_file_mode_needs_no_token(tmp_path):
    cfg = '[console]\ntls = "file"\nname = "fw.example.net"\ncert = "/srv/c.pem"\nkey = "/srv/k.pem"\n'
    run = _tree(tmp_path, cfg, token=False)
    assert doctor.check_console_cert(tmp_path, run).level == "ok"


# --- the addresses of the self-signed certificate ----------------------------------------------

LAN = """
[[port]]
name = "lan1"
mac = "02:00:5e:00:53:01"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.0.2.1/24"
ipv6 = "static"
address6 = "2001:db8:0:10::1/64"
zone = "lan"
"""
APPLIED = 1_000_000


def _self_signed(root: Path, san: str, config: str = LAN, handed_over: int = APPLIED) -> None:
    """A box whose config was applied at APPLIED and which serves a self-signed certificate for `san`."""
    cfg, names, crt = root / doctor.CONFIG_FILE, root / str(console_cert.NAMES).lstrip("/"), console_cert.paths_of(root)[0]
    for f in (cfg, names, crt):
        f.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(config)
    names.write_text("{}")
    os.utime(cfg, (APPLIED, APPLIED))
    os.utime(names, (handed_over, handed_over))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "90", "-subj", "/CN=gw", "-addext", f"subjectAltName={san}",
                    "-keyout", str(crt.with_suffix(".key")), "-out", str(crt)], check=True, capture_output=True)


def _openssl(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def test_a_self_signed_certificate_that_names_every_address_is_nothing_to_look_after(tmp_path):
    _self_signed(tmp_path, "DNS:gw,IP:192.0.2.1,IP:2001:db8:0:10::1")
    assert doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 90_000).level == "skip"


def test_an_address_that_is_not_named_warns_an_hour_after_the_last_apply(tmp_path):
    _self_signed(tmp_path, "DNS:gw,IP:192.0.2.1")
    assert doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 3500).level == "skip"
    c = doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 3700)
    assert c.level == "warn" and "does not name 2001:db8:0:10::1," in c.detail and "192.0.2.1" not in c.detail
    assert "cert-renew" in c.fix and "failed" not in c.detail
    # a change on trial has handed over its names and is not in the confirmed config yet
    names = tmp_path / str(console_cert.NAMES).lstrip("/")
    os.utime(names, (APPLIED + 3600, APPLIED + 3600))
    assert doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 3700).level == "skip"


def test_the_reason_the_certificate_was_not_made_again_is_said(tmp_path):
    _self_signed(tmp_path, "DNS:gw")
    (tmp_path / console_cert.STATE).write_text(json.dumps({"ok": False, "mode": "self-signed", "error": "no entropy"}))
    c = doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 3700)
    assert "192.0.2.1, 2001:db8:0:10::1" in c.detail and "failed: no entropy" in c.detail


def test_addresses_beyond_the_most_a_certificate_names_are_said_at_once(tmp_path):
    config = LAN + "".join(f'[[wireguard]]\nname = "wg{i}"\naddress = "198.51.100.{i}/32"\nzone = "lan"\n' for i in range(1, 68))
    named = ["192.0.2.1", "2001:db8:0:10::1", *(f"198.51.100.{i}" for i in range(1, 63))]
    _self_signed(tmp_path, "DNS:gw," + ",".join(f"IP:{a}" for a in named), config)
    c = doctor.check_console_cert(tmp_path, _openssl, now=APPLIED + 10)
    assert c.level == "warn" and "69 addresses" in c.detail and "the first 64" in c.detail
    assert "not 198.51.100.63, 198.51.100.64, 198.51.100.65 and 2 more" in c.detail and "does not name" not in c.detail


def test_a_certificate_the_box_did_not_make_is_not_judged_by_its_addresses(tmp_path):
    """Self-signed mode with a certificate of somebody else's in the console's place: it is never made again."""
    _self_signed(tmp_path, "DNS:gw")
    other = lambda argv: subprocess.CompletedProcess(argv, 0, "issuer=CN=ca\nsubject=CN=gw\n", "")  # noqa: E731
    assert doctor.check_console_cert(tmp_path, other, now=APPLIED + 90_000).level == "skip"


# --- the name ----------------------------------------------------------------------------------

def _names(addresses, answer):
    ip = json.dumps([{"ifname": "br-lan", "addr_info": [{"family": "inet", "local": a} for a in addresses]}])

    def run(argv):
        if argv[:3] == ["ip", "-j", "addr"]:
            return subprocess.CompletedProcess(argv, 0, ip, "")
        assert argv == ["getent", "ahosts", "fw.example.net"]
        if answer is None:
            return subprocess.CompletedProcess(argv, 2, "", "")
        return subprocess.CompletedProcess(argv, 0, "".join(f"{a} STREAM fw.example.net\n" for a in answer), "")
    return run


def _cfg(tmp_path):
    (tmp_path / doctor.CONFIG_FILE).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / doctor.CONFIG_FILE).write_text(ACME)


def test_name_resolving_to_the_box_is_ok(tmp_path):
    _cfg(tmp_path)
    c = doctor.check_console_name(tmp_path, _names(["192.0.2.1", "127.0.0.1"], ["192.0.2.1"]))
    assert c.level == "ok" and "192.0.2.1" in c.detail


def test_name_that_does_not_resolve_or_leads_elsewhere_warns_with_the_dns_record_fix(tmp_path):
    _cfg(tmp_path)
    for answer in (None, ["203.0.113.9"]):
        c = doctor.check_console_name(tmp_path, _names(["192.0.2.1"], answer))
        assert c.level == "warn" and "[[dns_record]]" in c.fix and "rebind_domains" in c.fix
        assert 'name = "fw.example.net"' in c.fix


def test_name_check_skips_without_a_name(tmp_path):
    (tmp_path / doctor.CONFIG_FILE).parent.mkdir(parents=True)
    (tmp_path / doctor.CONFIG_FILE).write_text('[console]\ntls = "file"\ncert = "/c.pem"\nkey = "/k.pem"\n')
    assert doctor.check_console_name(tmp_path, lambda a: None).level == "skip"


# --- a paired brain and a new console key ------------------------------------------------------

def _brain_tree(root, last_seen, silent, key_changed_at=1_000_000):
    (root / doctor.CONFIG_FILE).parent.mkdir(parents=True, exist_ok=True)
    (root / doctor.CONFIG_FILE).write_text(
        '[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "brain"\n'
        '[[network]]\nname = "brain"\nports = ["lan1"]\naddress = "198.18.0.1/30"\nzone = "brain"\n'
        '[brain]\nlink = "direct"\nnetwork = "brain"\naddress = "198.18.0.2"\n')
    db = root / "var/lib/swirlgate/console/swirlgate.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    from swirlgate import db as dbmod
    conn = dbmod.connect(db.parent)
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, last_seen_at, silent) "
                 "VALUES (1, 'rack', 'x', 1, 'admin', ?, ?)", (last_seen, silent))
    conn.commit()
    conn.close()
    (root / console_cert.STATE).parent.mkdir(parents=True, exist_ok=True)
    (root / console_cert.STATE).write_text(json.dumps({"key_changed_at": key_changed_at}))


def test_a_silent_brain_after_a_key_change_is_named(tmp_path):
    _brain_tree(tmp_path, last_seen=999_900, silent=1)
    c = doctor.check_brain_link(tmp_path)
    assert c.level == "warn" and "pins the key" in c.detail and "swirlagent unpair" in c.fix


def test_a_brain_that_answered_after_the_change_is_fine(tmp_path):
    _brain_tree(tmp_path, last_seen=1_000_100, silent=0)
    assert doctor.check_brain_link(tmp_path).level == "ok"


def test_a_brain_is_not_blamed_before_it_has_had_time_to_be_silent(tmp_path):
    import time
    _brain_tree(tmp_path, last_seen=int(time.time()) - 10, silent=0, key_changed_at=int(time.time()))
    assert doctor.check_brain_link(tmp_path).level == "ok"


def test_a_paired_brain_without_brain_in_the_running_config_is_a_warning(tmp_path):
    """A paired brain whose `[brain]` section is gone from the running config is a warning, not a skip."""
    _brain_tree(tmp_path, last_seen=1_000_100, silent=0)
    cfg = tmp_path / doctor.CONFIG_FILE
    cfg.write_text(cfg.read_text().split("[brain]")[0])
    c = doctor.check_brain_link(tmp_path)
    assert c.level == "warn" and "a brain is paired ('rack'), but [brain] is not in the running configuration" in c.detail
    assert "the same pairing works again" in c.fix and "unpair it on Add-ons" in c.fix
    (tmp_path / "var/lib/swirlgate/console/swirlgate.db").unlink()
    assert doctor.check_brain_link(tmp_path).level == "skip"

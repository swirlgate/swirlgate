"""`swirlgate openvpn-profile NAME` — one client's inline .ovpn."""
import json
import shutil
import subprocess

import pytest

from swirlgate import apply, cli, config
from swirlgate.modules import openvpn, openvpn_pki as pki
from tests.conftest import EXAMPLE

OVPN = '\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\nclients = ["laptop"]\n'


def cfg_with(extra: str = ""):
    cfg, errors = config.loads(EXAMPLE.read_text() + OVPN + extra)
    assert errors == [], errors
    return cfg


def fake_pki(root, name="laptop"):
    d = pki.pki_dir(root)
    (d / "clients").mkdir(parents=True)
    for f, body in (("ca.crt", "CA-PEM"), ("tls-crypt.key", "TLS-CRYPT")):
        (d / f).write_text(body + "\n")
    key, crt = pki.client_files(root, name)
    key.write_text("CLIENT-KEY\n")
    crt.write_text("CLIENT-CERT\n")
    (d / "index.txt").write_text(f"V\t301231000000Z\t\t1000\tunknown\t/CN={name}\n")


def test_the_profile_inlines_everything(tmp_path):
    fake_pki(tmp_path)
    st = openvpn.settings(cfg_with())
    text = pki.client_profile(st, tmp_path, "laptop", "203.0.113.5")
    assert text.startswith("# swirlgate OpenVPN profile\n# client: laptop\nclient\ndev tun\nproto udp\n"
                           "remote 203.0.113.5 1194\n")
    for line in ("remote-cert-tls server", "verify-x509-name swirlgate-server name",
                 "data-ciphers AES-256-GCM:CHACHA20-POLY1305", "tls-version-min 1.2"):
        assert line in text.splitlines()
    assert "<ca>\nCA-PEM\n</ca>\n<cert>\nCLIENT-CERT\n</cert>\n<key>\nCLIENT-KEY\n</key>\n" \
           "<tls-crypt>\nTLS-CRYPT\n</tls-crypt>\n" in text


def test_tcp_dials_tcp_client(tmp_path):
    fake_pki(tmp_path)
    st = openvpn.settings(cfg_with('proto = "tcp"\nport = 443\n'))
    text = pki.client_profile(st, tmp_path, "laptop", "vpn.example.org")
    assert "proto tcp-client\nremote vpn.example.org 443\n" in text


def test_unknown_or_not_applied_client(tmp_path):
    st = openvpn.settings(cfg_with())
    with pytest.raises(pki.PkiError, match="no client named 'tablet'"):
        pki.client_profile(st, tmp_path, "tablet", "203.0.113.5")
    with pytest.raises(pki.PkiError, match="apply the config first"):
        pki.client_profile(st, tmp_path, "laptop", "203.0.113.5")


def test_a_revoked_client_gets_no_profile(tmp_path):
    fake_pki(tmp_path)
    d = pki.pki_dir(tmp_path)
    (d / "index.txt").write_text("R\t301231000000Z\t261124000000Z\t1000\tunknown\t/CN=laptop\n")
    with pytest.raises(pki.PkiError, match="apply the config first"):
        pki.client_profile(openvpn.settings(cfg_with()), tmp_path, "laptop", "203.0.113.5")


def no_run(argv):
    raise AssertionError(f"ran {argv}")


def test_remote_is_host_first_then_the_static_uplink():
    cfg = cfg_with('host = "vpn.example.org"\n')
    assert pki.remote_address(cfg, openvpn.settings(cfg), no_run) == "vpn.example.org"
    cfg = cfg_with()                       # the reference's wan is static 100.64.0.2/30
    assert pki.remote_address(cfg, openvpn.settings(cfg), no_run) == "100.64.0.2"


def test_remote_from_a_dhcp_uplink_at_run_time():
    text = EXAMPLE.read_text().replace('address = "100.64.0.2/30"\ngateway = "100.64.0.1"\n', 'proto = "dhcp"\n')
    cfg, _ = config.loads(text + OVPN)      # the reference's static route has no network now: irrelevant
    assert cfg.network("wan").proto == "dhcp"
    calls = []

    def run(argv):
        calls.append(argv)
        out = [{"addr_info": [{"family": "inet", "scope": "global", "local": "198.51.100.20"}]}]
        return subprocess.CompletedProcess(argv, 0, json.dumps(out), "")
    assert pki.remote_address(cfg, openvpn.settings(cfg), run) == "198.51.100.20"
    assert calls[0][:5] == ["ip", "-j", "-4", "addr", "show"]


def test_the_verb_prints_the_profile_as_root(tmp_path, monkeypatch, capsys):
    fake_pki(tmp_path)
    running = tmp_path / "etc/swirlgate/swirlgate.toml"
    running.write_text(EXAMPLE.read_text() + OVPN + 'host = "vpn.example.org"\n')
    monkeypatch.setattr("os.geteuid", lambda: 0)
    real = apply.Paths
    monkeypatch.setattr(apply, "Paths", lambda: real(root=tmp_path))
    assert cli.main(["openvpn-profile", "laptop"]) == 0
    out = capsys.readouterr()
    assert "remote vpn.example.org 1194" in out.out and "<key>\nCLIENT-KEY\n</key>" in out.out
    assert out.err == ""
    assert cli.main(["openvpn-profile", "tablet"]) == 2
    assert "no client named 'tablet'" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not installed")
def test_a_real_profile_carries_a_cert_that_verifies(tmp_path):
    def run(argv, input=None):
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)
    st = openvpn.settings(cfg_with())
    pki.ensure(st, tmp_path, run)
    text = pki.client_profile(st, tmp_path, "laptop", "203.0.113.5")
    cert = text.split("<cert>\n")[1].split("</cert>")[0]
    (tmp_path / "c.pem").write_text(cert)
    r = subprocess.run(["openssl", "verify", "-CAfile", str(pki.pki_dir(tmp_path) / "ca.crt"),
                        str(tmp_path / "c.pem")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_a_client_the_change_on_trial_removes_gets_no_profile(tmp_path, monkeypatch, capsys):
    """During a trial the download refuses the profile of a client the trial removes: the
    server refuses that client until the trial is settled."""
    fake_pki(tmp_path)
    (tmp_path / "etc/swirlgate").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text() + OVPN + 'host = "vpn.example.org"\n')
    pending = tmp_path / "var/lib/swirlgate/pending.toml"
    pending.parent.mkdir(parents=True)
    pending.write_text(EXAMPLE.read_text() + OVPN.replace('["laptop"]', '["phone"]') + 'host = "vpn.example.org"\n')
    monkeypatch.setattr("os.geteuid", lambda: 0)
    real = apply.Paths
    monkeypatch.setattr(apply, "Paths", lambda: real(root=tmp_path))
    assert cli.main(["openvpn-profile", "laptop"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "'laptop' is being removed by the change on trial: confirm or roll back first" in out.err
    pending.write_text(EXAMPLE.read_text() + OVPN + 'host = "vpn.example.org"\n')     # the trial keeps it
    assert cli.main(["openvpn-profile", "laptop"]) == 0
    pending.write_text(EXAMPLE.read_text())                                           # the trial drops [openvpn]
    assert cli.main(["openvpn-profile", "laptop"]) == 2
    pending.write_text("not toml [")                                                  # unreadable: no trial to consult
    assert cli.main(["openvpn-profile", "laptop"]) == 0
    pending.unlink()
    assert pki.removed_on_trial(pending, "laptop") is None

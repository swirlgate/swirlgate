"""Swirlgate-priv openvpn-status / openvpn-profile, the socket's verb list, and doctor's check."""
import datetime as dt
import json
import subprocess

from swirlgate import apply, doctor, priv, privsock
from swirlgate.addons import openvpn_status
from swirlgate.modules import openvpn_pki as pki
from tests.conftest import EXAMPLE

OVPN = '\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\nhost = "vpn.example.org"\nclients = ["laptop", "phone"]\n'

STATUS = """TITLE,OpenVPN 2.6.14 x86_64-pc-linux-gnu
TIME,2026-11-24 10:00:00,1795255200
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,laptop,198.51.100.7:51234,10.9.0.2,,2048,4096,2026-11-24 09:00:00,1795251600,UNDEF,0,0,AES-256-GCM
HEADER,ROUTING_TABLE,Virtual Address,Common Name,Real Address,Last Ref,Last Ref (time_t)
ROUTING_TABLE,10.9.0.2,laptop,198.51.100.7:51234,2026-11-24 09:59:00,1795255140
GLOBAL_STATS,Max bcast/mcast queue length,0
END
"""


def box(tmp_path, with_section=True):
    paths = apply.Paths(root=tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + (OVPN if with_section else ""))
    d = pki.pki_dir(tmp_path)
    (d / "clients").mkdir(parents=True)
    (d / "index.txt").write_text(
        "V\t290226000000Z\t\t1000\tunknown\t/CN=swirlgate-server\n"
        "V\t290226000000Z\t\t1001\tunknown\t/CN=laptop\n"
        "R\t290226000000Z\t261124000000Z\t1002\tunknown\t/CN=old\n"
        "V\t290226000000Z\t\t1003\tunknown\t/CN=tablet\n")
    (d / "ca.crt").write_text("CA\n")
    (d / "tls-crypt.key").write_text("TLS\n")
    key, crt = pki.client_files(tmp_path, "laptop")
    key.write_text("LAPTOP-KEY\n")
    crt.write_text("LAPTOP-CERT\n")
    status = tmp_path / "run/swirlgate-openvpn/status"
    status.parent.mkdir(parents=True)
    status.write_text(STATUS)
    return paths


def runner(active=True):
    calls = []

    def run(argv):
        calls.append(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if active else 3, "active\n" if active else "inactive\n", "")
        if argv[:2] == ["openssl", "x509"]:
            return subprocess.CompletedProcess(argv, 0, "notAfter=Nov 22 10:00:00 2036 GMT\n", "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    run.calls = calls
    return run


def test_a_client_of_the_change_on_trial_is_not_removed(tmp_path):
    # the trial issued tablet's certificate; the running config does not list it yet
    paths = box(tmp_path)
    paths.pending.parent.mkdir(parents=True, exist_ok=True)
    paths.pending.write_text(paths.running.read_text().replace('clients = ["laptop", "phone"]',
                                                               'clients = ["laptop", "phone", "tablet"]'))
    st = openvpn_status.status(tmp_path, paths.running, runner())
    assert [c["name"] for c in st["clients"]] == ["laptop", "phone", "old"]


def test_status(tmp_path):
    paths = box(tmp_path)
    st = openvpn_status.status(tmp_path, paths.running, runner())
    assert st["configured"] and st["running"]
    assert st["server_expires"] == "2029-02-26" and st["ca_expires"] == "2036-11-22"
    assert st["clients"] == [{"name": "laptop", "state": "issued", "expires": "2029-02-26"},
                             {"name": "phone", "state": "pending", "expires": None},
                             {"name": "old", "state": "revoked", "expires": None},
                             {"name": "tablet", "state": "revoking", "expires": None}]
    assert st["connected"] == [{"name": "laptop", "real": "198.51.100.7:51234", "virtual": "10.9.0.2",
                                "since": 1795251600, "rx": 2048, "tx": 4096}]
    assert "KEY" not in json.dumps(st) and "CERT" not in json.dumps(st)


def test_status_without_the_section(tmp_path):
    paths = box(tmp_path, with_section=False)
    run = runner()
    st = openvpn_status.status(tmp_path, paths.running, run)
    assert st["configured"] is False and st["clients"] == [] and run.calls == []


def test_priv_status_and_profile(tmp_path, capsys):
    paths = box(tmp_path)
    assert priv.main(["openvpn-status"], paths, runner()) == 0
    assert json.loads(capsys.readouterr().out)["running"] is True
    assert priv.main(["openvpn-profile", "laptop"], paths, runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["name"] == "laptop" and "remote vpn.example.org 1194" in out["profile"]
    assert "<key>\nLAPTOP-KEY\n</key>" in out["profile"]
    assert priv.main(["openvpn-profile", "phone"], paths, runner()) == 2
    assert "apply the config first" in json.loads(capsys.readouterr().out)["error"]
    assert priv.main(["openvpn-profile", "../../etc/shadow"], paths, runner()) == 2
    assert "no client named" in json.loads(capsys.readouterr().out)["error"]


def test_the_socket_allows_both_verbs():
    assert privsock.check_request(json.dumps({"argv": ["openvpn-status"]}).encode(), read_only=True)[0] == ["openvpn-status"]
    assert privsock.check_request(json.dumps({"argv": ["openvpn-profile", "laptop"]}).encode())[0] \
        == ["openvpn-profile", "laptop"]


def test_doctor(tmp_path):
    paths = box(tmp_path)
    c = doctor.check_openvpn(tmp_path, runner())
    assert (c.name, c.level) == ("openvpn", "ok")
    assert c.detail == "running; 1 client certificate(s), 1 connected"
    c = doctor.check_openvpn(tmp_path, runner(active=False))
    assert c.level == "warn" and "not running" in c.detail
    soon = (dt.date.today() + dt.timedelta(days=10)).strftime("%y%m%d000000Z")
    idx = pki.pki_dir(tmp_path) / "index.txt"
    idx.write_text(idx.read_text().replace("V\t290226000000Z\t\t1000", f"V\t{soon}\t\t1000"))
    c = doctor.check_openvpn(tmp_path, runner())
    assert c.level == "warn" and "server certificate expires" in c.detail
    paths.running.write_text(EXAMPLE.read_text())
    assert doctor.check_openvpn(tmp_path, runner()).level == "skip"


def test_doctor_listen_accepts_openvpn_on_its_port():
    out = 'udp   UNCONN 0 0 0.0.0.0:1194 0.0.0.0:* users:(("openvpn",pid=812,fd=6))\n'

    def run(argv):
        return subprocess.CompletedProcess(argv, 0, out, "")
    assert doctor.check_listen(run, is_root=True).level == "ok"

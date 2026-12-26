"""Swirlgate-priv ipsec-status, the socket's verb list, the key from the console, doctor's check.

The parser is written against the fixed `swanctl --list-sas --raw` sample below (one line per IKE
SA, vici's raw format). No answer here ever carries a key:
the .psk file's existence is a bool, and one test says the file's content is nowhere in the JSON."""
import io
import json
import subprocess

from swirlgate import apply, doctor, priv, privsock
from swirlgate.addons import ipsec_status
from tests.conftest import EXAMPLE

TUNNELS = ('\n[[ipsec]]\nname = "office"\nzone = "lab"\nremote = "203.0.113.9"\n'
           'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n'
           '\n[[ipsec]]\nname = "shop"\nzone = "lab"\nremote = "vpn.example.net"\n'
           'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["172.16.9.0/24"]\n'
           'initiate = false\nproposals = "compatible"\n')

KEY = "a-long-enough-pre-shared-key-2026"

# The shape of strongSwan 6.0.1's output, with example addresses. office:
# up for 30 s, rekeyed once (two INSTALLED children: the newer, smaller install-time, carries the
# counters). shop: still trading IKE messages. other: not a tunnel of this config.
LIST_SAS = (
    "list-sa event {office {uniqueid=1 version=2 state=ESTABLISHED local-host=198.51.100.9 local-port=4500 "
    "local-id=198.51.100.9 remote-host=203.0.113.9 remote-port=4500 remote-id=203.0.113.9 "
    "encr-alg=AES_GCM_16 encr-keysize=256 prf-alg=PRF_HMAC_SHA2_384 dh-group=ECP_384 established=30 "
    "rekey-time=12937 child-sas {office-1 {name=office uniqueid=1 reqid=1 state=INSTALLED mode=TUNNEL "
    "protocol=ESP if-id-in=00000065 if-id-out=00000065 bytes-in=252 packets-in=3 bytes-out=252 "
    "packets-out=3 install-time=900 local-ts=[192.168.40.0/24] remote-ts=[10.20.0.0/24]} "
    "office-2 {name=office uniqueid=2 reqid=1 state=INSTALLED mode=TUNNEL protocol=ESP "
    "if-id-in=00000065 if-id-out=00000065 bytes-in=2048 packets-in=9 bytes-out=4096 packets-out=9 "
    "install-time=20 local-ts=[192.168.40.0/24 192.168.41.0/24] remote-ts=[10.20.0.0/24]}}}}\n"
    "list-sa event {shop {uniqueid=3 version=2 state=CONNECTING local-host=198.51.100.9 "
    "remote-host=192.0.2.7 child-sas {}}}\n"
    "list-sa event {other {uniqueid=4 version=2 state=ESTABLISHED established=5 child-sas {other-1 "
    "{name=other state=INSTALLED bytes-in=1 bytes-out=2 install-time=5}}}}\n"
    "list-sas reply {}\n")
NOW = 1795254030


def box(tmp_path, with_tunnels=True):
    paths = apply.Paths(root=tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + (TUNNELS if with_tunnels else ""))
    return paths


def runner(active=True, listing=LIST_SAS):
    calls = []

    def run(argv):
        calls.append(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if active else 3, "active\n" if active else "inactive\n", "")
        if argv[:2] == ["swanctl", "--list-sas"]:
            return subprocess.CompletedProcess(argv, 0, listing, "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    run.calls = calls
    return run


def test_sas_parser():
    got = ipsec_status.sas(LIST_SAS, now=NOW)
    assert got["office"] == {"state": "up", "established": NOW - 30, "rx": 2048, "tx": 4096}
    assert got["shop"] == {"state": "connecting", "established": None, "rx": 0, "tx": 0}
    assert set(got) == {"office", "shop", "other"}
    assert ipsec_status.sas("list-sas reply {}\n") == {}


def test_status(tmp_path, monkeypatch):
    paths = box(tmp_path)
    psk = tmp_path / "etc/swirlgate/ipsec"
    psk.mkdir(parents=True)
    (psk / "office.psk").write_text(KEY + "\n")
    run = runner()
    monkeypatch.setattr(ipsec_status.time, "time", lambda: NOW)
    st = ipsec_status.status(tmp_path, paths.running, run)
    assert st["configured"] and st["running"]
    assert st["tunnels"] == [
        {"name": "office", "psk": True, "state": "up", "established": NOW - 30, "rx": 2048, "tx": 4096},
        {"name": "shop", "psk": False, "state": "connecting", "established": None, "rx": 0, "tx": 0}]
    assert KEY not in json.dumps(st)                       # the bool, never the content
    assert ["swanctl", "--list-sas", "--raw"] in run.calls


def test_status_without_the_section(tmp_path):
    paths = box(tmp_path, with_tunnels=False)
    run = runner()
    st = ipsec_status.status(tmp_path, paths.running, run)
    assert st == {"configured": False, "running": False, "tunnels": []}
    assert run.calls == []                                 # root is asked nothing


def test_status_a_down_tunnel_when_strongswan_is_idle(tmp_path):
    paths = box(tmp_path)
    st = ipsec_status.status(tmp_path, paths.running, runner(active=False, listing=""))
    assert st["running"] is False
    assert [t["state"] for t in st["tunnels"]] == ["down", "down"]


def test_priv_ipsec_status(tmp_path, capsys):
    paths = box(tmp_path)
    (tmp_path / "etc/swirlgate/ipsec").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/ipsec/office.psk").write_text(KEY + "\n")
    assert priv.main(["ipsec-status"], paths, runner()) == 0
    out = capsys.readouterr().out
    st = json.loads(out)
    assert st["tunnels"][0]["psk"] is True and st["tunnels"][1]["psk"] is False
    assert KEY not in out


def test_the_socket_allows_the_verbs():
    assert privsock.check_request(json.dumps({"argv": ["ipsec-status"]}).encode(), read_only=True)[0] == ["ipsec-status"]
    assert privsock.check_request(json.dumps({"argv": ["ipsec-psk", "office"], "input": KEY + "\n"}).encode()) \
        == (["ipsec-psk", "office"], KEY + "\n")


# --- the key from the console (ipsec-psk NAME, the key on STDIN, like crowdsec-enroll) ------

def test_ipsec_psk_reads_the_key_from_stdin(tmp_path, monkeypatch, capsys):
    paths = box(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["ipsec-psk", "office"], paths, runner()) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {"set": True, "name": "office",
                               "reload": "apply to (re)load the tunnel office"}
    assert KEY not in out
    psk = tmp_path / "etc/swirlgate/ipsec/office.psk"
    assert psk.read_text() == KEY + "\n"
    assert psk.stat().st_mode & 0o077 == 0                  # 0600, root's alone


def test_ipsec_psk_takes_no_key_on_argv(tmp_path, monkeypatch, capsys):
    """argv holds a tunnel name; a key typed there is refused by the name check and never echoed."""
    paths = box(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["ipsec-psk", KEY], paths, runner()) == 2
    out = capsys.readouterr().out
    assert KEY not in out and "tunnel name" in json.loads(out)["error"]
    assert not (tmp_path / "etc/swirlgate/ipsec").exists()


def test_ipsec_psk_needs_the_tunnel_in_the_running_or_the_staged_config(tmp_path, monkeypatch, capsys):
    """A key for a tunnel that is in neither configuration would sit in /etc/swirlgate/ipsec with nothing to
    attach it to; the answer says so and stores nothing."""
    paths = box(tmp_path, with_tunnels=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(KEY + "\n"))
    assert priv.main(["ipsec-psk", "office"], paths, runner()) == 2
    assert "running or the staged config" in json.loads(capsys.readouterr().out)["error"]
    assert not (tmp_path / "etc/swirlgate/ipsec").exists()


def test_ipsec_psk_a_short_key_is_refused_without_echoing_it(tmp_path, monkeypatch, capsys):
    paths = box(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO("too-short-key\n"))
    assert priv.main(["ipsec-psk", "office"], paths, runner()) == 2
    out = capsys.readouterr().out
    assert "too-short-key" not in out and "20-256 printable" in json.loads(out)["error"]
    assert not (tmp_path / "etc/swirlgate/ipsec/office.psk").exists()


# --- doctor ------------------------------------------------------------------

def test_doctor(tmp_path):
    paths = box(tmp_path)
    psk = tmp_path / "etc/swirlgate/ipsec"
    psk.mkdir(parents=True)
    (psk / "office.psk").write_text(KEY + "\n")
    (psk / "shop.psk").write_text(KEY + "\n")
    c = doctor.check_ipsec(tmp_path, runner())
    assert (c.name, c.level) == ("ipsec", "ok")
    assert c.detail == "2 tunnel(s), 1 up"
    # shop's key is missing: apply would skip that tunnel, doctor says which and how to fix it
    (psk / "shop.psk").unlink()
    c = doctor.check_ipsec(tmp_path, runner())
    assert c.level == "warn" and c.detail == "tunnel shop has no pre-shared key"
    assert "swirlgate ipsec-psk shop" in c.fix
    # both keys there but strongSwan is not up
    (psk / "shop.psk").write_text(KEY + "\n")
    c = doctor.check_ipsec(tmp_path, runner(active=False))
    assert c.level == "warn" and "strongswan.service is not active" in c.detail
    # no [[ipsec]] at all: nothing to check
    paths.running.write_text(EXAMPLE.read_text())
    assert doctor.check_ipsec(tmp_path, runner()).level == "skip"
    # and no config at all
    paths.running.unlink()
    c = doctor.check_ipsec(tmp_path, runner())
    assert c.level == "skip" and c.detail == "no config on this box"


def test_doctor_run_all_carries_the_ipsec_line(tmp_path):
    box(tmp_path)
    names = [c.name for c in doctor.run_all(tmp_path, runner(), is_root=True)]
    assert "ipsec" in names
    assert names.index("ipsec") == names.index("openvpn") + 1     # next to check_openvpn


def test_doctor_listen_accepts_strongswan_on_ike_ports_only():
    """charon on 500/4500 is the add-on doing its job; on any other port it is not."""
    def run_with(out):
        return lambda argv: subprocess.CompletedProcess(argv, 0, out, "")
    ike = ('udp UNCONN 0 0 0.0.0.0:500 0.0.0.0:* users:(("charon-systemd",pid=9,fd=12))\n'
           'udp UNCONN 0 0 0.0.0.0:4500 0.0.0.0:* users:(("charon-systemd",pid=9,fd=13))\n')
    assert doctor.check_listen(run_with(ike), is_root=True).level == "ok"
    odd = 'tcp LISTEN 0 0 0.0.0.0:4502 0.0.0.0:* users:(("charon-systemd",pid=9,fd=14))\n'
    assert doctor.check_listen(run_with(odd), is_root=True).level == "warn"

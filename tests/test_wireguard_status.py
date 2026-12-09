"""swirlgate-priv wg-status: public keys and peer state, never a private or preshared key."""
import json
import subprocess

import pytest

from swirlgate import cli, config, priv, privsock, wireguard_status
from swirlgate.apply import Paths
from tests.test_apply import Runner  # noqa: F401  (the shared fake runner)

PRIV = "P" * 43 + "="
PSK = "S" * 43 + "="
PUB = "Q" * 42 + "E="
PEER = "R" * 43 + "="
DUMP = (f"{PRIV}\t{PUB}\t51820\toff\n"
        f"{PEER}\t{PSK}\t203.0.113.9:40000\t10.13.14.2/32\t1795100000\t2048\t4096\t25\n")

CFG = """
[[zone]]
name = "vpn"
input = "reject"
output = "accept"
forward = "reject"

[[wireguard]]
name = "wg0"
address = "10.13.14.1/24"
zone = "vpn"
listen_port = 51820
"""


def run_factory(up=True):
    def run(argv, input=None):
        if argv[:2] == ["wg", "pubkey"]:
            assert input.strip() == PRIV
            return subprocess.CompletedProcess(argv, 0, PUB + "\n", "")
        if argv[:2] == ["wg", "show"]:
            return subprocess.CompletedProcess(argv, 0 if up else 1, DUMP if up else "", "" if up else "No such device")
        raise AssertionError(argv)
    return run


def test_parse_dump():
    d = wireguard_status.parse_dump(DUMP)
    assert d == {"listen_port": 51820, "peers": {PEER: {"endpoint": "203.0.113.9:40000",
                                                        "latest_handshake": 1795100000, "rx": 2048, "tx": 4096}}}
    none = wireguard_status.parse_dump(f"{PRIV}\t{PUB}\t0\toff\n{PEER}\t(none)\t(none)\t10.13.14.2/32\t0\t0\t0\toff\n")
    assert none["listen_port"] is None and none["peers"][PEER]["endpoint"] is None
    assert none["peers"][PEER]["latest_handshake"] is None
    assert wireguard_status.parse_dump("") == {"listen_port": None, "peers": {}}


def _box(tmp_path, key=True):
    (tmp_path / "etc/swirlgate/wireguard").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(CFG)
    if key:
        (tmp_path / "etc/swirlgate/wireguard/wg0.key").write_text(PRIV + "\n")


def test_status_never_carries_secrets(tmp_path):
    _box(tmp_path)
    out = wireguard_status.status(tmp_path, run_factory())
    text = json.dumps(out)
    assert PRIV not in text and PSK not in text
    i = out["interfaces"][0]
    assert (i["name"], i["public_key"], i["up"], i["listen_port"]) == ("wg0", PUB, True, 51820)
    assert i["peers"][PEER]["rx"] == 2048


def test_status_down_and_without_key(tmp_path):
    _box(tmp_path, key=False)
    i = wireguard_status.status(tmp_path, run_factory(up=False))["interfaces"][0]
    assert i == {"name": "wg0", "public_key": None, "up": False, "listen_port": None, "peers": {}}


def test_no_running_config(tmp_path):
    assert wireguard_status.status(tmp_path, run_factory()) == {"interfaces": []}


def test_priv_verb(tmp_path, capsys, monkeypatch):
    _box(tmp_path)
    from swirlgate import apply
    monkeypatch.setattr(apply, "_key_runner", lambda run: run)     # the real one would call wg pubkey
    assert priv.main(["wg-status"], paths=Paths(root=tmp_path), run=run_factory()) == 0
    out = capsys.readouterr().out
    assert PUB in out and PRIV not in out and PSK not in out
    assert priv.main(["wg-status", "x"], paths=Paths(root=tmp_path), run=run_factory()) == 2


PSK_CFG = CFG + ('[[wireguard_peer]]\ninterface = "wg0"\nname = "phone"\npublic_key = "' + PEER + '"\n'
                 'allowed_ips = ["10.13.14.2/32"]\npreshared_key = true\n')
PSK_FILE = "T" * 43 + "="


def test_wg_status_never_prints_a_preshared_key(tmp_path, capsys, monkeypatch):
    """The peer has a preshared key on disk, and `wg show dump` carries it: neither reaches the
    answer the console renders."""
    _box(tmp_path)
    (tmp_path / "etc/swirlgate/wireguard/wg0.phone.psk").write_text(PSK_FILE + "\n")
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(PSK_CFG)
    from swirlgate import apply
    monkeypatch.setattr(apply, "_key_runner", lambda run: run)
    assert priv.main(["wg-status"], paths=Paths(root=tmp_path), run=run_factory()) == 0
    out = capsys.readouterr().out
    assert PSK_FILE not in out and PSK not in out and PRIV not in out
    assert PEER in out                       # the peer itself is there, by its public key


def test_priv_wg_psk(tmp_path, capsys):
    """The one verb that prints a peer's preshared key, and the one-line refusals."""
    _box(tmp_path)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(PSK_CFG)
    psk = tmp_path / "etc/swirlgate/wireguard/wg0.phone.psk"
    assert priv.main(["wg-psk", "wg0", "phone"], paths=Paths(root=tmp_path), run=Runner()) == 2
    assert "not there yet" in capsys.readouterr().err     # the config says so, the file does not
    psk.write_text(PSK_FILE + "\n")
    assert priv.main(["wg-psk", "wg0", "phone"], paths=Paths(root=tmp_path), run=Runner()) == 0
    out = capsys.readouterr().out
    assert out == PSK_FILE + "\n"
    # no such peer, and a peer without the flag
    assert priv.main(["wg-psk", "wg0", "laptop"], paths=Paths(root=tmp_path), run=Runner()) == 2
    assert "no peer named" in capsys.readouterr().err
    cfg, _ = config.loads(PSK_CFG)
    cfg.wireguard_peers[0].preshared_key = False
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(config.dumps(cfg))
    assert priv.main(["wg-psk", "wg0", "phone"], paths=Paths(root=tmp_path), run=Runner()) == 2
    assert "no preshared_key" in capsys.readouterr().err
    # the shape: two names, never one, never three
    assert priv.main(["wg-psk", "wg0"], paths=Paths(root=tmp_path), run=Runner()) == 2
    assert priv.main(["wg-psk", "wg0", "phone", "x"], paths=Paths(root=tmp_path), run=Runner()) == 2


def test_wg_psk_is_not_a_console_verb():
    """The console must not be able to ask for a secret: not in its verb list, and the socket
    refuses the request before it reaches swirlgate-priv."""
    assert "wg-psk" not in privsock.CONSOLE_VERBS
    with pytest.raises(privsock.Refused):
        privsock.check_request(json.dumps({"argv": ["wg-psk", "wg0", "phone"]}).encode())


def test_swirlgate_wg_psk(tmp_path, capsys, monkeypatch):
    """`swirlgate wg-psk <interface> <peer>` prints the file, or one reason why it cannot."""
    from swirlgate import apply
    monkeypatch.setattr(apply, "Paths", lambda: Paths(tmp_path))
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb only runs as root
    _box(tmp_path)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(PSK_CFG)
    assert cli.main(["wg-psk", "wg0", "phone"]) == 2
    assert "not there yet" in capsys.readouterr().err
    (tmp_path / "etc/swirlgate/wireguard/wg0.phone.psk").write_text(PSK_FILE + "\n")
    assert cli.main(["wg-psk", "wg0", "phone"]) == 0
    assert capsys.readouterr().out == PSK_FILE + "\n"
    with pytest.raises(SystemExit):            # argparse: the peer name is required
        cli.main(["wg-psk", "wg0"])

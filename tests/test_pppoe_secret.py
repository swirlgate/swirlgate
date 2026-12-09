"""The PPPoE password file, and the two swirlgate-priv verbs."""
import io
import json
import subprocess

import pytest

from swirlgate import pppoe_secret, priv
from swirlgate.apply import Paths


def test_write_is_private_and_quoted(tmp_path):
    p = pppoe_secret.write(tmp_path, "s3cret pass!")
    assert p.read_text() == 'password "s3cret pass!"\n'
    assert p.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("bad", ['a"b', "a\\b", "", "x" * 129, "line\nbreak", "tab\there", "ğ"])
def test_refused(tmp_path, bad):
    with pytest.raises(pppoe_secret.SecretError):
        pppoe_secret.write(tmp_path, bad)
    assert not pppoe_secret.is_set(tmp_path)


def test_restart_only_when_applied(tmp_path):
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    assert pppoe_secret.set_and_restart(tmp_path, "pw", run) == {"set": True, "restarted": False}
    assert calls == []
    (tmp_path / "run/swirlgate").mkdir(parents=True)
    (tmp_path / "run/swirlgate/pppoe.options").write_text("x\n")
    assert pppoe_secret.set_and_restart(tmp_path, "pw2", run)["restarted"] is True
    assert calls == [["systemctl", "restart", "swirlgate-pppoe.service"]]


def test_priv_reads_stdin_not_argv(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("from-stdin\n"))
    run = lambda argv: subprocess.CompletedProcess(argv, 0, "", "")  # noqa: E731
    assert priv.main(["pppoe-password"], paths=Paths(root=tmp_path), run=run) == 0
    assert (tmp_path / "etc/swirlgate/pppoe.secret").read_text() == 'password "from-stdin"\n'
    assert "from-stdin" not in capsys.readouterr().out
    assert priv.main(["pppoe-password", "inline"], paths=Paths(root=tmp_path), run=run) == 2
    monkeypatch.setattr("sys.stdin", io.StringIO('bad"one\n'))
    assert priv.main(["pppoe-password"], paths=Paths(root=tmp_path), run=run) == 2


def test_status(tmp_path, capsys):
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(
        '[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "wan"\n'
        '[[network]]\nname = "wan"\nports = ["lan1"]\nproto = "pppoe"\nusername = "u"\nzone = "wan"\n')
    ip = json.dumps([{"ifname": "ppp-wan", "addr_info": [{"family": "inet", "local": "100.64.1.2",
                                                          "address": "100.64.0.1", "prefixlen": 32}]}])

    def run(argv):
        assert argv == ["ip", "-j", "-4", "addr", "show", "dev", "ppp-wan"]
        return subprocess.CompletedProcess(argv, 0, ip, "")
    assert priv.main(["pppoe-status"], paths=Paths(root=tmp_path), run=run) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"password_set": False, "device": "ppp-wan", "up": True, "address": "100.64.1.2",
                   "peer": "100.64.0.1"}
    down = lambda argv: subprocess.CompletedProcess(argv, 1, "", "Device does not exist")  # noqa: E731
    assert pppoe_secret.status(tmp_path, "ppp-wan", down)["up"] is False

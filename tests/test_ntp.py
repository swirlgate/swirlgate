"""[ntp]: chrony drop-ins, UDP 123 in the firewall, DHCP option 42, ntp-status."""
import subprocess
from pathlib import Path

from swirlgate import apply, config, ntp_status, priv
from swirlgate.modules import dhcp, firewall, ntp

BASE = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[zone]]
name = "wan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "172.16.5.1/24"
zone = "lan"
[[network]]
name = "wan"
ports = ["lan2"]
proto = "dhcp"
zone = "wan"
[dhcp.lan]
'''
ON = BASE + '[ntp]\nservers = ["100.64.0.1", "time.example.net"]\nserve = ["lan"]\n'


def _cfg(text):
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def test_no_section_no_files_no_holes():
    cfg = _cfg(BASE)
    assert ntp.MODULE.render(cfg) == {}
    assert "dport 123" not in firewall.MODULE.render(cfg)[firewall.PATH]
    assert "ntp-server" not in dhcp.MODULE.render(cfg)[dhcp.PATH]


def test_render():
    out = ntp.MODULE.render(_cfg(ON))
    assert out[ntp.SOURCES].splitlines()[1:] == ["server 100.64.0.1 iburst prefer",
                                                 "server time.example.net iburst prefer"]
    assert out[ntp.CONF].splitlines()[1:] == ["# lan", "allow 172.16.5.0/24"]
    # chrony refuses a comment after a directive: no '#' after a value
    assert all("#" not in line for line in out[ntp.CONF].splitlines() + out[ntp.SOURCES].splitlines()
               if not line.startswith("#"))


def test_firewall_and_dhcp():
    cfg = _cfg(ON)
    nft = firewall.MODULE.render(cfg)[firewall.PATH]
    assert 'iifname "lan1" udp dport 123 accept comment "ntp"' in nft
    assert nft.count("dport 123") == 1
    assert "dhcp-option=tag:lan,option:ntp-server,172.16.5.1\n" in dhcp.MODULE.render(cfg)[dhcp.PATH]


def test_servers_only():
    out = ntp.MODULE.render(_cfg(BASE + '[ntp]\nservers = ["100.64.0.1"]\n'))
    assert set(out) == {ntp.SOURCES}


def test_round_trip_and_empty_section():
    cfg = _cfg(ON)
    assert _cfg(config.dumps(cfg)).ntp == cfg.ntp
    empty = _cfg(BASE + "[ntp]\n")
    assert empty.ntp == config.Ntp() and "[ntp]" in config.dumps(empty)
    assert _cfg(config.dumps(_cfg(BASE))).ntp is None


def test_validation():
    def errs(body):
        return {e.path for e in config.loads(BASE + "[ntp]\n" + body)[1]}
    assert "ntp.servers" in errs('servers = ["bad host!"]\n')
    assert "ntp.servers" in errs('servers = ["100.64.0.1", "100.64.0.1"]\n')
    assert "ntp.serve" in errs('serve = ["mars"]\n')
    assert "ntp.serve" in errs('serve = ["wan"]\n')          # no static address
    assert "ntp.bogus" in errs('bogus = 1\n')


def test_reload_and_removal(tmp_path):
    assert ntp.MODULE.reload({ntp.CONF}) == [["systemctl", "restart", "chrony.service"]]
    assert ntp.MODULE.reload({Path("/run/swirlgate/x")}) == []
    paths = apply.Paths(root=tmp_path)
    for p in (ntp.SOURCES, ntp.CONF):
        paths.real(p).parent.mkdir(parents=True)
        paths.real(p).write_text("old\n")
    (tmp_path / "etc/chrony/conf.d/someone-else.conf").write_text("x\n")
    changed, removed = apply.install({}, paths)
    assert removed == {ntp.SOURCES, ntp.CONF}
    assert (tmp_path / "etc/chrony/conf.d/someone-else.conf").exists()      # only swirlgate's files


TRACKING = "64400001,100.64.0.1,3,1795111472.1,-0.000012345,0.0,0.0,1.0,0.0,0.1,0.01,0.01,64.0,Normal\n"
SOURCES = ("^,*,100.64.0.1,2,6,377,12,-0.00001,-0.00001,0.001\n"
           "^,?,203.0.113.5,0,6,0,-,0,0,0\n")


def test_parse():
    t = ntp_status.parse_tracking(TRACKING)
    assert t == {"synced": True, "stratum": 3, "offset": -0.000012345, "reference": "100.64.0.1", "leap": "Normal"}
    assert ntp_status.parse_tracking(TRACKING.replace("Normal", "Not synchronised"))["synced"] is False
    assert ntp_status.parse_sources(SOURCES) == [
        {"name": "100.64.0.1", "state": "selected", "stratum": 2, "reach": 255},
        {"name": "203.0.113.5", "state": "unreachable", "stratum": 0, "reach": 0}]


def test_priv_verb(capsys):
    def run(argv):
        out = TRACKING if argv[-1] == "tracking" else SOURCES
        return subprocess.CompletedProcess(argv, 0, out, "")
    assert priv.main(["ntp-status"], run=run) == 0
    assert '"synced": true' in capsys.readouterr().out

    def down(argv):
        return subprocess.CompletedProcess(argv, 1, "", "506 Cannot talk to daemon")
    assert ntp_status.status(down)["running"] is False

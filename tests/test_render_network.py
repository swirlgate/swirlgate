from pathlib import Path

from swirlgate import config
from swirlgate.modules import network
from tests.golden_util import assert_same, golden

DIR = "/run/systemd/network/"


LINKS = "/etc/systemd/network/"


def test_home_layout_matches_golden(home):
    rendered = network.MODULE.render(home)
    expected = {**golden("home", DIR), **golden("home", LINKS)}
    assert_same(rendered, expected)


def test_ipv6_off_everywhere_is_the_same_golden(home):
    """Refactor guard (dev/V6.md): a box with `ipv6 = "off"` on every network — the way a box
    written before IPv6 support reads once the console saves it — renders byte-for-byte what it rendered then."""
    for net in home.networks:
        net.ipv6 = "off"
    rendered = network.MODULE.render(home)
    expected = {**golden("home", DIR), **golden("home", LINKS)}
    assert_same(rendered, expected)
    for text in rendered.values():
        for line in text.splitlines():
            assert not line.startswith("IPv6") or line == "IPv6AcceptRA=no", line


def test_only_link_files_live_in_etc(home):
    for p in network.MODULE.render(home):
        assert str(p).startswith(DIR) or (str(p).startswith(LINKS) and p.suffix == ".link"), p


def _net_file(text_cfg: str) -> str:
    cfg, errors = config.loads(text_cfg)
    assert errors == []
    return network.MODULE.render(cfg)[Path(DIR + "40-swirlgate-up.network")]


BASE = '''
[[port]]
name = "eth0"
mac = "02:00:00:00:00:01"
[[zone]]
name = "wan"
[[network]]
name = "up"
ports = ["eth0"]
zone = "wan"
'''


def test_dhcp_client_network():
    text = _net_file(BASE + 'proto = "dhcp"\n')
    assert text.endswith("[Network]\nDHCP=ipv4\nIPv4Forwarding=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n")
    assert "Address=" not in text


def test_unaddressed_network():
    text = _net_file(BASE + 'proto = "none"\n')
    assert text.endswith("[Network]\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n")


def test_mac_is_lowercased():
    cfg, errors = config.loads(BASE.replace("02:00:00:00:00:01", "02:00:00:00:00:AB") + 'proto = "none"\n')
    assert errors == []
    link = network.MODULE.render(cfg)[Path(LINKS + "10-swirlgate-eth0.link")]
    assert "PermanentMACAddress=02:00:00:00:00:ab\n" in link


def test_reload():
    m = network.MODULE
    assert m.reload({Path(DIR + "40-swirlgate-up.network")}) == [["networkctl", "reload"], network.V6_FLUSH]
    link = LINKS + "10-swirlgate-eth0.link"
    restore = ["sh", "-c", network.RESTORE_MAC.format(link=Path(link))]
    assert m.reload({Path(link)}) == [restore]                  # the initramfs waits for the confirm
    assert m.reload({Path(link), Path(DIR + "40-swirlgate-up.network")}) == [
        ["networkctl", "reload"], network.V6_FLUSH, restore]
    assert m.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []
    assert m.reload(set()) == []


def test_validate_adds_nothing(home):
    assert network.MODULE.validate(home) == []
    assert network.MODULE.name == "network"


def test_restore_mac_script_is_valid_shell_and_quiet_without_the_device(tmp_path):
    """The restore runs per changed .link; with a clone still in the file, or a port that is not
    on this machine, it does nothing and exits 0 (bash -n checks the quoting)."""
    import subprocess
    for body in ("[Match]\nPermanentMACAddress=02:00:00:00:00:ab\n\n[Link]\nName=nosuchport0\n",
                 "[Match]\nPermanentMACAddress=02:00:00:00:00:ab\n\n[Link]\nMACAddress=02:00:00:00:aa:01\nName=lo\n"):
        f = tmp_path / "10-swirlgate-x.link"
        f.write_text(body)
        script = network.RESTORE_MAC.format(link=f)
        assert subprocess.run(["bash", "-n", "-c", script]).returncode == 0
        assert subprocess.run(["sh", "-c", script], capture_output=True).returncode == 0
    assert subprocess.run(["sh", "-c", network.RESTORE_MAC.format(link=tmp_path / "gone.link")]).returncode == 0


def _required(text: str) -> str:
    return next(line for line in text.splitlines() if line.startswith("RequiredForOnline="))


def test_only_uplinks_are_required_for_online():
    """With every unit at RequiredForOnline=no, systemd-networkd-wait-online waits two minutes and
    fails on every boot."""
    assert _required(_net_file(BASE + 'proto = "dhcp"\n')) == "RequiredForOnline=routable"
    assert _required(_net_file(BASE + 'proto = "static"\naddress = "203.0.113.2/24"\n'
                                      'gateway = "203.0.113.1"\n')) == "RequiredForOnline=routable"
    assert _required(_net_file(BASE + 'proto = "static"\naddress = "192.168.9.1/24"\n')) \
        == "RequiredForOnline=no"                                   # an inside network
    assert _required(_net_file(BASE + 'proto = "none"\n')) == "RequiredForOnline=no"


def test_the_wait_online_drop_in_takes_any_uplink():
    text = Path("packaging/systemd/systemd-networkd-wait-online.service.d/50-swirlgate.conf").read_text()
    assert "ExecStart=\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online --any\n" in text
    assert "systemd-networkd-wait-online.service.d/50-swirlgate.conf" in Path("packaging/build-deb.sh").read_text()

"""The mDNS reflector: what [mdns] accepts, the avahi config swirlgate renders, and what
reload does to the units. The one firewall line it needs is in tests/test_mdns_firewall.py.

The module's two probes (`avahi_installed`, `section_on`) are replaced here the way the tests replace
every other reach outside the render.
"""
import subprocess
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import mdns

CONF = Path("/run/swirlgate/avahi-daemon.conf")
REPO = Path(__file__).resolve().parent.parent

BASE = '''
[[port]]
name = "up"
mac = "02:00:00:00:00:01"
[[port]]
name = "a1"
mac = "02:00:00:00:00:02"
[[port]]
name = "a2"
mac = "02:00:00:00:00:03"
[[port]]
name = "a3"
mac = "02:00:00:00:00:04"
[[port]]
name = "a4"
mac = "02:00:00:00:00:05"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
[[zone]]
name = "lan"
[[zone]]
name = "iot"
[[network]]
name = "wan"
ports = ["up"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "x"
ports = ["a1"]
address = "192.168.10.1/24"
zone = "lan"
[[network]]
name = "y"
ports = ["a2", "a3"]
address = "192.168.11.1/24"
zone = "iot"
[[network]]
name = "z"
ports = ["a4"]
address = "192.168.12.1/24"
zone = "iot"
'''

TWO = '[mdns]\nnetworks = ["x", "y"]\n'


def load(extra: str = "") -> config.Config:
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    return cfg


def errors_of(extra: str) -> list[str]:
    return [str(e) for e in config.loads(BASE + extra)[1]]


# --- the section -------------------------------------------------------------------------------

def test_absent_section_is_off_and_round_trips():
    cfg = load()
    assert cfg.mdns is None
    assert "[mdns]" not in config.dumps(cfg)


def test_two_networks_parse_and_round_trip():
    cfg = load(TWO)
    assert cfg.mdns.networks == ["x", "y"]
    written = config.dumps(cfg)
    assert '[mdns]' in written and '"x"' in written and '"y"' in written
    cfg2, errors = config.loads(written)
    assert errors == [] and cfg2.mdns == cfg.mdns


def test_one_network_is_not_reflection():
    assert any(e.startswith("mdns.networks: at least two") for e in errors_of('[mdns]\nnetworks = ["x"]\n'))
    assert any(e.startswith("mdns.networks: at least two") for e in errors_of('[mdns]\nnetworks = []\n'))


def test_an_unknown_network_and_a_duplicate_are_refused():
    e = errors_of('[mdns]\nnetworks = ["x", "ghost"]\n')
    assert any("mdns.networks: no network named 'ghost'" in x for x in e)
    e = errors_of('[mdns]\nnetworks = ["x", "x"]\n')
    assert any("mdns.networks: a network is listed twice" in x for x in e)


def test_a_list_that_is_not_names_is_refused():
    assert any(e.startswith("mdns.networks:") for e in errors_of('[mdns]\nnetworks = [1, 2]\n'))


def test_an_unknown_key_is_refused():
    assert any(e.startswith("mdns.publish: unknown key")
               for e in errors_of(TWO + "publish = true\n"))


def test_a_network_with_no_address_of_its_own_cannot_reflect():
    """proto = "none" has no address and PPPoE's device is point-to-point: avahi reflects between
    interfaces that have an IPv4 address of their own (static or dhcp)."""
    none_net = '[[network]]\nname = "spare"\nports = ["a4"]\nproto = "none"\nzone = "iot"\n'
    assert any("network 'spare' has no IPv4 address" in e
               for e in errors_of(none_net + '[mdns]\nnetworks = ["x", "spare"]\n'))
    ppp = ('[[network]]\nname = "ppp"\nports = ["up"]\nproto = "pppoe"\nusername = "me"\nzone = "wan"\n')
    _, errors = config.loads(ppp + '[mdns]\nnetworks = ["x", "ppp"]\n')
    assert any("network 'ppp' has no IPv4 address" in str(e) for e in errors)


def test_a_dhcp_network_that_is_not_the_way_out_is_fair_game():
    """proto = "dhcp" is a layer 3 address like any other: what rules a network out is its zone being the
    default route's, not how it got its address. Here the uplink is the static network with a
    gateway, so a dhcp network behind another router stays reflectable."""
    base = BASE.replace('name = "wan"\nports = ["up"]\nproto = "dhcp"\nzone = "wan"',
                        'name = "wan"\nports = ["up"]\naddress = "100.64.0.2/30"\ngateway = "100.64.0.1"\nzone = "wan"')
    base = base.replace('name = "z"\nports = ["a4"]\naddress = "192.168.12.1/24"',
                        'name = "z"\nports = ["a4"]\nproto = "dhcp"')
    cfg, errors = config.loads(base + '[mdns]\nnetworks = ["x", "z"]\n')
    assert errors == [] and cfg.mdns.networks == ["x", "z"]


def test_a_dhcp_uplink_is_out_even_without_a_gateway_line():
    """networkd takes the server's routes (UseRoutes defaults to yes), so a dhcp network brings a
    default route with it: when nothing else claims one, its zone is the way out."""
    base = BASE.replace('name = "z"\nports = ["a4"]\naddress = "192.168.12.1/24"',
                        'name = "z"\nports = ["a4"]\nproto = "dhcp"')
    _, errors = config.loads(base + '[mdns]\nnetworks = ["x", "z"]\n')
    assert any("network 'z' is in zone 'iot', which the default route leaves by" in str(e) for e in errors)


def test_the_zone_the_default_route_leaves_by_is_never_reflected_onto():
    """A dhcp network takes a default route from its server, so its whole zone is the uplink's:
    reflecting there puts every .local query on the ISP's link."""
    base = BASE.replace('ports = ["a2", "a3"]\naddress = "192.168.11.1/24"\nzone = "iot"',
                        'ports = ["a2", "a3"]\nproto = "dhcp"\nzone = "wan"')
    assert any("network 'y' is in zone 'wan', which the default route leaves by" in e
               for e in [str(x) for x in config.loads(base + TWO)[1]])


def test_a_static_gateway_zone_is_the_default_route_too():
    base = BASE.replace('name = "wan"\nports = ["up"]\nproto = "dhcp"\nzone = "wan"',
                        'name = "wan"\nports = ["up"]\naddress = "100.64.0.2/30"\ngateway = "100.64.0.1"\nzone = "wan"')
    _, errors = config.loads(base + '[mdns]\nnetworks = ["x", "wan"]\n')
    assert any("network 'wan' is in zone 'wan', which the default route leaves by" in str(e) for e in errors)


def test_a_pppoe_uplink_names_its_zone_as_the_default_route():
    base = BASE.replace('name = "wan"\nports = ["up"]\nproto = "dhcp"\nzone = "wan"',
                        'name = "wan"\nports = ["up"]\nproto = "pppoe"\nusername = "me"\nzone = "wan"')
    extra = '[[network]]\nname = "w2"\nports = ["a4"]\naddress = "192.168.12.1/24"\nzone = "wan"\n'
    _, errors = config.loads(base + extra + '[mdns]\nnetworks = ["x", "y", "w2"]\n')
    assert any("network 'w2' is in zone 'wan'" in str(e) for e in errors)


# --- the rendered avahi config -----------------------------------------------------------------

def conf(cfg: config.Config) -> str:
    rendered = mdns.MODULE.render(cfg)
    assert set(rendered) == {CONF}
    return rendered[CONF]


def test_no_section_renders_no_file():
    assert mdns.MODULE.render(load()) == {}


def test_the_file_reflects_between_the_listed_devices_and_nothing_else():
    text = conf(load(TWO))
    assert "allow-interfaces=a1,br-y" in text           # the devices, in the config's order
    assert "use-ipv4=yes" in text
    # swirlgate announces nothing of its own, and IPv4 mDNS is not turned into IPv6 records
    assert "disable-publishing=yes" in text
    assert "enable-reflector=yes" in text and "reflect-ipv=no" in text
    # one mDNS stack on the box: nothing else may hold UDP 5353
    assert "disallow-other-stacks=yes" in text
    # avahi's own default rate limit, which a reflector between busy segments wants
    assert "ratelimit-interval-usec=1000000" in text and "ratelimit-burst=1000" in text
    # wide-area DNS-SD is unicast DNS: a reflector needs none of it
    assert "enable-wide-area=no" in text
    assert text.startswith("# Generated by swirlgate")


def test_the_sections_are_the_five_avahi_writes():
    text = conf(load(TWO))
    assert [line for line in text.splitlines() if line.startswith("[")] == \
        ["[server]", "[wide-area]", "[publish]", "[reflector]", "[rlimits]"]


def test_ipv6_is_on_only_when_a_listed_network_speaks_it():
    assert "use-ipv6=no" in conf(load(TWO))
    v6 = '[ipv6]\nula_prefix = "fd00:1234:5678::/48"\n' + BASE.replace(
        'name = "y"\nports = ["a2", "a3"]\naddress = "192.168.11.1/24"',
        'name = "y"\nports = ["a2", "a3"]\naddress = "192.168.11.1/24"\nipv6 = "delegated"\nsubnet_id = 3')
    cfg, errors = config.loads(v6 + TWO)
    assert errors == [], errors
    assert "use-ipv6=yes" in conf(cfg)


def test_ipv6_on_a_network_that_is_not_listed_does_not_open_the_sockets():
    cfg = load(TWO)
    z = cfg.network("z")
    z.ipv6, z.subnet_id = "delegated", 4
    cfg.ipv6 = config.Ipv6(ula_prefix="fd00:1234:5678::/48")
    assert "use-ipv6=no" in conf(cfg)


def test_rlimits_stay_as_debian_writes_them():
    """Debian's default file lists the rlimits commented out, which is how it asks for avahi's
    built-in values. Uncommenting them would set limits Debian's file does not set."""
    tail = conf(load(TWO)).split("[rlimits]")[1]
    assert all(line.startswith("#") for line in tail.splitlines() if line.strip())
    assert "rlimit-nofile=768" in tail


# --- reload, the units and the package ---------------------------------------------------------

@pytest.fixture
def section_on(monkeypatch):
    """The probes as if [mdns] had just been applied: the file is there and avahi is installed."""
    monkeypatch.setattr(mdns, "section_on", lambda: True)
    monkeypatch.setattr(mdns, "avahi_installed", lambda: True)


@pytest.fixture
def section_off(monkeypatch):
    """The section went away, so the file went with it."""
    monkeypatch.setattr(mdns, "section_on", lambda: False)
    monkeypatch.setattr(mdns, "avahi_installed", lambda: True)


def test_reload_masks_debian_units_then_restarts_the_reflector(section_on):
    cmds = mdns.MODULE.reload({CONF})
    restart = ["systemctl", "restart", "swirlgate-mdns.service"]
    assert restart in cmds
    mask = next(c for c in cmds if c[1] == "mask")
    assert mask == ["systemctl", "mask", "--runtime", "--now",
                    "avahi-daemon.service", "avahi-daemon.socket"]
    assert cmds.index(mask) < cmds.index(restart)


def test_reload_stops_the_reflector_and_gives_the_units_back(section_off):
    cmds = mdns.MODULE.reload({CONF})
    assert ["systemctl", "stop", "swirlgate-mdns.service"] in cmds
    unmask = next(c for c in cmds if c[1] == "unmask")
    assert unmask == ["systemctl", "unmask", "--runtime", "avahi-daemon.service", "avahi-daemon.socket"]


def test_an_unrelated_change_touches_nothing(section_on):
    assert mdns.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []


def test_the_apply_engine_restarts_the_unit_when_the_file_is_written(tmp_path, monkeypatch):
    """End to end through apply: a config with [mdns] installs the file and restarts the unit; the
    section going away stops it again."""
    from swirlgate import apply
    from swirlgate.apply import Paths
    monkeypatch.setattr(mdns, "avahi_installed", lambda: True)
    # the probe reads the real /run; here the apply's root is tmp_path
    monkeypatch.setattr(mdns, "section_on",
                        lambda: (tmp_path / "run/swirlgate/avahi-daemon.conf").is_file())
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    paths = Paths(root=tmp_path)
    apply.apply(BASE + TWO, paths, run=run)
    assert (tmp_path / "run/swirlgate/avahi-daemon.conf").is_file()
    assert ["systemctl", "restart", "swirlgate-mdns.service"] in calls
    assert ["systemctl", "mask", "--runtime", "--now",
            "avahi-daemon.service", "avahi-daemon.socket"] in calls
    calls.clear()
    apply.confirm(paths, run)
    apply.apply(BASE, paths, run=run)
    assert not (tmp_path / "run/swirlgate/avahi-daemon.conf").exists()
    assert ["systemctl", "stop", "swirlgate-mdns.service"] in calls
    assert ["systemctl", "unmask", "--runtime", "avahi-daemon.service", "avahi-daemon.socket"] in calls


def test_the_missing_package_is_an_error_that_says_what_to_install(monkeypatch):
    monkeypatch.setattr(mdns, "avahi_installed", lambda: False)
    errors = mdns.MODULE.validate(load(TWO))
    assert len(errors) == 1 and "apt install avahi-daemon" in str(errors[0])
    # no section, no complaint: the package is only wanted when the reflector is asked for
    assert mdns.MODULE.validate(load()) == []


def test_apply_refuses_the_section_without_avahi_installed(tmp_path, monkeypatch):
    from swirlgate import apply
    from swirlgate.apply import ApplyError, Paths
    monkeypatch.setattr(mdns, "avahi_installed", lambda: False)
    with pytest.raises(ApplyError, match="apt install avahi-daemon"):
        apply.apply(BASE + TWO, Paths(root=tmp_path), lambda argv: subprocess.CompletedProcess(argv, 0))
    assert not (tmp_path / "run/swirlgate/avahi-daemon.conf").exists()


def test_the_unit_file_keeps_debian_avahi_off_at_boot():
    """The runtime mask is gone at the next boot while Debian's own units are enabled by their
    package: Conflicts= is what keeps the socket and the D-Bus name for ours."""
    text = (REPO / "packaging" / "systemd" / "swirlgate-mdns.service").read_text()
    assert "ConditionPathExists=/run/swirlgate/avahi-daemon.conf" in text
    assert "ExecStart=/usr/sbin/avahi-daemon -s -f /run/swirlgate/avahi-daemon.conf" in text
    assert "Type=dbus" in text and "BusName=org.freedesktop.Avahi" in text
    assert "NotifyAccess=main" in text        # as Debian's own unit has it (READY_WATCHDOG off)
    execstart = next(line for line in text.splitlines() if line.startswith("ExecStart="))
    assert "--no-drop-root" not in execstart        # avahi drops root itself
    conflicts = next(line for line in text.splitlines() if line.startswith("Conflicts="))
    after = next(line for line in text.splitlines() if line.startswith("After="))
    for unit in ("avahi-daemon.service", "avahi-daemon.socket"):
        assert unit in conflicts
        # Conflicts= only protects us if we start after them: starting ours stops theirs
        assert unit in after


def test_the_package_suggests_avahi_and_installs_the_unit():
    """Suggests, not Recommends: apt installs a Recommends, and a firewall that never asked for the
    reflector must not start announcing itself over mDNS."""
    control = (REPO / "packaging" / "build-deb.sh").read_text()
    assert "\nSuggests: avahi-daemon, certbot, python3-certbot-dns-cloudflare\n" in control and "\nRecommends: avahi-daemon" not in control
    assert "avahi-daemon" not in control.split("Depends:")[1].split("Section:")[0]
    postinst = (REPO / "packaging" / "debian" / "postinst").read_text()
    assert "systemctl enable swirlgate-mdns.service" in postinst
    # nothing about avahi is masked at install time: only the module masks, only while [mdns] is on
    assert not [line for line in postinst.splitlines()
                if not line.lstrip().startswith("#") and "mask" in line and "avahi" in line]
    postrm = (REPO / "packaging" / "debian" / "postrm").read_text()
    assert "disable swirlgate-mdns.service" in postrm

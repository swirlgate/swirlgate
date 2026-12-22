"""[upnp]: what the section accepts, the miniupnpd config swirlgate renders, what reload does to the units, and
how the package carries it. The firewall's part is in tests/test_upnp_firewall.py, the mappings in
tests/test_upnp_mappings.py.

The module's two probes (`engine_problem`, `section_on`) are replaced here the way the tests replace every other reach
outside the render.
"""
import subprocess
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import upnp
from tests.test_mdns import BASE

CONF = Path("/run/swirlgate/miniupnpd.conf")
NFT = Path("/run/swirlgate/nftables.nft")
REPO = Path(__file__).resolve().parent.parent
ON = '[upnp]\nnetworks = ["x"]\n'


def load(extra: str = ON, base: str = BASE) -> config.Config:
    cfg, errors = config.loads(base + extra)
    assert errors == [], errors
    return cfg


def errors_of(extra: str, base: str = BASE) -> list[str]:
    return [str(e) for e in config.loads(base + extra)[1]]


def lines_of(cfg) -> list[str]:
    return upnp.conf(cfg).splitlines()


# --- the section -------------------------------------------------------------------------------

def test_absent_section_is_off_and_round_trips():
    cfg = load("")
    assert cfg.upnp is None
    assert "[upnp]" not in config.dumps(cfg)
    assert upnp.MODULE.render(cfg) == {}


def test_defaults_parse_and_stay_out_of_the_written_file():
    cfg = load()
    assert cfg.upnp.networks == ["x"]
    assert cfg.upnp.ports == "1024-65535" and cfg.upnp.max_lifetime == 86400 and cfg.upnp.protocols == ["upnp"]
    written = config.dumps(cfg)
    section = written[written.index("[upnp]"):]
    assert "ports" not in section and "protocols" not in section and "max_lifetime" not in section
    cfg2, errors = config.loads(written)
    assert errors == [] and cfg2.upnp == cfg.upnp


def test_every_key_round_trips():
    cfg = load('[upnp]\nnetworks = ["x", "y"]\nports = "27000-27999"\nmax_lifetime = 3600\n'
               'protocols = ["upnp", "natpmp"]\n')
    cfg2, errors = config.loads(config.dumps(cfg))
    assert errors == [] and cfg2.upnp == cfg.upnp


@pytest.mark.parametrize("extra, message", [
    ('[upnp]\n', "upnp.networks: a non-empty list"),
    ('[upnp]\nnetworks = []\n', "upnp.networks: a non-empty list"),
    ('[upnp]\nnetworks = [1]\n', "upnp.networks:"),
    ('[upnp]\nnetworks = ["ghost"]\n', "upnp.networks: no network named 'ghost'"),
    ('[upnp]\nnetworks = ["x", "x"]\n', "upnp.networks: a network is listed twice"),
    ('[upnp]\nnetworks = ["wan"]\n', "upnp.networks: network 'wan' is not an inside network"),
    ('[upnp]\nnetworks = ["x"]\nports = "80"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "1023-2000"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "2000-1500"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "1024-70000"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "1024,,2000"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "01024-2000"\n', "upnp.ports: write a port without a leading zero"),
    ('[upnp]\nnetworks = ["x"]\nports = "1024,2000,"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "2000,80"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "2000;3000"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = "2000 - 3000"\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nports = ""\n', "upnp.ports:"),
    ('[upnp]\nnetworks = ["x"]\nmax_lifetime = 60\n', "upnp.max_lifetime: a number of seconds from 120 to 86400"),
    ('[upnp]\nnetworks = ["x"]\nmax_lifetime = 100000\n', "upnp.max_lifetime:"),
    ('[upnp]\nnetworks = ["x"]\nprotocols = []\n', "upnp.protocols:"),
    ('[upnp]\nnetworks = ["x"]\nprotocols = ["upnp", "upnp"]\n', "upnp.protocols: a protocol is listed twice"),
    ('[upnp]\nnetworks = ["x"]\nprotocols = ["pcp"]\n', "upnp.protocols:"),
    ('[upnp]\nnetworks = ["x"]\nlisten = "0.0.0.0"\n', "upnp.listen: unknown key"),
])
def test_each_refusal(extra, message):
    assert any(e.startswith(message) or message in e for e in errors_of(extra)), errors_of(extra)


def test_a_network_in_the_uplinks_zone_is_refused():
    base = BASE.replace('name = "x"\nports = ["a1"]\naddress = "192.168.10.1/24"\nzone = "lan"',
                        'name = "x"\nports = ["a1"]\naddress = "192.168.10.1/24"\nzone = "wan"')
    assert any("which the default route leaves by" in e for e in errors_of(ON, base))


def test_a_network_without_a_static_address_is_refused():
    none_net = '[[network]]\nname = "spare"\nports = ["a4"]\nproto = "none"\nzone = "iot"\n'
    assert any("network 'spare' is not an inside network" in e
               for e in errors_of(none_net + '[upnp]\nnetworks = ["spare"]\n'))


def test_no_uplink_is_refused():
    base = BASE.replace('proto = "dhcp"', 'proto = "none"')
    assert any(e.startswith("upnp: needs an uplink") for e in errors_of(ON, base))


def test_two_uplinks_are_refused():
    two = ('[[port]]\nname = "up2"\nmac = "02:00:00:00:00:09"\n[[port]]\nname = "up3"\nmac = "02:00:00:00:00:0a"\n'
           '[[network]]\nname = "wan2"\nports = ["up2"]\naddress = "198.51.100.2/30"\ngateway = "198.51.100.1"\nzone = "wan"\n'
           '[[network]]\nname = "wan3"\nports = ["up3"]\naddress = "203.0.113.2/30"\ngateway = "203.0.113.1"\nzone = "wan"\n')
    assert any(e.startswith("upnp: needs exactly one uplink") for e in errors_of(ON, BASE + two))


def test_the_brains_network_cannot_ask():
    brain = ('[[network]]\nname = "bn"\nports = ["a4"]\naddress = "192.0.2.1/30"\nzone = "iot"\n'
             '[brain]\nlink = "direct"\nnetwork = "bn"\naddress = "192.0.2.2"\n')
    base = BASE.replace('[[network]]\nname = "z"\nports = ["a4"]\naddress = "192.168.12.1/24"\nzone = "iot"\n', "")
    found = errors_of('[upnp]\nnetworks = ["bn"]\n', base + brain)
    assert any("upnp.networks:" in e and "brain" in e for e in found), found


def test_a_pppoe_uplink_is_the_external_interface():
    base = BASE.replace('proto = "dhcp"', 'proto = "pppoe"\nusername = "user@example.org"')
    assert "ext_ifname=ppp-wan" in lines_of(load(base=base))


# --- the rendered miniupnpd.conf ---------------------------------------------------------------

def test_conf_is_one_file_under_run():
    assert set(upnp.MODULE.render(load())) == {CONF}


def test_secure_mode_and_the_uplink_and_the_listening_addresses():
    cfg = load('[upnp]\nnetworks = ["x", "y"]\n')
    lines = lines_of(cfg)
    assert "secure_mode=yes" in lines
    assert "ext_ifname=up" in lines
    assert [ln for ln in lines if ln.startswith("listening_ip=")] == ["listening_ip=192.168.10.1/24",
                                                                      "listening_ip=192.168.11.1/24"]
    assert "ipv6_disable=yes" in lines and "pcp_allow_thirdparty=no" in lines
    assert "http_port=5000" in lines


def test_only_a_listed_network_is_listened_on():
    lines = lines_of(load())
    assert not any("192.168.11." in ln or "192.168.12." in ln for ln in lines)


def test_the_engine_uses_swirlgates_table_and_a_lease_file_that_survives_a_reboot():
    lines = lines_of(load())
    assert "upnp_table_name=swirlgate" in lines and "upnp_nat_table_name=swirlgate" in lines
    assert f"upnp_forward_chain={upnp.FORWARD_CHAIN}" in lines
    assert f"upnp_nat_chain={upnp.DNAT_CHAIN}" in lines
    assert f"upnp_nat_postrouting_chain={upnp.SNAT_CHAIN}" in lines
    assert "lease_file=/var/lib/swirlgate/upnp/miniupnpd.leases" in lines
    assert not str(upnp.LEASES).startswith("/run")
    # a name the engine would refuse (longer than 30) must never be rendered
    assert all(len(name) <= 30 for name in upnp.CHAINS)


def test_protocol_switches():
    on = lines_of(load())
    assert "enable_upnp=yes" in on and "enable_pcp_pmp=no" in on
    both = lines_of(load('[upnp]\nnetworks = ["x"]\nprotocols = ["upnp", "natpmp"]\n'))
    assert "enable_upnp=yes" in both and "enable_pcp_pmp=yes" in both
    only = lines_of(load('[upnp]\nnetworks = ["x"]\nprotocols = ["natpmp"]\n'))
    assert "enable_upnp=no" in only and "enable_pcp_pmp=yes" in only


def test_the_lifetime_is_the_configured_one():
    assert "max_lifetime=3600" in lines_of(load('[upnp]\nnetworks = ["x"]\nmax_lifetime = 3600\n'))
    assert "min_lifetime=120" in lines_of(load())


def test_permission_lines_end_in_a_deny_all_and_every_allow_names_a_network():
    perms = [ln for ln in lines_of(load('[upnp]\nnetworks = ["x", "y"]\n')) if ln.split(" ")[0] in ("allow", "deny")]
    assert perms[-1] == "deny 0-65535 0.0.0.0/0 0-65535"
    allows = [ln for ln in perms if ln.startswith("allow")]
    assert allows == ["allow 1024-65535 192.168.10.0/24 1024-65535", "allow 1024-65535 192.168.11.0/24 1024-65535"]
    # every deny of a reserved port comes before the first allow: the engine takes the first line that matches
    first_allow = perms.index(allows[0])
    assert all(ln.startswith("deny") for ln in perms[:first_allow])


def test_the_range_bounds_the_allow_lines():
    perms = lines_of(load('[upnp]\nnetworks = ["x"]\nports = "27000-27999"\n'))
    assert "allow 27000-27999 192.168.10.0/24 1024-65535" in perms
    # the ports the box serves are outside that range: nothing to deny ahead of it
    assert not [ln for ln in perms if ln.startswith("deny") and ln != "deny 0-65535 0.0.0.0/0 0-65535"]


def test_the_boxs_own_ports_are_denied_ahead_of_the_range():
    perms = lines_of(load())
    for port in ("deny 8443 ", "deny 5000 ", "deny 1900 ", "deny 5351 ", "deny 5353 ", "deny 3128 "):
        assert any(ln.startswith(port) for ln in perms), port
    assert any(ln.startswith("deny 5301-5308 ") for ln in perms)


REDIRECT = ('[[redirect]]\nname = "web"\nproto = "tcp"\nsrc_dport = "8000-8100"\ndest_ip = "192.168.10.5"\nsrc = "wan"\n')
RULE = ('[[rule]]\nname = "game"\nsrc = "wan"\ntarget = "accept"\nproto = "udp"\ndest_port = "27015,30000-30010"\n')


def test_a_range_that_overlaps_a_forward_or_a_rule_on_the_uplink_is_refused_naming_both():
    e = errors_of(ON + REDIRECT + RULE)
    assert any(x.startswith("upnp.ports:") and "[[redirect]] 'web' (src_dport 8000-8100)" in x for x in e), e
    assert any(x.startswith("upnp.ports:") and "[[rule]] 'game' (dest_port 27015,30000-30010)" in x for x in e), e


def test_a_range_that_leaves_them_out_is_accepted_and_denies_nothing_extra():
    cfg = load('[upnp]\nnetworks = ["x"]\nports = "40000-40999"\n' + REDIRECT + RULE)
    assert [ln for ln in lines_of(cfg) if ln.startswith("deny")] == ["deny 0-65535 0.0.0.0/0 0-65535"]


def test_a_forward_from_another_zone_is_no_conflict():
    assert errors_of(ON + REDIRECT.replace('src = "wan"', 'src = "lan"')) == []


def test_a_wireguard_or_openvpn_port_inside_the_range_is_refused_naming_both():
    wg = '[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "lan"\nlisten_port = 51820\n'
    assert any("[[wireguard]] 'wg0' (listen_port 51820)" in x for x in errors_of(ON + wg))
    assert errors_of('[upnp]\nnetworks = ["x"]\nports = "1024-51000"\n' + wg) == []


def test_the_boxs_own_ports_are_left_out_silently():
    """Not the administrator's settings: the console, DNS and the engine's own ports are denied ahead of the range."""
    perms = lines_of(load())
    assert "deny 8443 0.0.0.0/0 0-65535" in perms


def test_the_uuid_is_stable_and_not_the_zero_one():
    a, b = upnp.conf(load()), upnp.conf(load())
    assert a == b
    uuid_line = next(ln for ln in a.splitlines() if ln.startswith("uuid="))
    assert uuid_line != "uuid=" and "00000000-0000-0000" not in uuid_line


def test_no_free_text_reaches_the_file():
    """Every value is an address, a number or a fixed word: a network's name is never written into it."""
    text = upnp.conf(load('[upnp]\nnetworks = ["x", "y"]\n'))
    assert '"x"' not in text and "br-y" not in text
    allowed = {"allow", "deny", "#"}
    for ln in text.splitlines():
        assert ln == "" or ln.startswith("#") or "=" in ln or ln.split(" ")[0] in allowed, ln


# --- reload, the units and the package ---------------------------------------------------------

@pytest.fixture
def section_on(monkeypatch):
    monkeypatch.setattr(upnp, "section_on", lambda: True)
    monkeypatch.setattr(upnp, "engine_problem", lambda: None)


@pytest.fixture
def section_off(monkeypatch):
    monkeypatch.setattr(upnp, "section_on", lambda: False)
    monkeypatch.setattr(upnp, "engine_problem", lambda: None)


def test_reload_restarts_the_engine_and_leaves_debians_unit_to_the_package(section_on):
    """Debian's unit is masked by the package's postinst for good: the module has nothing to mask or unmask."""
    assert upnp.MODULE.reload({CONF}) == [["systemctl", "restart", "swirlgate-upnp.service"]]


def test_a_new_rule_set_restarts_the_engine_so_it_adds_its_mappings_again(section_on):
    """The rule set's table is replaced by every apply, which empties the engine's chains; the engine reads its lease
    file when it starts."""
    assert upnp.MODULE.reload({NFT}) == [["systemctl", "restart", "swirlgate-upnp.service"]]


def test_the_section_going_away_stops_the_engine_and_forgets_the_mappings(section_off):
    cmds = upnp.MODULE.reload({CONF})
    assert cmds == [["systemctl", "stop", "swirlgate-upnp.service"], ["rm", "-f", str(upnp.LEASES)]]
    assert not [c for c in cmds if "mask" in " ".join(c) or "miniupnpd.service" in " ".join(c)]


def test_a_new_rule_set_with_the_section_off_touches_nothing(section_off):
    assert upnp.MODULE.reload({NFT}) == []


def test_an_unrelated_change_touches_nothing(section_on):
    assert upnp.MODULE.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []


def test_the_apply_engine_restarts_the_unit_and_a_later_apply_without_the_section_stops_it(tmp_path, monkeypatch):
    from swirlgate import apply
    from swirlgate.apply import Paths
    monkeypatch.setattr(upnp, "engine_problem", lambda: None)
    monkeypatch.setattr(upnp, "section_on", lambda: (tmp_path / "run/swirlgate/miniupnpd.conf").is_file())
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    paths = Paths(root=tmp_path)
    apply.apply(BASE + ON, paths, run=run)
    assert (tmp_path / "run/swirlgate/miniupnpd.conf").is_file()
    assert ["systemctl", "restart", "swirlgate-upnp.service"] in calls
    # the restart comes after the rule set is loaded (the engine's chains are empty again by then)
    names = [" ".join(c) for c in calls]
    load_at = next(i for i, n in enumerate(names) if "swirlgate.egress reload" in n)
    assert load_at < names.index("systemctl restart swirlgate-upnp.service")
    calls.clear()
    apply.confirm(paths, run)
    apply.apply(BASE, paths, run=run)
    assert not (tmp_path / "run/swirlgate/miniupnpd.conf").exists()
    assert ["systemctl", "stop", "swirlgate-upnp.service"] in calls


def test_a_change_that_only_touches_the_rule_set_restarts_the_engine_too(tmp_path, monkeypatch):
    from swirlgate import apply
    from swirlgate.apply import Paths
    monkeypatch.setattr(upnp, "engine_problem", lambda: None)
    monkeypatch.setattr(upnp, "section_on", lambda: (tmp_path / "run/swirlgate/miniupnpd.conf").is_file())
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    paths = Paths(root=tmp_path)
    apply.apply(BASE + ON, paths, run=run)
    apply.confirm(paths, run)
    calls.clear()
    # a rule on the uplink changes nftables.nft and not miniupnpd.conf (its port is below the allowed range)
    apply.apply(BASE + ON + '[[rule]]\nname = "ssh"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "22"\n',
                paths, run=run)
    assert ["systemctl", "restart", "swirlgate-upnp.service"] in calls


def test_a_missing_program_is_an_error_that_names_the_package(monkeypatch):
    monkeypatch.setattr(upnp, "BIN", Path("/nonexistent/miniupnpd"))
    monkeypatch.setattr(upnp, "IPTABLES_MARK", Path("/nonexistent/iptables_init.sh"))
    errors = upnp.MODULE.validate(load())
    assert len(errors) == 1 and "miniupnpd-nftables" in str(errors[0]) and "reinstall" in str(errors[0])
    assert "apt install" not in str(errors[0])
    assert upnp.MODULE.validate(load("")) == []         # no section, no complaint


def test_the_iptables_build_is_named(monkeypatch, tmp_path):
    binary, mark = tmp_path / "miniupnpd", tmp_path / "iptables_init.sh"
    binary.write_text("")
    mark.write_text("")
    monkeypatch.setattr(upnp, "BIN", binary)
    monkeypatch.setattr(upnp, "IPTABLES_MARK", mark)
    assert "iptables build" in upnp.engine_problem() and "miniupnpd-nftables" in upnp.engine_problem()
    mark.unlink()
    assert upnp.engine_problem() is None


def test_apply_refuses_the_section_without_the_engine_installed(tmp_path, monkeypatch):
    from swirlgate import apply
    from swirlgate.apply import ApplyError, Paths
    monkeypatch.setattr(upnp, "engine_problem", lambda: "/usr/sbin/miniupnpd is missing: reinstall miniupnpd-nftables")
    with pytest.raises(ApplyError, match="reinstall miniupnpd-nftables"):
        apply.apply(BASE + ON, Paths(root=tmp_path), lambda argv: subprocess.CompletedProcess(argv, 0))
    assert not (tmp_path / "run/swirlgate/miniupnpd.conf").exists()


def test_the_unit_runs_only_with_the_rendered_file_and_never_the_packages_scripts():
    text = (REPO / "packaging" / "systemd" / "swirlgate-upnp.service").read_text()
    assert "ConditionPathExists=/run/swirlgate/miniupnpd.conf" in text
    assert "ExecStart=/usr/sbin/miniupnpd -f /run/swirlgate/miniupnpd.conf" in text
    assert not [ln for ln in text.splitlines() if not ln.startswith("#") and "/etc/miniupnpd" in ln]
    assert "nft_init" not in text and "nft_removeall" not in text and "ExecStartPre" not in text
    conflicts = next(ln for ln in text.splitlines() if ln.startswith("Conflicts="))
    after = next(ln for ln in text.splitlines() if ln.startswith("After="))
    assert "miniupnpd.service" in conflicts and "miniupnpd.service" in after
    # a restart of the rule set's unit empties the engine's chains, so it takes the engine along
    assert "PartOf=swirlgate-firewall.service" in text
    for chain in upnp.CHAINS:
        assert f"ExecStopPost=-/usr/sbin/nft flush chain inet swirlgate {chain}" in text


def test_the_unit_is_confined():
    text = (REPO / "packaging" / "systemd" / "swirlgate-upnp.service").read_text()
    caps = next(ln for ln in text.splitlines() if ln.startswith("CapabilityBoundingSet="))
    assert set(caps.split("=")[1].split()) == {"CAP_NET_ADMIN", "CAP_NET_BROADCAST", "CAP_NET_RAW"}
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ReadWritePaths=/run/swirlgate /var/lib/swirlgate/upnp", "ProtectHome=yes",
                 "PrivateTmp=yes", "MemoryDenyWriteExecute=yes", "RestrictAddressFamilies=AF_INET AF_NETLINK AF_UNIX",
                 "ProtectKernelTunables=yes", "RestrictSUIDSGID=yes"):
        assert line in text, line


def _control() -> str:
    return (REPO / "packaging" / "build-deb.sh").read_text()


def _depends() -> list[str]:
    text = _control()
    block = text[text.index("\nDepends:"):text.index("\nSection: net")]
    return [p.strip() for p in block.split(":", 1)[1].replace("\n", " ").split(",")]


def test_the_package_depends_on_the_nftables_build_and_nothing_else_of_miniupnpd():
    """The engine is part of every install. Naming the nftables build is what keeps apt from picking the iptables
    one (miniupnpd's own dependency is `nftables | iptables`); the arch-all `miniupnpd` comes with it, and the unit
    needs nothing from it."""
    deps = _depends()
    assert "miniupnpd-nftables" in deps
    assert not [d for d in deps if d.split()[0] in ("miniupnpd", "miniupnpd-iptables")]
    assert "miniupnpd" not in _control().split("Suggests:")[1].split("\n")[0]


def test_the_unit_is_enabled_and_debians_is_masked_for_good_at_install():
    postinst = (REPO / "packaging" / "debian" / "postinst").read_text()
    assert "systemctl enable swirlgate-upnp.service" in postinst
    code = [ln.strip() for ln in postinst.splitlines() if not ln.lstrip().startswith("#")]
    mask = next(i for i, ln in enumerate(code) if ln.startswith("systemctl mask miniupnpd.service"))
    stop = next(i for i, ln in enumerate(code) if ln.startswith("systemctl stop miniupnpd.service"))
    clear = next(i for i, ln in enumerate(code) if ln.startswith("systemctl reset-failed miniupnpd.service"))
    lift = next(i for i, ln in enumerate(code) if ln.startswith("systemctl unmask --runtime miniupnpd.service"))
    assert mask < stop < clear and mask < lift          # never a moment without a mask
    assert "--runtime" not in code[mask]                # persistent: it holds across a reboot


def test_a_purge_gives_debians_unit_back_and_a_remove_leaves_the_mask():
    postrm = (REPO / "packaging" / "debian" / "postrm").read_text()
    assert "disable swirlgate-upnp.service" in postrm
    purge = postrm[postrm.index('if [ "$1" = purge ]; then\n    # Debian\'s logrotate'):]
    assert "systemctl unmask miniupnpd.service" in purge and "systemctl unmask --runtime miniupnpd.service" in purge
    # the same place dnscrypt-proxy's mask is lifted, and nowhere on a plain remove
    assert "miniupnpd" not in postrm[:postrm.index('if [ "$1" = purge ]; then\n    # Debian\'s logrotate')]


def test_the_installer_installs_the_package_with_apt_so_its_dependencies_come_along():
    """The ISO has no package list of its own for the box: it runs apt on the .deb, which resolves Depends."""
    late = (REPO / "installer" / "late.sh").read_text()
    assert "apt-get install -y -q /tmp/swirlgate.deb" in late
    assert "miniupnpd" not in late and "--no-install-recommends" not in late


def test_the_service_is_listed_for_the_status_page():
    from swirlgate import services_status
    assert "swirlgate-upnp.service" in services_status.UNITS


# --- the lease file survives a reboot --------------------------------------------------------------

def test_the_lease_directory_is_made_by_postinst_for_root_alone_and_is_the_units_only_state_path():
    postinst = (REPO / "packaging" / "debian" / "postinst").read_text()
    assert "install -d -m 700 -o root -g root /var/lib/swirlgate/upnp" in postinst
    assert upnp.LEASE_DIR == Path("/var/lib/swirlgate/upnp") and upnp.LEASES.parent == upnp.LEASE_DIR
    unit = (REPO / "packaging" / "systemd" / "swirlgate-upnp.service").read_text()
    rw = next(ln for ln in unit.splitlines() if ln.startswith("ReadWritePaths="))
    assert rw.split("=")[1].split() == ["/run/swirlgate", str(upnp.LEASE_DIR)]
    assert "ProtectSystem=strict" in unit


def test_the_helpers_that_touch_the_file_are_not_blocked_by_a_sandbox():
    """upnp-mappings only reads (the read-only helper's file system is read-only, which is enough); upnp-remove writes,
    and the helper that runs the admin's verbs is not confined."""
    from swirlgate import verbs
    assert verbs.VERBS["upnp-mappings"].read_only and not verbs.VERBS["upnp-remove"].read_only
    admin = (REPO / "packaging" / "systemd" / "swirlgate-priv@.service").read_text()
    assert not [ln for ln in admin.splitlines() if ln.startswith(("ProtectSystem=", "ReadOnlyPaths=", "InaccessiblePaths="))]
    ro = (REPO / "packaging" / "systemd" / "swirlgate-priv-ro@.service").read_text()
    assert not [ln for ln in ro.splitlines() if ln.startswith(("InaccessiblePaths=", "TemporaryFileSystem=/var"))]


def test_a_backup_does_not_carry_the_leases(tmp_path):
    from swirlgate import backup
    from tests.test_backup import box
    import tarfile
    root = box(tmp_path)
    lease = root / upnp.LEASES.relative_to("/")
    lease.parent.mkdir(parents=True)
    lease.write_text("tcp:27015:192.0.2.10:27015:4000000000:a\n")
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    with tarfile.open(out) as tar:
        assert not [n for n in tar.getnames() if "upnp" in n or "leases" in n]


def test_removing_the_section_deletes_the_file_at_its_new_place(section_off):
    assert ["rm", "-f", "/var/lib/swirlgate/upnp/miniupnpd.leases"] in upnp.MODULE.reload({CONF})


def test_a_purge_removes_the_state_directory_with_the_lease_directory_in_it():
    postrm = (REPO / "packaging" / "debian" / "postrm").read_text()
    assert "remove_dir /var/lib/swirlgate /etc/swirlgate" in postrm


def test_ports_and_ranges_together_make_one_allow_line_each():
    perms = lines_of(load('[upnp]\nnetworks = ["x"]\nports = "1050,1051, 2000-2100,27015"\n'))
    allows = [ln for ln in perms if ln.startswith("allow")]
    assert allows == ["allow 1050-1051 192.168.10.0/24 1024-65535", "allow 2000-2100 192.168.10.0/24 1024-65535",
                      "allow 27015 192.168.10.0/24 1024-65535"]
    assert perms[-1] == "deny 0-65535 0.0.0.0/0 0-65535"


def test_a_list_is_read_sorted_and_merged():
    assert config.upnp_ports("3000-4000,2000,2001,3500-5000") == [(2000, 2001), (3000, 5000)]
    assert config.upnp_ports("27015") == [(27015, 27015)]
    assert config.upnp_ports("1024-65535") == [(1024, 65535)]


def test_a_list_that_touches_a_forward_with_one_item_is_refused_and_one_that_goes_around_it_is_not():
    e = errors_of('[upnp]\nnetworks = ["x"]\nports = "2000,8050,40000-40999"\n' + REDIRECT)
    assert any(x.startswith("upnp.ports:") and "[[redirect]] 'web'" in x for x in e), e
    cfg = load('[upnp]\nnetworks = ["x"]\nports = "40000-40500,40600"\n' + REDIRECT)
    assert [ln for ln in lines_of(cfg) if ln.startswith("deny")] == ["deny 0-65535 0.0.0.0/0 0-65535"]

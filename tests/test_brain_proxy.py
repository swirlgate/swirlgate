"""The direct-link brain's update proxy — the squid config swirlgate renders, when it renders one,
and what reload does to the unit. The config is closed by construction; these tests are its checklist."""
from dataclasses import replace
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import all_modules, brain_proxy
from tests.golden_util import assert_same, golden

REPO = Path(__file__).resolve().parent.parent
BRAIN_CONFIG = REPO / "tests" / "golden" / "brain" / "swirlgate.toml"
CONF = Path("/run/swirlgate/brain-proxy.conf")


def brain_cfg(extra: str = ""):
    cfg, errors = config.loads(BRAIN_CONFIG.read_text() + extra)
    assert errors == [], errors
    return cfg


def test_the_direct_link_renders_the_golden_proxy_config():
    assert_same(brain_proxy.MODULE.render(brain_cfg()), golden("brain", "/run/swirlgate/brain-proxy"))


def test_the_module_is_registered_after_the_firewall():
    names = [m.name for m in all_modules()]
    assert "brain_proxy" in names and names.index("firewall") < names.index("brain_proxy")


def directives(text: str, key: str) -> list[str]:
    return [line for line in text.splitlines() if line.split(" ", 1)[0] == key]


def test_it_listens_on_the_links_address_only_and_allows_nothing_but_plain_http_by_default():
    text = brain_proxy.conf(brain_cfg())
    assert directives(text, "http_port") == ["http_port 198.51.100.1:3128"]
    for key in ("https_port", "tcp_outgoing_address", "cache_dir", "include", "cache_peer", "ssl_bump"):
        assert directives(text, key) == [], key
    assert directives(text, "http_access") == [
        "http_access deny !brain",
        "http_access deny ip_literal",
        "http_access deny to_localhost",
        "http_access deny to_linklocal",
        "http_access deny to_box",
        "http_access deny inside",
        "http_access allow brain update_hosts http_scheme get_head port_80",
        "http_access deny all",
    ]
    allows = [a for a in directives(text, "http_access") if a.split()[1] == "allow"]
    assert all(" brain " in a and " update_hosts " in a for a in allows)
    assert "acl brain src 198.51.100.2/32" in text
    assert "acl update_hosts dstdomain -n deb.debian.org security.debian.org archive.ubuntu.com " \
           "security.ubuntu.com ports.ubuntu.com apt.swirlgate.org archive.raspberrypi.com" in text
    assert "acl to_box dst 100.64.0.2 192.168.30.1 192.168.40.1 192.168.50.1 198.51.100.1" in text
    for line in ("host_verify_strict on", "via off", "forwarded_for delete", "cache deny all", "icp_port 0",
                 "htcp_port 0", "pid_filename none", "netdb_filename none", "access_log syslog:daemon.info squid"):
        assert line in text.splitlines(), line
    assert "localnet" not in text and "allow localhost" not in text and "allow all" not in text


def test_the_ip_literal_acl_matches_what_squid_sees_for_an_address():
    import re
    line = next(x for x in brain_proxy.conf(brain_cfg()).splitlines() if x.startswith("acl ip_literal"))
    patterns = line.split()[4:]
    def hit(host):
        return any(re.search(p, host, re.I) for p in patterns)
    for host in ("198.51.100.7", "2130706433", "0x7f000001", "0x7f.0.0.1", "[2001:db8::1]", "2001:db8::1"):
        assert hit(host), host
    for host in ("deb.debian.org", "security.ubuntu.com", "ports.ubuntu.com", "apt.example.org"):
        assert not hit(host), host


@pytest.mark.parametrize("extra", [
    "",                                                          # no [brain] at all: replaced below
    'updates = false\n',
])
def test_nothing_is_rendered_without_a_direct_link_with_updates(extra, home):
    cfg = brain_cfg(extra) if extra else home
    assert brain_proxy.enabled(cfg) is False
    assert brain_proxy.MODULE.render(cfg) == {}


def test_nothing_is_rendered_on_a_lan_link(home):
    cfg, errors = config.loads(config.dumps(home) + '\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "192.168.50.7"\n')
    assert errors == [], errors
    assert cfg.brain.updates is True and brain_proxy.enabled(cfg) is False
    assert brain_proxy.MODULE.render(cfg) == {}


@pytest.mark.parametrize("hosts", [
    [], ["198.51.100.7"], ["2001:db8::1"], ["*.debian.org"], ["Deb.Debian.org"], ["deb.debian.org", "deb.debian.org"],
    ["deb.debian.org\nhttp_access allow all"], ["deb.debian.org\n"], ["deb.debian.org "], ["deb.debian.org all"], [7], "deb.debian.org",
    [f"m{i}.example.org" for i in range(33)],
])
def test_a_hand_built_brain_with_a_bad_list_renders_nothing(hosts):
    """Closed by construction: whatever config.validate said, a list the renderer cannot vouch for gives no file."""
    cfg = brain_cfg()
    cfg.brain = replace(cfg.brain, update_hosts=hosts)
    assert brain_proxy.conf(cfg) is None and brain_proxy.MODULE.render(cfg) == {}


@pytest.mark.parametrize("address", ["198.51.100.1", "not-an-address", "2001:db8::2", None])
def test_a_hand_built_brain_with_a_bad_address_renders_nothing(address):
    cfg = brain_cfg()
    cfg.brain = replace(cfg.brain, address=address)
    assert brain_proxy.MODULE.render(cfg) == {}


def test_reload_reloads_while_the_file_is_there_and_stops_when_it_goes(monkeypatch):
    """A proxy change reloads squid in place: a restart would cut a download in flight."""
    unit = "swirlgate-brain-proxy.service"
    assert brain_proxy.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []
    monkeypatch.setattr(brain_proxy, "section_on", lambda: True)
    assert brain_proxy.MODULE.reload({CONF}) == [["systemctl", "reload-or-restart", unit]]
    monkeypatch.setattr(brain_proxy, "section_on", lambda: False)
    assert brain_proxy.MODULE.reload({CONF}) == [["systemctl", "stop", unit]]


def test_the_unit_is_inert_by_its_conditions_and_runs_squid_on_our_file_only():
    text = (REPO / "packaging" / "systemd" / "swirlgate-brain-proxy.service").read_text()
    lines = text.splitlines()
    for line in ("ConditionPathExists=/run/swirlgate/brain-proxy.conf", "ConditionPathExists=/usr/sbin/squid",
                 "Conflicts=squid.service", "User=proxy", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "ExecStartPre=/usr/sbin/squid -d 0 -k parse -f /run/swirlgate/brain-proxy.conf",
                 "ExecStart=/usr/sbin/squid --foreground -d 0 -f /run/swirlgate/brain-proxy.conf"):
        assert line in lines, line
    assert [x for x in lines if x.startswith("ExecReload=")] == [
        "ExecReload=/usr/sbin/squid -d 0 -k parse -f /run/swirlgate/brain-proxy.conf", "ExecReload=/bin/kill -HUP $MAINPID"]
    assert "/etc/squid" not in "\n".join(x for x in lines if not x.startswith("#"))
    postinst = (REPO / "packaging" / "debian" / "postinst").read_text()
    assert "systemctl enable swirlgate-brain-proxy.service" in postinst
    assert "disable swirlgate-brain-proxy.service" in (REPO / "packaging" / "debian" / "postrm").read_text()
    # squid is installed for the feature only, never by the package
    control = (REPO / "packaging" / "build-deb.sh").read_text()
    assert "squid" not in control.split("Depends:")[1].split("Section:")[0]


def test_squid_installed_looks_under_the_root(tmp_path):
    from tests.ai_switch import REAL_SQUID_INSTALLED
    assert REAL_SQUID_INSTALLED(tmp_path) is False
    (tmp_path / "usr/sbin").mkdir(parents=True)
    (tmp_path / "usr/sbin/squid").write_text("")
    assert REAL_SQUID_INSTALLED(tmp_path) is True


# --- tunnels only to update_https_hosts, none by default -----------------------------------------

import re  # noqa: E402

PREDEFINED = {"CONNECT": ("method", ["CONNECT"]), "all": ("all", []), "to_localhost": ("dst", ["127.0.0.0/8"]),
              "to_linklocal": ("dst", ["169.254.0.0/16"])}


def acls(text):
    out = dict(PREDEFINED)
    for line in text.splitlines():
        if line.startswith("acl "):
            _, name, kind, *values = line.split()
            out[name] = (kind, [v for v in values if v not in ("-n", "-i")])
    return out


def matches(acl, req):
    kind, values = acl
    if kind == "all":
        return True
    if kind == "src":
        return req["src"] + "/32" in values
    if kind == "dstdomain":
        return req["host"] in values
    if kind == "dstdom_regex":
        return any(re.search(v, req["host"], re.I) for v in values)
    if kind == "dst":           # evaluated: true when ANY address the name resolves to is in it (DestinationIp.cc)
        import ipaddress
        nets = [ipaddress.ip_network(v, strict=False) for v in values]
        return any(ipaddress.ip_address(a) in n for a in req["addrs"] for n in nets)
    if kind == "method":
        return req["method"] in values
    if kind == "port":
        return str(req["port"]) in values
    if kind == "proto":
        return req["scheme"].upper() in values
    raise AssertionError(kind)


PUBLIC = ("1.1.1.1",)        # an address on the internet (reserved ranges count as inside, so no documentation range here)


def verdict(text, host, port, method="GET", scheme="http", src="198.51.100.2", addrs=PUBLIC):
    """The first http_access line that matches, as squid takes it: allow or deny. `addrs`: what `host` resolves to
    (an IP literal resolves to itself)."""
    table = acls(text)
    import ipaddress
    try:
        addrs = (str(ipaddress.ip_address(host)),)
    except ValueError:
        pass
    req = {"host": host, "port": port, "method": method, "scheme": scheme, "src": src, "addrs": list(addrs)}
    for line in text.splitlines():
        if not line.startswith("http_access "):
            continue
        _, action, *names = line.split()
        if all(matches(table[n[1:]], req) is False if n.startswith("!") else matches(table[n], req) for n in names):
            return action
    return "deny"


def https_cfg(extra):
    cfg, errors = config.loads(BRAIN_CONFIG.read_text().replace('address = "198.51.100.2"\n',
                                                                f'address = "198.51.100.2"\n{extra}'))
    assert errors == [], errors
    return cfg


def test_the_default_renders_no_tunnel_at_all():
    text = brain_proxy.conf(brain_cfg())
    assert "CONNECT" not in text and "update_https_hosts" not in text and "port_443" not in text
    assert verdict(text, "deb.debian.org", 443, "CONNECT") == "deny"
    assert verdict(text, "security.debian.org", 443, "CONNECT") == "deny"
    assert verdict(text, "deb.debian.org", 80) == "allow"
    assert verdict(text, "deb.debian.org", 80, "HEAD") == "allow"
    assert verdict(text, "deb.debian.org", 80, "POST") == "deny"
    assert verdict(text, "deb.debian.org", 80, scheme="ftp") == "deny"
    assert verdict(text, "example.org", 80) == "deny"
    assert verdict(text, "198.51.100.1", 80) == "deny"
    assert verdict(text, "deb.debian.org", 80, src="198.51.100.3") == "deny"


def test_one_https_host_matches_its_golden():
    assert_same(brain_proxy.MODULE.render(https_cfg('update_https_hosts = ["apt.example.org"]\n')),
                golden("brain-https", "/run/swirlgate/brain-proxy"))


def test_a_listed_https_host_gets_connect_on_443_only_and_no_plain_http():
    text = brain_proxy.conf(https_cfg('update_https_hosts = ["apt.example.org"]\n'))
    assert verdict(text, "apt.example.org", 443, "CONNECT") == "allow"
    assert verdict(text, "apt.example.org", 22, "CONNECT") == "deny"
    assert verdict(text, "apt.example.org", 80, "CONNECT") == "deny"
    assert verdict(text, "apt.example.org", 80) == "deny"                 # only in the https list: no port 80
    assert verdict(text, "deb.debian.org", 443, "CONNECT") == "deny"      # update_hosts names still get no tunnel
    assert verdict(text, "apt.example.org", 443, "CONNECT", src="198.51.100.3") == "deny"
    allows = [x for x in text.splitlines() if x.startswith("http_access allow")]
    assert allows == ["http_access allow brain update_hosts http_scheme get_head port_80",
                      "http_access allow CONNECT brain update_https_hosts port_443"]


def test_a_name_in_both_lists_gets_both():
    text = brain_proxy.conf(https_cfg('update_hosts = ["deb.debian.org", "apt.example.org"]\n'
                                      'update_https_hosts = ["apt.example.org"]\n'))
    assert verdict(text, "apt.example.org", 443, "CONNECT") == "allow"
    assert verdict(text, "apt.example.org", 80) == "allow"
    assert verdict(text, "deb.debian.org", 443, "CONNECT") == "deny"


@pytest.mark.parametrize("https", [
    ["198.51.100.7"], ["*.example.org"], ["Apt.Example.org"], ["apt.example.org", "apt.example.org"],
    ["apt.example.org\n"], ["apt.example.org all"], [7], "apt.example.org", [f"m{i}.example.org" for i in range(33)],
])
def test_a_hand_built_bad_https_list_renders_nothing(https):
    cfg = brain_cfg()
    cfg.brain = replace(cfg.brain, update_https_hosts=https)
    assert brain_proxy.conf(cfg) is None and brain_proxy.MODULE.render(cfg) == {}


# --- inside destinations only for an opted-in name ---------------------

INSIDE_LAN = ("192.168.40.20",)        # an inside host of the reference layout (zone home)


def inside_cfg(extra=""):
    return https_cfg('update_hosts = ["deb.debian.org", "apt.example.org"]\nupdate_https_hosts = ["reg.example.org"]\n'
                     + extra)


def test_the_default_refuses_every_inside_destination_and_has_no_opt_in_acl():
    text = brain_proxy.conf(brain_cfg())
    assert "update_inside_hosts" not in text
    assert verdict(text, "deb.debian.org", 80) == "allow"
    for addrs in (INSIDE_LAN, ("10.1.2.3",), ("172.16.0.9",), ("100.64.1.1",), ("198.18.0.6",), ("127.0.1.1",),
                  ("169.254.1.1",), ("0.0.0.0",), ("192.168.30.1",), ("198.51.100.1",), ("224.0.0.251",)):
        assert verdict(text, "deb.debian.org", 80, addrs=addrs) == "deny", addrs
    # one inside answer among public ones is enough (squid's dst matches any of the name's addresses)
    assert verdict(text, "deb.debian.org", 80, addrs=("1.1.1.1",) + INSIDE_LAN) == "deny"


def test_an_opted_in_name_may_resolve_inside_and_no_other_name_may():
    text = brain_proxy.conf(inside_cfg('update_inside_hosts = ["apt.example.org", "reg.example.org"]\n'))
    assert "acl update_inside_hosts dstdomain -n apt.example.org reg.example.org" in text
    assert "http_access deny inside !update_inside_hosts" in text.splitlines()
    assert verdict(text, "apt.example.org", 80, addrs=INSIDE_LAN) == "allow"
    assert verdict(text, "reg.example.org", 443, "CONNECT", addrs=INSIDE_LAN) == "allow"
    # the opt-in says where, not how: still plain HTTP only for update_hosts, a tunnel only for update_https_hosts
    assert verdict(text, "apt.example.org", 443, "CONNECT", addrs=INSIDE_LAN) == "deny"
    assert verdict(text, "reg.example.org", 80, addrs=INSIDE_LAN) == "deny"
    # another listed name on the same inside address: refused
    assert verdict(text, "deb.debian.org", 80, addrs=INSIDE_LAN) == "deny"
    # an opt-in never reaches this box, loopback or link-local
    for addrs in (("192.168.40.1",), ("127.0.0.1",), ("169.254.1.1",)):
        assert verdict(text, "apt.example.org", 80, addrs=addrs) == "deny", addrs
    # and an IP literal stays refused whatever it is
    assert verdict(text, "192.168.40.20", 80) == "deny"


def test_inside_covers_the_configs_own_networks_beyond_the_private_ranges():
    nets = brain_proxy.inside_networks(brain_cfg())
    assert "10.0.0.0/8" in nets and "192.168.0.0/16" in nets and "100.64.0.0/10" in nets
    # a public LAN of the config (a routed block on an inside network) is inside; the uplink's network is not
    pub = BRAIN_CONFIG.read_text().replace('address = "192.168.50.1/24"', 'address = "5.6.7.1/24"').replace(
        'dest_ip = "192.168.50.6"', 'dest_ip = "5.6.7.6"').replace('ip = "192.168.50.6"', 'ip = "5.6.7.6"')
    cfg, errors = config.loads(pub)
    assert errors == [], errors
    nets = brain_proxy.inside_networks(cfg)
    assert "5.6.7.0/24" in nets
    text = brain_proxy.conf(cfg)
    assert verdict(text, "deb.debian.org", 80, addrs=("5.6.7.6",)) == "deny"
    wan = BRAIN_CONFIG.read_text().replace('address = "100.64.0.2/30"', 'address = "5.6.8.2/30"').replace(
        'gateway = "100.64.0.1"', 'gateway = "5.6.8.1"').replace('via = "100.64.0.1"', 'via = "5.6.8.1"')
    cfg, errors = config.loads(wan)
    assert errors == [], errors
    assert [n for n in brain_proxy.inside_networks(cfg) if n.startswith("5.6.8.")] == ["5.6.8.2/32"]   # only this box


def test_the_inside_list_is_collapsed_and_has_no_overlap():
    import ipaddress
    nets = [ipaddress.ip_network(n) for n in brain_proxy.inside_networks(brain_cfg())]
    assert nets == list(ipaddress.collapse_addresses(nets))
    assert all(not a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:])


def test_opted_in_matches_its_golden():
    assert_same(brain_proxy.MODULE.render(inside_cfg('update_inside_hosts = ["reg.example.org"]\n')),
                golden("brain-inside", "/run/swirlgate/brain-proxy"))


@pytest.mark.parametrize("inside", [
    ["unlisted.example.org"], ["Apt.Example.org"], ["apt.example.org", "apt.example.org"], ["192.168.40.20"],
    ["apt.example.org\n"], "apt.example.org", [7],
])
def test_a_hand_built_bad_inside_list_renders_nothing(inside):
    cfg = inside_cfg()
    cfg.brain = replace(cfg.brain, update_inside_hosts=inside)
    assert brain_proxy.conf(cfg) is None and brain_proxy.MODULE.render(cfg) == {}


def test_wireguard_peers_networks_are_inside_but_not_an_exit_route():
    text = BRAIN_CONFIG.read_text() + (
        '\n[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nlisten_port = 51820\nzone = "srv"\n'
        '\n[[wireguard_peer]]\ninterface = "wg0"\nname = "site"\npublic_key = "' + "A" * 43 + '="\n'
        'allowed_ips = ["10.8.0.2/32", "5.6.9.0/24"]\n')
    cfg, errors = config.loads(text)
    if errors:
        pytest.skip(f"this layout does not take a WireGuard peer as written: {errors}")
    assert "5.6.9.0/24" in brain_proxy.inside_networks(cfg)
    cfg.wireguard_peers[0].allowed_ips.append("0.0.0.0/0")
    assert "0.0.0.0/0" not in brain_proxy.inside_networks(cfg) and "1.1.1.0/24" not in brain_proxy.inside_networks(cfg)


def test_the_local_backstop_holds_with_an_opt_in_too():
    rule = brain_proxy.backstop_local(inside_cfg('update_inside_hosts = ["reg.example.org"]\n'))
    assert rule == ('meta skuid 13 fib daddr type local tcp dport { 80, 443 } reject with tcp reset '
                    'comment "brain updates local"')
    assert brain_proxy.backstop_local(https_cfg("updates = false\n")) is None


def test_the_kernel_backstop_only_without_an_opt_in():
    rule = brain_proxy.backstop(brain_cfg())
    assert rule.startswith("meta skuid 13 ip daddr { 0.0.0.0/8, 10.0.0.0/8, ") and rule.endswith(
        'tcp dport { 80, 443 } reject with tcp reset comment "brain updates inside"')
    assert brain_proxy.backstop(inside_cfg('update_inside_hosts = ["reg.example.org"]\n')) is None
    assert brain_proxy.backstop(https_cfg("updates = false\n")) is None


def test_the_unit_gives_squid_no_ipv6_socket():
    lines = (REPO / "packaging" / "systemd" / "swirlgate-brain-proxy.service").read_text().splitlines()
    assert "RestrictAddressFamilies=AF_INET AF_UNIX" in lines


def test_the_projects_own_repository_by_plain_http_needs_nothing_added():
    """apt.swirlgate.org (the documented swirlagent source, http://) is in the default update_hosts:
    a default config lets the brain reach it by plain HTTP; the same host by https:// gets no tunnel."""
    cfg = brain_cfg()
    assert "apt.swirlgate.org" in cfg.brain.update_hosts and cfg.brain.update_https_hosts == []
    text = brain_proxy.conf(cfg)
    assert verdict(text, "apt.swirlgate.org", 80) == "allow"
    assert verdict(text, "apt.swirlgate.org", 80, "HEAD") == "allow"
    assert verdict(text, "apt.swirlgate.org", 443, "CONNECT") == "deny"
    assert verdict(text, "apt.swirlgate.org", 80, "POST") == "deny"

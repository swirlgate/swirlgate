"""The DoH module: sdns stamps and the dnscrypt-proxy config."""
import base64
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import ai
from swirlgate.modules import doh

PATH = Path("/run/swirlgate/dnscrypt-proxy.toml")

BASE = '''
[[port]]
name = "eth1"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["eth1"]
address = "172.16.5.1/23"
zone = "lan"
'''


def decode(stamp: str) -> dict:
    """A reader for the layout doh.stamp() writes: id 0x02, props (8 bytes LE), length-prefixed ip,
    a hash list (VLP), length-prefixed host[:port] and path. Only what the tests need."""
    body = stamp.removeprefix("sdns://")
    b = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    assert b[0] == 0x02, "not a DoH stamp"
    pos = 9

    def take() -> bytes:
        nonlocal pos
        n = b[pos]
        pos += 1
        v = b[pos:pos + n]
        pos += n
        return v

    out: dict = {"props": int.from_bytes(b[1:9], "little"), "ip": take().decode(), "hashes": []}
    hlen = b[pos]
    pos += 1
    while hlen:
        out["hashes"].append(b[pos:pos + (hlen & 0x7F)])
        pos += hlen & 0x7F
        if not hlen & 0x80:
            break
        hlen = b[pos]
        pos += 1
    out["host"] = take().decode()
    out["path"] = take().decode()
    assert pos == len(b), "garbage after the end"
    return out


# literal stamps: two from go-dnsstamps' own tests (the library dnscrypt-proxy uses to read them)
# and one from the public-resolvers list as published by its provider.
QUAD9 = "sdns://AgYAAAAAAAAACDkuOS45LjEwAA5kbnM5LnF1YWQ5Lm5ldAovZG5zLXF1ZXJ5"
CONTROLD = "sdns://AgcAAAAAAAAACjc2Ljc2LjIuMTEAFGZyZWVkbnMuY29udHJvbGQuY29tCy91bmNlbnNvcmVk"
WITH_HASH = "sdns://AgcAAAAAAAAACTEyNy4wLjAuMSDDhGvyS56TymQnTA7GfB7MXgJP_KzS10AZNQ6B_lRq5AtleGFtcGxlLmNvbQovZG5zLXF1ZXJ5"


def test_published_stamps_decode_to_what_we_expect():
    d = decode(QUAD9)
    assert (d["ip"], d["host"], d["path"], d["hashes"]) == ("9.9.9.10", "dns9.quad9.net", "/dns-query", [])
    d = decode(CONTROLD)
    assert (d["ip"], d["host"], d["path"], d["hashes"]) == ("76.76.2.11", "freedns.controld.com", "/uncensored", [])
    d = decode(WITH_HASH)
    assert (d["ip"], d["host"], d["path"]) == ("127.0.0.1", "example.com", "/dns-query")
    assert [len(h) for h in d["hashes"]] == [32]


def test_stamp_round_trips_and_leaves_the_default_port_out():
    assert decode(doh.stamp("https://dns9.quad9.net/dns-query", "9.9.9.10")) == {
        "props": 0, "ip": "9.9.9.10", "hashes": [], "host": "dns9.quad9.net", "path": "/dns-query"}
    assert decode(doh.stamp("https://dns9.quad9.net:443/dns-query", "9.9.9.10"))["host"] == "dns9.quad9.net"
    assert decode(doh.stamp("https://doh.example.org:8443/dns-query", "10.0.0.9"))["host"] == "doh.example.org:8443"


def test_presets_are_valid_servers():
    for name, (label, url, ip) in doh.PRESETS.items():
        cfg, errors = config.loads(BASE + f'[dns]\n[[dns.doh]]\nname = "{name}"\nurl = "{url}"\nip = "{ip}"\n')
        assert errors == [], (label, errors)
        d = decode(doh.stamp(url, ip))
        assert d["ip"] == ip and d["hashes"] == []
        assert url.startswith(f"https://{d['host']}{d['path']}")


def _render(extra: str) -> dict[Path, str]:
    cfg, errors = config.loads(BASE + extra)
    assert errors == []
    return doh.MODULE.render(cfg)


def test_no_doh_renders_no_file():
    assert _render("") == {}
    assert _render('[dns]\nupstream = ["100.64.0.1"]\n') == {}


def test_one_server():
    out = _render('[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')
    text = out[PATH]
    assert list(out) == [PATH]
    assert "listen_addresses = ['127.0.0.1:5053']" in text
    assert "server_names = ['cf']" in text
    assert decode(text.split("stamp = '")[1].split("'")[0]) == {
        "props": 0, "ip": "1.1.1.1", "hashes": [], "host": "cloudflare-dns.com", "path": "/dns-query"}
    # one cache (dnsmasq's), no filtering of the servers the user chose, no bootstrap DNS, and a
    # unit that does not hang when the network is not up yet.
    for line in ("cache = false", "ignore_system_dns = true", "ipv6_servers = false", "block_ipv6 = false",
                 "require_dnssec = false", "require_nolog = false", "require_nofilter = false",
                 "netprobe_timeout = 0", "lb_strategy = 'p2'"):
        assert line in text, line
    assert "bootstrap" not in text


def test_three_servers_keep_the_config_order():
    text = _render('[dns]\n' + "".join(
        f'[[dns.doh]]\nname = "{n}"\nurl = "https://{n}.example.org/dns-query"\nip = "10.0.0.{i}"\n'
        for i, n in enumerate(("one", "two", "three"), 1)))[PATH]
    assert "server_names = ['one', 'two', 'three']" in text
    assert text.index("[static.one]") < text.index("[static.two]") < text.index("[static.three]")


def test_reload():
    m = doh.MODULE
    assert m.reload({PATH}) == [["systemctl", "restart", "swirlgate-doh.service"]]
    assert m.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []
    assert m.name == "doh"


def test_a_removed_file_stops_the_unit_a_changed_one_restarts_it():
    from swirlgate import apply
    assert ["systemctl", "stop", "swirlgate-doh.service"] in apply.reload_commands(set(), {PATH}, modules=[doh.MODULE])
    assert apply.reload_commands({PATH}, set(), modules=[doh.MODULE]) == [
        ["systemctl", "restart", "swirlgate-doh.service"]]


def test_doh_module_is_registered_before_dhcp():
    from swirlgate.modules import all_modules
    names = [m.name for m in all_modules()]
    assert "doh" in names and names.index("doh") < names.index("dhcp")


def test_the_install_clears_a_failure_of_the_units_it_masks():
    """Debian's dnscrypt-proxy units start with their own package, before swirlgate's install script masks them; one
    that failed by then would stay listed as failed, masked, until the next boot."""
    text = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    units = "dnscrypt-proxy.service dnscrypt-proxy.socket dnscrypt-proxy-resolvconf.service"
    mask, clear = text.index(f"systemctl mask {units}"), text.index(f"systemctl reset-failed {units}")
    assert mask < text.index("systemctl stop dnscrypt-proxy.socket dnscrypt-proxy.service") < clear


# --- port 5053 ------------------------------------------------------------------------------------------------------

SERVER = '[[dns.doh]]\nname = "cloudflare"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n'
ZONE = '[[zone]]\nname = "lab"\ninput = "accept"\noutput = "accept"\nforward = "accept"\n'
WG = '[[wireguard]]\nname = "wg0"\naddress = "198.51.100.1/24"\nzone = "lab"\nlisten_port = 5053\n'
OVPN = '[openvpn]\nzone = "lab"\nnetwork = "198.51.100.0/24"\nport = 5053\n'


def _asked(text, running=None):
    """What a new config is refused with, and that the check a boot runs has nothing to say."""
    def load(t):
        cfg, errors = config.loads(ZONE + t)
        assert errors == [] and doh.MODULE.validate(cfg) == []
        return cfg
    return [str(e) for e in ai.config_errors(load(text), running=load(running) if running is not None else None)
            if e.path == "dns.doh"]


@pytest.mark.parametrize("other, named", [
    (WG, "[[wireguard]] 'wg0' (listen_port 5053)"),
    (OVPN, "[openvpn] (port 5053)"),
    (OVPN + 'proto = "tcp"\n', "[openvpn] (port 5053)"),
])
def test_a_vpn_server_on_the_proxys_port_is_refused_with_both_named(other, named):
    assert _asked(SERVER + other) == [
        f"dns.doh: the proxy behind [[dns.doh]] listens on port 5053 inside the box and {named} wants it too: give that "
        "server another port, or remove the DNS over HTTPS servers"]
    assert _asked(other) == []                                          # no proxy, the port is free
    assert _asked(SERVER + other.replace("5053", "5054")) == []


def test_a_running_config_with_the_clash_keeps_booting_and_takes_an_unrelated_change():
    assert _asked(SERVER + WG, running=SERVER + WG) == []
    assert len(_asked(SERVER + WG, running=WG)) == len(_asked(SERVER + WG, running=SERVER)) == 1
    assert len(_asked(SERVER + WG + OVPN.replace("198.51.100.0", "203.0.113.0"), running=SERVER + WG)) == 1


def test_a_section_of_the_wrong_type_is_left_to_its_own_module():
    assert _asked(SERVER + '[openvpn]\nroutes = 5\nport = "5053"\n') == []

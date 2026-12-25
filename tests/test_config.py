import base64
import os
import tomllib

import pytest

from swirlgate import config
from tests.conftest import EXAMPLE


def errors_of(text: str) -> list[str]:
    return [str(e) for e in config.loads(text)[1]]


BASE = """
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.168.10.1/24"
zone = "lan"
"""


def test_example_is_valid(home):
    assert [n.device for n in home.networks] == ["lan1", "lan2", "lan3", "br-srv"]
    assert home.network("srv").interface.network.prefixlen == 24
    assert [n.name for n in home.networks_in("srv")] == ["srv"]


def test_round_trip(home):
    again, errors = config.loads(config.dumps(home))
    assert errors == []
    assert again == home


def test_save_is_atomic(home, tmp_path):
    target = tmp_path / "swirlgate.toml"
    config.save(home, target)
    assert config.load(target)[0] == home
    assert not (tmp_path / "swirlgate.toml.tmp").exists()


def test_minimal_is_valid():
    assert errors_of(BASE) == []


def test_unknown_keys_and_sections():
    errs = errors_of(BASE + '[bogus]\nx = 1\n[[zone]]\nname = "z2"\ncolour = "red"\n')
    assert "bogus: unknown section" in errs
    assert "zone[1].colour: unknown key" in errs


def test_missing_required_field():
    assert "port[2].mac: required" in errors_of(BASE + '[[port]]\nname = "lan3"\n')


@pytest.mark.parametrize("extra, expected", [
    ('[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:09"\n', "port: name 'lan1' used twice"),
    ('[[port]]\nname = "lan9"\nmac = "02:00:00:00:00:01"\n', "port: MAC 02:00:00:00:00:01 used twice"),
    ('[[port]]\nname = "Lan9"\nmac = "02:00:00:00:00:09"\n', "port[2].name: 1-10 chars"),
    ('[[port]]\nname = "lan9"\nmac = "nope"\n', "port[2].mac: must look like"),
])
def test_port_errors(extra, expected):
    assert any(e.startswith(expected) for e in errors_of(BASE + extra))


@pytest.mark.parametrize("net, expected", [
    ('ports = ["lan1"]\naddress = "192.168.20.1/24"\nzone = "lan"', "network[1].ports: port 'lan1' is already in network 'lan'"),
    ('ports = ["lan7"]\naddress = "192.168.20.1/24"\nzone = "lan"', "network[1].ports: no port named 'lan7'"),
    ('ports = []\naddress = "192.168.20.1/24"\nzone = "lan"', "network[1].ports: at least one port"),
    ('ports = ["lan2"]\naddress = "192.168.20.1/24"\nzone = "nope"', "network[1].zone: no zone named 'nope'"),
    ('ports = ["lan2"]\naddress = "192.168.20.0/24"\nzone = "lan"', "network[1].address: is the network or broadcast"),
    ('ports = ["lan2"]\naddress = "192.168.10.200/25"\nzone = "lan"', "network[1].address: overlaps network[0]"),
    ('ports = ["lan2"]\naddress = "300.1.1.1/24"\nzone = "lan"', "network[1].address: an IPv4 address with prefix"),
    ('ports = ["lan2"]\naddress = "192.168.20.1/24"\ngateway = "192.168.21.1"\nzone = "lan"', "network[1].gateway: must be another address inside"),
    ('ports = ["lan2"]\nproto = "dhcp"\naddress = "192.168.20.1/24"\nzone = "lan"', "network[1].address: only for proto"),
    ('ports = ["lan2"]\nproto = "l2tp"\nzone = "lan"', "network[1].proto: one of"),
])
def test_network_errors(net, expected):
    errs = errors_of(BASE + f'[[network]]\nname = "two"\n{net}\n')
    assert any(e.startswith(expected) for e in errs), errs


def test_point_to_point_31_is_fine():
    assert errors_of(BASE + '[[network]]\nname = "p2p"\nports = ["lan2"]\naddress = "100.64.0.0/31"\nzone = "lan"\n') == []


def test_bridge_device_name():
    cfg, errs = config.loads(BASE.replace('ports = ["lan1"]', 'ports = ["lan1", "lan2"]'))
    assert errs == [] and cfg.networks[0].device == "br-lan"


def test_only_one_gateway():
    text = BASE.replace('zone = "lan"\n', 'zone = "lan"\ngateway = "192.168.10.254"\n', 1)
    text += '[[network]]\nname = "b"\nports = ["lan2"]\naddress = "100.64.0.2/30"\ngateway = "100.64.0.1"\nzone = "lan"\n'
    assert any("only one network may have a gateway" in e for e in errors_of(text))


@pytest.mark.parametrize("extra, expected", [
    ('[[route]]\ntarget = "10.8.0.0/24"\nvia = "10.9.9.9"\n', "route[0].via: is not inside any network"),
    ('[[route]]\ntarget = "10.8.0.1/24"\nvia = "192.168.10.9"\n', "route[0].target: a network"),
    ('[[forwarding]]\nsrc = "lan"\ndest = "lan"\n', "forwarding[0]: src and dest are the same zone"),
    ('[[forwarding]]\nsrc = "lan"\ndest = "wan"\n', "forwarding[0].dest: no zone named 'wan'"),
    ('[[zone]]\nname = "z"\ninput = "allow"\n', "zone[1].input: one of"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\ndest_port = "22"\n', "rule[0].dest_port: needs proto tcp or udp"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "70000"\n', "rule[0].dest_port: ports 1-65535"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "22;rm"\n', "rule[0].dest_port: ports 1-65535"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "0443"\n', "rule[0].dest_port: write a port without a leading zero"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "80,0090-0100"\n', "rule[0].dest_port: write a port without a leading zero"),
    ('[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "tcp"\nsrc_dport = "0443"\ndest_ip = "192.168.10.5"\n', "redirect[0].src_dport: write a port without a leading zero"),
    ('[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "tcp"\nsrc_dport = "443"\ndest_port = "08080"\ndest_ip = "192.168.10.5"\n', "redirect[0].dest_port: write a port without a leading zero"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "yes"\n', "rule[0].target: one of"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\ndest_ip = "1.2.3"\n', "rule[0].dest_ip: an IPv4 or IPv6 address or network"),
    ('[[rule]]\nname = "a\\"; flush"\nsrc = "lan"\ntarget = "accept"\n', "rule[0].name: 1-32 chars"),
    ('[dhcp.lan]\nstart = 200\nlimit = 100\n', "dhcp.lan: start + limit runs past the end"),
    ('[dhcp.nope]\n', "dhcp.nope: no network named 'nope'"),
    ('[dhcp.lan]\nlease = "forever"\n', "dhcp.lan.lease: like"),
    ('[dhcp.lan]\n[[host]]\nname = "a"\nmac = "02:00:00:00:00:aa"\nip = "10.1.1.1"\n', "host[0].ip: is not inside a network that has DHCP"),
    ('[dns]\nupstream = ["one.one.one.one"]\n', "dns.upstream: a list of IPv4 or IPv6 addresses"),
    ('[system]\nhostname = "Bad_Host"\n', "system.hostname:"),
])
def test_other_errors(extra, expected):
    errs = errors_of(BASE + extra)
    assert any(e.startswith(expected) for e in errs), errs


def test_not_toml_raises():
    with pytest.raises(tomllib.TOMLDecodeError):
        config.loads("this is = = not toml")


def test_example_file_has_no_real_macs():
    # Test data must never be real infrastructure: only locally administered MACs.
    for p in config.load(EXAMPLE)[0].ports:
        assert p.mac.startswith("02:00:00:")


def test_blocklists_and_allow():
    ok = BASE + '[dns]\nblocklists = ["https://example.org/hosts.txt"]\nallow = ["cdn.example.com"]\n'
    cfg, errors = config.loads(ok)                    # legacy blocklists migrate to feeds
    assert errors == [] and cfg.dns.blocklists == []
    assert [(f.name, f.url, f.enabled) for f in cfg.dns.feed] == [("block-1", "https://example.org/hosts.txt", True)]
    assert any(e.startswith("dns.blocklists:") for e in errors_of(BASE + '[dns]\nblocklists = "x"\n'))
    feed = '[dns]\n[[dns.feed]]\nname = "a"\nurl = "{}"\n'
    assert errors_of(BASE + feed.format("https://example.org/hosts.txt")) == []
    assert any(e.startswith("dns.feed[0].url:") for e in errors_of(BASE + feed.format("http://x.org/l")))
    assert any(e.startswith("dns.feed[0].url:") for e in errors_of(BASE + feed.format("file:///etc/shadow")))
    assert any(e.startswith("dns.feed[0].name:")
               for e in errors_of(BASE + '[dns]\n[[dns.feed]]\nname = "Bad Name"\nurl = "https://x.org/y"\n'))
    both = BASE + '[dns]\nblocklists = ["https://x.org/y"]\n[[dns.feed]]\nname = "a"\nurl = "https://x.org/z"\n'
    assert any("not both" in e for e in errors_of(both))
    dup = BASE + '[dns]\n[[dns.feed]]\nname = "a"\nurl = "https://x.org/y"\n[[dns.feed]]\nname = "a"\nurl = "https://x.org/z"\n'
    assert any("used twice" in e for e in errors_of(dup))
    assert any(e.startswith("dns.allow:") for e in errors_of(BASE + '[dns]\nallow = ["Bad Domain"]\n'))


def test_feed_round_trip_through_dumps():
    text = BASE + '[dns]\n[[dns.feed]]\nname = "a"\nurl = "https://x.org/y"\nenabled = false\n'
    cfg, errors = config.loads(text)
    assert errors == []
    written = config.dumps(cfg)
    assert "[[dns.feed]]" in written and "blocklists" not in written
    cfg2, errors2 = config.loads(written)
    assert errors2 == [] and cfg2.dns.feed == cfg.dns.feed


DOH = ('[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')


def test_doh_servers_are_accepted():
    cfg, errors = config.loads(BASE + DOH)
    assert errors == []
    assert [(d.name, d.url, d.ip) for d in cfg.dns.doh] == [("cf", "https://cloudflare-dns.com/dns-query", "1.1.1.1")]
    assert cfg.dns.doh_fallback == "none"


def test_doh_errors():
    bad_name = '[dns]\n[[dns.doh]]\nname = "Bad Name"\nurl = "https://dns.google/dns-query"\nip = "8.8.8.8"\n'
    assert any(e.startswith("dns.doh[0].name:") for e in errors_of(BASE + bad_name))
    dup = DOH + '[[dns.doh]]\nname = "cf"\nurl = "https://dns.google/dns-query"\nip = "8.8.8.8"\n'
    assert any("used twice" in e for e in errors_of(BASE + dup))
    # the host must be a name, never an address: TLS checks the certificate against it, and the
    # separate ip is what we dial (no DNS needed to reach DoH).
    ip_host = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://1.1.1.1/dns-query"\nip = "1.1.1.1"\n'
    assert any(e.startswith("dns.doh[0].url:") for e in errors_of(BASE + ip_host))
    no_path = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://dns.google"\nip = "8.8.8.8"\n'
    assert any(e.startswith("dns.doh[0].url:") for e in errors_of(BASE + no_path))
    not_https = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "http://dns.google/dns-query"\nip = "8.8.8.8"\n'
    assert any(e.startswith("dns.doh[0].url:") for e in errors_of(BASE + not_https))
    no_ip = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://dns.google/dns-query"\n'
    assert any(e.startswith("dns.doh[0].ip:") for e in errors_of(BASE + no_ip))
    assert any(e.startswith("dns.doh[0].ip:") for e in errors_of(BASE + DOH.replace('1.1.1.1', "one.one.one.one")))
    # the stamp writes the host and the path with one length byte: a config that validates must
    # never be able to make render() raise, least of all in swirlgate-priv boot.
    long_host = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://' + ".".join(["a" * 60] * 5) + '/x"\nip = "1.1.1.1"\n'
    assert any("250 characters" in e for e in errors_of(BASE + long_host))
    long_path = '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://dns.google/' + "q" * 300 + '"\nip = "8.8.8.8"\n'
    assert any("250 characters" in e for e in errors_of(BASE + long_path))
    for port in ("0", "0443", "99999"):
        bad_port = f'[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://dns.google:{port}/dns-query"\nip = "8.8.8.8"\n'
        assert any(e.startswith("dns.doh[0].url:") for e in errors_of(BASE + bad_port)), port
    assert errors_of(BASE + '[dns]\n[[dns.doh]]\nname = "cf"\nurl = "https://dns.google:8443/dns-query"\nip = "8.8.8.8"\n') == []
    bad_fallback = ('[dns]\ndoh_fallback = "encrypt"\n[[dns.doh]]\nname = "cf"\n'
                    'url = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')
    assert any(e.startswith("dns.doh_fallback:") for e in errors_of(BASE + bad_fallback))
    # "plain" with nothing to fall back to would be a silent "none"
    plain_no_up = ('[dns]\ndoh_fallback = "plain"\n[[dns.doh]]\nname = "cf"\n'
                   'url = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')
    assert any("fall back to" in e for e in errors_of(BASE + plain_no_up))
    plain_with_up = plain_no_up.replace("[dns]\n", '[dns]\nupstream = ["100.64.0.1"]\n')
    assert errors_of(BASE + plain_with_up) == []


def test_doh_fallback_means_nothing_without_servers():
    assert errors_of(BASE + '[dns]\ndoh_fallback = "encrypt"\n') == []
    cfg, errors = config.loads(BASE + '[dns]\nupstream = ["100.64.0.1"]\n')
    assert errors == [] and "doh_fallback" not in config.dumps(cfg)


def test_doh_round_trip_through_dumps():
    text = (BASE + '[dns]\nupstream = ["100.64.0.1"]\ndoh_fallback = "plain"\n[[dns.doh]]\nname = "cf"\n'
            'url = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n'
            '[[dns.doh]]\nname = "g"\nurl = "https://dns.google/dns-query"\nip = "8.8.8.8"\n')
    cfg, errors = config.loads(text)
    assert errors == []
    written = config.dumps(cfg)
    assert "[[dns.doh]]" in written and "doh_fallback" in written
    cfg2, errors2 = config.loads(written)
    assert errors2 == [] and cfg2.dns.doh == cfg.dns.doh and cfg2.dns.doh_fallback == "plain"


WG_KEY = "x" * 42 + "A="


@pytest.mark.parametrize("extra, expected", [
    ('[[zone]]\nname = "z"\nforce_dns = "yes"\n', "zone[1].force_dns: true or false"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nstart_time = "25:00"\nstop_time = "07:00"\n', "rule[0].start_time: a time like"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nstart_time = "22:00"\n', "rule[0]: start_time and stop_time go together"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nstart_time = "22:00"\nstop_time = "22:00"\n', "rule[0]: start_time and stop_time are the same"),
    ('[[rule]]\nname = "r"\nsrc = "lan"\ntarget = "accept"\nweekdays = ["monday"]\n', "rule[0].weekdays: a non-empty list"),
    ('[[quarantine]]\nmac = "02:00:00:00:00:01"\nname = "x"\n', "port[0].mac: is quarantined"),
    ('[[quarantine]]\nmac = "02:00:00:00:00:aa"\nname = "cam"\nnote = "a\\"b"\n', "quarantine[0].note:"),
    ('[[quarantine]]\nmac = "nope"\nname = "cam"\n', "quarantine[0].mac:"),
    ('[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "tcp"\nsrc_dport = "443"\ndest_ip = "10.9.9.9"\n', "redirect[0].dest_ip: is not inside any network"),
    ('[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "icmp"\nsrc_dport = "443"\ndest_ip = "192.168.10.5"\n', "redirect[0].proto: tcp or udp"),
    ('[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "tcp"\nsrc_dport = "80,443"\ndest_ip = "192.168.10.5"\n', "redirect[0].src_dport:"),
    ('[[redirect]]\nname = "web"\nsrc = "mars"\nproto = "tcp"\nsrc_dport = "443"\ndest_ip = "192.168.10.5"\n', "redirect[0].src: no zone"),
    ('[[wireguard]]\nname = "lan1"\naddress = "10.13.14.1/24"\nzone = "lan"\n', "wireguard[0].name: an interface name"),
    ('[[wireguard]]\nname = "wg0"\naddress = "192.168.10.200/25"\nzone = "lan"\n', "wireguard[0].address: overlaps"),
    ('[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "lan"\nlisten_port = 70000\n', "wireguard[0].listen_port"),
    ('[[wireguard_peer]]\ninterface = "wg9"\nname = "p"\npublic_key = "' + WG_KEY + '"\nallowed_ips = ["10.13.14.2/32"]\n', "wireguard_peer[0].interface: no wireguard"),
    ('[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "lan"\n[[wireguard_peer]]\ninterface = "wg0"\nname = "p"\npublic_key = "short"\nallowed_ips = ["10.13.14.2/32"]\n', "wireguard_peer[0].public_key"),
    ('[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "lan"\n[[wireguard_peer]]\ninterface = "wg0"\nname = "p"\npublic_key = "' + WG_KEY + '"\nallowed_ips = []\n', "wireguard_peer[0].allowed_ips"),
])
def test_builtin_feature_errors(extra, expected):
    errs = errors_of(BASE + extra)
    assert any(e.startswith(expected) for e in errs), errs


def test_wg_key_must_be_padded_base64():
    real = base64.b64encode(os.urandom(32)).decode()          # what `wg pubkey` prints: 44 chars, ends in "="
    assert config.WG_KEY_RE.match(real)
    assert not config.WG_KEY_RE.match(real[:-1])              # the 43-char unpadded form is refused
    assert not config.WG_KEY_RE.match(real + "=")             # and no longer


def test_builtin_features_valid_and_round_trip():
    text = BASE + ('[[zone]]\nname = "wg"\n'
                   '[[rule]]\nname = "night"\nsrc = "lan"\ndest = "lan"\ntarget = "reject"\nstart_time = "22:00"\n'
                   'stop_time = "07:00"\nweekdays = ["mon", "tue"]\n'
                   '[[quarantine]]\nmac = "02:00:00:00:00:aa"\nname = "cam"\nnote = "found by the ids"\n'
                   '[[redirect]]\nname = "web"\nsrc = "lan"\nproto = "tcp"\nsrc_dport = "8443"\ndest_ip = "192.168.10.5"\ndest_port = "443"\n'
                   '[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "wg"\nlisten_port = 51822\n'
                   '[[wireguard_peer]]\ninterface = "wg0"\nname = "phone"\npublic_key = "' + WG_KEY + '"\n'
                   'allowed_ips = ["10.13.14.2/32"]\nkeepalive = 25\n')
    cfg, errors = config.loads(text)
    assert errors == []
    assert config.loads(config.dumps(cfg))[0] == cfg
    assert cfg.devices_in("wg") == ["wg0"] and cfg.devices_in("lan") == ["lan1"]


NETFLOW = '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\n'
JOURNAL = '[journal_export]\nurl = "http://192.0.2.10:19532"\n'


def test_netflow_and_journal_export_are_accepted():
    cfg, errors = config.loads(BASE + NETFLOW + JOURNAL)
    assert errors == []
    assert (cfg.netflow.collector, cfg.netflow.networks) == ("192.0.2.10:2055", ["lan"])
    assert cfg.journal_export.url == "http://192.0.2.10:19532"


def test_no_sections_means_the_feature_is_off():
    cfg, errors = config.loads(BASE)
    assert errors == [] and cfg.netflow is None and cfg.journal_export is None
    written = config.dumps(cfg)
    assert "netflow" not in written and "journal_export" not in written


def test_export_round_trip_through_dumps():
    cfg, errors = config.loads(BASE + NETFLOW + JOURNAL)
    assert errors == []
    written = config.dumps(cfg)
    assert "[netflow]" in written and "[journal_export]" in written
    cfg2, errors2 = config.loads(written)
    assert errors2 == [] and cfg2.netflow == cfg.netflow and cfg2.journal_export == cfg.journal_export


@pytest.mark.parametrize("section, expected", [
    ('[netflow]\ncollector = "192.0.2.10"\nnetworks = ["lan"]\n', "netflow.collector:"),
    ('[netflow]\ncollector = "localhost:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[netflow]\ncollector = "bad_name!:2055"\nnetworks = ["lan"]\n', "netflow.collector:"),
    ('[netflow]\ncollector = "192.0.2.300:2055"\nnetworks = ["lan"]\n', "netflow.collector: not an IPv4 address"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nversion = 5\n', "netflow.version:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nversion = true\n', "netflow.version:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nmax_flows = 1023\n', "netflow.max_flows:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nmax_flows = 1048577\n', "netflow.max_flows:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nmaxlife = 59\n', "netflow.maxlife:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nmaxlife = 86401\n', "netflow.maxlife:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nmaxlife = "300"\n', "netflow.maxlife:"),
    ('[netflow]\ncollector = "192.0.2.10:0"\nnetworks = ["lan"]\n', "netflow.collector:"),
    ('[netflow]\ncollector = "192.0.2.10:70000"\nnetworks = ["lan"]\n', "netflow.collector:"),
    ('[netflow]\ncollector = "[2001:db8::1]:2055"\nnetworks = ["lan"]\n', "netflow.collector:"),
    ('[netflow]\ncollector = "127.0.0.1:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[netflow]\ncollector = "127.9.9.9:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[netflow]\ncollector = "0.0.0.0:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[netflow]\ncollector = "0x7f.1:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[netflow]\ncollector = "0x7f000001:2055"\nnetworks = ["lan"]\n', "netflow.collector: the collector is another machine"),
    ('[journal_export]\nurl = "http://0x7f.1:19532"\n', "journal_export.url: the collector is another machine"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\n', "netflow.networks:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = []\n', "netflow.networks:"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["nope"]\n', "netflow.networks: no network named 'nope'"),
    ('[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan", "lan"]\n', "netflow.networks: a network is listed twice"),
    ('[journal_export]\nurl = "http://localhost:19532"\n', "journal_export.url: the collector is another machine"),
    ('[journal_export]\nurl = "http://127.0.0.1:19532"\n', "journal_export.url: the collector is another machine"),
    ('[journal_export]\nurl = "http://192.0.2.10"\n', "journal_export.url:"),
    ('[journal_export]\nurl = "http://192.0.2.10:19532/receive"\n', "journal_export.url:"),
    ('[journal_export]\nurl = "http://user:pw@192.0.2.10:19532"\n', "journal_export.url:"),
    ('[journal_export]\nurl = "ftp://192.0.2.10:19532"\n', "journal_export.url:"),
    ('[journal_export]\nurl = "http://192.0.2.10:0"\n', "journal_export.url:"),
])
def test_export_errors(section, expected):
    errs = errors_of(BASE + section)
    assert any(e.startswith(expected) for e in errs), errs


def test_an_uplink_is_refused_and_says_why():
    want = NETFLOW.replace('["lan"]', '["wan"]')
    dhcp = BASE + '[[network]]\nname = "wan"\nports = ["lan2"]\nproto = "dhcp"\nzone = "lan"\n'
    errs = errors_of(dhcp + want)
    assert any("swirlgate's own address" in e for e in errs), errs
    pppoe = BASE + ('[[network]]\nname = "wan"\nports = ["lan2"]\nproto = "pppoe"\n'
                    'username = "demo@example.net"\nzone = "lan"\n')
    errs = errors_of(pppoe + want)
    assert any("swirlgate's own address" in e for e in errs), errs
    # proto = "none" has no subnet, and pmacctd builds its filter from one
    idle = BASE + '[[network]]\nname = "idle"\nports = ["lan2"]\nproto = "none"\nzone = "lan"\n'
    errs = errors_of(idle + NETFLOW.replace('["lan"]', '["idle"]'))
    assert any("subnet" in e for e in errs), errs


def test_there_is_no_option_to_sample_a_feed():
    # a collector that counts flows breaks silently under sampling, so there is no knob for it
    assert "netflow.sampling: unknown key" in errors_of(BASE + NETFLOW + "sampling = 100\n")
    assert not any("sampl" in k for k in config.Netflow.__dataclass_fields__)


@pytest.mark.parametrize("section", [
    '[netflow]\ncollector = "flows.example:2055"\nnetworks = ["lan"]\n',
    '[netflow]\ncollector = "Flows.Example.org:2055"\nnetworks = ["lan"]\n',
    '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\nversion = 10\nmax_flows = 65536\nmaxlife = 600\n',
    '[journal_export]\nurl = "https://logs.example:19532"\n',
    '[journal_export]\nurl = "http://192.0.2.10:19532/"\n',
])
def test_export_names_and_settings_a_stranger_may_use(section):
    assert errors_of(BASE + section) == []


def test_default_export_settings_stay_out_of_the_file_and_others_round_trip():
    cfg, _ = config.loads(BASE + NETFLOW)
    written = config.dumps(cfg)
    assert "version" not in written and "max_flows" not in written and "maxlife" not in written
    cfg.netflow.version, cfg.netflow.max_flows, cfg.netflow.maxlife = 10, 65536, 600
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and (again.netflow.version, again.netflow.max_flows, again.netflow.maxlife) == (10, 65536, 600)


# --- [system] timezone and keymap -----------------------------------------------------------

TZ_ROOT = "usr/share/zoneinfo"


def zone_root(tmp_path):
    """A box with two zones installed — the file is the answer, like timedatectl's list."""
    for name in ("Europe/Berlin", "America/Argentina/Buenos_Aires"):
        p = tmp_path / TZ_ROOT / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("TZ placeholder\n")
    return tmp_path


def test_the_two_keys_default_to_none_and_stay_out_of_the_file():
    cfg, errors = config.loads(BASE)
    assert not errors and cfg.system.timezone is None and cfg.system.keymap is None
    written = config.dumps(cfg)
    assert "timezone" not in written and "keymap" not in written


def test_the_two_keys_round_trip(tmp_path):
    root = zone_root(tmp_path)
    cfg, errors = config.loads(BASE)
    assert errors == []
    cfg.system.timezone, cfg.system.keymap = "Europe/Berlin", "tr:f"
    written = config.dumps(cfg)
    assert 'timezone = "Europe/Berlin"' in written and 'keymap = "tr:f"' in written
    again, _ = config.loads(written)
    assert again.system.timezone == "Europe/Berlin" and again.system.keymap == "tr:f"
    assert config.validate(again, root) == []


def test_a_zone_is_valid_when_the_box_has_its_file(tmp_path):
    root = zone_root(tmp_path)
    cfg, errors = config.loads(BASE + '[system]\ntimezone = "Europe/Berlin"\n')
    assert config.validate(cfg, root) == []
    deep, _ = config.loads(BASE + '[system]\ntimezone = "America/Argentina/Buenos_Aires"\n')
    assert config.validate(deep, root) == []


def test_a_zone_the_box_does_not_have_is_refused(tmp_path):
    root = zone_root(tmp_path)
    cfg, _ = config.loads(BASE + '[system]\ntimezone = "Europe/Disneeland"\n')
    errs = [str(e) for e in config.validate(cfg, root)]
    assert errs == ['system.timezone: an IANA time zone such as Europe/Berlin '
                    '(see timedatectl list-timezones)']


@pytest.mark.parametrize("name", ['"../etc/passwd"', '"/etc/passwd"', '"Europe/../etc"',
                                  '"Europe Berlin"', '"europe/berlin"', '"Europe/Berlin; nft flush"',
                                  '"Europe/Berlin/Extra/Deep"', '""'])
def test_a_zone_name_that_could_escape_the_zone_directory_is_refused(name, tmp_path):
    root = zone_root(tmp_path)
    cfg, _ = config.loads(BASE + f"[system]\ntimezone = {name}\n")
    assert any(e.path == "system.timezone" for e in config.validate(cfg, root))


def test_keymap_shapes():
    for good in ('"us"', '"de"', '"tr"', '"tr:f"', '"no:de"', '"dvorak"'):
        cfg, _ = config.loads(BASE + f"[system]\nkeymap = {good}\n")
        assert config.validate(cfg) == [], good
    for bad in ('"US"', '"tr:"', '"1z"', '"us; setupcon"', '"tr:f g"', '"tUrK"', '"a"',
                '"toolonglayout:x"', '"de:euro,alt"'):
        cfg, _ = config.loads(BASE + f"[system]\nkeymap = {bad}\n")
        assert any(e.path == "system.keymap" for e in config.validate(cfg)), bad


def test_zone_ok_refuses_shape_before_touching_the_tree(tmp_path):
    root = zone_root(tmp_path)
    for bad in ("", "..", "../etc/passwd", "/etc/passwd", "Europe/../etc", None, 5):
        assert not config.zone_ok(bad, root)
    assert config.zone_ok("Etc/UTC", root) is False      # no such file in this fake box


@pytest.mark.parametrize("name", ["Etc/GMT+3", "Etc/GMT-3", "GMT+0"])
def test_a_zone_with_a_sign_is_valid_when_the_box_has_its_file(name, tmp_path):
    """tzdata names with '+' are real zones (Etc/GMT+3 is UTC-3): the console lists them, so the
    check must take them."""
    (tmp_path / "usr/share/zoneinfo" / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "usr/share/zoneinfo" / name).write_text("TZ placeholder\n")
    assert config.zone_ok(name, tmp_path)


# --- [[notify]] ---------------------------------------------------------------------------

TG = '\n[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "-100200300"\n'
HOOK = '\n[[notify]]\nname = "hook"\nkind = "webhook"\nurl = "https://example.net/h"\n'


def test_notify_defaults_and_round_trip():
    cfg, errors = config.loads(BASE + TG + HOOK + 'min_severity = "info"\nevents = ["actions"]\nenabled = false\n')
    assert errors == []
    phone, hook = cfg.notify
    assert (phone.min_severity, phone.events, phone.enabled) == ("warn", ["system", "actions", "brain"], True)
    assert (hook.min_severity, hook.events, hook.enabled) == ("info", ["actions"], False)
    text = config.dumps(cfg)
    assert text.count("[[notify]]") == 2
    assert 'min_severity = "warn"' not in text          # defaults stay out of the file
    assert config.loads(text)[0].notify == cfg.notify


@pytest.mark.parametrize("extra, expected", [
    (TG.replace("phone", "Phone!"), "notify[0].name: lowercase letters, digits and dashes, up to 32"),
    (TG.replace("telegram", "email"), 'notify[0].kind: "telegram" or "webhook"'),
    (TG.replace('"-100200300"', '"@chan"'), "notify[0].chat: the Telegram chat id"),
    (TG.replace('chat = "-100200300"\n', ""), "notify[0].chat: the Telegram chat id"),
    (TG + 'url = "https://example.net/x"\n', "notify[0].url: only for a webhook channel"),
    (HOOK + 'chat = "1"\n', "notify[0].chat: only for a telegram channel"),
    (HOOK.replace("https://example.net/h", "http://example.net/h"), "notify[0].url: http:// only to a private address"),
    (HOOK.replace("https://example.net/h", "ftp://x"), "notify[0].url: an https:// URL"),
    (HOOK.replace('url = "https://example.net/h"\n', ""), "notify[0].url: an https:// URL"),
    (TG + 'min_severity = "loud"\n', "notify[0].min_severity: info | warn | urgent"),
    (TG + 'events = []\n', "notify[0].events: a non-empty list"),
    (TG + 'events = ["system", "mail"]\n', "notify[0].events: a non-empty list"),
    (TG + 'events = ["system", "system"]\n', "notify[0].events: a non-empty list"),
    (TG + TG, "notify: name 'phone' used twice"),
    ("".join(TG.replace("phone", f"p{i}") for i in range(9)), "notify: at most 8 channels"),
])
def test_notify_errors(extra, expected):
    assert any(e.startswith(expected) for e in errors_of(BASE + extra)), errors_of(BASE + extra)


def test_notify_webhook_http_to_a_private_address_is_fine():
    assert errors_of(BASE + HOOK.replace("https://example.net/h", "http://192.0.2.10:8080/hook")) == []
# --- [brain] ---------------------------------------------------------------------------

BRAIN_BASE = """
[[port]]
name = "up"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan1"
mac = "02:00:00:00:00:02"
[[port]]
name = "bp"
mac = "02:00:00:00:00:03"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
masquerade = true
[[zone]]
name = "lan"
[[zone]]
name = "brain"
input = "reject"
[[network]]
name = "wan"
ports = ["up"]
address = "100.64.0.2/30"
gateway = "100.64.0.1"
zone = "wan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.0.2.1/24"
zone = "lan"
[[network]]
name = "brain"
ports = ["bp"]
address = "198.51.100.1/30"
zone = "brain"
"""
BRAIN = '\n[brain]\nlink = "direct"\nnetwork = "brain"\naddress = "198.51.100.2"\n'


def brain_errors(text: str = BRAIN, base: str = BRAIN_BASE) -> list[str]:
    return errors_of(base + text)


def test_brain_direct_link_is_valid_and_round_trips():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [], errors
    assert cfg.brain == config.Brain(link="direct", network="brain", address="198.51.100.2")
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain


def test_brain_lan_link_is_valid_on_an_inside_network():
    text = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n'
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors
    assert config.loads(config.dumps(cfg))[0].brain == cfg.brain


def test_brain_absent_stays_out_of_the_file():
    cfg, errors = config.loads(BRAIN_BASE)
    assert errors == [] and cfg.brain is None and "[brain]" not in config.dumps(cfg)


def test_brain_keys_are_required_and_known():
    assert any("brain.address" in e and "required" in e for e in brain_errors('\n[brain]\nlink = "direct"\nnetwork = "brain"\n'))
    assert any("brain.other" in e for e in brain_errors(BRAIN + "other = 1\n"))
    assert any("brain.link" in e for e in brain_errors(BRAIN.replace("direct", "wifi")))


def test_brain_network_must_exist_be_static_and_not_an_uplink():
    assert any("brain.network" in e and "no network named" in e for e in brain_errors(BRAIN.replace('"brain"', '"nope"')))
    dhcp = BRAIN_BASE.replace('address = "198.51.100.1/30"', 'proto = "dhcp"')
    assert any("brain.network" in e and "static" in e for e in brain_errors(base=dhcp))
    uplink = '\n[brain]\nlink = "lan"\nnetwork = "wan"\naddress = "100.64.0.1"\n'
    assert any("brain.network" in e and "uplink" in e for e in brain_errors(uplink))
    masq = BRAIN_BASE.replace('name = "brain"\ninput = "reject"', 'name = "brain"\ninput = "reject"\nmasquerade = true')
    assert any("brain.network" in e and "uplink" in e for e in brain_errors(base=masq))


def test_brain_address_inside_the_subnet_and_not_the_boxs_own():
    assert any("brain.address" in e and "not inside" in e for e in brain_errors(BRAIN.replace("198.51.100.2", "198.51.100.9")))
    assert any("brain.address" in e and "own address" in e for e in brain_errors(BRAIN.replace("198.51.100.2", "198.51.100.1")))
    assert any("brain.address" in e for e in brain_errors(BRAIN.replace("198.51.100.2", "not-an-address")))
    assert any("brain.address" in e for e in brain_errors(BRAIN.replace("198.51.100.2", "2001:db8::2")))


def test_brain_direct_takes_one_port_without_vlans():
    two = BRAIN_BASE.replace('ports = ["bp"]', 'ports = ["bp", "lan1"]').replace('ports = ["lan1"]', 'ports = ["lan1"]', 1)
    assert any("brain.network" in e and "exactly one port" in e for e in brain_errors(base=two))
    vlan = BRAIN_BASE.replace('ports = ["bp"]', 'ports = ["v5"]') + '[[vlan]]\nname = "v5"\nport = "bp"\nid = 5\n'
    assert any("brain.network" in e and "VLAN" in e for e in brain_errors(base=vlan))
    trunk = BRAIN_BASE + '[[vlan]]\nname = "v5"\nport = "bp"\nid = 5\n'
    assert any("brain.network" in e and "VLAN" in e for e in brain_errors(base=trunk))


def test_brain_direct_is_a_30_or_31():
    wide = BRAIN_BASE.replace("198.51.100.1/30", "198.51.100.1/29")
    assert any("brain.network" in e and "/30 or /31" in e for e in brain_errors(base=wide))
    ok = BRAIN_BASE.replace("198.51.100.1/30", "198.51.100.0/31")
    assert brain_errors(BRAIN.replace("198.51.100.2", "198.51.100.1"), ok) == []


def test_brain_direct_zone_is_reserved():
    shared = BRAIN_BASE.replace('name = "brain"\nports = ["bp"]\naddress = "198.51.100.1/30"\nzone = "brain"',
                                'name = "brain"\nports = ["bp"]\naddress = "198.51.100.1/30"\nzone = "lan"')
    assert any(e.startswith("zone[") and "holds other interfaces" in e for e in brain_errors(base=shared))
    wg = BRAIN_BASE + '[[wireguard]]\nname = "wg0"\nzone = "brain"\nlisten_port = 51820\naddress = "10.9.9.1/24"\n'
    assert any("holds other interfaces" in e for e in brain_errors(base=wg))
    for attr in ("input", "forward"):
        open_zone = BRAIN_BASE.replace('name = "brain"\ninput = "reject"', f'name = "brain"\ninput = "reject"\n{attr} = "accept"'
                                       if attr == "forward" else 'name = "brain"\ninput = "accept"')
        assert any(f"{attr}" in e and "cannot accept" in e for e in brain_errors(base=open_zone)), attr


def test_brain_direct_zone_has_no_forwarding_or_rule():
    fwd = BRAIN_BASE + '[[forwarding]]\nsrc = "lan"\ndest = "wan"\n[[forwarding]]\nsrc = "brain"\ndest = "wan"\n'
    assert any(e.startswith("forwarding[1]") and "brain's zone" in e for e in brain_errors(base=fwd))
    to = BRAIN_BASE + '[[forwarding]]\nsrc = "lan"\ndest = "brain"\n'
    assert any(e.startswith("forwarding[0]") for e in brain_errors(base=to))
    src = BRAIN_BASE + '[[rule]]\nname = "r"\nsrc = "brain"\ntarget = "accept"\n'
    assert any(e.startswith("rule[0]") for e in brain_errors(base=src))
    dest = BRAIN_BASE + '[[rule]]\nname = "r"\nsrc = "lan"\ndest = "brain"\ntarget = "accept"\n'
    assert any(e.startswith("rule[0]") for e in brain_errors(base=dest))
    # a lan link does not mind: the zone is an ordinary one
    lan = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n'
    assert brain_errors(lan, BRAIN_BASE + '[[forwarding]]\nsrc = "lan"\ndest = "wan"\n') == []


def test_brain_direct_network_has_no_dhcp_mdns_netflow_or_watchers():
    assert any(e.startswith("dhcp.brain") for e in brain_errors(BRAIN + '[dhcp.brain]\nstart = 2\nlimit = 1\n'))
    assert any(e.startswith("mdns.networks") and "brain" in e
               for e in brain_errors(BRAIN + '[mdns]\nnetworks = ["lan", "brain"]\n'))
    assert any(e.startswith("netflow.networks") and "brain" in e
               for e in brain_errors(BRAIN + '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["brain"]\n'))
    for section in ("suricata", "zeek"):
        assert any(e.startswith(f"{section}.networks") and "brain" in e
                   for e in brain_errors(BRAIN + f'[{section}]\nenabled = true\nnetworks = ["brain"]\n')), section


def test_brain_direct_link_has_no_ipv6():
    v6 = BRAIN_BASE.replace('address = "198.51.100.1/30"', 'address = "198.51.100.1/30"\nipv6 = "static"\naddress6 = "2001:db8:5::1/64"')
    assert any(e.startswith("network[2].ipv6") for e in brain_errors(base=v6))


def test_the_console_unit_listens_on_the_console_port():
    """The unit file cannot import config.CONSOLE_PORT; this keeps the two in step."""
    from pathlib import Path
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service").read_text()
    assert f" --port {config.CONSOLE_PORT} " in unit


# --- [brain] modes and grants ------------------------------------------------------------

GRANTS = '''
[brain.grants]
management = ["health", "config", "alerts", "notify", "maintain"]
monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]
defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]
'''


def test_brain_modes_default_and_stay_out_of_the_file():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and (cfg.brain.may_enter, cfg.brain.defense_minutes, cfg.brain.grants) == ("defense", 60, None)
    text = config.dumps(cfg)
    assert "may_enter" not in text and "defense_minutes" not in text and "grants" not in text


def test_brain_modes_and_grants_round_trip():
    text = BRAIN + 'may_enter = "monitoring"\ndefense_minutes = 30\n' + GRANTS
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors
    assert cfg.brain.may_enter == "monitoring" and cfg.brain.defense_minutes == 30
    assert cfg.brain.grants.management == ["health", "config", "alerts", "notify", "maintain"]
    assert cfg.brain.grants.defense[-2:] == ["block", "isolate"]
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain


def test_digest_hour_defaults_to_7_stays_out_of_the_file_and_round_trips():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and cfg.brain.digest_hour == 7 and "digest_hour" not in config.dumps(cfg)
    for hour in (0, 23):
        cfg, errors = config.loads(BRAIN_BASE + BRAIN + f"digest_hour = {hour}\n")
        assert errors == [] and cfg.brain.digest_hour == hour
        assert config.loads(config.dumps(cfg))[0].brain.digest_hour == hour


def test_poll_intervals_default_stay_out_of_the_file_and_round_trip():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    # management 30 s by default
    assert errors == [] and (cfg.brain.poll_management, cfg.brain.poll_monitoring, cfg.brain.poll_defense) == (30, 30, 10)
    assert "poll_" not in config.dumps(cfg)
    # 300 is not the default, so a configuration that sets it keeps it in the file
    cfg, errors = config.loads(BRAIN_BASE + BRAIN + "poll_management = 300\n")
    assert errors == [] and cfg.brain.poll_management == 300
    assert "poll_management = 300" in config.dumps(cfg)
    assert config.loads(config.dumps(cfg))[0].brain.poll_management == 300
    for value in (5, 3600):
        cfg, errors = config.loads(BRAIN_BASE + BRAIN + f"poll_management = {value}\npoll_monitoring = {value}\npoll_defense = {value}\n")
        assert errors == [] and cfg.brain.poll_defense == value
        again = config.loads(config.dumps(cfg))[0].brain
        assert (again.poll_management, again.poll_monitoring, again.poll_defense) == (value,) * 3


def test_action_limits_default_stay_out_of_the_file_and_round_trip():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and (cfg.brain.actions_per_hour, cfg.brain.max_action_minutes) == (20, 240)
    assert "actions_per_hour" not in config.dumps(cfg) and "max_action_minutes" not in config.dumps(cfg)
    for per_hour, minutes in ((1, 1), (200, 1440)):
        cfg, errors = config.loads(BRAIN_BASE + BRAIN + f"actions_per_hour = {per_hour}\nmax_action_minutes = {minutes}\n")
        assert errors == []
        again = config.loads(config.dumps(cfg))[0].brain
        assert (again.actions_per_hour, again.max_action_minutes) == (per_hour, minutes)


def test_start_minutes_window_and_wake_mac_default_stay_out_of_the_file_and_round_trip():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and (cfg.brain.start_minutes, cfg.brain.window, cfg.brain.wake_mac) == (15, None, None)
    text = config.dumps(cfg)
    assert "start_minutes" not in text and "window" not in text and "wake_mac" not in text
    for minutes, window, mac in ((1, "07:00-08:30", "02:00:00:00:00:01"), (60, "23:30-00:15", "02:00:00:00:00:ab")):
        cfg, errors = config.loads(BRAIN_BASE + BRAIN + f'start_minutes = {minutes}\nwindow = "{window}"\n'
                                   f'wake_mac = "{mac}"\n')
        assert errors == [], errors
        again, errors = config.loads(config.dumps(cfg))
        assert errors == [] and (again.brain.start_minutes, again.brain.window, again.brain.wake_mac) == \
            (minutes, window, mac)


@pytest.mark.parametrize("window, bounds", [
    ("07:00-08:30", (420, 510)),
    ("23:30-00:15", (1410, 15)),                  # crosses midnight: 45 minutes
    ("22:00-06:00", (1320, 360)),
    ("00:00-00:15", (0, 15)),                     # exactly the floor
    ("12:00-11:45", (720, 705)),                  # 23 h 45 min, crossing midnight
])
def test_a_window_may_cross_midnight(window, bounds):
    assert config.brain_window(window) == bounds
    assert brain_errors(BRAIN + f'window = "{window}"\n') == []


def test_a_window_is_at_least_15_minutes():
    assert config.brain_window("07:00-07:14") is None and config.brain_window("23:50-00:04") is None
    assert config.brain_window("23:50-00:05") == (1430, 5)


@pytest.mark.parametrize("text, expected", [
    (BRAIN + "start_minutes = 0\n", "brain.start_minutes"),
    (BRAIN + "start_minutes = 61\n", "brain.start_minutes"),
    (BRAIN + "start_minutes = true\n", "brain.start_minutes"),
    (BRAIN + 'start_minutes = "15"\n', "brain.start_minutes"),
    (BRAIN + 'window = "07:00"\n', "brain.window"),
    (BRAIN + 'window = "7:00-8:30"\n', "brain.window"),
    (BRAIN + 'window = "07:00 - 08:30"\n', "brain.window"),
    (BRAIN + 'window = "07:00-24:00"\n', "brain.window"),
    (BRAIN + 'window = "07:60-08:30"\n', "brain.window"),
    (BRAIN + 'window = "08:30-08:30"\n', "brain.window"),               # the two ends differ
    (BRAIN + 'window = "08:30-08:44"\n', "brain.window"),               # 14 minutes: under the floor
    (BRAIN + 'window = "23:55-00:05"\n', "brain.window"),               # 10 minutes across midnight
    (BRAIN + "window = 730\n", "brain.window"),
    (BRAIN + 'window = ""\n', "brain.window"),
    (BRAIN + 'wake_mac = "01:00:5e:00:00:01"\n', "brain.wake_mac"),     # multicast
    (BRAIN + 'wake_mac = "ff:ff:ff:ff:ff:ff"\n', "brain.wake_mac"),     # broadcast
    (BRAIN + 'wake_mac = "03:00:00:00:00:01"\n', "brain.wake_mac"),     # the group bit
    (BRAIN + 'wake_mac = "00:00:00:00:00:00"\n', "brain.wake_mac"),
    (BRAIN + 'wake_mac = "02-00-00-00-00-01"\n', "brain.wake_mac"),
    (BRAIN + 'wake_mac = "02:00:00:00:00"\n', "brain.wake_mac"),
    (BRAIN + "wake_mac = 2\n", "brain.wake_mac"),
])
def test_start_minutes_window_and_wake_mac_are_validated(text, expected):
    assert any(expected in e for e in brain_errors(text)), brain_errors(text)


def test_a_mode_left_out_of_the_grants_grants_nothing():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN + '\n[brain.grants]\nmanagement = ["health"]\n')
    assert errors == [] and cfg.brain.grants.monitoring == [] and cfg.brain.grants.defense == []
    assert config.loads(config.dumps(cfg))[0].brain == cfg.brain


@pytest.mark.parametrize("text, expected", [
    (BRAIN + 'may_enter = "panic"\n', "brain.may_enter"),
    (BRAIN + "defense_minutes = 9\n", "brain.defense_minutes"),
    (BRAIN + "defense_minutes = 1441\n", "brain.defense_minutes"),
    (BRAIN + "defense_minutes = true\n", "brain.defense_minutes"),
    (BRAIN + "digest_hour = 24\n", "brain.digest_hour"),
    (BRAIN + "digest_hour = -1\n", "brain.digest_hour"),
    (BRAIN + "digest_hour = true\n", "brain.digest_hour"),
    (BRAIN + 'digest_hour = "7"\n', "brain.digest_hour"),
    (BRAIN + "poll_management = 4\n", "brain.poll_management"),
    (BRAIN + "poll_monitoring = 3601\n", "brain.poll_monitoring"),
    (BRAIN + "poll_defense = true\n", "brain.poll_defense"),
    (BRAIN + "actions_per_hour = 0\n", "brain.actions_per_hour"),
    (BRAIN + "actions_per_hour = 201\n", "brain.actions_per_hour"),
    (BRAIN + "actions_per_hour = true\n", "brain.actions_per_hour"),
    (BRAIN + 'actions_per_hour = "20"\n', "brain.actions_per_hour"),
    (BRAIN + "max_action_minutes = 0\n", "brain.max_action_minutes"),
    (BRAIN + "max_action_minutes = 1441\n", "brain.max_action_minutes"),
    (BRAIN + "max_action_minutes = 2.5\n", "brain.max_action_minutes"),
    (BRAIN + 'poll_defense = "10"\n', "brain.poll_defense"),
    (BRAIN + '\n[brain.grants]\nrelax = ["health"]\n', "brain.grants.relax"),
    (BRAIN + '\n[brain.grants]\nmanagement = ["brain"]\n', "brain.grants.management"),
    (BRAIN + '\n[brain.grants]\ndefense = ["nuke"]\n', "brain.grants.defense"),
    (BRAIN + '\n[brain.grants]\ndefense = ["health", "health"]\n', "brain.grants.defense"),
    (BRAIN + '\n[brain.grants]\nmonitoring = "health"\n', "brain.grants.monitoring"),
    (BRAIN + '\n[brain.grants]\nmonitoring = [1]\n', "brain.grants.monitoring"),
])
def test_brain_modes_and_grants_are_validated(text, expected):
    assert any(expected in e for e in brain_errors(text)), brain_errors(text)


# --- [brain.model] ------------------------------------------------------------------------

DHCP_LAN = '\n[dhcp.lan]\nstart = 100\nlimit = 50\nlease = "12h"\n'     # this box's DNS, for a host name
MODEL = '\n[brain.model]\napi = "openai"\nurl = "http://192.168.10.20:8081/v1"\nmodel = "qwen-local"\n'


def model_errors(url: str, extra: str = "", brain: str = BRAIN) -> list[str]:
    text = MODEL.replace("http://192.168.10.20:8081/v1", url) + extra
    return brain_errors(brain + text, base=BRAIN_BASE + DHCP_LAN)


def test_brain_model_defaults_round_trip_and_fallback_default():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN + MODEL)
    assert errors == [], errors
    assert cfg.brain.model == config.BrainModel(api="openai", url="http://192.168.10.20:8081/v1", model="qwen-local")
    assert cfg.brain.model.context_tokens == 32768 and cfg.brain.model.allow_external is False
    assert cfg.brain.fallback == "act" and "fallback" not in config.dumps(cfg)
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain


@pytest.mark.parametrize("url, where", [
    ("http://127.0.0.1:8081/v1", "on-box"),
    ("http://localhost:11434/v1", "on-box"),
    ("http://[::1]:8081/v1", "on-box"),
    ("http://10.20.30.40:8081/v1", "private"),
    ("http://172.20.0.5/v1", "private"),
    ("http://192.168.10.20:8080/v1", "private"),
    ("http://0.0.0.0:8081/v1", "on-box"),
    ("http://0.1.2.3/v1", "on-box"),
    ("http://[::]:8081/v1", "on-box"),
    ("http://[::ffff:7f00:1]:8081/v1", "on-box"),        # 127.0.0.1, IPv4-mapped
    ("http://llm.localhost:8081/v1", "on-box"),
    ("http://169.254.7.7/v1", None),
    ("http://224.0.0.1/v1", None),
    ("http://[ff02::1]/v1", None),
    ("http://127.1:8081/v1", None),
    ("http://[::ffff:c0a8:a14]:8081/v1", "private"),      # 192.168.10.20, IPv4-mapped
    ("http://[fd12:3456::5]:8081/v1", "private"),
    ("http://[fe80::1]/v1", None),
    ("http://198.51.100.2:8081/v1", "private"),          # the brain's own address
    ("https://api.example.net/v1", "external"),
    ("http://llm.lan:8081/v1", "external"),              # a name can resolve anywhere
    ("http://localhost.example.net/v1", "external"),
    ("https://203.0.113.9/v1", "external"),
    ("http://172.32.0.1/v1", "external"),                # just outside 172.16/12
    ("https://[2001:db8::7]/v1", "external"),
])
def test_model_location_is_decided_from_the_host(url, where):
    assert config.model_location(url, "198.51.100.2") == where


def test_model_location_of_a_bad_url_is_none():
    for url in ("ftp://x/v1", "http://user@host/v1", "http://host:99999/v1", "http://[nope]/v1", "host/v1", None, 5):
        assert config.model_location(url) is None, url


def test_brain_model_local_and_private_endpoints_are_valid():
    for url in ("http://192.168.10.20:8080/v1", "https://192.168.10.20/v1"):
        assert model_errors(url) == [], url
    assert model_errors("http://192.168.10.20:8080/v1", brain='\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n') == []


LAN_LINK = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n'


@pytest.mark.parametrize("host, why", [
    *((h, config.MODEL_ON_BOX) for h in ("localhost", "LOCALHOST", "llm.localhost", "127.0.0.1", "127.9.9.9", "[::1]", "[::]",
                                         "0.0.0.0", "0.1.2.3", "[::ffff:7f00:1]", "[::ffff:0:0]")),
    *((h, config.MODEL_NOT_UNICAST) for h in ("169.254.7.7", "224.0.0.1", "[fe80::1]", "[ff02::1]", "[::ffff:a9fe:1]")),
    # the C library reads the first four as 127.0.0.1
    *((h, config.MODEL_HOST_NAME) for h in ("2130706433", "0x7f.1", "127.1", "0x7f000001", "llm", "api.example.net.", "a..example.net",
                                            "1.2.3.4.5")),
])
def test_brain_model_a_host_that_is_never_the_models_is_refused(host, why):
    for extra in ("", "allow_external = true\n"):
        for scheme in ("http", "https"):
            assert model_errors(f"{scheme}://{host}:8081/v1", extra, brain=LAN_LINK) == [f"brain.model.url: {why}"]


def test_brain_model_at_an_address_of_the_box_is_refused_with_both_keys_named():
    text = MODEL.replace("http://192.168.10.20:8081/v1", "{}") + "allow_external = true\n"
    base = BRAIN_BASE + DHCP_LAN + ('\n[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\naddress6 = "fd00:8::1/64"\nzone = "lan"\n')
    cfg, _ = config.loads(base)
    lan = next(i for i, n in enumerate(cfg.networks) if n.name == "lan")
    cfg.networks[lan].ipv6, cfg.networks[lan].address6 = "static", "2001:db8:0:10::1/64"
    v4 = cfg.networks[lan].interface.ip
    for host, own, key in ((str(v4), str(v4), f"'lan' (network[{lan}].address)"),
                           (f"[::ffff:{v4.packed[:2].hex()}:{v4.packed[2:].hex()}]", str(v4), f"'lan' (network[{lan}].address)"),
                           ("[2001:db8:0:10:0::1]", "2001:db8:0:10::1", f"'lan' (network[{lan}].address6)"),
                           ("10.8.0.1", "10.8.0.1", "'wg0' (wireguard[0].address)"),
                           ("[fd00:8::1]", "fd00:8::1", "'wg0' (wireguard[0].address6)")):
        errs = brain_errors(LAN_LINK + text.format(f"https://{host}:8443/v1"), base=config.dumps(cfg))
        assert errs == [f"brain.model.url: {own} is this box's own address on {key}: the box's addresses are the firewall's "
                        "own services, and the model runs on another machine"], (host, errs)
    # a neighbour of the box's address is another machine
    assert brain_errors(LAN_LINK + text.format(f"https://{v4 + 1}:8443/v1"), base=config.dumps(cfg)) == []


def test_brain_model_the_refusal_stands_alone_beside_a_broken_network():
    """An address that is none has an error of its own, and the comparison leaves it out."""
    cfg, _ = config.loads(BRAIN_BASE + BRAIN + MODEL)
    cfg.networks[0].address = "nonsense"
    assert config.model_refusal(cfg, "http://192.168.10.20:8081/v1") is None
    assert config.model_refusal(cfg, "ftp://192.168.10.20") == config.MODEL_URL_SHAPE


def test_brain_model_external_needs_allow_external_and_https():
    assert any("brain.model.allow_external" in e and "outside your network" in e
               for e in model_errors("https://api.example.net/v1"))
    assert model_errors("https://api.example.net/v1", "allow_external = true\n") == []
    http = model_errors("http://api.example.net/v1", "allow_external = true\n")
    assert any("brain.model.url" in e and "https" in e for e in http)


def test_brain_model_a_host_name_is_external_even_on_the_lan():
    errs = model_errors("http://llm.lan:8081/v1")
    assert any("brain.model.allow_external" in e and "llm.lan" in e for e in errs), errs
    assert model_errors("https://llm.lan:8081/v1", "allow_external = true\n") == []


def test_brain_model_external_is_allowed_on_a_lan_link_too():
    lan = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n'
    assert model_errors("https://api.example.net/v1", "allow_external = true\n", brain=lan) == []


@pytest.mark.parametrize("old, new, expected", [
    ('api = "openai"', 'api = "mistral"', "brain.model.api"),
    ('model = "qwen-local"', 'model = "two words"', "brain.model.model"),
    ('model = "qwen-local"', 'model = ""', "brain.model.model"),
    ('model = "qwen-local"', 'model = "qwen-local"\ncontext_tokens = 4095', "brain.model.context_tokens"),
    ('model = "qwen-local"', 'model = "qwen-local"\ncontext_tokens = 2000001', "brain.model.context_tokens"),
    ('model = "qwen-local"', 'model = "qwen-local"\ncontext_tokens = true', "brain.model.context_tokens"),
    ('model = "qwen-local"', 'model = "qwen-local"\nallow_external = "yes"', "brain.model.allow_external"),
    ('model = "qwen-local"', 'model = "qwen-local"\nother = 1', "brain.model.other"),
])
def test_brain_model_keys_are_validated(old, new, expected):
    errs = brain_errors(BRAIN + MODEL.replace(old, new))
    assert any(expected in e for e in errs), errs


def test_brain_model_context_tokens_bounds_are_valid():
    for n in (4096, 2000000):
        assert brain_errors(BRAIN + MODEL + f"context_tokens = {n}\n") == []


def test_brain_model_url_shapes():
    for url in ("ftp://127.0.0.1/v1", "http://user@127.0.0.1/v1", "http://127.0.0.1:0/v1", "127.0.0.1"):
        assert any("brain.model.url" in e for e in model_errors(url)), url


def test_brain_model_ipv6_private_literal_is_refused_on_a_direct_link_only():
    assert any("brain.model.url" in e and "IPv6" in e for e in model_errors("http://[fd12:3456::5]/v1"))
    lan = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\n'
    assert model_errors("http://[fd12:3456::5]/v1", brain=lan) == []


def test_brain_fallback_is_act_or_notify():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN + 'fallback = "notify"\n')
    assert errors == [] and cfg.brain.fallback == "notify" and 'fallback = "notify"' in config.dumps(cfg)
    assert any("brain.fallback" in e for e in brain_errors(BRAIN + 'fallback = "panic"\n'))


def test_brain_model_external_ipv6_literal_is_refused_on_a_direct_link():
    errs = model_errors("https://[2001:db8::7]/v1", "allow_external = true\n")
    assert any("brain.model.url" in e and "IPv6" in e for e in errs), errs


def test_brain_model_host_name_on_a_direct_link_needs_this_boxs_dns():
    errs = brain_errors(BRAIN + MODEL.replace("http://192.168.10.20:8081/v1", "https://api.example.net/v1") + "allow_external = true\n")
    assert any("brain.model.url" in e and "DNS" in e for e in errs), errs
    # a literal address needs no DNS, and neither does a lan link (its brain asks its own resolver)
    assert brain_errors(BRAIN + MODEL.replace("http://192.168.10.20:8081/v1", "https://203.0.113.9/v1") + "allow_external = true\n") == []


# --- a direct-link brain's updates (updates, update_hosts) ---------------------------------------

def test_brain_updates_default_on_with_the_distributions_hosts_and_stay_out_of_the_file():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [], errors
    assert cfg.brain.updates is True
    assert cfg.brain.update_hosts == ["deb.debian.org", "security.debian.org", "archive.ubuntu.com",
                                      "security.ubuntu.com", "ports.ubuntu.com",
                                      "apt.swirlgate.org",
                                      "archive.raspberrypi.com"]
    assert tuple(cfg.brain.update_hosts) == config.DEFAULT_UPDATE_HOSTS and config.BRAIN_PROXY_PORT == 3128
    text = config.dumps(cfg)
    assert "updates" not in text and "update_hosts" not in text


def test_brain_update_hosts_round_trip():
    text = BRAIN + 'updates = false\nupdate_hosts = ["deb.debian.org", "ftp.de.debian.org", "apt.example.org"]\n'
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors
    assert cfg.brain.updates is False and cfg.brain.update_hosts[-1] == "apt.example.org"
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain


@pytest.mark.parametrize("hosts, words", [
    ('["198.51.100.7"]', "is an address"),
    ('["[2001:db8::1]"]', "is an address"),
    ('["2130706433"]', "is an address"),
    ('["*.debian.org"]', "no wildcards"),
    ('[".debian.org"]', "no wildcards"),
    ('["Deb.Debian.org"]', "lower case"),
    ('["localhost"]', "not a full host name"),
    ('["deb.debian.org/debian"]', "not a full host name"),
    ('["deb.debian.org:80"]', "not a full host name"),
    ('["deb.debian.org\\n.example"]', "not a full host name"),
    ('["deb.debian.org", "deb.debian.org"]', "listed twice"),
    ('[]', "empty"),
    ('"deb.debian.org"', "a list of host names"),
    ('[' + ", ".join(f'"m{i}.example.org"' for i in range(33)) + ']', "at most 32"),
])
def test_brain_update_hosts_refusals(hosts, words):
    errors = brain_errors(BRAIN + f"update_hosts = {hosts}\n")
    assert any(e.startswith("brain.update_hosts") and words in e for e in errors), errors


def test_brain_update_hosts_32_is_fine_and_empty_is_fine_with_updates_off():
    hosts = "[" + ", ".join(f'"m{i}.example.org"' for i in range(32)) + "]"
    assert brain_errors(BRAIN + f"update_hosts = {hosts}\n") == []
    assert brain_errors(BRAIN + "updates = false\nupdate_hosts = []\n") == []
    assert any(e.startswith("brain.updates") for e in brain_errors(BRAIN + 'updates = "yes"\n'))


def test_brain_lan_link_accepts_both_update_keys():
    text = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\nupdates = true\nupdate_hosts = ["deb.debian.org"]\n'
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors
    assert config.loads(config.dumps(cfg))[0].brain == cfg.brain


def test_brain_update_https_hosts_default_empty_round_trip_and_overlap():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and cfg.brain.update_https_hosts == [] and "update_https_hosts" not in config.dumps(cfg)
    text = BRAIN + 'update_hosts = ["deb.debian.org", "apt.example.org"]\nupdate_https_hosts = ["apt.example.org"]\n'
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors                                  # a name may be in both lists
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain and again.brain.update_https_hosts == ["apt.example.org"]


@pytest.mark.parametrize("hosts, words", [
    ('["198.51.100.7"]', "is an address"), ('["*.example.org"]', "no wildcards"), ('["Apt.Example.org"]', "lower case"),
    ('["apt.example.org\\nx"]', "not a full host name"), ('["apt.example.org", "apt.example.org"]', "listed twice"),
    ('"apt.example.org"', "a list of host names"),
    ('[' + ", ".join(f'"m{i}.example.org"' for i in range(33)) + ']', "at most 32"),
])
def test_brain_update_https_hosts_refusals(hosts, words):
    errors = brain_errors(BRAIN + f"update_https_hosts = {hosts}\n")
    assert any(e.startswith("brain.update_https_hosts") and words in e for e in errors), errors


def test_brain_update_https_hosts_may_be_empty_and_is_accepted_on_lan():
    assert brain_errors(BRAIN + "update_https_hosts = []\n") == []
    text = '\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.9"\nupdate_https_hosts = ["apt.example.org"]\n'
    assert config.loads(BRAIN_BASE + text)[1] == []


# --- names that may resolve inside --------------------------------------

def test_brain_update_inside_hosts_default_empty_round_trip():
    cfg, errors = config.loads(BRAIN_BASE + BRAIN)
    assert errors == [] and cfg.brain.update_inside_hosts == [] and "update_inside_hosts" not in config.dumps(cfg)
    text = BRAIN + ('update_hosts = ["deb.debian.org", "apt.example.org"]\nupdate_https_hosts = ["reg.example.org"]\n'
                    'update_inside_hosts = ["apt.example.org", "reg.example.org"]\n')
    cfg, errors = config.loads(BRAIN_BASE + text)
    assert errors == [], errors
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain == cfg.brain and again.brain.update_inside_hosts == ["apt.example.org",
                                                                                              "reg.example.org"]


def test_brain_update_inside_hosts_must_also_say_how():
    errors = brain_errors(BRAIN + 'update_inside_hosts = ["reg.example.org"]\n')
    assert any(e.startswith("brain.update_inside_hosts") and "neither update_hosts nor update_https_hosts" in e
               for e in errors), errors


@pytest.mark.parametrize("hosts, words", [
    ('["198.51.100.7"]', "is an address"), ('["*.example.org"]', "no wildcards"), ('["Apt.Example.org"]', "lower case"),
    ('["deb.debian.org", "deb.debian.org"]', "listed twice"), ('"deb.debian.org"', "a list of host names"),
])
def test_brain_update_inside_hosts_refusals(hosts, words):
    errors = brain_errors(BRAIN + f"update_inside_hosts = {hosts}\n")
    assert any(e.startswith("brain.update_inside_hosts") and words in e for e in errors), errors


@pytest.mark.parametrize("bad", ['update_hosts = [{a = 1}]\n', 'update_https_hosts = [["x"]]\n'])
def test_a_malformed_host_list_is_an_error_not_a_crash(bad):
    """An unhashable item in one list must not crash the inside list's membership check against the other two."""
    errors = brain_errors(BRAIN + bad)
    assert any("a list of" in e for e in errors), errors

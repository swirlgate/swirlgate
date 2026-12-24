"""A config an earlier release accepted keeps loading. Each input class below was valid before the checks became
strict (line breaks and control characters refused, patterns anchored, types judged): the table says what it loads
as now. A value that has no single obvious meaning is still refused, and the refusal names the key."""
import copy
import tomllib

import pytest

from swirlgate import config
from tests.conftest import EXAMPLE

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1Y2dQ1v0b6pDq2m3m8Zk0n7x3k4h9m0c0pGxYb5s0V"
BASE = tomllib.loads(EXAMPLE.read_text())
PEER = {"interface": "wg0", "name": "phone", "public_key": "A" * 42 + "E=", "allowed_ips": ["10.9.0.2/32"]}


def doc(*edits) -> dict:
    """The reference document with each edit, `(path, value)`, applied: a path is the keys and indexes down to it."""
    data = copy.deepcopy(BASE)
    data["zone"].append({"name": "vp", "input": "reject", "output": "accept", "forward": "reject"})
    data["wireguard"] = [{"name": "wg0", "address": "10.9.0.1/24", "zone": "vp", "listen_port": 51820}]
    data["quarantine"] = [{"mac": "02:00:00:00:66:01", "name": "cam"}]
    data["ssh_key"] = [{"user": "admin", "key": KEY}]
    data["netflow"] = {"collector": "192.0.2.10:2055", "networks": ["home"], "version": 9}
    for path, value in edits:
        node = data
        for step in path[:-1]:
            node = node.setdefault(step, {}) if isinstance(step, str) else node[step]
        node[path[-1]] = value
    return data


def load(data: dict):
    cfg, errors = config.parse(data)
    return cfg, [str(e) for e in errors]


def put(path, value):
    return (path, value)


# (name, the edits, where to find the loaded value, what it loads as)
FORMS = [
    ("ssh key pasted with its line break", [put(("ssh_key", 0, "key"), KEY + "\n")],
     lambda c: c.ssh_keys[0].key, KEY),
    ("ssh key with a comment and a line break", [put(("ssh_key", 0, "key"), KEY + " me@laptop\r\n")],
     lambda c: c.ssh_keys[0].key, KEY + " me@laptop"),
    ("port name", [put(("port", 5, "name"), "lan6\n")], lambda c: c.ports[5].name, "lan6"),
    ("port mac", [put(("port", 5, "mac"), "02:00:00:00:00:06\n")], lambda c: c.ports[5].mac, "02:00:00:00:00:06"),
    ("port clone_mac", [put(("port", 5, "clone_mac"), "02:00:00:00:aa:06\n")],
     lambda c: c.ports[5].clone_mac, "02:00:00:00:aa:06"),
    ("rule name and ports", [put(("rule", 0, "name"), "web\n"), put(("rule", 0, "dest_port"), "53,67\n")],
     lambda c: (c.rules[0].name, c.rules[0].dest_port), ("web", "53,67")),
    ("host name and mac", [put(("host", 0, "name"), "nas\n"), put(("host", 0, "mac"), "02:00:00:00:10:06\n")],
     lambda c: (c.hosts[0].name, c.hosts[0].mac), ("nas", "02:00:00:00:10:06")),
    ("quarantine mac and name", [put(("quarantine", 0, "mac"), "02:00:00:00:66:01\n"), put(("quarantine", 0, "name"), "cam\n")],
     lambda c: (c.quarantine[0].mac, c.quarantine[0].name), ("02:00:00:00:66:01", "cam")),
    ("quarantine note with a tab", [put(("quarantine", 0, "note"), "old\tcamera")],
     lambda c: c.quarantine[0].note, "old camera"),
    ("system hostname and keymap", [put(("system", "hostname"), "gw-test\n"), put(("system", "keymap"), "us\n")],
     lambda c: (c.system.hostname, c.system.keymap), ("gw-test", "us")),
    ("dhcp lease", [put(("dhcp", "home", "lease"), "12h\n")], lambda c: c.dhcp["home"].lease, "12h"),
    ("dns record name", [put(("dns_record",), [{"name": "nas.lan\n", "ip": "192.168.40.5"}])],
     lambda c: c.dns_records[0].name, "nas.lan"),
    ("dns lists", [put(("dns", "allow"), ["ok.example.net\n"]), put(("dns", "rebind_domains"), ["example.net\n"]),
                   put(("dns", "nxdomain"), ["x.example.net\n"])],
     lambda c: (c.dns.allow, c.dns.rebind_domains, c.dns.nxdomain),
     (["ok.example.net"], ["example.net"], ["x.example.net"])),
    ("ntp servers", [put(("ntp", "servers"), ["pool.ntp.org\n"])], lambda c: c.ntp.servers, ["pool.ntp.org"]),
    ("dns feed", [put(("dns", "feed"), [{"name": "f\n", "url": "https://l.example.net/h.txt\n"}])],
     lambda c: (c.dns.feed[0].name, c.dns.feed[0].url), ("f", "https://l.example.net/h.txt")),
    ("block feed", [put(("block_feed",), [{"name": "bad\n", "url": "https://l.example.net/ip.txt\n", "kind": "ip"}])],
     lambda c: (c.block_feeds[0].name, c.block_feeds[0].url), ("bad", "https://l.example.net/ip.txt")),
    ("notify name", [put(("notify",), [{"name": "tg\n", "kind": "telegram", "chat": "12345"}])],
     lambda c: c.notify[0].name, "tg"),
    ("wireguard peer", [put(("wireguard_peer",), [dict(PEER, name="phone\n", public_key=PEER["public_key"] + "\n")])],
     lambda c: (c.wireguard_peers[0].name, c.wireguard_peers[0].public_key), ("phone", PEER["public_key"])),
    ("zone name", [put(("zone", 4, "name"), "lab\n")], lambda c: c.zones[4].name, "lab"),
    ("a yes/no key written as 0", [put(("console",), {"tls": "self-signed", "staging": 0})],
     lambda c: c.console.staging, False),
    ("a yes/no key written as 1", [put(("zone", 0, "masquerade"), 1)], lambda c: c.zones[0].masquerade, True),
    ("a whole number written with a decimal point", [put(("netflow", "version"), 9.0)],
     lambda c: c.netflow.version, 9),
    ("a fallback that means nothing without DoH servers", [put(("dns", "doh_fallback"), 5)],
     lambda c: c.dns.doh_fallback, "none"),
]


@pytest.mark.parametrize("name,edits,read,expected", FORMS, ids=[f[0] for f in FORMS])
def test_a_form_an_earlier_release_took_loads_as_its_plain_value(name, edits, read, expected):
    cfg, errors = load(doc(*edits))
    assert errors == [], errors
    assert read(cfg) == expected
    assert cfg.normalised, "what was rewritten is listed"


@pytest.mark.parametrize("name,edits", [(f[0], f[1]) for f in FORMS], ids=[f[0] for f in FORMS])
def test_what_was_rewritten_is_written_back_plain(name, edits):
    cfg, errors = load(doc(*edits))
    assert errors == []
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.normalised == []


def test_a_document_in_plain_form_lists_nothing():
    cfg, errors = load(doc())
    assert errors == [] and cfg.normalised == []


def test_a_value_with_no_single_meaning_is_refused_and_named():
    cases = {
        "an integer address": ([put(("network", 1, "address"), 5)], "network[1].address"),
        "a bool address": ([put(("network", 1, "address"), True)], "network[1].address"),
        "a line break inside": ([put(("quarantine", 0, "note"), "a\nb")], "quarantine[0].note"),
        "a NUL": ([put(("system", "hostname"), "gw\x00x")], "system.hostname"),
        "a tab in a name": ([put(("rule", 0, "name"), "a\tb")], "rule[0].name"),
        "2 for a yes/no key": ([put(("zone", 0, "masquerade"), 2)], "zone[0].masquerade"),
        "a fraction for a whole number": ([put(("netflow", "version"), 9.5)], "netflow.version"),
        "a wireguard address as a number": ([put(("wireguard", 0, "address"), 5)], "wireguard[0].address"),
    }
    for what, (edits, path) in cases.items():
        _, errors = load(doc(*edits))
        assert any(e.startswith(path) for e in errors), (what, errors)


def test_a_dhcp_bound_written_as_true_loads_as_the_number_the_earlier_release_acted_on():
    cfg, errors = load(doc(put(("dhcp", "home", "start"), True), put(("dhcp", "home", "limit"), True)))
    assert errors == [] and (cfg.dhcp["home"].start, cfg.dhcp["home"].limit) == (1, 1)


def test_a_bool_is_still_not_a_port():
    _, errors = load(doc(put(("wireguard", 0, "listen_port"), True)))
    assert any("listen_port" in e for e in errors)

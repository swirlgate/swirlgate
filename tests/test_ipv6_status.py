import json
import subprocess

from swirlgate import ipv6_status

ADDR = json.dumps([
    {"ifname": "lan1", "addr_info": [{"family": "inet6", "local": "2001:db8::5", "prefixlen": 64,
                                      "dynamic": True, "valid_life_time": 7000}]},
    {"ifname": "lan2", "addr_info": [{"family": "inet6", "local": "2001:db8:0:1::1", "prefixlen": 64,
                                      "valid_life_time": 4294967295},
                                     {"family": "inet", "local": "192.168.10.1", "prefixlen": 24}]},
    {"addr_info": []}, "junk"])


def test_parse_addrs():
    out = ipv6_status.parse_addrs(ADDR.replace(', "junk"', ""))
    assert out == {"lan1": [{"address": "2001:db8::5/64", "dynamic": True, "valid": 7000}],
                   "lan2": [{"address": "2001:db8:0:1::1/64", "dynamic": False, "valid": None}]}
    assert ipv6_status.parse_addrs("not json") == {} and ipv6_status.parse_addrs("{}") == {}


def test_parse_default():
    text = json.dumps([{"dst": "2001:db8::/64", "dev": "x"},
                       {"dst": "default", "gateway": "fe80::1", "dev": "lan1", "protocol": "ra"}])
    assert ipv6_status.parse_default(text) == {"via": "fe80::1", "dev": "lan1", "proto": "ra"}
    assert ipv6_status.parse_default("[]") is None and ipv6_status.parse_default("") is None


def test_status_runs_ip_and_survives_failures():
    calls = []

    def run(cmd):
        calls.append(cmd)
        if "route" in cmd:
            raise subprocess.TimeoutExpired(cmd, 5)
        return subprocess.CompletedProcess(cmd, 0, ADDR.replace(', "junk"', ""), "")
    s = ipv6_status.status(run)
    assert calls[0] == ["ip", "-j", "-6", "addr", "show", "scope", "global"]
    assert set(s["addresses"]) == {"lan1", "lan2"} and s["default"] is None

"""Configs without a [multiwan] section, rendered by every module, for the test that proves such a box's files do not
change (tests/test_multiwan_off.py). `python3 -m tests.multiwan_off_cases write` rewrites the fixture it compares with:
only ever run it on a tree where the renderers are the ones whose output is to be kept."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from swirlgate import brain_egress, config

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "multiwan_off.json"

HEAD = '''
[[port]]
name = "up1"
mac = "02:00:5e:00:53:01"
[[port]]
name = "up2"
mac = "02:00:5e:00:53:02"
[[port]]
name = "in1"
mac = "02:00:5e:00:53:03"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
masquerade = true
[[zone]]
name = "lan"
[[forwarding]]
src = "lan"
dest = "wan"
[[network]]
name = "lan"
ports = ["in1"]
address = "192.168.10.1/24"
zone = "lan"
[dhcp.lan]
start = 100
limit = 100
'''
CASES = {
    "static-and-dhcp": HEAD + '''
[[network]]
name = "wan1"
ports = ["up1"]
address = "203.0.113.2/30"
gateway = "203.0.113.1"
zone = "wan"
[[network]]
name = "wan2"
ports = ["up2"]
proto = "dhcp"
zone = "wan"
''',
    "pppoe-and-dhcp": HEAD + '''
[[network]]
name = "wan1"
ports = ["up1"]
proto = "pppoe"
username = "user@isp.example"
zone = "wan"
[[network]]
name = "wan2"
ports = ["up2"]
proto = "dhcp"
zone = "wan"
''',
    "pppoe-single-v6": HEAD + '''
[[network]]
name = "wan1"
ports = ["up1"]
proto = "pppoe"
username = "user@isp.example"
ipv6 = "dhcpv6"
zone = "wan"
''',
    "dhcp-single-redirect": HEAD + '''
[[network]]
name = "wan1"
ports = ["up1"]
proto = "dhcp"
zone = "wan"
[[redirect]]
name = "web"
proto = "tcp"
src_dport = "8080"
dest_ip = "192.168.10.20"
dest_port = "80"
[sqm]
network = "wan1"
download = 900
upload = 100
''',
    "two-dhcp": HEAD + '''
[[network]]
name = "wan1"
ports = ["up1"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "wan2"
ports = ["up2"]
proto = "dhcp"
zone = "wan"
''',
}


def configs() -> dict[str, config.Config]:
    out = {}
    for name, text in CASES.items():
        cfg, errors = config.loads(text)
        assert errors == [], (name, errors)
        out[name] = cfg
    for name, path in (("reference", ROOT / "tests" / "fixtures" / "reference.toml"),
                       ("example", ROOT / "examples" / "example.toml")):
        cfg, errors = config.load(path)
        assert errors == [], (name, errors)
        out[name] = cfg
    return out


def digest(cfg: config.Config) -> dict[str, str]:
    """Every file every module renders for `cfg`: path → sha256 of its text."""
    from swirlgate.modules import all_modules
    files: dict[str, str] = {}
    for m in all_modules():
        for path, text in m.render(cfg).items():
            files[str(path)] = hashlib.sha256(text.encode()).hexdigest()
    return dict(sorted(files.items()))


def snapshot() -> dict[str, dict[str, str]]:
    from swirlgate.modules import network
    network.DRIVERS_FILE = Path("/nonexistent/port-drivers.json")
    network.SYS_NET = Path("/nonexistent/net")
    brain_egress.agent_uid = lambda: 990       # the ruleset names the agent's user by number: the same on every machine
    return {name: digest(cfg) for name, cfg in configs().items()}


if __name__ == "__main__":
    if sys.argv[1:] == ["write"]:
        FIXTURE.write_text(json.dumps(snapshot(), indent=1, sort_keys=True) + "\n")
        sys.stdout.write(f"{FIXTURE}\n")
    else:
        sys.stderr.write("usage: python3 -m tests.multiwan_off_cases write\n")
        sys.exit(2)

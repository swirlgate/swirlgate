"""A box with every kind of thing the metrics add-on looks at, for its tests."""
from swirlgate import config

BASE = '''
[[port]]
name = "up0"
mac = "02:00:00:00:00:01"
[[port]]
name = "in0"
mac = "02:00:00:00:00:02"
[[port]]
name = "in1"
mac = "02:00:00:00:00:03"
[[port]]
name = "in2"
mac = "02:00:00:00:00:04"

[[zone]]
name = "wan"
input = "drop"
output = "accept"
forward = "drop"
masquerade = true
[[zone]]
name = "lan"
input = "accept"
output = "accept"
forward = "drop"
[[zone]]
name = "guest"
input = "accept"
output = "accept"
forward = "drop"

[[network]]
name = "wan"
ports = ["up0"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "lan"
ports = ["in0", "in1"]
address = "192.0.2.1/25"
zone = "lan"
[[network]]
name = "guest"
ports = ["in2"]
address = "192.0.2.129/25"
zone = "guest"

[dhcp.lan]
start = 10
limit = 50
'''
METRICS = '\n[metrics]\nenabled = true\nnetworks = ["lan"]\n'
SQM = '\n[sqm]\nnetwork = "wan"\ndownload = 900\nupload = 100\n'


def cfg_of(extra: str = METRICS, base: str = BASE):
    return config.loads(base + extra)[0]

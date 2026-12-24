"""The NetFlow module: the JSON the runner reads, the pmacctd config behind each instance,
and the filter that keeps swirlgate-to-swirlgate out and everything that is not IPv4 out."""
import json
from pathlib import Path

from swirlgate import config
from swirlgate.modules import netflow
from tests.golden_util import assert_same, golden

PATH = Path("/run/swirlgate/netflow.json")

BASE = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[port]]
name = "lan3"
mac = "02:00:00:00:00:03"
[[port]]
name = "wan1"
mac = "02:00:00:00:00:09"
[[zone]]
name = "lan"
[[zone]]
name = "wan"
input = "reject"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.168.10.1/24"
zone = "lan"
[[network]]
name = "srv"
ports = ["lan2", "lan3"]
address = "192.168.20.1/24"
zone = "lan"
[[network]]
name = "wan"
ports = ["wan1"]
proto = "dhcp"
zone = "wan"
'''

TWO = '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan", "srv"]\n'
ONE = '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["lan"]\n'


def render(text: str) -> dict:
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return json.loads(netflow.MODULE.render(cfg)[PATH])


def test_no_section_renders_nothing():
    cfg, errors = config.loads(BASE)
    assert errors == [] and netflow.MODULE.render(cfg) == {}


def test_one_network_one_instance_on_its_own_device():
    assert render(BASE + ONE) == {
        "collector": "192.0.2.10:2055",
        "instances": [{"network": "lan", "interface": "lan1",
                       "filter": "ip and (not (src net 192.168.10.0/24) "
                                 "or not (dst net 192.168.10.0/24))",
                       "config": "/run/swirlgate/netflow/lan.conf"}]}


def test_two_networks_are_the_golden_file():
    """The JSON and one pmacctd config per instance, exact text."""
    cfg, errors = config.loads(BASE + TWO)
    assert errors == []
    assert_same(netflow.MODULE.render(cfg), golden("netflow", "/run/swirlgate"))


def test_the_config_carries_the_fixed_settings_and_nothing_that_thins_the_feed():
    rendered = netflow.MODULE.render(config.loads(BASE + TWO)[0])
    for name in ("lan", "srv"):
        text = rendered[Path(f"/run/swirlgate/netflow/{name}.conf")]
        assert "nfprobe_version: 9" in text and "nfprobe_maxflows: 16384" in text
        assert "nfprobe_timeouts: maxlife=300" in text
        # the status verb asks the core for its counters through this pidfile
        assert f"pidfile: /run/swirlgate-netflow/{name}.pid" in text
        # a thinned feed breaks a counting collector silently, and IPv6 is not exported
        for thins in ("sampling", "dont_cache"):
            assert thins not in text
        assert not any(line.startswith("logfile") for line in text.splitlines())


def test_the_runner_is_told_where_the_configs_are_and_they_are_rendered_too():
    cfg, _ = config.loads(BASE + TWO)
    rendered = netflow.MODULE.render(cfg)
    named = {i["config"] for i in json.loads(rendered[PATH])["instances"]}
    assert named == {str(f) for f in rendered if f != PATH}


def test_both_ends_inside_swirlgate_is_dropped_everywhere_else_is_kept():
    doc = render(BASE + TWO)
    # one expression, shared by both instances: a lan-to-srv flow crosses both interfaces, and
    # without the union of the subnets in the filter both would export it and the collector
    # count it twice. The uplink's subnet is not in it: a flow that leaves the network is exported.
    want = ("ip and (not (src net 192.168.10.0/24 or src net 192.168.20.0/24) "
            "or not (dst net 192.168.10.0/24 or dst net 192.168.20.0/24))")
    assert [i["filter"] for i in doc["instances"]] == [want, want]
    assert [(i["network"], i["interface"]) for i in doc["instances"]] == [("lan", "lan1"), ("srv", "br-srv")]
    # pmacctd is built with IPv6 and tracks it unless the filter says otherwise, so IPv4-only has
    # to be the first thing the expression says.
    assert all(i["filter"].startswith("ip and (") for i in doc["instances"])


def test_reload_restarts_the_set_when_the_file_is_touched():
    assert netflow.MODULE.reload({PATH}) == [["systemctl", "restart", "swirlgate-netflow.service"]]
    assert netflow.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []


def test_reload_restarts_the_set_when_only_a_config_changed():
    assert netflow.MODULE.reload({Path("/run/swirlgate/netflow/lan.conf")}) == \
        [["systemctl", "restart", "swirlgate-netflow.service"]]


def test_the_section_gone_path_restarts_so_the_condition_can_stop_the_set():
    # apply hands a module the union of changed and removed, so the same restart covers the section
    # disappearing: the stop happens, the unit's ConditionPathExists skips the start.
    from swirlgate.apply import reload_commands
    cmds = reload_commands({PATH: netflow.MODULE}, set(), {PATH}, modules=[netflow.MODULE])
    assert ["systemctl", "restart", "swirlgate-netflow.service"] in cmds


def test_a_filter_with_nothing_to_exclude_is_still_a_filter():
    """config.load gives every listed network an address, so the union is never empty in practice.
    An empty one would render `not ()`, which libpcap refuses: the failure would look like a broken
    feed instead of the impossible config it came from."""
    assert netflow.bpf_filter([]) == "ip"


IPFIX = ('[netflow]\ncollector = "flows.example:4739"\nnetworks = ["lan", "srv"]\n'
         'version = 10\nmax_flows = 65536\nmaxlife = 600\n')


def test_ipfix_more_flows_and_a_longer_maxlife_are_the_golden_file():
    """A collector by name, IPFIX, and the two sizes a stranger may set: exact text."""
    cfg, errors = config.loads(BASE + IPFIX)
    assert errors == []
    assert_same(netflow.MODULE.render(cfg), golden("netflow-ipfix", "/run/swirlgate"))

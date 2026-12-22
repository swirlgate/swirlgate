"""Two uplinks that share a subnet, an address or a resolver; metrics that differ; a device that is absent; a /32
prefix; the nft table gone; routes of an earlier layout; a standby's place in main; the output chain's matches."""
import json

from swirlgate import multiwan
from swirlgate.multiwan import Service
from tests.test_multiwan_config import BASE, DHCP, PPPOE
from tests.test_multiwan_render import settings_of
from tests.test_multiwan_runtime import Clock, GOOD, Kernel, _tmp, defaults, tick

DHCP1 = DHCP.replace("wan2", "wan1").replace("up2", "up1")
TWO_DHCP = BASE + DHCP1 + DHCP + "[multiwan]\n"
RULES = TWO_DHCP + '[[multiwan.rule]]\nname = "game"\ndest = "203.0.113.9"\nuplink = "wan2"\n'


def build(text=TWO_DHCP, addresses=("192.0.2.5", "192.0.2.6"), prefixlen=24, servers=None, settings_text=None, down=()):
    """A service for two DHCP uplinks on one connected range, a kernel with both up, and the servers file."""
    s = settings_of(text)
    k = Kernel()
    k.link("up1", addresses[0], gateway="192.0.2.1", table=101, prefixlen=prefixlen)
    k.link("up2", addresses[1], gateway="192.0.2.1", table=102, prefixlen=prefixlen)
    answers = {"up1": True, "up2": True}
    clock, said = Clock(), []
    path = _tmp()
    sf = path.with_name("servers")
    if servers:
        sf.write_text("".join(f"server={a}@{d}\n" for d, a in servers))
    svc = Service(s, run=k.run, now=clock, probe=lambda dev, targets, rot: dict(GOOD if answers[dev] else {"ok": False}),
                  state_path=path, servers_path=sf, log=said.append)
    return svc, k, answers, clock, said


def map_line(k):
    return next((ln for ln in k.nft.splitlines() if "elements" in ln and "jump pick" in ln), "")


# ---- one owner per key ----------------------------------------------------------------------------------------------

def test_two_uplinks_on_one_subnet_and_with_one_resolver_give_the_map_one_owner_per_key():
    svc, k, _, clock, said = build(servers=[("up1", "198.51.100.53"), ("up2", "198.51.100.53")])
    tick(svc, clock)
    assert map_line(k).count("192.0.2.0/24") == 1 and "192.0.2.0/24 : jump pick_wan1" in map_line(k)
    assert map_line(k).count("198.51.100.53") == 1 and "198.51.100.53 : jump pick_wan1" in map_line(k)
    assert "pick_wan2" not in map_line(k)                                     # wan2 is left out of the map


def test_the_owner_is_the_first_uplink_that_is_up_and_the_first_in_order_when_none_is():
    s = settings_of(TWO_DHCP)
    nets = {"wan1": "192.0.2.0/24", "wan2": "192.0.2.0/24"}
    assert multiwan.own_map(s, {"wan1", "wan2"}, nets, None)[0] == [("192.0.2.0/24", "wan1")]
    assert multiwan.own_map(s, {"wan2"}, nets, None)[0] == [("192.0.2.0/24", "wan2")]
    entries, left = multiwan.own_map(s, set(), nets, None)
    assert entries == [("192.0.2.0/24", "wan1")] and left == [("192.0.2.0/24", "wan2", "wan1")]


def test_an_overlapping_prefix_of_a_later_uplink_is_left_out():
    s = settings_of(TWO_DHCP)
    entries, left = multiwan.own_map(s, {"wan1", "wan2"}, {"wan1": "192.0.2.0/24", "wan2": "192.0.2.128/25"}, None)
    assert entries == [("192.0.2.0/24", "wan1")] and left == [("192.0.2.128/25", "wan2", "wan1")]


def test_a_resolver_of_an_uplink_that_is_down_is_not_in_the_map():
    s = settings_of(TWO_DHCP)
    servers = {"wan1": ["198.51.100.53"], "wan2": ["203.0.113.53"]}
    entries, _ = multiwan.own_map(s, {"wan1"}, {}, servers)
    assert entries == [("198.51.100.53", "wan1")]
    assert "203.0.113.53" not in multiwan.ruleset(s, {"wan1"}, {}, servers)
    assert "203.0.113.53 : jump pick_wan2" in multiwan.ruleset(s, {"wan1", "wan2"}, {}, servers)


def test_what_two_uplinks_share_is_said_once_not_every_pass():
    svc, k, _, clock, said = build(servers=[("up1", "198.51.100.53"), ("up2", "198.51.100.53")])
    tick(svc, clock, 4)
    mine = [ln for ln in said if "shares" in ln]
    assert len([ln for ln in mine if "192.0.2.0/24" in ln]) == 1 and "wan2 shares" in mine[0] and "with wan1" in mine[0]
    assert len([ln for ln in mine if "198.51.100.53" in ln]) == 1


def test_the_connected_prefix_is_written_once_for_two_uplinks_that_have_it_and_stays_written():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    assert [r for r in k.main if r["dst"] == "192.0.2.0/24"] == [{"dst": "192.0.2.0/24", "dev": "up1", "metric": 1000}]
    k.calls.clear()
    tick(svc, clock, 2)
    assert [c for c in k.calls if c[:3] == ["ip", "route", "replace"] and "scope" in c] == []


def test_two_uplinks_with_one_address_get_one_from_rule_and_it_is_said_once():
    svc, k, _, clock, said = build(addresses=("192.0.2.5", "192.0.2.5"))
    tick(svc, clock, 3)
    from_rules = {p: w for p, w in k.rules.items() if multiwan.FROM_PRIO <= p < multiwan.FROM_PRIO + 8}
    assert from_rules == {250: ["from", "192.0.2.5", "lookup", "101"]}
    assert len([ln for ln in said if "shares the address 192.0.2.5 with wan1" in ln]) == 1


# ---- distinct metrics -----------------------------------------------------------------------------------------------

def test_main_metrics_are_distinct_for_every_uplink_in_every_class():
    s = settings_of(TWO_DHCP)
    allnames = {"wan1", "wan2"}
    for up in (set(), {"wan1"}, {"wan2"}, allnames):
        got = multiwan.main_metrics(s, allnames, up)
        assert len(set(got.values())) == 2, (up, got)
    assert multiwan.main_metrics(s, allnames, set()) == {"wan1": 900, "wan2": 901}
    assert multiwan.main_metrics(s, allnames, {"wan2"}) == {"wan2": 100, "wan1": 900}


def test_two_sick_uplinks_both_keep_a_default_and_a_second_pass_writes_nothing():
    svc, k, answers, clock, _ = build()
    answers["up1"] = answers["up2"] = False
    tick(svc, clock)                                           # the first round decides at once: both down
    assert defaults(k) == {("up1", 900), ("up2", 901)}
    k.calls.clear()
    tick(svc, clock, 2)
    assert [c for c in k.calls if c[:3] in (["ip", "route", "replace"], ["ip", "route", "del"])] == []


def test_the_first_provisional_pass_gives_each_uplink_its_own_metric():
    svc, k, answers, clock, _ = build()
    svc.reconcile(False)                                       # no probe round: every route is there, none is trusted
    assert len(defaults(k)) == 2


def test_a_restart_reads_who_was_up_from_the_metrics():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    answers["up1"] = False
    tick(svc, clock, 3)
    assert defaults(k) == {("up2", 100), ("up1", 900)}
    again = Service(svc.s, run=k.run, now=clock, probe=svc.probe, state_path=_tmp(), servers_path=svc.servers_path)
    have, _ = again._read_main()
    assert {n for n, (_, _, m) in have.items() if m < multiwan.METRIC_SICK} == {"wan2"}


# ---- a standby behind the uplinks that carry a share ----------------------------------------------------------------

def test_a_weight_0_uplink_that_is_first_in_order_is_behind_the_weighted_ones_in_main():
    s = settings_of(TWO_DHCP)
    s.uplinks[0].weight = 0
    both = {"wan1", "wan2"}
    assert multiwan.main_metrics(s, both, both) == {"wan2": 100, "wan1": 200}
    assert multiwan.main_metrics(s, both, {"wan1"}) == {"wan1": 100, "wan2": 900}        # nothing weighted is up: the standby leads
    s.mode = "failover"
    assert multiwan.main_metrics(s, both, both) == {"wan1": 100, "wan2": 200}            # failover goes by order only


# ---- a device that is not there ---------------------------------------------------------------------------------

def test_a_rule_of_an_absent_device_is_not_deleted_and_added_again_every_pass():
    svc, k, _, clock, said = build()
    tick(svc, clock)
    k.drop("up2")
    tick(svc, clock)
    k.calls.clear()
    said.clear()
    tick(svc, clock, 3)
    assert [c for c in k.calls if c[:3] in (["ip", "rule", "add"], ["ip", "rule", "del"])] == []
    assert not any("rules rewritten" in ln or "rules put back" in ln for ln in said)


# ---- a /32 connected prefix -----------------------------------------------------------------------------------

def test_a_host_prefix_is_not_written_again_at_every_pass():
    svc, k, _, clock, _ = build(addresses=("192.0.2.5", "198.51.100.5"), prefixlen=32)
    tick(svc, clock)
    assert any(c[:3] == ["ip", "route", "replace"] for c in k.calls)
    k.calls.clear()
    tick(svc, clock, 2)
    assert [c for c in k.calls if c[:3] in (["ip", "route", "replace"], ["ip", "route", "del"])] == []


# ---- the table is looked at ---------------------------------------------------------------------------------------

def test_a_table_that_something_removed_is_written_again():
    svc, k, _, clock, said = build()
    tick(svc, clock)
    assert k.nft
    k.nft = None
    tick(svc, clock, 2)
    assert k.nft and "table ip swirlgate_multiwan" in k.nft
    assert len([ln for ln in said if "is not in the kernel" in ln]) == 1


def test_a_present_table_costs_no_extra_nft_call_and_no_rewrite():
    svc, k, _, clock, said = build()
    tick(svc, clock)
    k.calls.clear()
    tick(svc, clock)
    assert [c for c in k.calls if c[0] == multiwan.NFT] == [[multiwan.NFT, "-j", "list", "counters", "table", "ip", multiwan.TABLE]]


# ---- routes of an earlier layout ----------------------------------------------------------------------------------

def test_the_first_pass_removes_the_routes_an_earlier_layout_left():
    svc, k, _, clock, said = build()
    k.main += [{"dst": "default", "dev": "gone0", "metric": 100}, {"dst": "203.0.113.0/24", "dev": "gone0", "metric": 1000}]
    k.tables[101] += [{"dst": "default", "dev": "gone0"}]                 # another uplink's table now: wan1's is 101 (device up1)
    k.proto250.add((101, "default", "gone0"))
    k.tables[103] = [{"dst": "default", "dev": "gone0"}]                  # a table no uplink has
    k.proto250.add((103, "default", "gone0"))
    k.tables[102] += [{"dst": "10.9.9.0/24", "dev": "other0"}]            # networkd's: no proto 250, never touched
    tick(svc, clock)
    assert not [r for r in k.main if r["dev"] == "gone0"]
    assert [r for r in k.tables[101] if r["dev"] == "gone0"] == [] and k.tables[103] == []
    assert {"dst": "10.9.9.0/24", "dev": "other0"} in k.tables[102]
    assert {"dst": "default", "gateway": "192.0.2.1", "dev": "up1"} in k.tables[101]
    k.calls.clear()
    k.main.append({"dst": "default", "dev": "gone0", "metric": 100})
    tick(svc, clock)
    assert [r for r in k.main if r["dev"] == "gone0"]                     # only the first pass of a run looks


# ---- the output chain -----------------------------------------------------------------------------------------------

def out_chain(text):
    return text.split("chain output")[1]


def test_the_boxs_own_map_lookup_leaves_a_packet_that_carries_an_uplink_mark_alone():
    s = settings_of(TWO_DHCP)
    text = multiwan.ruleset(s, {"wan1", "wan2"}, {"wan2": "192.0.2.0/24"}, None)
    line = next(ln for ln in out_chain(text).splitlines() if "vmap @own_subnet" in ln)
    assert "meta mark & 0x00ff0000 == 0" in line and "ct mark & 0x00ff0000 == 0" in line


def test_a_destination_rule_for_the_boxs_own_connections_needs_the_route_to_leave_by_an_uplink():
    s = settings_of(RULES)
    s.rules[0].fallback = "block"                                         # wan2 is down: the rule refuses
    text = multiwan.ruleset(s, {"wan1"}, None, None)
    line = next(ln for ln in out_chain(text).splitlines() if 'comment "rule game"' in ln)
    assert 'oifname { "up1", "up2" }' in line and "meta mark & 0x00ff0000 == 0" in line
    assert line.index("oifname") < line.index("ip daddr 203.0.113.9")
    pre = next(ln for ln in text.split("chain prerouting")[1].split("chain output")[0].splitlines() if 'comment "rule game"' in ln)
    assert "fib daddr oifname" in pre

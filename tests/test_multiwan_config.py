"""[multiwan]: what it accepts, what it refuses (always naming both settings), and the file round trip."""
import pytest

from swirlgate import config

BASE = '''
[[port]]
name = "up1"
mac = "02:00:5e:00:53:01"
[[port]]
name = "up2"
mac = "02:00:5e:00:53:02"
[[port]]
name = "in1"
mac = "02:00:5e:00:53:03"
[[port]]
name = "in2"
mac = "02:00:5e:00:53:04"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
masquerade = true
[[zone]]
name = "wan2"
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
[[network]]
name = "iot"
ports = ["in2"]
address = "192.168.20.1/24"
zone = "lan"
'''
PPPOE = '[[network]]\nname = "wan1"\nports = ["up1"]\nproto = "pppoe"\nusername = "u@isp.example"\nzone = "wan"\n'
DHCP = '[[network]]\nname = "wan2"\nports = ["up2"]\nproto = "dhcp"\nzone = "wan"\n'
# the section goes last in the text, after the last [[network]]: its own keys follow it
TWO = BASE + PPPOE + DHCP + "[multiwan]\n"


def net(text, name, keys):
    """`keys` added to the [[network]] called `name` (a zone can have the same name)."""
    return text.replace(f'name = "{name}"\nports', f'name = "{name}"\n{keys}\nports')


def load(text):
    cfg, errs = config.loads(text)
    return cfg, [str(e) for e in errs]


def errors(text):
    return load(text)[1]


def test_two_uplinks_and_an_empty_section_balance_equally():
    cfg, errs = load(TWO)
    assert errs == []
    mw = cfg.multiwan
    assert (mw.mode, mw.sticky, mw.probe_interval, mw.down_after, mw.up_after) == ("balance", False, 3, 3, 5)
    assert mw.probe_targets == list(config.MULTIWAN_PROBE_TARGETS)
    assert [config.uplink_weight(n) for n in config.uplinks(cfg)] == [1, 1]
    assert config.multiwan_on(cfg)


def test_a_gateway_and_a_pppoe_session_are_two_uplinks_only_with_the_section():
    gw = BASE + PPPOE + ('[[network]]\nname = "wan2"\nports = ["up2"]\naddress = "203.0.113.2/30"\n'
                         'gateway = "203.0.113.1"\nzone = "wan"\n')
    assert any("only one network may have a gateway" in e for e in errors(gw))
    assert errors(gw + "[multiwan]\n") == []


def test_two_pppoe_sessions_need_the_section():
    two = BASE + PPPOE + PPPOE.replace("wan1", "wan2").replace("up1", "up2")
    from swirlgate.modules import pppoe
    cfg, _ = load(two)
    assert pppoe.MODULE.validate(cfg)
    cfg, errs = load(two + "[multiwan]\n")
    assert errs == [] and pppoe.MODULE.validate(cfg) == []


def test_uplinks_counts_every_line_not_just_the_claimed_ones():
    cfg, _ = load(BASE + PPPOE + DHCP)
    assert [n.name for n in config.uplinks(cfg)] == ["wan1", "wan2"]
    assert [n.name for n in config.uplink_networks(cfg)] == ["wan1"]     # the older, narrower reading


def test_tables_and_marks_follow_the_file_order():
    cfg, _ = load(TWO)
    assert [config.uplink_table(cfg, n) for n in ("wan1", "wan2")] == [101, 102]
    marks = [config.uplink_mark(cfg, n) for n in ("wan1", "wan2")]
    assert marks == [0x10000, 0x20000]
    assert all(m & ~config.MULTIWAN_MASK == 0 for m in marks)


@pytest.mark.parametrize("key,text", [("weight", "weight = 2"), ("priority", "priority = 1"),
                                      ("uplink", 'uplink = "wan1"')])
def test_the_per_network_keys_need_the_section(key, text):
    t = (BASE + PPPOE + DHCP).replace('name = "iot"', 'name = "iot"\n' + text)
    assert any(f".{key}" in e and "[multiwan]" in e for e in errors(t))


def test_fewer_than_two_uplinks():
    assert any("needs at least two uplinks" in e for e in errors(BASE + PPPOE + "[multiwan]\n"))


def test_uplinks_in_different_zones_name_both():
    t = BASE + PPPOE + DHCP.replace('zone = "wan"', 'zone = "wan2"') + "[multiwan]\n"
    assert any("'wan1' in 'wan'" in e and "'wan2' in 'wan2'" in e for e in errors(t))


def test_weights():
    t = net(net(TWO, "wan1", "weight = 3"), "wan2", "weight = 1")
    cfg, errs = load(t)
    assert errs == [] and [config.uplink_weight(n) for n in config.uplinks(cfg)] == [3, 1]
    zero = net(net(TWO, "wan1", "weight = 0"), "wan2", "weight = 0")
    assert any("every uplink has weight 0" in e for e in errors(zero))
    assert errors(net(TWO, "wan2", "weight = 0")) == []           # a standby uplink
    assert any("weight" in e and "0-100" in e for e in errors(net(TWO, "wan1", "weight = 101")))
    on_lan = net(TWO, "iot", "weight = 1")
    assert any("network[1].weight" in e and "not an uplink" in e for e in errors(on_lan))


def test_a_weight_with_failover_names_both():
    t = net(TWO.replace("[multiwan]", '[multiwan]\nmode = "failover"'), "wan1", "weight = 2")
    assert any('mode is "failover"' in e and "weight" in e and "wan1" in e for e in errors(t))


def test_priorities_must_differ_and_order_the_uplinks():
    t = net(net(TWO, "wan1", "priority = 1"), "wan2", "priority = 1")
    assert any("wan1 and wan2 have the same priority" in e for e in errors(t))
    ok = net(net(TWO, "wan1", "priority = 1"), "wan2", "priority = 2")
    assert errors(ok) == []
    assert [n.name for n in config.uplink_order(load(ok)[0])] == ["wan1", "wan2"]
    flipped = ok.replace("priority = 1", "priority = 9", 1)
    assert [n.name for n in config.uplink_order(load(flipped)[0])] == ["wan2", "wan1"]


def test_pinning():
    pin = net(TWO, "iot", 'uplink = "wan2"\nfallback = "block"')
    cfg, errs = load(pin)
    assert errs == [] and cfg.network("iot").fallback == "block"
    assert any("uplink" in e and "name of an uplink" in e
               for e in errors(net(TWO, "iot", 'uplink = "lan"')))
    assert any("is an uplink itself" in e
               for e in errors(net(TWO, "wan1", 'uplink = "wan2"')))
    assert any("fallback" in e and "not pinned" in e
               for e in errors(net(TWO, "iot", 'fallback = "any"')))
    assert any("fallback" in e and '"any" | "block"' in e for e in errors(pin.replace('"block"', '"maybe"')))


def test_probe_settings():
    assert any("probe_targets" in e and "two to eight" in e for e in errors(TWO + 'probe_targets = ["1.1.1.1"]\n'))
    assert any("probe_targets" in e and "usable IPv4" in e
               for e in errors(TWO + 'probe_targets = ["1.1.1.1", "example.org"]\n'))
    assert any("probe_targets" in e and "inside network" in e
               for e in errors(TWO + 'probe_targets = ["1.1.1.1", "192.168.10.9"]\n'))
    assert any("probe_targets" in e and "twice" in e for e in errors(TWO + 'probe_targets = ["1.1.1.1", "1.1.1.1"]\n'))
    assert any("probe_interval" in e for e in errors(TWO + "probe_interval = 0\n"))
    assert any("down_after" in e for e in errors(TWO + "down_after = 99\n"))
    assert any("multiwan.mode" in e for e in errors(TWO + 'mode = "both"\n'))
    assert errors(TWO + 'probe_targets = ["198.51.100.7", "203.0.113.9"]\n') == []


def test_sticky_with_failover_names_both():
    assert any("sticky" in e and "failover" in e for e in errors(TWO + 'mode = "failover"\nsticky = true\n'))


def test_ipv6_on_two_uplinks_is_refused():
    both = (BASE + PPPOE.replace('zone = "wan"', 'zone = "wan"\nipv6 = "dhcpv6"')
            + DHCP.replace('zone = "wan"', 'zone = "wan"\nipv6 = "dhcpv6"') + "[multiwan]\n")
    assert any("IPv6 on more than one uplink (wan1 and wan2)" in e for e in errors(both))
    one = BASE + PPPOE.replace('zone = "wan"', 'zone = "wan"\nipv6 = "dhcpv6"') + DHCP + "[multiwan]\n"
    assert errors(one) == []


def test_upnp_and_ddns_must_name_their_uplink():
    up = BASE + PPPOE + DHCP + '[upnp]\nnetworks = ["lan"]\n[multiwan]\n'
    assert any("upnp.network" in e and "name the one mappings are made on" in e for e in errors(up))
    named = up.replace('networks = ["lan"]', 'networks = ["lan"]\nnetwork = "wan2"')
    assert errors(named) == []
    assert any("upnp.network" in e for e in errors(up.replace('networks = ["lan"]', 'networks = ["lan"]\nnetwork = "lan"')))
    dd = BASE + PPPOE + DHCP + '[ddns]\nname = "home.example.org"\n[multiwan]\n'
    assert any("ddns.network" in e and "more than one uplink" in e for e in errors(dd))
    assert errors(dd.replace('name = "home.example.org"', 'name = "home.example.org"\nnetwork = "wan1"')) == []


def test_the_file_round_trips_and_keeps_defaults_out():
    t = net(net(BASE + PPPOE + DHCP, "wan1", "weight = 3\npriority = 1"), "iot", 'uplink = "wan1"\nfallback = "block"')
    t += "[multiwan]\nsticky = true\nprobe_interval = 5\n"
    cfg, errs = load(t)
    assert errs == []
    text = config.dumps(cfg)
    assert "probe_targets" not in text and "down_after" not in text
    again, errs2 = load(text)
    assert errs2 == [] and again == cfg
    bare, _ = load(TWO)
    assert "[multiwan]" in config.dumps(bare)
    assert load(config.dumps(bare))[0] == bare


def test_a_static_default_route_and_the_section_are_refused_naming_both():
    t = TWO.replace("[multiwan]", '[[route]]\ntarget = "0.0.0.0/0"\nvia = "192.168.10.9"\n[multiwan]')
    assert any("route[0].target" in e and "[multiwan]" in e and "default route" in e for e in errors(t))
    assert not any("default route" in e for e in errors(BASE + PPPOE + DHCP + '[[route]]\ntarget = "0.0.0.0/0"\nvia = "192.168.10.9"\n'))
    assert not any("default route" in e for e in errors(TWO.replace("[multiwan]", '[[route]]\ntarget = "10.9.0.0/24"\nvia = "192.168.10.9"\n[multiwan]')))

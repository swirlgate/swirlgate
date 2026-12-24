"""[[multiwan.rule]]: the config, the table it renders, and what the service does with rules whose uplink goes."""
import json
from pathlib import Path

import pytest

from swirlgate import config, multiwan
from swirlgate.modules import multiwan as mw_module
from tests.test_multiwan_config import TWO, errors, load, net
from tests.test_multiwan_render import check, render, settings_of
from tests.test_multiwan_runtime import build, state, tick

HOST = '[[host]]\nname = "gaming"\nmac = "02:00:5e:00:53:20"\nip = "192.168.10.20"\n'
FIXTURE = json.loads((Path(__file__).resolve().parent / "fixtures/multiwan_table_norules.json").read_text())


def with_rules(body: str, extra: str = "", base: str = TWO) -> str:
    """TWO with a [[host]] and the rules in `body` (each starts with [[multiwan.rule]]), a DHCP network for the resolver."""
    return base.replace("[multiwan]", HOST + extra + "[multiwan]") + body + "[dhcp.lan]\n"


GAME = '[[multiwan.rule]]\nname = "game"\nhost = "gaming"\nuplink = "wan2"\n'
BANK = '[[multiwan.rule]]\nname = "bank"\ndest = "203.0.113.0/24"\nuplink = "wan1"\n'
MEET = ('[[multiwan.rule]]\nname = "meet"\ndomains = ["meet.example.org", "teams.example.org"]\nproto = "tcp"\n'
        'dest_port = "80,443"\nuplink = "wan2"\n')


# ---- config -----------------------------------------------------------------------------------------------------------

def test_the_three_cases_are_accepted_and_keep_their_order():
    cfg, errs = load(with_rules(MEET + BANK + GAME))
    assert errs == []
    assert [r.name for r in cfg.multiwan.rule] == ["meet", "bank", "game"]
    again, errs2 = load(config.dumps(cfg))
    assert errs2 == [] and again == cfg and [r.name for r in again.multiwan.rule] == ["meet", "bank", "game"]
    assert config.dumps(cfg).count("[[multiwan.rule]]") == 3


def test_the_fallback_follows_what_the_rule_names_unless_it_says():
    cfg, _ = load(with_rules(GAME + BANK + MEET))
    assert [config.multiwan_rule_fallback(r) for r in cfg.multiwan.rule] == ["any", "block", "block"]
    port_only = '[[multiwan.rule]]\nname = "voip"\nproto = "udp"\ndest_port = "5060"\nuplink = "wan1"\n'
    cfg2, _ = load(with_rules(port_only + GAME.replace('uplink = "wan2"', 'uplink = "wan2"\nfallback = "block"')))
    assert [config.multiwan_rule_fallback(r) for r in cfg2.multiwan.rule] == ["any", "block"]


@pytest.mark.parametrize("rule,needle", [
    ('name = "x"\nhost = "gaming"\nuplink = "lan"', "the name of an uplink"),
    ('name = "x"\nuplink = "wan1"', "names nothing to match"),
    ('name = "x"\nnetwork = "wan1"\nuplink = "wan2"', "is an uplink"),
    ('name = "x"\nnetwork = "mars"\nuplink = "wan2"', "no network named 'mars'"),
    ('name = "x"\nhost = "nobody"\nuplink = "wan2"', "no [[host]] named 'nobody'"),
    ('name = "x"\nhost = "gaming"\nsrc_mac = "02:00:5e:00:53:21"\nuplink = "wan2"', "a rule has one source"),
    ('name = "x"\nsrc_mac = "zz"\nuplink = "wan2"', "aa:bb:cc:dd:ee:ff"),
    ('name = "x"\nsrc_ip = "10.99.0.5"\nuplink = "wan2"', "not inside any of the box's inside networks"),
    ('name = "x"\ndest = "192.168.10.9"\nuplink = "wan2"', "inside network 'lan'"),
    ('name = "x"\ndest = "example.org"\nuplink = "wan2"', "names are `domains`"),
    ('name = "x"\ndest = "203.0.113.9"\ndomains = ["example.org"]\nuplink = "wan2"', "an address or names, not both"),
    ('name = "x"\ndomains = ["Not A Name"]\nuplink = "wan2"', "is not a name"),
    ('name = "x"\ndomains = ["localhost"]\nuplink = "wan2"', "is not a name"),
    ('name = "x"\nproto = "icmp"\nuplink = "wan2"', '"tcp" or "udp"'),
    ('name = "x"\ndest_port = "443"\ndest = "203.0.113.9"\nuplink = "wan2"', "needs proto"),
    ('name = "x"\nproto = "tcp"\ndest_port = "99999"\nuplink = "wan2"', "ports such as"),
    ('name = "x"\nproto = "tcp"\ndest_port = "0443"\nuplink = "wan2"', "without a leading zero"),
    ('name = "x"\nproto = "tcp"\ndest_port = "80,090"\nuplink = "wan2"', "without a leading zero"),
    ('name = "x"\nhost = "gaming"\nuplink = "wan2"\nfallback = "maybe"', '"any" | "block"'),
    ('name = "Bad Name"\nhost = "gaming"\nuplink = "wan2"', "1-24 chars"),
])
def test_each_refusal_says_what_and_where(rule, needle):
    errs = errors(with_rules("[[multiwan.rule]]\n" + rule + "\n"))
    assert any("multiwan.rule[0]" in e and needle in e for e in errs), errs


def test_two_rules_with_the_same_matchers_and_different_uplinks_name_both():
    twin = GAME.replace('name = "game"', 'name = "game2"').replace('"wan2"', '"wan1"')
    errs = errors(with_rules(GAME + twin))
    assert any("multiwan.rule[1].uplink" in e and "multiwan.rule[0]" in e and "could never match" in e for e in errs), errs
    same = GAME.replace('name = "game"', 'name = "game2"')
    assert errors(with_rules(GAME + same)) == []                     # the same uplink: a duplicate, which doctor says
    assert any("is the name of multiwan.rule[0] too" in e for e in errors(with_rules(GAME + GAME)))


def test_names_need_the_boxs_resolver_and_the_number_of_rules_and_names_is_limited():
    no_dns = TWO.replace("[multiwan]", "[multiwan]\n" + MEET)
    assert any("domains" in e and "DHCP network" in e for e in errors(no_dns))
    many = "".join(f'[[multiwan.rule]]\nname = "r{i}"\ndest = "203.0.113.{i}"\nuplink = "wan1"\n' for i in range(65))
    assert any("at most 64 rules" in e for e in errors(with_rules(many)))
    names = "".join(f'[[multiwan.rule]]\nname = "d{i}"\ndomains = [{", ".join(f"""\"a{i}x{j}.example.org\"""" for j in range(60))}]\nuplink = "wan1"\n'
                    for i in range(5))
    assert any("at most 256 domain names" in e for e in errors(with_rules(names)))


def test_rules_are_allowed_with_failover_and_sticky_and_a_failover_box_can_force_a_destination_out_of_the_standby():
    for extra in ('mode = "failover"\n', "sticky = true\n"):
        t = TWO.replace("[multiwan]", "[multiwan]\n" + extra)
        assert errors(with_rules(BANK, base=t)) == []


# ---- the table ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("case", sorted(FIXTURE))
def test_a_box_without_rules_renders_the_table_it_always_rendered(case):
    c = FIXTURE[case]
    s = settings_of(c["text"])
    got = multiwan.ruleset(s, set(c["up"]), {"wan2": "192.0.2.0/24"}, {"wan1": ["203.0.113.53"]})
    # a table that can refuse says it itself (the two lines below); every other table is what it always was
    if case == "pin-block":
        assert got.count("refused: no uplink may carry it") == 2
        got = "".join(ln for ln in got.splitlines(True) if "refused: no uplink may carry it" not in ln)
    else:
        assert "refused: no uplink may carry it" not in got
    assert got == c["table"]
    assert "rules" not in json.loads(render(mw_module, c["text"])[mw_module.PATH])


def test_the_settings_carry_each_rule_with_a_host_as_its_mac_and_a_network_as_its_device():
    text = with_rules('[[multiwan.rule]]\nname = "iot"\nnetwork = "iot"\nuplink = "wan1"\n' + GAME + BANK + MEET)
    doc = json.loads(render(mw_module, text)[mw_module.PATH])
    rules = {r["name"]: r for r in doc["rules"]}
    assert rules["iot"]["src_dev"] == "in2" and rules["game"]["src_mac"] == "02:00:5e:00:53:20"
    assert rules["bank"] == {"name": "bank", "uplinks": ["wan1"], "fallback": "block", "dest": "203.0.113.0/24"}
    assert rules["meet"]["domains"] == ["meet.example.org", "teams.example.org"] and rules["game"]["fallback"] == "any"
    assert [r["name"] for r in doc["rules"]] == ["iot", "game", "bank", "meet"]


def test_a_rules_addresses_reach_the_table_as_validation_read_them():
    """nft reads the prefix length /024 as octal and would take a /20; it does not take a netmask."""
    text = with_rules('[[multiwan.rule]]\nname = "a"\nsrc_ip = "192.168.10.0/028"\nuplink = "wan1"\n'
                      'dest = "203.0.112.0/024, 198.51.100.0/255.255.255.0,198.51.101.9"\n')
    assert errors(text) == []
    assert "ip saddr 192.168.10.0/28 ip daddr { 203.0.112.0/24, 198.51.100.0/24, 198.51.101.9 }" in table(text)


def table(text, up=("wan1", "wan2"), kept=None):
    return multiwan.ruleset(settings_of(text), set(up), None, None, kept)


def test_every_matcher_and_combination_is_in_the_table_and_accepted_by_nft(tmp_path):
    t = table(with_rules(GAME + BANK + MEET + '[[multiwan.rule]]\nname = "web"\nnetwork = "iot"\nproto = "udp"\n'
                         'dest_port = "10000-20000"\nuplink = "wan1"\n[[multiwan.rule]]\nname = "pc"\nsrc_ip = "192.168.10.0/28"\n'
                         'dest = "198.51.100.9"\nuplink = "wan1"\n'), kept={"meet": [("198.51.100.5", 120.0)]})
    pre = t.split("chain prerouting")[1].split("chain output")[0]
    assert 'ether saddr 02:00:5e:00:53:20 counter name "rule_game" jump pick_wan2' in pre
    assert 'ip daddr 203.0.113.0/24 counter name "rule_bank" jump pick_wan1' in pre
    assert 'ip daddr @dom_meet tcp dport { 80, 443 } counter name "rule_meet" jump pick_wan2' in pre
    assert 'iifname "in2" udp dport 10000-20000 counter name "rule_web"' in pre
    assert 'ip saddr 192.168.10.0/28 ip daddr 198.51.100.9 counter name "rule_pc"' in pre
    assert "set dom_meet {" in t and "flags timeout" in t and "198.51.100.5 timeout 3600s expires 120s" in t
    assert all(f"counter rule_{n} {{}}" in t for n in ("game", "bank", "meet", "web", "pc"))
    check(t, tmp_path)


def test_the_rules_come_after_the_pins_and_before_the_weights():
    t = table(with_rules(GAME, base=net(TWO, "iot", 'uplink = "wan2"')))
    pre = t.split("chain prerouting")[1]
    assert pre.index("arrived on wan2") < pre.index("is pinned to wan2") < pre.index('rule game') < pre.index("new connections by weight")


def test_the_boxs_own_connections_follow_destination_and_service_rules_and_never_a_source(tmp_path):
    t = table(with_rules(GAME + BANK + MEET))
    out = t.split("chain output")[1]
    assert "rule_bank" in out and "rule_meet" in out and "rule_game" not in out
    assert 'ip daddr 203.0.113.0/24 counter name "rule_bank" jump pick_wan1' in out
    assert out.index("rule_bank") < out.index("left by wan1")
    check(t, tmp_path)


def test_a_rule_whose_uplink_is_down_refuses_or_falls_through(tmp_path):
    text = with_rules(GAME + BANK + MEET)
    t = table(text, up=("wan1",))
    pre = t.split("chain prerouting")[1]
    assert "rule_game" not in pre                                              # any: left out, the next rule or the weights decide
    assert "rule_bank" in pre and "jump pick_wan1" in pre
    assert 'counter name "rule_meet" ct mark set ct mark & 0xff00ffff | 0xff0000' in pre      # block: the block mark
    check(t, tmp_path)
    assert 'rule_bank" ct mark set ct mark & 0xff00ffff | 0xff0000' in table(text, up=("wan2",)).split("chain prerouting")[1]


def test_only_single_register_forms_are_used_in_the_new_lines():
    """The kernel refused a bitwise operation on two registers at load although `nft -c` took it; the rule lines use
    a compare, a set lookup, a counter and a jump or a mark set from an immediate."""
    t = table(with_rules(GAME + BANK + MEET))
    for ln in (x for x in t.splitlines() if 'comment "rule ' in x):
        assert "meta mark &" not in ln and "ct mark & 0x00ff0000 ==" in ln or "ct state new" in ln
        assert "| ct mark" not in ln and "| meta mark" not in ln


# ---- the service ----------------------------------------------------------------------------------------------------------

def rules_service(body=GAME + BANK + MEET):
    svc, k, answers, clock, notices = build(with_rules(body))
    return svc, k, answers, clock, notices


def test_each_rule_reports_active_fallback_or_blocking_and_a_change_is_one_journal_line():
    lines = []
    svc, k, answers, clock, _ = rules_service()
    svc.log = lines.append
    tick(svc, clock)
    assert {r["name"]: r["state"] for r in state(svc)["rules"]} == {"game": "active", "bank": "active", "meet": "active"}
    answers["up2"] = False
    tick(svc, clock, 3)
    assert {r["name"]: r["state"] for r in state(svc)["rules"]} == {"game": "fallback", "bank": "active", "meet": "blocking"}
    assert len([ln for ln in lines if ln.startswith("swirlgate-multiwan: rule ")]) == 2
    assert any("rule game: active -> fallback" in ln and "the next rule or the weights decide" in ln for ln in lines)
    assert any("rule meet: active -> blocking" in ln and "refused at once" in ln for ln in lines)
    answers["up2"] = True
    tick(svc, clock, 5)
    assert {r["name"]: r["state"] for r in state(svc)["rules"]}["meet"] == "active"
    n = len(lines)
    tick(svc, clock, 3)
    assert not any("rule " in ln for ln in lines[n:])                             # once per change


def test_a_rule_counts_the_connections_it_decided_across_a_table_reload():
    svc, k, answers, clock, _ = rules_service()
    tick(svc, clock)
    k.counters = {"rule_bank": 7, "rule_game": 2}
    answers["up2"] = False
    tick(svc, clock, 3)                                                           # the table is replaced: the old figures are banked
    k.counters = {"rule_bank": 1}
    tick(svc, clock)
    assert {r["name"]: r["connections"] for r in state(svc)["rules"]}["bank"] == 8


def test_the_addresses_a_domain_set_holds_are_kept_across_a_reload_and_counted():
    svc, k, answers, clock, _ = rules_service()
    k.sets = {"dom_meet": [{"elem": {"val": "198.51.100.5", "timeout": 3600, "expires": 900}}, "198.51.100.6"]}
    tick(svc, clock)
    assert {r["name"]: r["addresses"] for r in state(svc)["rules"]}["meet"] == 1          # one has time left, one has none
    answers["up2"] = False
    tick(svc, clock, 3)
    assert "198.51.100.5 timeout 3600s expires 900s" in k.nft


def test_a_service_without_rules_writes_no_rules_section_noise():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    assert state(svc)["rules"] == []


# ---- doctor and the CLI table ---------------------------------------------------------------------------------------------

def test_a_rule_an_earlier_one_always_catches_is_named_by_the_config():
    wide = '[[multiwan.rule]]\nname = "all"\ndest = "203.0.113.0/24"\nuplink = "wan1"\n'
    narrow = '[[multiwan.rule]]\nname = "one"\ndest = "203.0.113.9"\nproto = "tcp"\ndest_port = "443"\nuplink = "wan2"\n'
    cfg, errs = load(with_rules(wide + narrow))
    assert errs == [] and config.multiwan_rule_shadows(cfg) == [("one", "all")]
    cfg, _ = load(with_rules(narrow + wide))
    assert config.multiwan_rule_shadows(cfg) == []
    d1 = '[[multiwan.rule]]\nname = "a"\ndomains = ["example.org"]\nuplink = "wan1"\n'
    d2 = '[[multiwan.rule]]\nname = "b"\ndomains = ["www.example.org"]\nuplink = "wan2"\n'
    cfg, _ = load(with_rules(d1 + d2))
    assert config.multiwan_rule_shadows(cfg) == [("b", "a")]
    src = '[[multiwan.rule]]\nname = "pc"\nhost = "gaming"\nuplink = "wan2"\n'
    cfg, _ = load(with_rules(src + BANK))
    assert config.multiwan_rule_shadows(cfg) == []


def test_doctor_says_a_rule_that_blocks_for_long_a_set_that_stays_empty_and_a_shadowed_rule(tmp_path):
    from swirlgate import doctor
    from tests.test_doctor_multiwan import NOW, box, runner, uplink
    wide = '[[multiwan.rule]]\nname = "all"\ndest = "203.0.113.0/24"\nuplink = "wan1"\n'
    narrow = '[[multiwan.rule]]\nname = "one"\ndest = "203.0.113.9"\nuplink = "wan2"\n'
    root = box(tmp_path, with_rules(wide + narrow + MEET), ups=[uplink("wan1"), uplink("wan2")])
    doc = json.loads((root / "run/swirlgate/multiwan.json").read_text())
    doc["rules"] = [{"name": "all", "uplink": "wan1", "fallback": "block", "state": "blocking", "since": NOW - 900,
                     "connections": 0, "addresses": None},
                    {"name": "meet", "uplink": "wan2", "fallback": "block", "state": "active", "since": NOW - 1200,
                     "connections": 4, "addresses": 0}]
    (root / "run/swirlgate/multiwan.json").write_text(json.dumps(doc))
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn"
    assert "rule all has refused its connections for 15 minutes" in c.detail
    assert "rule meet names domains and its set of addresses is empty" in c.detail
    assert "rule one is never reached: rule all names the same or less" in c.detail
    young = dict(doc, rules=[dict(doc["rules"][0], since=NOW - 60), dict(doc["rules"][1], since=NOW - 60)])
    (root / "run/swirlgate/multiwan.json").write_text(json.dumps(young))
    assert "refused its connections" not in doctor.check_multiwan(root, runner(), NOW).detail


def test_the_cli_table_has_a_rules_section():
    from swirlgate import multiwan_status
    st = {"enabled": True, "running": True, "stale": False, "mode": "balance", "all_down": False, "errors": [], "uplinks": [],
          "rules": [{"name": "game", "uplink": "wan2", "fallback": "any", "state": "fallback", "since": 1000.0,
                     "connections": 3, "addresses": None},
                    {"name": "meet", "uplink": "wan2", "fallback": "block", "state": "blocking", "since": 1000.0,
                     "connections": 0, "addresses": 12}]}
    text = multiwan_status.table(st, 1100.0)
    assert "RULES" in text and "in fallback: others decide" in text and "BLOCKING: refused at once" in text
    lines = [ln for ln in text.splitlines() if ln.startswith(("game", "meet"))]
    assert lines[0].split()[:3] == ["game", "wan2", "in"] and lines[1].rstrip().endswith("12")


# ---- the refusal is said by the box -------------------------------------------------------------------------------------

def refuses(t: str, chain: str) -> list[str]:
    body = t.split(f"chain {chain}")[1].split("\n\t}")[0]
    return [ln.strip() for ln in body.splitlines() if "refused: no uplink may carry it" in ln]


def test_a_blocked_connection_is_reset_by_the_box_and_not_left_to_the_rate_limited_icmp_error(tmp_path):
    text = with_rules(GAME + BANK + MEET)
    t = table(text, up=("wan1",))                                    # meet (a destination, block) has no uplink
    got = refuses(t, "prerouting")
    assert got == [
        'ct state new meta mark & 0x00ff0000 == 0xff0000 meta l4proto tcp reject with tcp reset comment "refused: no uplink may carry it"',
        'ct state new meta mark & 0x00ff0000 == 0xff0000 reject with icmp type net-unreachable comment "refused: no uplink may carry it"']
    pre = t.split("chain prerouting")[1]
    assert pre.index("meta mark set ct mark") < pre.index("tcp reject with tcp reset") < pre.index('counter name "new_wan1"')
    assert len(refuses(t, "output")) == 2                            # the box's own connections to the destination
    assert 'ct mark set ct mark & 0xff00ffff | 0xff0000' in pre      # the mark is still set: rule 110 stays the backstop
    check(t, tmp_path)


def test_each_way_to_a_block_says_it_and_nothing_else_does(tmp_path):
    pin = net(TWO, "iot", 'uplink = "wan2"\nfallback = "block"')
    assert len(refuses(table(pin, up=("wan1",)), "prerouting")) == 2 and refuses(table(pin, up=("wan1",)), "output") == []
    assert refuses(table(pin, up=("wan1", "wan2")), "prerouting") == []                  # its uplink is up: nothing blocks
    assert refuses(table(net(TWO, "iot", 'uplink = "wan2"'), up=("wan1",)), "prerouting") == []     # fallback any
    assert refuses(table(with_rules(BANK), up=("wan1", "wan2")), "prerouting") == []
    assert len(refuses(table(with_rules(BANK), up=("wan2",)), "prerouting")) == 2         # a rule with a destination: block
    assert refuses(table(with_rules(GAME), up=("wan1",)), "prerouting") == []              # a source rule: any, falls through
    check(table(pin, up=("wan1",)), tmp_path)


def test_the_restricted_site_refuses_by_itself_whenever_a_restricted_line_can_be_the_only_route(tmp_path):
    from tests.test_multiwan_restricted import site
    t = table(site(), up=("wan2",))
    assert len(refuses(t, "prerouting")) == 2 and len(refuses(t, "output")) == 2
    assert len(refuses(table(site(), up=("wan1", "wan2")), "prerouting")) == 2          # the catch-all is always there
    check(t, tmp_path)
    assert refuses(table(TWO, up=("wan1", "wan2")), "prerouting") == []                   # no pin, no rule, nothing restricted


# ---- a destination with several addresses ------------------------------------------------------------------------------

SEVERAL = '[[multiwan.rule]]\nname = "bank"\ndest = "203.0.113.9, 198.51.100.0/24,192.0.2.77"\nuplink = "wan1"\n'


def test_a_destination_may_list_several_addresses_and_networks_and_round_trips():
    cfg, errs = load(with_rules(SEVERAL))
    assert errs == []
    again, errs2 = load(config.dumps(cfg))
    assert errs2 == [] and again == cfg
    assert config.multiwan_rule_fallback(cfg.multiwan.rule[0]) == "block"


def test_several_destinations_are_one_match_on_a_set_and_one_alone_stays_as_it_was():
    s = settings_of(with_rules(SEVERAL))
    assert multiwan.rule_matchers(s.rules[0]) == ["ip daddr { 203.0.113.9, 198.51.100.0/24, 192.0.2.77 }"]
    s1 = settings_of(with_rules(BANK))
    assert multiwan.rule_matchers(s1.rules[0]) == ["ip daddr 203.0.113.0/24"]


@pytest.mark.parametrize("dest,needle", [
    ("203.0.113.9,", "separated by commas"),
    ("203.0.113.9,,198.51.100.1", "separated by commas"),
    ("203.0.113.9, example.org", "names are `domains`"),
    ("203.0.113.9; 198.51.100.1", "separated by commas"),
    ("203.0.113.9, 203.0.113.9", "listed twice"),
    ("203.0.113.9, 192.168.10.9", "192.168.10.9 is inside network 'lan'"),
])
def test_each_bad_part_of_a_destination_list_is_refused(dest, needle):
    errs = errors(with_rules(f'[[multiwan.rule]]\nname = "x"\ndest = "{dest}"\nuplink = "wan1"\n'))
    assert any("multiwan.rule[0].dest" in e and needle in e for e in errs), errs

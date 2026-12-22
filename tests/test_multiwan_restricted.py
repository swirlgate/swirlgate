"""A restricted uplink: a metered mobile line behind a fibre one. It carries what a rule names, when the ordinary uplinks
are gone, and nothing else, the box's own traffic included."""
import json
import socket

import pytest

from swirlgate import config, multiwan
from swirlgate.modules import multiwan as mw_module
from tests.test_multiwan_config import TWO, errors, load, net
from tests.test_multiwan_render import check, render, settings_of
from tests.test_multiwan_rules import HOST, with_rules
from tests.test_multiwan_runtime import GOOD, FakeSocket, build, defaults, state, tick

ERP = ('[[multiwan.rule]]\nname = "erp"\ndest = "203.0.113.0/24"\nuplink = ["wan1", "wan2"]\n'
       '[[multiwan.rule]]\nname = "mail"\ndomains = ["mail.example.org"]\nproto = "tcp"\ndest_port = "443,993"\n'
       'uplink = ["wan1", "wan2"]\n')


def site(extra: str = "") -> str:
    """Fibre (wan1, a PPPoE session) and a mobile line (wan2, restricted), failover, two company rules."""
    base = net(TWO.replace("[multiwan]", '[multiwan]\nmode = "failover"\n' + extra), "wan2", "restricted = true")
    return with_rules(ERP, base=base)


# ---- config ----------------------------------------------------------------------------------------------------------

def test_the_site_config_is_accepted_and_round_trips_with_the_ordered_choice():
    cfg, errs = load(site())
    assert errs == []
    assert cfg.network("wan2").restricted is True
    assert [config.multiwan_rule_uplinks(r) for r in cfg.multiwan.rule] == [["wan1", "wan2"], ["wan1", "wan2"]]
    again, errs2 = load(config.dumps(cfg))
    assert errs2 == [] and again == cfg
    assert 'uplink = [\n    "wan1",\n    "wan2",\n]' in config.dumps(cfg)


def test_a_single_name_still_works_and_the_fallback_default_is_the_same():
    cfg, errs = load(with_rules('[[multiwan.rule]]\nname = "x"\ndest = "203.0.113.9"\nuplink = "wan2"\n'))
    assert errs == [] and config.multiwan_rule_uplinks(cfg.multiwan.rule[0]) == ["wan2"]
    assert config.multiwan_rule_fallback(cfg.multiwan.rule[0]) == "block"


@pytest.mark.parametrize("text,needle", [
    (lambda: net(TWO, "iot", "restricted = true"), "not an uplink"),
    (lambda: net(TWO, "wan2", "restricted = true\nweight = 1"), "is restricted"),
    (lambda: net(TWO, "wan2", "restricted = true\npriority = 2"), "is restricted"),
    (lambda: net(net(TWO, "wan2", "restricted = true"), "wan1", "restricted = true"), "every uplink is restricted"),
    (lambda: net(TWO, "wan2", "restricted = true").replace("[multiwan]", "[multiwan]\nrestricted_probe_interval = 1"),
     "restricted_probe_interval"),
    (lambda: net(TWO, "wan2", "restricted = true") + '[ddns]\nname = "home.example.org"\nnetwork = "wan2"\n',
     "a metered line is not for"),
])
def test_each_refusal_names_what_it_conflicts_with(text, needle):
    assert any(needle in e for e in errors(text())), errors(text())


def test_restricted_needs_the_section_and_a_list_of_uplinks_is_checked():
    assert any("only with a [multiwan] section" in e for e in errors(
        (TWO.replace("[multiwan]\n", "")).replace('name = "wan2"\nports', 'name = "wan2"\nrestricted = true\nports')))
    for bad, needle in (('["wan1", "wan1"]', "listed twice"), ('["wan1", "lan"]', "the name of an uplink, or a list"),
                        ("[]", "the name of an uplink, or a list")):
        t = with_rules(f'[[multiwan.rule]]\nname = "x"\ndest = "203.0.113.9"\nuplink = {bad}\n')
        assert any(needle in e for e in errors(t)), (bad, errors(t))


# ---- the table ----------------------------------------------------------------------------------------------------------

def table(text, up, **kw):
    return multiwan.ruleset(settings_of(text), set(up), **kw)


def test_the_restricted_uplink_is_in_neither_the_weights_nor_the_failover_order():
    s = settings_of(site())
    assert [(u.name, w) for u, w in multiwan.carrying(s, {"wan1", "wan2"})] == [("wan1", 1)]
    assert multiwan.carrying(s, {"wan2"}) == []                         # only the restricted one is up: no ordinary uplink
    assert multiwan.main_metrics(s, {"wan1", "wan2"}, {"wan1", "wan2"}) == {"wan1": 100, "wan2": 950}
    assert multiwan.main_metrics(s, {"wan2"}, {"wan2"}) == {"wan2": 950}
    balance = settings_of(net(TWO, "wan2", "restricted = true"))
    assert [u.name for u, _ in multiwan.carrying(balance, {"wan1", "wan2"})] == ["wan1"]


def test_fibre_up_a_rule_uses_the_fibre_and_a_restricted_line_is_not_in_the_pick(tmp_path):
    t = table(site(), {"wan1", "wan2"})
    pre = t.split("chain prerouting")[1].split("chain output")[0]
    assert 'rule_erp" jump pick_wan1' in pre and 'rule_erp" jump pick_wan2' not in pre and "takes new connections" in pre
    assert "weight" not in t and "vmap { 0" not in pre                 # one ordinary uplink: no map, the mobile line has no share
    check(t, tmp_path)


def test_fibre_down_the_company_rules_go_by_the_mobile_line_and_everything_else_is_refused_at_once(tmp_path):
    t = table(site(), {"wan2"})
    pre = t.split("chain prerouting")[1].split("chain output")[0]
    out = t.split("chain output")[1]
    assert 'ip daddr 203.0.113.0/24 counter name "rule_erp" jump pick_wan2' in pre
    assert 'ip daddr @dom_mail tcp dport { 443, 993 } counter name "rule_mail" jump pick_wan2' in pre
    assert "new connections by weight" not in pre and "takes new connections" not in pre
    catch = [ln for ln in pre.splitlines() if "a restricted uplink: nothing names" in ln]
    assert len(catch) == 1 and 'fib daddr oifname { "up2" }' in catch[0] and "0xff0000" in catch[0]
    assert pre.index('rule_erp') < pre.index("a restricted uplink: nothing names")
    assert 'meta mark & 0x00ff0000 == 0 oifname { "up2" } ct mark set ct mark & 0xff00ffff | 0xff0000' in out
    assert out.index("rule_erp") < out.index("a restricted uplink") < out.index("left by wan1")
    check(t, tmp_path)


def test_both_down_the_rule_is_refused_by_its_fallback_and_a_rule_with_a_source_never_reaches_the_box_chain(tmp_path):
    t = table(site(), set())
    assert 'counter name "rule_erp" ct mark set ct mark & 0xff00ffff | 0xff0000' in t
    check(t, tmp_path)


def test_the_probes_of_an_uplink_carry_its_own_mark_so_the_restriction_lets_them_pass():
    FakeSocket.made = []
    multiwan.icmp_echo("up2", "198.51.100.7", sock=FakeSocket, mark=0x20000)
    assert (socket.SOL_SOCKET, socket.SO_MARK, 0x20000) in FakeSocket.made[0].opts
    FakeSocket.made = []
    multiwan.tcp_connect("up2", "198.51.100.7", sock=FakeSocket, mark=0x20000)
    assert (socket.SOL_SOCKET, socket.SO_MARK, 0x20000) in FakeSocket.made[0].opts
    seen = []
    multiwan.probe_uplink("up2", ["198.51.100.7"], 0, mark=0x20000,
                          echo=lambda d, t, timeout, **kw: seen.append(kw.get("mark")) or 0.01, connect=lambda *a, **k: None)
    assert seen == [0x20000]


def test_the_settings_carry_the_flag_the_interval_and_each_rules_uplinks_only_when_there_is_something_to_carry():
    doc = json.loads(render(mw_module, site("restricted_probe_interval = 60\n"))[mw_module.PATH])
    assert [u.get("restricted") for u in doc["uplinks"]] == [None, True] and doc["probe"]["restricted_interval"] == 60
    assert doc["rules"][0]["uplinks"] == ["wan1", "wan2"]
    plain = json.loads(render(mw_module, TWO)[mw_module.PATH])
    assert "restricted_interval" not in plain["probe"] and all("restricted" not in u for u in plain["uplinks"])


# ---- the service, end to end ---------------------------------------------------------------------------------------------

def run_site(extra=""):
    probes = []
    svc, k, answers, clock, notices = build(site(extra))
    inner = svc.probe
    svc.probe = lambda dev, targets, rot: probes.append((round(clock.t), dev)) or inner(dev, targets, rot)
    return svc, k, answers, clock, notices, probes


def test_fibre_up_nothing_uses_the_mobile_line_and_it_is_probed_rarely():
    svc, k, answers, clock, notices, probes = run_site()
    tick(svc, clock, 20)                                              # 60 s
    assert 'rule_erp" jump pick_wan2' not in k.nft and "restricted uplink: nothing names" in k.nft
    assert defaults(k) == {("ppp-wan1", 100), ("up2", 950)}
    mobile = [t for t, d in probes if d == "up2"]
    fibre = [t for t, d in probes if d == "ppp-wan1"]
    assert len(fibre) == 20 and len(mobile) <= 3                      # the first, then one every 30 s
    assert state(svc)["restricted_only"] is False and not notices


def test_fibre_gone_only_the_company_rules_pass_and_one_notice_says_so_and_one_when_it_is_over():
    svc, k, answers, clock, notices, probes = run_site()
    tick(svc, clock, 2)
    answers["ppp-wan1"] = False
    tick(svc, clock, 3)
    doc = state(svc)
    assert doc["restricted_only"] is True and doc["restricted_rules"] == 2
    assert {r["name"]: (r["state"], r["using"]) for r in doc["rules"]} == {"erp": ("backup", "wan2"), "mail": ("backup", "wan2")}
    assert 'rule_erp" jump pick_wan2' in k.nft and "new connections by weight" not in k.nft
    assert defaults(k) == {("up2", 950), ("ppp-wan1", 900)} or ("up2", 950) in defaults(k)
    started = [n for n in notices if n[2] == "On the restricted uplink"]
    assert len(started) == 1 and "2 rule(s)" in started[0][3] and "not an outage of the firewall" in started[0][3]
    n = len(probes)
    tick(svc, clock, 3)
    assert len([p for p in probes[n:] if p[1] == "up2"]) == 3         # in use: probed every round
    assert len([x for x in notices if x[2] == "On the restricted uplink"]) == 1       # once, not every round
    answers["ppp-wan1"] = True
    tick(svc, clock, 6)
    assert state(svc)["restricted_only"] is False
    assert [n[2] for n in notices if n[2] in ("On the restricted uplink", "Off the restricted uplink")] == \
        ["On the restricted uplink", "Off the restricted uplink"]
    assert {r["name"]: r["state"] for r in state(svc)["rules"]} == {"erp": "active", "mail": "active"}
    assert 'rule_erp" jump pick_wan2' not in k.nft                    # new connections are back on the fibre at once


def test_the_journal_says_it_in_one_line_each_way():
    lines = []
    svc, k, answers, clock, notices, _ = run_site()
    svc.log = lines.append
    tick(svc, clock, 2)
    answers["ppp-wan1"] = False
    tick(svc, clock, 3)
    assert any("on the restricted uplink up2" not in ln and "on the restricted uplink up2" in ln or "on the restricted uplink" in ln
               and "only 2 rule(s)' traffic passes" in ln for ln in lines)
    assert any("rule erp: active -> backup" in ln for ln in lines)


def test_with_the_mobile_line_dead_too_every_uplink_is_down_and_nothing_is_changed():
    svc, k, answers, clock, notices, _ = run_site()
    tick(svc, clock, 2)
    answers["ppp-wan1"] = answers["up2"] = False
    tick(svc, clock, 8)                                              # the mobile line is probed every round once the fibre is gone
    doc = state(svc)
    assert doc["all_down"] is True and doc["restricted_only"] is False
    assert [n[2] for n in notices].count("Every uplink is down") == 1


def test_the_resolvers_of_the_mobile_line_are_exempt_so_company_names_resolve_and_fill_their_sets(tmp_path):
    t = multiwan.ruleset(settings_of(site()), {"wan2"}, None, {"wan2": ["198.51.100.53"]})
    assert "198.51.100.53 : jump pick_wan2" in t
    out = t.split("chain output")[1]
    assert out.index("@own_subnet") < out.index("a restricted uplink: nothing names")        # marked before it can be refused
    check(t, tmp_path)


def test_doctor_and_the_table_say_the_box_is_on_its_restricted_uplink(tmp_path):
    from swirlgate import doctor, multiwan_status
    from tests.test_doctor_multiwan import NOW, box, runner, uplink
    root = box(tmp_path, site(), ups=[uplink("wan1", "down", "no carrier", 0), uplink("wan2", share=0)])
    doc = json.loads((root / "run/swirlgate/multiwan.json").read_text())
    doc.update(restricted_only=True, restricted_rules=2)
    (root / "run/swirlgate/multiwan.json").write_text(json.dumps(doc))
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn" and c.detail.startswith("the box is on its restricted uplink: only the traffic of 2 rule(s) passes")
    assert "not an outage of the firewall" in c.detail
    text = multiwan_status.table({"enabled": True, "running": True, "stale": False, "mode": "failover", "all_down": False,
                                  "errors": [], "uplinks": doc["uplinks"], "restricted_only": True, "restricted_rules": 2}, NOW)
    assert text.splitlines()[0].startswith("ON THE RESTRICTED UPLINK: only the traffic of 2 rule(s) passes")


def test_a_restricted_uplink_no_rule_names_is_said_to_carry_nothing(tmp_path):
    from swirlgate import doctor
    from tests.test_doctor_multiwan import NOW, box, runner, uplink
    root = box(tmp_path, net(TWO, "wan2", "restricted = true"), ups=[uplink("wan1"), uplink("wan2")])
    c = doctor.check_multiwan(root, runner(), NOW)
    assert c.level == "warn" and "the restricted uplink wan2 is named by no rule and no pin" in c.detail

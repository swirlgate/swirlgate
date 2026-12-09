"""The brain's own host, as brain_config hands it (`actions.brain`): never a target of the model or of either
rule, and attack signals from it are reported as an impersonated or framed brain, with nothing done."""
import pytest
from pipeline_fakes import MS, Chan, Scripted, incident

from swirlagent import calibration, defense, incidents, modelcfg, triage
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
BRAIN = "192.168.10.7"
BRAIN_MAC = "02:00:5e:00:53:07"
OTHER = "192.168.10.66"                  # an inside host
OTHER_MAC = "02:00:5e:00:53:66"
VICTIM = "192.168.10.131"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def owner(protected=(), brain=(BRAIN, BRAIN_MAC)):
    return Owner.from_config({"protected": list(protected), "testers": [], "brain": list(brain)})


def isolate_all(target_mac, address):
    return {"verdict": "real", "severity": "urgent", "summary": "it attacks", "reasons": [], "mode": "defense",
            "actions": [{"kind": "isolate_device", "target": target_mac, "minutes": 30, "reason": "r"},
                        {"kind": "block_ip", "target": address, "minutes": 30, "reason": "r"}]}


def test_brain_config_hands_the_brains_own_host_and_it_is_spared_first():
    st = modelcfg.ModelState()
    st.fetch(Chan({"brain_config": {"model": None, "fallback": "act", "poll": {},
                                    "actions": {"protected": [], "testers": [BRAIN], "brain": [BRAIN, BRAIN_MAC]}}}))
    o = st.owner
    assert o.is_brain(BRAIN) and o.is_brain(mac=BRAIN_MAC.upper()) and o.needs_leases()
    assert o.spared(BRAIN) == calibration.BRAIN_WHY == o.spared(BRAIN_MAC)      # before the tester list
    assert o.spared(OTHER) is None


def test_a_device_that_clones_the_brains_mac_does_not_make_its_own_address_spared():
    o = owner()
    assert o.spared(OTHER, {"ip": OTHER, "mac": BRAIN_MAC}) is None              # its address can still be blocked
    assert o.spared(BRAIN_MAC, {"ip": OTHER, "mac": BRAIN_MAC}) == calibration.BRAIN_WHY
    # the attacker's MAC behind the brain's address (ARP spoofing) is not the brain's either
    assert o.spared(OTHER_MAC, {"ip": BRAIN, "mac": OTHER_MAC}) is None


def test_the_model_never_gets_an_action_against_the_brain_from_another_hosts_incident():
    _, i = incident(Signal("ids.spread", OTHER, 5, {"inside_targets": 10}), host=OTHER)
    ds = defense.decide(i, isolate_all(BRAIN_MAC, BRAIN), "defense", listed={"block_ip", "isolate_device"},
                        running=set(), lease={"ip": OTHER, "mac": OTHER_MAC}, owner=owner())
    assert [d.why for d in ds] == [calibration.BRAIN_WHY, calibration.BRAIN_WHY]


def framing_incident(*codes):
    sigs = {"ids.severe": Signal("ids.severe", BRAIN, 5, {"sids": [2000001], "count": 3, "targets": [VICTIM]}),
            "ids.spread": Signal("ids.spread", BRAIN, 5, {"inside_targets": 10}),
            "zeek.scan": Signal("zeek.scan", BRAIN, 5, {"targets": [VICTIM], "responders": 20})}
    book = incidents.Book()
    [i] = book.add([sigs[c] for c in codes], NOW)
    return book, i


@pytest.mark.parametrize("model", [True, False])
def test_attack_signals_from_the_brains_own_address_are_reported_as_framing_and_nothing_is_done(model):
    """Severe + spread (the fallback rule's pattern) and a scan of a protected host (the other rule's): with a model
    that would isolate, and without one (fallback = act), nothing is asked, done or changed."""
    book, i = framing_incident("ids.severe", "ids.spread", "zeek.scan")
    scripted = Scripted(isolate_all(BRAIN_MAC, BRAIN))
    ms = MS(scripted if model else None, fallback="act")
    ms.owner = owner(protected=[VICTIM])
    ch = Chan({"leases": {"leases": [{"ip": BRAIN, "mac": OTHER_MAC}]}, "actions": {"live": []},
               "isolate_device": {"id": 1}, "block_ip": {"id": 2}})
    p = Pipeline(ms, book=book, save=False)
    assert p._one(ch, i, "monitoring", NOW) == "monitoring"
    assert scripted.calls == 0
    assert ch.told("isolate_device") == ch.told("block_ip") == ch.told("mode_set") == []
    [n] = ch.told("notify")
    assert n["severity"] == "urgent" and "a person should look" in n["title"] and "impersonating" in n["text"]
    [r] = ch.told("report")
    assert r["severity"] == "urgent" and r["incident"] == i.id and "Nothing was done" in r["body"]
    assert OTHER_MAC in n["text"] and "isolate it on Firewall" in n["text"]      # who answers for the address now
    assert n["about"] == {"isolate": OTHER_MAC}          # the budget for a host a person should isolate
    assert not i.fallback and not i.protected_rule
    # the incident grows: nothing more (a framer must not flood the reports), and defense does not take it up again
    book.add([Signal("ids.severe", BRAIN, 5, {"sids": [2000002], "count": 1})], NOW + 60)
    p._one(ch, i, "monitoring", NOW + 60)
    assert len(ch.told("notify")) == 1 and len(ch.told("report")) == 1 and i.defense_score == i.score


def test_signals_where_the_brain_may_be_the_victim_are_no_framing():
    """ids.many, and ids.severe without targets, also key an inside destination of a row with an outside source (a
    server's reply to the brain that trips a rule). They take the ordinary path, with the note."""
    book = incidents.Book()
    [i] = book.add([Signal("ids.severe", BRAIN, 5, {"sids": [2000001], "count": 1}),
                    Signal("ids.many", BRAIN, 3, {"sids": [1, 2, 3], "distinct_sids": 3})], NOW)
    assert not calibration.framing(i)
    scripted = Scripted({"verdict": "false_alarm", "severity": "info", "summary": "a reply", "reasons": [],
                         "mode": "stay", "actions": []})
    ms = MS(scripted)
    ms.owner = owner()
    ch = Chan({"actions": {"live": []}})
    Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)
    assert scripted.calls == 1 and ch.told("notify") == []


def test_other_signals_from_the_brains_address_take_the_ordinary_path_with_the_note():
    """The brain's own traffic must raise nothing new. A DNS burst from its address is triaged as usual,
    and the packet says the host is the brain itself."""
    book = incidents.Book()
    sigs = [Signal("dns.burst", BRAIN, 3, {"queries": 900}), Signal("login.failures", BRAIN, 3, {"count": 9})]
    [i] = book.add(sigs, NOW)
    p = triage.packet(i, Chan(), "monitoring", owner())
    assert p["incident"]["host_is"] == calibration.BRAIN_NOTE
    answer = {"verdict": "false_alarm", "severity": "info", "summary": "its own lookups", "reasons": [],
              "mode": "stay", "actions": []}
    scripted = Scripted(answer)
    ms = MS(scripted)
    ms.owner = owner()
    ch = Chan({"actions": {"live": []}})
    Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)
    assert scripted.calls == 1 and ch.told("notify") == []
    assert [r["severity"] for r in ch.told("report")] == ["info"]


def test_without_the_brain_list_an_older_firewall_changes_nothing():
    book, i = framing_incident("ids.severe", "ids.spread")
    ms = MS(None, fallback="notify")
    ms.owner = Owner.from_config({"protected": [], "testers": []})
    ch = Chan({"actions": {"live": []}})
    Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)
    assert all("impersonat" not in (n.get("text") or "") for n in ch.told("notify"))
    assert i.fallback                                            # the rule took it


def test_without_an_impostors_mac_the_framed_message_is_an_ordinary_urgent_one():
    """When the neighbour table holds the brain's own MAC (a forged source only) there is no host to name: the
    message is not `about` isolating anything, and never about the brain's own MAC or address."""
    book, i = framing_incident("ids.spread", "zeek.scan")
    ms = MS(None, fallback="act")
    ms.owner = owner(protected=[VICTIM])
    ch = Chan({"leases": {"leases": [{"ip": BRAIN, "mac": BRAIN_MAC}]}, "actions": {"live": []}})
    Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)
    [n] = ch.told("notify")
    assert n["severity"] == "urgent" and "a person should look" in n["title"] and "about" not in n
    assert "isolate it on Firewall" not in n["text"]


def test_a_no_verdict_notice_first_does_not_swallow_the_framed_message(tmp_path):
    """The `told` flag (the one no-verdict notice) is not the framed message's once-flag. An incident on the brain's
    address that starts with ids.many (no model: the no-verdict notice) and then gets ids.spread is framing, and
    its urgent must still go out, once; the flag survives a save and load."""
    book = incidents.Book()
    [i] = book.add([Signal("ids.many", BRAIN, 5, {"sids": [1, 2, 3], "distinct_sids": 3})], NOW)
    ms = MS(None, fallback="act")
    ms.owner = owner()
    ch = Chan({"leases": {"leases": [{"ip": BRAIN, "mac": OTHER_MAC}]}, "actions": {"live": []}})
    p = Pipeline(ms, book=book, save=False)
    p._one(ch, i, "monitoring", NOW)
    assert i.told and not i.framed_told
    before = len(ch.told("notify"))
    book.add([Signal("ids.spread", BRAIN, 5, {"inside_targets": 10})], NOW + 5)
    p._one(ch, i, "monitoring", NOW + 5)
    framed = [n for n in ch.told("notify")[before:] if "impersonated or framed" in n["title"]]
    assert len(framed) == 1 and i.framed_told
    book.save(tmp_path / "incidents.json")
    again = incidents.Book.load(tmp_path / "incidents.json")
    assert again.incidents[i.id].framed_told is True
    p2 = Pipeline(ms, book=again, save=False)
    n = len(ch.told("notify"))
    p2._one(ch, again.incidents[i.id], "monitoring", NOW + 10)
    assert len(ch.told("notify")) == n                         # once per incident, across a restart too


# --- the framed message names the device behind the brain's address in every grant set ----------

def listing(ch, *names):
    """The channel lists exactly these tools (the brain's own `brain_host` is not in the fakes' default list)."""
    ch.listed = [{"name": n, "description": n, "schema": {"type": "object"}} for n in names]
    return ch


def framed_run(ch):
    book, i = framing_incident("ids.spread", "zeek.scan")
    ms = MS(None, fallback="act")
    ms.owner = owner(protected=[VICTIM])
    Pipeline(ms, book=book, save=False)._one(ch, i, "management", NOW)
    [n] = ch.told("notify")
    assert "impersonated or framed" in n["title"]
    return n


def test_with_the_default_grants_the_firewall_names_the_impostor():
    """Management with the guide's grants (health, alerts, notify): no leases, no neighbours. The firewall's own
    `brain_host` says who answers for the brain's address, and the message names that MAC, in the isolate budget."""
    ch = listing(Chan({"brain_host": {"address": BRAIN, "network": "srv", "answers_from": OTHER_MAC, "own": False},
                       "actions": {"live": []}}), "alerts", "actions", "notify", "report", "brain_host")
    n = framed_run(ch)
    assert OTHER_MAC in n["text"] and n["about"] == {"isolate": OTHER_MAC}
    assert ch.told("leases") == ch.told("neighbours") == []


@pytest.mark.parametrize("answer", [{"answers_from": BRAIN_MAC, "own": True}, {"answers_from": OTHER_MAC, "own": None},
                                    {"answers_from": None, "own": None},
                                    {"answers_from": BRAIN_MAC, "own": False}])       # the brain's per brain_config
def test_the_firewall_names_nobody_when_the_mac_is_the_brains_or_it_cannot_tell(answer):
    ch = listing(Chan({"brain_host": answer, "actions": {"live": []},
                       "neighbours": {"neighbours": [{"address": BRAIN, "mac": OTHER_MAC}]}}),
                 "alerts", "notify", "report", "brain_host", "neighbours")
    n = framed_run(ch)
    assert "about" not in n and "isolate it on Firewall" not in n["text"]
    assert ch.told("neighbours") == []                       # the firewall answered: its word, not a guess


def test_an_older_firewall_a_leased_brain_the_neighbour_table_names_the_impostor():
    """No `brain_host` (an older firewall) and `devices` granted, the brain's address DHCP-leased: the lease row
    is the brain's own MAC (the legitimate owner), the neighbour table who answers now. The neighbour table wins."""
    ch = listing(Chan({"leases": {"leases": [{"ip": BRAIN, "mac": BRAIN_MAC}]}, "actions": {"live": []},
                       "neighbours": {"neighbours": [{"address": BRAIN, "mac": OTHER_MAC, "network": "srv"}]}}),
                 "alerts", "notify", "report", "leases", "neighbours")
    n = framed_run(ch)
    assert OTHER_MAC in n["text"] and n["about"] == {"isolate": OTHER_MAC}


def test_a_firewall_whose_brain_host_fails_falls_back_to_the_neighbour_table():
    from swirlagent.channel import ToolRefused
    ch = listing(Chan({"brain_host": ToolRefused("the root helper did not answer"), "actions": {"live": []},
                       "neighbours": {"neighbours": [{"address": BRAIN, "mac": OTHER_MAC}]}}),
                 "alerts", "notify", "report", "brain_host", "neighbours")
    assert framed_run(ch)["about"] == {"isolate": OTHER_MAC}

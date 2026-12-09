"""The owner: a declared tester (`[actions] testers`) must not push the box into monitoring or defense. The
agent matches a tester listed by address itself; one listed by MAC it could not match in a mode without `devices`
(no leases), so the firewall marks the sources that are testers now (`alerts` sources[].tester), resolved like
protected MACs, never handing over the MAC. Addresses and MACs are invented."""
from swirlgate import mcp
from tests.test_protected_mac_without_devices_grant import ATTACKER, ATTACKER_MAC, EXAMPLE, FUTURE, HOME, ctx_for


def cfg_with_tester(entry):
    return EXAMPLE.read_text() + f'\n[actions]\nprotected = ["{HOME}"]\ntesters = ["{entry}"]\n'


def sources(out):
    return {r["src"]: r for r in out["sources"]}


def test_a_tester_listed_by_mac_is_marked_as_a_source(tmp_path):
    ctx = ctx_for(tmp_path, cfg_with_tester(ATTACKER_MAC), leases=[(FUTURE, ATTACKER_MAC, ATTACKER)],
                  alerts=[(ATTACKER, HOME)])
    out = mcp._suricata(ctx, 1, None)
    assert sources(out)[ATTACKER].get("tester") is True
    assert ATTACKER_MAC not in str(out)                              # the MAC is never handed over


def test_a_tester_by_address_is_marked_and_another_source_is_not(tmp_path):
    other = "192.168.40.150"
    ctx = ctx_for(tmp_path, cfg_with_tester(ATTACKER), alerts=[(ATTACKER, HOME), (other, HOME)])
    s = sources(mcp._suricata(ctx, 1, None))
    assert s[ATTACKER].get("tester") is True and "tester" not in s[other]


def test_no_testers_no_mark(tmp_path):
    ctx = ctx_for(tmp_path, EXAMPLE.read_text(), alerts=[(ATTACKER, HOME)])
    assert "tester" not in sources(mcp._suricata(ctx, 1, None))[ATTACKER]


def test_a_protected_host_by_mac_as_a_source_is_marked(tmp_path):
    """A protected host listed by MAC that attacks is marked `protected` as a source, so the brain (no
    leases in management) does not raise the mode against it; the MAC is never handed over."""
    text = EXAMPLE.read_text() + f'\n[actions]\nprotected = ["{HOME}", "{ATTACKER_MAC}"]\n'
    ctx = ctx_for(tmp_path, text, leases=[(FUTURE, ATTACKER_MAC, ATTACKER)], alerts=[(ATTACKER, HOME)])
    out = mcp._suricata(ctx, 1, None)
    assert sources(out)[ATTACKER].get("protected") is True and ATTACKER_MAC not in str(out)

"""A client of the firewall's own VPN is a device of the owner's with an address and no MAC: its alerts are its own
doing, as an inside host's are, and what contains it is a block of its address (swirlagent/signals.py `is_vpn`,
defense.py `contain_kind`). Addresses are invented."""
import pytest
from test_rule_hold import NOW, Box, Run, Watched, verdict

from swirlagent import defense, signals
from swirlagent.signals import Poll, Signal, SignalState, evaluate

CLIENT = "10.77.0.2"
VICTIM = "192.168.10.50"
SID = 2034647


@pytest.fixture(autouse=True)
def told():
    signals._told = signals._networks(["192.168.10.0/24", "192.168.20.0/24"])
    signals._vpn = signals._networks(["10.77.0.0/24"])


class Vpn(Box):
    """The firewall, which also blocks an address."""

    def call(self, tool, args=None):
        if tool != "block_ip":
            return super().call(tool, args)
        self.calls.append((tool, args))
        row = {"id": 11 + len(self.rows) + len(self.ended), "kind": tool, "target": args["address"],
               "created_at": int(self.now), "expires_at": int(self.now) + args["minutes"] * 60, "actor": "brain:test",
               "reason": args["reason"]}
        self.rows.append(row)
        return {"id": row["id"], "expires_at": row["expires_at"], "minutes": args["minutes"]}


def severe(at=NOW - 3, host=CLIENT):
    return Signal("ids.severe", host, 5, {"sids": [SID], "count": 6, "targets": [VICTIM]}, at=at)


def crossing(at=NOW - 3, host=CLIENT):
    return Signal("ids.crossing", host, 5, {"targets": [VICTIM]}, at=at)


def sustained(at=NOW - 3, host=CLIENT):
    return Signal("ids.sustained", host, 5, {"seconds": 31, "reads": 3, "targets": [VICTIM]}, at=at)


def test_the_firewalls_list_makes_an_address_a_vpn_client_and_a_read_without_one_ends_that():
    signals._vpn = ()
    res = {"minutes": 1, "inside_networks": ["192.168.10.0/24"], "vpn_networks": ["10.77.0.0/24", "nonsense", 7]}
    signals.inside_told(Poll(NOW, "management", {"alerts": res}))
    assert signals.is_vpn(CLIENT) and signals._inside(CLIENT) and not signals.is_vpn(VICTIM)
    assert not signals.is_vpn("10.78.0.2") and not signals._inside("10.78.0.2") and not signals.is_vpn("a name")
    signals.inside_told(Poll(NOW + 30, "management", {"alerts": {"minutes": 1, "inside_networks": ["192.168.10.0/24"]}}))
    assert not signals.is_vpn(CLIENT) and not signals._inside(CLIENT)


def test_a_severe_alert_from_a_vpn_client_is_the_clients_and_not_its_targets():
    from test_sustained_alerts import alerts
    res = alerts(NOW - 1, 1, dsts=(VICTIM,), src=CLIENT)
    res["suricata"]["sources"][0] |= {"crossed_last_at": int(NOW) - 1, "crossed": [VICTIM]}
    res["inside_networks"], res["vpn_networks"] = ["192.168.10.0/24"], ["10.77.0.0/24"]
    got = {(s.code, s.host) for s in evaluate(None, Poll(NOW, "management", {"alerts": res}), SignalState())}
    assert ("ids.severe", CLIENT) in got and ("ids.crossing", CLIENT) in got
    assert not any(host == VICTIM for _, host in got)


def test_the_rule_holds_a_vpn_client_by_a_block_of_its_address_and_a_real_verdict_lengthens_it():
    box, seen = Vpn("management"), []
    model = Watched(verdict("real", "warn", mode="monitoring"), lambda: seen.append(box.held()))
    r = Run(model, box, extends=True).round(0, [severe(), crossing()])
    assert seen == [[(CLIENT, 300)]] and box.held() == [(CLIENT, 30 * 60)]
    assert box.told("isolate_device") == [] and box.mode == "defense"
    assert box.told("block_ip")[0]["reason"].startswith(f"{r.inc.id}: a five-minute hold by the rule (ids.severe+ids.crossing)")
    assert "blocked" in r.body() and "isolated" not in r.body()


def test_a_false_alarm_releases_the_block_at_once():
    box = Vpn("management")
    Run(Watched(verdict("false_alarm", "info")), box, extends=True).round(0, [severe(), sustained()])
    assert box.held() == [] and box.told("action_release")


def test_without_a_model_the_rule_blocks_the_client_for_its_own_minutes():
    box = Vpn("management", extends=False)
    r = Run(None, box).round(0, [severe(), sustained()])
    assert box.told("block_ip") == [{"address": CLIENT, "minutes": 30,
                                     "reason": f"{r.inc.id}: no model verdict; rule ids.severe+ids.sustained"}]
    assert box.told("isolate_device") == []


def test_a_verdicts_isolation_of_a_vpn_client_is_the_block_of_its_address():
    """The model names the device it wants cut off, by the address the packet shows: one severe alert inside the model's
    judgement, no rule."""
    box = Vpn("defense")
    act = {"kind": "isolate_device", "target": CLIENT, "minutes": 60, "reason": "an exploit attempt"}
    r = Run(Watched(verdict("real", "urgent", [act])), box).round(0, [severe()])
    assert "Done: block_ip 10.77.0.2 for 60 min" in r.body()
    assert [(a["address"], a["minutes"]) for a in box.told("block_ip")] == [(CLIENT, 60)]
    assert box.told("isolate_device") == []


def test_a_tester_is_never_blocked_for_it():
    box = Vpn("management")
    Run(Watched(verdict("real", "urgent")), box, extends=True, testers=[CLIENT]).round(0, [severe(), sustained()])
    assert box.told("block_ip") == []


def test_what_a_rule_does_to_a_host_goes_by_what_it_is():
    assert defense.contain_kind(CLIENT) == "block_ip" and defense.contain_word(CLIENT) == "block"
    assert defense.contain_kind(VICTIM) == "isolate_device" and defense.contain_word(VICTIM) == "isolate"
    assert defense.lacking({"block_ip"}, True, "block_ip") == "action_extend"
    assert defense.lacking({"isolate_device", "action_extend"}, True, "block_ip") == "block_ip"


def test_the_firewall_names_its_vpn_clients_network_and_what_one_sends_into_a_network(tmp_path):
    from firewall_chain import T0, Firewall
    fw = Firewall(tmp_path)
    fw.text += '''
[[zone]]
name = "vpn"
input = "reject"
forward = "reject"

[[wireguard]]
name = "wg0"
address = "10.77.0.1/24"
zone = "vpn"
listen_port = 51820

[[wireguard_peer]]
interface = "wg0"
name = "phone"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
allowed_ips = ["10.77.0.2/32"]
'''
    (fw.root / "etc/swirlgate/swirlgate.toml").write_text(fw.text)
    served = "192.168.50.20"                            # the reference configuration's `srv` network
    fw.alert(T0 + 5, src=CLIENT, dst=served)
    fw.now = T0 + 30
    out = fw.tool("alerts", {"minutes": 10})
    assert out["vpn_networks"] == ["10.77.0.0/24"] and "10.77.0.0/24" not in out["inside_networks"]
    row = next(r for r in out["suricata"]["sources"] if r["src"] == CLIENT)
    assert row["inside"] is True and (row["crossed_last_at"], row["crossed"]) == (int(T0 + 5), [served])

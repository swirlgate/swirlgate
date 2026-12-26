"""The service's decisions: the state machine with a fake clock, the reconcile pass against a fake kernel, the probes
with fake sockets. Nothing here touches a network, a route or a rule."""
import json
from pathlib import Path
import socket
import struct

import pytest

from swirlgate import multiwan
from swirlgate.multiwan import Health, Service
from tests.test_multiwan_config import TWO
from tests.test_multiwan_render import settings_of


# ---- the state machine --------------------------------------------------------------------------------------------

GOOD, BAD = {"ok": True, "target": "198.51.100.1", "method": "icmp", "rtt_ms": 5.0}, {"ok": False}


def run_rounds(h, results, down_after=3, up_after=5, start=100.0):
    flips = []
    for i, r in enumerate(results):
        flips.append(h.step(None, r, start + i, down_after, up_after))
    return flips


def test_the_first_round_decides():
    h = Health()
    assert h.step(None, GOOD, 1.0, 3, 5) and h.up is True
    h = Health()
    assert h.step(None, BAD, 1.0, 3, 5) and h.up is False


def test_down_after_n_failures_in_a_row():
    h = Health()
    h.step(None, GOOD, 0.0, 3, 5)
    assert run_rounds(h, [BAD, BAD]) == [False, False] and h.up is True and "2 of 3" in h.reason
    assert run_rounds(h, [BAD], start=200.0) == [True] and h.up is False and h.since == 200.0


def test_up_after_m_good_rounds_in_a_row():
    h = Health()
    h.step(None, BAD, 0.0, 3, 5)
    assert run_rounds(h, [GOOD] * 4) == [False] * 4 and h.up is False and "4 of 5" in h.reason
    assert run_rounds(h, [GOOD], start=300.0) == [True] and h.up is True and h.since == 300.0


def test_an_uplink_that_alternates_never_changes_state():
    h = Health()
    h.step(None, GOOD, 0.0, 3, 5)
    assert not any(run_rounds(h, [BAD, BAD, GOOD] * 20)) and h.up is True
    d = Health()
    d.step(None, BAD, 0.0, 3, 5)
    assert not any(run_rounds(d, [GOOD, GOOD, GOOD, GOOD, BAD] * 20)) and d.up is False


def test_a_missing_device_address_or_route_is_down_at_once_without_counting():
    h = Health()
    h.step(None, GOOD, 0.0, 3, 5)
    assert h.step("no carrier", None, 5.0, 3, 5) and h.up is False and h.reason == "no carrier" and h.good == 0
    # back from a reason the box could see: the fresh first probe answering is the first of two good rounds
    assert run_rounds(h, [GOOD]) == [False] and h.up is False and "1 of 2 rounds" in h.reason
    assert run_rounds(h, [GOOD], start=200.0) == [True] and h.up is True


def test_a_new_uplink_beside_one_that_is_up_waits_for_the_full_run_of_good_rounds():
    """A line added to a running box answers once after its login and then carries nothing for a while: taken at
    its first answer it would get its share of the new connections and lose them. Alone (the boot) it is taken at once."""
    h = Health()
    assert h.step(None, GOOD, 0.0, 3, 5, alone=False) is True and h.up is False and "1 of 5 rounds" in h.reason
    assert not any(h.step(None, BAD, 10.0 * i, 3, 5, alone=False) for i in range(1, 4)) and h.up is False
    assert [h.step(None, GOOD, 100.0 + i, 3, 5, alone=False) for i in range(5)] == [False] * 4 + [True] and h.up is True
    # nothing answered in between: five good rounds from the first probe on
    n = Health()
    assert [n.step(None, GOOD, float(i), 3, 5, alone=False) for i in range(5)][1:] == [False] * 3 + [True] and n.up is True
    alone = Health()
    assert alone.step(None, GOOD, 0.0, 3, 5) is True and alone.up is True


def test_no_probe_no_change():
    h = Health()
    h.step(None, GOOD, 0.0, 3, 5)
    assert h.step(None, None, 9.0, 3, 5) is False and h.up is True


# ---- a fake kernel ------------------------------------------------------------------------------------------------------

class Kernel:
    """Just enough of `ip`, `nft` and `conntrack` for the service: links with addresses, per-table default routes,
    the main table's `proto 250` defaults, the rule band, the loaded nft text and the commands that were run."""

    def __init__(self):
        self.links = {}                       # device -> {"carrier": bool, "address": str|None}
        self.tables = {}                      # table number -> list of route dicts
        self.main = []                        # route dicts (proto 250)
        self.rules = {}                       # priority -> words
        self.nft = None
        self.calls = []
        self.counters = {}
        self.loopback = set()                 # addresses on lo under the service's label
        self.sets = {}                        # nft set name -> the elem list `nft -j list set` would print
        self.proto250 = set()                 # (table, dst, dev) the service wrote: what `route show ... proto 250` lists

    def link(self, dev, address=None, carrier=True, gateway=None, table=None, prefixlen=32):
        self.links[dev] = {"carrier": carrier, "address": address, "prefixlen": prefixlen}
        if gateway is not None:
            self.tables[table] = [{"dst": "default", "gateway": gateway, "dev": dev}]

    def drop(self, dev):
        self.links.pop(dev, None)
        for t in self.tables:
            self.tables[t] = [r for r in self.tables[t] if r["dev"] != dev]
        self.main = [r for r in self.main if r["dev"] != dev]

    def run(self, argv, stdin=None):
        self.calls.append(list(argv))
        a = list(argv)
        if a[:3] == ["ip", "-j", "link"]:
            d = self.links.get(a[-1])
            return 0, json.dumps([{"ifname": a[-1], "flags": ["UP", "LOWER_UP"] if d["carrier"] else ["UP"]}] if d else [])
        if a[:4] == ["ip", "-j", "-4", "addr"] and "label" in a:
            return 0, json.dumps([{"addr_info": [{"local": x, "label": a[-1]} for x in sorted(self.loopback)]}])
        if a[:3] == ["ip", "addr", "add"] and a[4:6] == ["dev", "lo"]:
            self.loopback.add(a[3].split("/")[0])
            return 0, ""
        if a[:3] == ["ip", "addr", "del"] and a[4:6] == ["dev", "lo"]:
            self.loopback.discard(a[3].split("/")[0])
            return 0, ""
        if a[:4] == ["ip", "-j", "-4", "addr"]:
            d = self.links.get(a[-1])
            info = [{"family": "inet", "local": d["address"], "scope": "global", "prefixlen": d["prefixlen"]}] if d and d["address"] else []
            return 0, json.dumps([{"addr_info": info}])
        if a[:5] == ["ip", "-j", "-4", "route", "show"] and a[5] == "table" and a[6] != "main":
            rows = self.tables.get(int(a[6]), [])
            if "proto" in a:
                rows = [r for r in rows if (int(a[6]), r["dst"], r["dev"]) in self.proto250]
            return 0, json.dumps([_printed(r) for r in rows])
        if a[:5] == ["ip", "-j", "-4", "route", "show"] and a[6] == "main":
            return 0, json.dumps([_printed(r) for r in self.main])
        if a[:3] == ["ip", "route", "replace"] and "table" in a:
            t = int(a[a.index("table") + 1])
            self.tables.setdefault(t, []).append({"dst": a[3], "dev": a[a.index("dev") + 1]})
            self.proto250.add((t, a[3], a[a.index("dev") + 1]))
            return 0, ""
        if a[:3] == ["ip", "route", "replace"]:
            # the kernel keys a route in one table by destination and metric, not by device
            dst, dev, metric = a[3], a[a.index("dev") + 1], int(a[a.index("metric") + 1])
            self.main = [r for r in self.main if (r["dst"], r["metric"]) != (dst, metric)]
            self.main.append({"dst": dst, "dev": dev, "metric": metric, **({"gateway": a[a.index("via") + 1]} if "via" in a else {})})
            return 0, ""
        if a[:3] == ["ip", "route", "del"] and "table" in a:
            t = int(a[a.index("table") + 1])
            self.tables[t] = [r for r in self.tables.get(t, []) if (r["dst"], r["dev"]) != (a[3], a[a.index("dev") + 1])]
            self.proto250.discard((t, a[3], a[a.index("dev") + 1]))
            return 0, ""
        if a[:3] == ["ip", "route", "del"]:
            dst, dev, metric = a[3], a[a.index("dev") + 1], int(a[a.index("metric") + 1])
            self.main = [r for r in self.main if (r["dst"], r["dev"], r["metric"]) != (dst, dev, metric)]
            return 0, ""
        if a[:3] == ["ip", "-4", "rule"]:
            # the kernel prints a host source without its /32, and a rule whose device is not there with `[detached]`
            def shown(w):
                out = [x[:-3] if x.endswith("/32") else x for x in w]
                if "oif" in out and out[out.index("oif") + 1] not in self.links:
                    out.insert(out.index("oif") + 2, "[detached]")
                return " ".join(out)
            return 0, "".join(f"{p}:\t{shown(w)}\n" for p, w in sorted(self.rules.items()))
        if a[:3] == ["ip", "rule", "add"]:
            self.rules[int(a[4])] = a[5:]
            return 0, ""
        if a[:3] == ["ip", "rule", "del"]:
            self.rules.pop(int(a[4]), None)
            return 0, ""
        if a[0] == multiwan.NFT and a[1] == "-f":
            self.nft = stdin
            return 0, ""
        if a[0] == multiwan.NFT and a[1:4] == ["-j", "list", "set"]:
            return 0, json.dumps({"nftables": [{"set": {"name": a[-1], "elem": self.sets.get(a[-1], [])}}]})
        if a[0] == multiwan.NFT and a[1] == "-j":
            if self.nft is None:
                return 1, "Error: No such file or directory"
            return 0, json.dumps({"nftables": [{"counter": {"name": n, "packets": v, "bytes": v}}
                                               for n, v in self.counters.items()]})
        if a[0] == multiwan.NFT and a[1] == "delete":
            self.nft = None
            return 0, ""
        if a[:4] == ["ip", "-4", "addr", "flush"]:
            self.loopback.clear()
            return 0, ""
        if a[:3] == ["ip", "route", "flush"]:
            if a[4] == "main":
                self.main = []
            else:
                self.tables[int(a[4])] = [r for r in self.tables.get(int(a[4]), []) if False]
            return 0, ""
        if a[:4] == ["ip", "-4", "route", "get"]:
            if a[-1] not in self.links:
                return 2, "RTNETLINK answers: No route to host"
            return 0, f"{a[4]} dev {a[-1]} table 102 src {self.links[a[-1]]['address']}\n    cache\n"
        if a[0] == "conntrack" or a[:2] in (["systemctl", "start"], ["systemctl", "restart"], ["systemctl", "try-restart"]):
            return 0, ""
        raise AssertionError(f"unexpected command {a}")


def _printed(r):
    """A route as `ip -j route show` prints it: a /32 destination without its mask."""
    return {**r, "dst": r["dst"][:-3]} if r["dst"].endswith("/32") else r


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def build(text=TWO, answers=None):
    """A service for the config, a kernel with both uplinks up, and a probe that answers from `answers`."""
    s = settings_of(text)
    k = Kernel()
    k.link("up1")                                   # the port under the PPPoE session
    k.link("ppp-wan1", "203.0.113.17", gateway=None)
    k.link("up2", "198.51.100.9", gateway="198.51.100.1", table=102, prefixlen=24)
    answers = {"ppp-wan1": True, "up2": True} if answers is None else answers
    clock, notices = Clock(), []
    svc = Service(s, run=k.run, now=clock, probe=lambda dev, targets, rot: dict(GOOD if answers[dev] else BAD),
                  notify=lambda *a, **kw: notices.append(a), state_path=_tmp())
    return svc, k, answers, clock, notices


def _tmp():
    import tempfile
    from pathlib import Path
    return Path(tempfile.mkdtemp()) / "multiwan.json"


def defaults(k):
    """The main table's defaults the service wrote, as (device, metric)."""
    return {(r["dev"], r["metric"]) for r in k.main if r["dst"] == "default"}


def tick(svc, clock, n=1):
    for _ in range(n):
        clock.t += 3
        svc.reconcile(True)


def state(svc):
    return json.loads(svc.state_path.read_text())


# ---- the reconcile pass --------------------------------------------------------------------------------------------------

def test_both_uplinks_up_balance_and_every_piece_is_written():
    svc, k, _, clock, notices = build()
    tick(svc, clock)
    assert k.nft.count("numgen inc mod 2") == 2 and "own_subnet" in k.nft
    assert k.tables[101] == [{"dst": "default", "dev": "ppp-wan1"}]            # a PPPoE uplink's table is the service's
    assert {"dst": "198.51.100.0/24", "dev": "up2", "metric": 1000} in k.main    # the connected prefix, whatever networkd did
    assert {"dst": "198.51.100.0/24", "dev": "up2"} in k.tables[102]
    assert defaults(k) == {("ppp-wan1", 100), ("up2", 200)}
    assert [r for r in k.main if r["dev"] == "up2" and r["dst"] == "default"][0]["gateway"] == "198.51.100.1"
    assert k.rules[200] == ["from", "all", "fwmark", "0x10000/0xff0000", "lookup", "101"]
    assert k.rules[250] == ["from", "203.0.113.17", "lookup", "101"] and k.rules[251][1] == "198.51.100.9"
    doc = state(svc)
    assert [(u["name"], u["state"], u["share"]) for u in doc["uplinks"]] == [("wan1", "up", 50), ("wan2", "up", 50)]
    assert notices == []                                                       # first observation is not a transition


def test_chrony_looks_at_its_sources_again_after_a_default_came_or_went():
    svc, k, answers, clock, _ = build()
    ask = ["systemctl", "restart", "--no-block", multiwan.CHRONY_UNIT]

    def asked():
        """How often since the last look, and that a route was written before."""
        calls, k.calls = k.calls, []
        n = calls.count(ask)
        moves = [i for i, c in enumerate(calls) if c[:2] == ["ip", "route"] and c[3] == "default" and "table" not in c]
        assert not n or moves[0] < calls.index(ask)
        return n
    tick(svc, clock)
    assert asked() == 1                                                        # at a boot: both at once
    tick(svc, clock, 3)
    assert asked() == 0
    k.drop("ppp-wan1")                                                         # the kernel took the route with the device
    tick(svc, clock)
    asked()
    k.link("ppp-wan1", "203.0.113.18")                                         # the session is back, and the route after it
    tick(svc, clock)
    assert any(d == "ppp-wan1" for d, _ in defaults(k))
    assert asked() == 1
    answers["up2"] = False                                                     # still routed, less preferred
    tick(svc, clock, 4)
    assert asked() == 0


def test_unbound_starts_afresh_when_the_boxs_own_traffic_changes_line_and_only_then():
    svc, k, answers, clock, _ = build()
    ask = ["systemctl", "try-restart", "--no-block", multiwan.UNBOUND_UNIT]

    def asked():
        calls, k.calls = k.calls, []
        assert ask not in calls or max(i for i, c in enumerate(calls) if c[:3] == ["ip", "route", "replace"]) < calls.index(ask)
        return calls.count(ask)
    tick(svc, clock, 3)
    assert asked() == 0                                                        # the first line is no change
    answers["up2"] = False                                                     # the second line: the box's own does not move
    tick(svc, clock, 4)
    assert asked() == 0
    answers["up2"] = True
    tick(svc, clock, 9)
    assert asked() == 0
    answers["ppp-wan1"] = False
    tick(svc, clock, 4)
    assert asked() == 1
    answers["ppp-wan1"] = True                                                 # and back
    tick(svc, clock, 9)
    assert asked() == 1
    k.drop("ppp-wan1")
    k.drop("up2")                                                              # no line at all, then the same one again
    tick(svc, clock, 2)
    k.link("ppp-wan1", "203.0.113.18")
    tick(svc, clock, 9)
    assert asked() == 0


def test_a_second_pass_changes_nothing():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    k.calls.clear()
    tick(svc, clock)
    writes = [c for c in k.calls if c[:2] in (["ip", "rule"], ["ip", "route"]) or c[:2] == [multiwan.NFT, "-f"]]
    assert writes == []


def test_an_uplink_that_stops_answering_leaves_the_map_after_down_after_rounds():
    svc, k, answers, clock, notices = build()
    tick(svc, clock)
    first = k.nft
    answers["up2"] = False
    tick(svc, clock, 2)
    assert k.nft == first and state(svc)["uplinks"][1]["state"] == "up"       # not yet: two of three
    tick(svc, clock)
    assert state(svc)["uplinks"][1]["state"] == "down"
    assert "vmap { 0" not in k.nft and "numgen" not in k.nft and 'wan1 takes new connections' in k.nft
    assert ["conntrack", "-D", "--reply-dst", "198.51.100.9", "--mark", "0x20000/0xff0000"] in k.calls
    assert not any(c[:2] == ["conntrack", "-D"] and "0x10000" in " ".join(c) for c in k.calls)
    assert defaults(k) == {("ppp-wan1", 100), ("up2", 900)}
    assert [n[1:3] for n in notices] == [("warn", "Uplink wan2 is down")]
    assert state(svc)["uplinks"][1]["share"] == 0 and state(svc)["uplinks"][0]["share"] == 100


def test_it_comes_back_after_up_after_good_rounds_and_the_map_has_both_again():
    svc, k, answers, clock, notices = build()
    tick(svc, clock)
    answers["up2"] = False
    tick(svc, clock, 3)
    answers["up2"] = True
    tick(svc, clock, 4)
    assert state(svc)["uplinks"][1]["state"] == "down"
    tick(svc, clock)
    assert state(svc)["uplinks"][1]["state"] == "up" and "numgen inc mod 2" in k.nft
    assert defaults(k) == {("ppp-wan1", 100), ("up2", 200)}
    assert [n[2] for n in notices] == ["Uplink wan2 is down", "Uplink wan2 is up"]


def test_a_pppoe_session_that_goes_away_is_down_at_once_and_its_connections_are_flushed():
    svc, k, _, clock, notices = build()
    tick(svc, clock)
    k.drop("ppp-wan1")
    svc.reconcile(False)                                  # a netlink event, no probe round
    assert state(svc)["uplinks"][0]["state"] == "down" and state(svc)["uplinks"][0]["reason"] == "the device is not there"
    assert "wan2 takes new connections" in k.nft
    assert ["conntrack", "-D", "--reply-dst", "203.0.113.17", "--mark", "0x10000/0xff0000"] in k.calls
    assert k.tables.get(101, []) == []
    assert {d for d, _ in defaults(k)} == {"up2"}


def test_a_redial_with_a_new_address_rewrites_the_from_rule_and_the_table():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    k.drop("ppp-wan1")
    svc.reconcile(False)
    k.link("ppp-wan1", "203.0.113.99")
    tick(svc, clock, 5)
    assert state(svc)["uplinks"][0]["state"] == "up"
    assert k.rules[250] == ["from", "203.0.113.99", "lookup", "101"]
    assert k.tables[101] == [{"dst": "default", "dev": "ppp-wan1"}]


def test_every_uplink_down_changes_nothing_says_so_and_flushes_nothing():
    svc, k, answers, clock, notices = build()
    tick(svc, clock)
    before = (k.nft, list(k.main), dict(k.rules))
    answers["ppp-wan1"] = answers["up2"] = False
    k.calls.clear()
    tick(svc, clock, 3)
    assert state(svc)["all_down"] is True and "every uplink is down" in state(svc)["errors"][0]
    assert (k.nft, k.main, k.rules) == before
    assert not any(c[0] == "conntrack" for c in k.calls)
    assert [n[1:3] for n in notices].count(("urgent", "Every uplink is down")) == 1     # once, not every round
    answers["up2"] = True
    tick(svc, clock, 5)
    assert state(svc)["all_down"] is False and ("info", "An uplink is back") in [n[1:3] for n in notices]
    assert "wan2 takes new connections" in k.nft


def test_failover_follows_priority_and_failback_is_for_new_connections():
    svc, k, answers, clock, _ = build(TWO.replace("[multiwan]", '[multiwan]\nmode = "failover"'))
    tick(svc, clock)
    assert "wan1 takes new connections" in k.nft
    answers["ppp-wan1"] = False
    tick(svc, clock, 3)
    assert "wan2 takes new connections" in k.nft and defaults(k) == {("up2", 100), ("ppp-wan1", 900)}
    answers["ppp-wan1"] = True
    tick(svc, clock, 5)
    assert "wan1 takes new connections" in k.nft
    assert not any(c[:2] == ["conntrack", "-D"] and "0x20000" in " ".join(c) for c in k.calls[-6:])


def test_a_service_restart_adopts_what_the_kernel_has_and_does_not_double_it():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    again = Service(svc.s, run=k.run, now=clock, probe=lambda *a: dict(GOOD), notify=None, state_path=_tmp())
    k.calls.clear()
    tick(again, clock)
    assert [c for c in k.calls if c[:3] == ["ip", "route", "replace"] and "table" not in c] == []
    assert [c for c in k.calls if c[:3] in (["ip", "rule", "add"], ["ip", "rule", "del"])] == []   # also the /32 rules
    assert again.rules == svc.rules


def test_counters_survive_a_reload_of_the_table():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    k.counters = {"new_wan1": 10, "rx_wan1": 1000, "tx_wan1": 200, "new_wan2": 4, "rx_wan2": 0, "tx_wan2": 0}
    answers["up2"] = False
    tick(svc, clock, 3)                                   # the table is replaced: the old figures are banked
    k.counters = {n: 1 for n in k.counters}
    tick(svc, clock)
    wan1 = state(svc)["uplinks"][0]
    assert (wan1["connections"], wan1["rx_bytes"], wan1["tx_bytes"]) == (11, 1001, 201)


def test_cleanup_removes_only_what_it_made_and_only_when_the_settings_are_gone(tmp_path):
    k = Kernel()
    k.rules = {100: ["from", "all"], 5000: ["from", "all"]}
    settings = tmp_path / "s.json"
    settings.write_text("{}")
    multiwan.cleanup(k.run, settings)
    assert k.calls == []                                  # a restart for an apply keeps everything
    settings.unlink()
    multiwan.cleanup(k.run, settings)
    assert [multiwan.NFT, "delete", "table", "ip", "swirlgate_multiwan"] in k.calls
    assert 100 not in k.rules and 5000 in k.rules          # a rule outside the band is not ours
    assert ["ip", "route", "flush", "table", "main", "proto", "250"] in k.calls


# ---- the probes -----------------------------------------------------------------------------------------------------------

class FakeSocket:
    """Records the options set and answers one echo."""
    made = []

    def __init__(self, family, kind, proto=0, reply=True):
        self.family, self.kind = family, kind
        self.opts, self.sent, self.closed, self.reply = [], [], False, reply
        FakeSocket.made.append(self)

    def setsockopt(self, level, name, value):
        self.opts.append((level, name, value))

    def settimeout(self, t):
        self.timeout = t

    def sendto(self, data, addr):
        self.sent.append((data, addr))
        ident, seq = struct.unpack("!HH", data[4:8])
        ip = bytes([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0]) + socket.inet_aton(addr[0]) + socket.inet_aton("192.0.2.1")
        self._answer = ip + struct.pack("!BBHHH", 0, 0, 0, ident, seq)

    def recv(self, n):
        if not self.reply:
            raise TimeoutError
        return self._answer

    def connect(self, addr):
        if not self.reply:
            raise OSError("unreachable")
        self.sent.append(addr)

    def close(self):
        self.closed = True


def test_the_echo_is_bound_to_the_uplinks_device_and_matches_id_and_sequence():
    FakeSocket.made = []
    rtt = multiwan.icmp_echo("ppp-wan1", "198.51.100.7", sock=FakeSocket)
    sock = FakeSocket.made[0]
    assert rtt is not None and sock.kind == socket.SOCK_RAW
    assert (socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"ppp-wan1") in sock.opts and sock.closed
    assert sock.sent[0][1] == ("198.51.100.7", 0) and sock.sent[0][0][0] == 8      # an echo request
    assert multiwan._checksum(sock.sent[0][0]) == 0                                # its checksum holds


def test_an_echo_that_nobody_answers_is_none_and_the_socket_is_closed():
    FakeSocket.made = []
    assert multiwan.icmp_echo("up2", "198.51.100.7", sock=lambda *a: FakeSocket(*a, reply=False)) is None
    assert FakeSocket.made[0].closed


def test_a_reply_from_another_host_or_id_is_not_an_answer():
    ident = 7
    pkt = bytes([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0]) + socket.inet_aton("198.51.100.7") + socket.inet_aton("192.0.2.1") \
        + struct.pack("!BBHHH", 0, 0, 0, ident, 1)
    assert multiwan.is_reply(pkt, "198.51.100.7", ident, 1)
    assert not multiwan.is_reply(pkt, "198.51.100.8", ident, 1)
    assert not multiwan.is_reply(pkt, "198.51.100.7", ident + 1, 1)
    assert not multiwan.is_reply(pkt, "198.51.100.7", ident, 2)
    assert not multiwan.is_reply(b"short", "198.51.100.7", ident, 1)


def test_tcp_probe_is_bound_to_the_device_too():
    FakeSocket.made = []
    assert multiwan.tcp_connect("up2", "198.51.100.7", sock=FakeSocket) is not None
    sock = FakeSocket.made[0]
    assert (socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"up2") in sock.opts and sock.sent == [("198.51.100.7", 443)]


def test_a_round_asks_every_target_at_once_and_stops_at_the_first_answer():
    import threading
    gate = threading.Barrier(3, timeout=2)
    asked = []

    def echo(dev, t, *a, **kw):
        asked.append((dev, t))
        gate.wait()                              # sequential asking would never get all three here
        return 0.01 if t == "203.0.113.9" else None
    r = multiwan.probe_uplink("up2", ["198.51.100.7", "203.0.113.9", "192.0.2.5"], 0, echo=echo,
                              connect=lambda *a, **kw: None)
    assert r["ok"] and r["target"] == "203.0.113.9" and r["method"] == "icmp"
    assert sorted(asked) == [("up2", "192.0.2.5"), ("up2", "198.51.100.7"), ("up2", "203.0.113.9")]


def test_a_round_has_one_deadline_whatever_the_number_of_targets():
    seen = []
    multiwan.probe_uplink("up2", ["198.51.100.7", "203.0.113.9"], 0,
                          echo=lambda d, t, timeout, **k: seen.append(("icmp", timeout)),
                          connect=lambda d, t, port, timeout, **k: seen.append(("tcp", port, timeout)))
    assert all(x[-1] <= multiwan.ROUND_DEADLINE for x in seen) and len(seen) == 4
    assert multiwan.ROUND_DEADLINE * 2 < 3 * 3          # a failed round is far shorter than the default cadence


def test_a_provider_that_filters_icmp_is_probed_with_tcp():
    r = multiwan.probe_uplink("up2", ["198.51.100.7", "203.0.113.9"], 0, echo=lambda *a, **k: None,
                              connect=lambda d, t, *a, **k: 0.02 if t == "203.0.113.9" else None)
    assert r["ok"] and r["method"] == "tcp" and r["target"] == "203.0.113.9"


def test_every_target_silent_is_a_failed_round():
    r = multiwan.probe_uplink("up2", ["198.51.100.7", "203.0.113.9"], 0, echo=lambda *a, **k: None, connect=lambda *a, **k: None)
    assert r["ok"] is False and r["tried"] == 2


# ---- the boot and the first apply -------------------------------------------------------------------------------------

def test_the_first_probe_decides_at_once_and_only_after_it_do_the_counts_apply():
    h = Health()
    h.step("no carrier", None, 0.0, 3, 5)                       # seen before it could be probed
    assert h.step(None, GOOD, 1.0, 3, 5) and h.up is True        # the first answer is an uplink that is up
    d = Health()
    d.step("no IPv4 address", None, 0.0, 3, 5)
    d.step(None, BAD, 1.0, 3, 5)
    assert d.up is False
    assert run_rounds(d, [GOOD] * 4, start=5.0) == [False] * 4 and d.up is False     # then it counts: probes failed


def test_at_boot_no_present_uplink_is_ever_without_a_default_route_in_main():
    """networkd put uplink 2's default in its table, pppd none; the service starts with nothing in main. From the first
    pass on, an uplink that has a route has a default in main, the table is loaded, and the rules a probe needs are
    there before the first probe leaves."""
    k = Kernel()
    k.link("up1")
    k.link("ppp-wan1", "203.0.113.17")
    k.link("up2", "198.51.100.9", gateway="198.51.100.1", table=102, prefixlen=24)
    clock, answers, at_probe = Clock(), {"ppp-wan1": False, "up2": False}, []

    def probe(dev, targets, rot):
        at_probe.append((dev, 160 + [u.device for u in svc.s.uplinks].index(dev) in k.rules, defaults(k) != set(), k.nft is not None))
        return dict(GOOD if answers[dev] else BAD)
    svc = Service(settings_of(TWO), run=k.run, now=clock, probe=probe, notify=None, state_path=_tmp())
    for i in range(8):
        answers["ppp-wan1"] = i >= 2                     # silent for two rounds, then answering
        answers["up2"] = i >= 1
        tick(svc, clock)
        assert defaults(k), f"no default in main after pass {i}"
        assert k.nft is not None
    assert at_probe and all(rules and default and loaded for _, rules, default, loaded in at_probe)
    assert state(svc)["uplinks"][0]["state"] == "up" and state(svc)["uplinks"][1]["state"] == "up"


def test_an_uplink_first_seen_answering_is_up_after_one_round():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    assert [u["state"] for u in state(svc)["uplinks"]] == ["up", "up"]


def test_the_provisional_pass_keeps_the_order_a_running_box_has():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    before = defaults(k)
    again = Service(svc.s, run=k.run, now=clock, probe=lambda *a: dict(BAD), notify=None, state_path=_tmp())
    k.calls.clear()
    again.reconcile(False)                                      # a restart: no probe has run yet
    assert defaults(k) == before and not [c for c in k.calls if c[:3] == ["ip", "route", "del"]]


def test_a_route_the_kernel_dropped_comes_back_even_when_the_wanted_state_looks_the_same():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    answers["ppp-wan1"] = answers["up2"] = False
    tick(svc, clock, 3)
    k.main = [r for r in k.main if r["dev"] != "ppp-wan1"]       # the ppp device went and came back: its routes are gone
    k.tables[101] = []
    tick(svc, clock)
    assert ("ppp-wan1", 100) in defaults(k)


def test_a_host_on_an_uplinks_own_subnet_is_that_uplinks_and_the_prefix_is_in_main_and_its_table():
    svc, k, _, clock, _ = build()
    k.tables[102] = [{"dst": "default", "gateway": "198.51.100.1", "dev": "up2"}]      # networkd left the prefix out
    tick(svc, clock)
    assert {"dst": "198.51.100.0/24", "dev": "up2", "metric": 1000} in k.main
    assert {"dst": "198.51.100.0/24", "dev": "up2"} in k.tables[102]
    assert "198.51.100.0/24 : jump pick_wan2" in k.nft and "ip daddr vmap @own_subnet" in k.nft
    assert k.nft.index("@own_subnet") < k.nft.index("numgen")


def test_a_connection_that_existed_before_the_table_is_given_its_uplinks_mark_once():
    svc, k, _, clock, _ = build()
    tick(svc, clock, 3)
    updates = [c for c in k.calls if c[:2] == ["conntrack", "-U"]]
    assert updates == [["conntrack", "-U", "-d", "203.0.113.17", "-m", "0x10000"],
                       ["conntrack", "-U", "-d", "198.51.100.9", "-m", "0x20000"]]


def test_a_dead_uplink_ends_what_was_routed_out_through_it_and_not_what_arrived_on_it():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    answers["up2"] = False
    tick(svc, clock, 3)
    flush = [c for c in k.calls if c[:2] == ["conntrack", "-D"]]
    assert flush == [["conntrack", "-D", "--reply-dst", "198.51.100.9", "--mark", "0x20000/0xff0000"]]


def test_a_dead_line_is_noticed_within_down_after_rounds_and_one_deadline():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    answers["up2"] = False
    s = svc.s
    elapsed, noticed = 0.0, None
    for _ in range(10):
        clock.t += s.interval
        elapsed += s.interval
        svc.reconcile(True)
        if state(svc)["uplinks"][1]["state"] == "down":
            noticed = elapsed
            break
    assert noticed == s.down_after * s.interval                # three rounds of the cadence: 9 s
    assert noticed + multiwan.ROUND_DEADLINE <= 10.5             # and a round never lasts longer than its deadline


# ---- a cable pulled from a PPPoE port, and the way back ---------------------------------------------------------------------

def test_the_ports_carrier_takes_a_pppoe_uplink_down_at_once_though_the_session_device_stays(env_less=None):
    svc, k, _, clock, notices = build()
    tick(svc, clock)
    k.links["up1"]["carrier"] = False            # the cable: ppp-wan1 itself still says LOWER_UP
    assert k.links["ppp-wan1"]["carrier"] is True
    svc.reconcile(False)                          # the netlink event, no probe round
    row = state(svc)["uplinks"][0]
    assert row["state"] == "down" and row["reason"] == "no carrier"
    assert "wan1 takes" not in k.nft and "wan2 takes new connections" in k.nft
    assert ["conntrack", "-D", "--reply-dst", "203.0.113.17", "--mark", "0x10000/0xff0000"] in k.calls
    assert [n[2] for n in notices] == ["Uplink wan1 is down"]


def test_a_port_that_is_gone_is_the_device_not_being_there(env_less=None):
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    k.drop("up1")
    svc.reconcile(False)
    assert state(svc)["uplinks"][0]["reason"] == "the device is not there"


def test_back_after_a_cable_pull_a_fresh_probe_is_sent_at_once_and_two_good_rounds_give_the_share():
    """Down for a reason the box can see: when the port has its carrier, the session its address and the line its route,
    that uplink is probed in the same pass (a fresh probe, sent after the routes are written, not at the next round) and
    it takes its share at the second good round, one cadence later: a line that answers once while it is still coming up
    carries nothing."""
    svc, k, answers, clock, notices = build()
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    svc.reconcile(False)
    assert state(svc)["uplinks"][0]["state"] == "down" and state(svc)["uplinks"][0]["probe"] is None
    k.links["up1"]["carrier"] = True
    svc.reconcile(False)                           # the carrier event: the first probe, no round of the cadence is due
    row = state(svc)["uplinks"][0]
    assert row["state"] == "down" and "1 of 2 rounds" in row["reason"] and "wan1 takes" not in k.nft
    assert "numgen inc mod 2" not in k.nft
    tick(svc, clock)                               # the next round of the cadence
    assert state(svc)["uplinks"][0]["state"] == "up" and "numgen inc mod 2" in k.nft
    assert [n[2] for n in notices] == ["Uplink wan1 is down", "Uplink wan1 is up"]


def test_a_returned_line_that_answers_once_and_then_not_never_carries_a_connection():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    svc.reconcile(False)
    k.links["up1"]["carrier"] = True
    svc.reconcile(False)                           # answers once (the fresh probe)
    answers["ppp-wan1"] = False
    for _ in range(6):
        assert "numgen" not in k.nft and "wan1 takes" not in k.nft and "jump pick_wan1" not in k.nft
        tick(svc, clock)
    assert state(svc)["uplinks"][0]["state"] == "down"


def test_a_down_uplinks_probe_column_is_empty_and_the_reason_says_why():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    assert state(svc)["uplinks"][0]["probe"]["ok"] is True
    k.drop("ppp-wan1")
    svc.reconcile(False)
    row = state(svc)["uplinks"][0]
    assert row["probe"] is None and row["reason"] == "the device is not there"
    from swirlgate import multiwan_status
    text = multiwan_status.table({"enabled": True, "running": True, "stale": False, "mode": "balance", "all_down": False,
                                  "errors": [], "uplinks": state(svc)["uplinks"]}, clock())
    assert "8.8.8.8" not in text and "198.51.100.1 icmp" in text            # the other uplink's probe only


def test_every_transition_is_one_line_in_the_journal_with_the_reason_the_evidence_and_the_share():
    lines = []
    svc, k, answers, clock, _ = build()
    svc.log = lines.append
    tick(svc, clock)
    answers["up2"] = False
    tick(svc, clock, 3)
    down = [ln for ln in lines if "uplink wan2: up -> down" in ln]
    assert len(down) == 1 and "no answer from the probe targets in 3 rounds" in down[0] and "share now 0%" in down[0]
    assert "wan1 100%" in down[0] and "[route: " in down[0]
    assert any(ln.startswith("swirlgate-multiwan: nft table rewritten: new connections go to wan1") for ln in lines)
    assert any("connections routed out through 198.51.100.9 ended" in ln for ln in lines)
    k.links["up1"]["carrier"] = False
    lines.clear()
    svc.reconcile(False)
    assert [ln for ln in lines if "wan1: up -> down" in ln][0].count("no carrier") == 1
    before = len(lines)
    tick(svc, clock, 2)
    assert not any(ln.startswith("swirlgate-multiwan: uplink") for ln in lines[before:])      # transitions only


def test_a_passing_round_logs_nothing_and_a_new_address_is_logged_with_the_rewritten_rules():
    lines = []
    svc, k, _, clock, _ = build()
    svc.log = lines.append
    tick(svc, clock, 3)
    lines.clear()
    tick(svc, clock, 3)
    assert lines == []
    k.links["ppp-wan1"]["address"] = "203.0.113.99"
    tick(svc, clock)
    assert any("the address changed 203.0.113.17 -> 203.0.113.99" in ln for ln in lines)
    assert any("rules rewritten: 250" in ln for ln in lines)


def test_each_failed_target_is_named_with_what_happened_to_it():
    from swirlgate import multiwan as m

    def echo(dev, t, timeout, why=None, **kw):
        why.append("icmp: no reply")
    def connect(dev, t, port, timeout, why=None, **kw):
        why.append(f"tcp {port}: errno 113 No route to host")
    r = m.probe_uplink("up2", ["198.51.100.7", "203.0.113.9"], echo=echo, connect=connect)
    assert r["ok"] is False
    assert r["targets"]["198.51.100.7"] == "icmp: no reply, tcp 443: errno 113 No route to host"
    assert "203.0.113.9: icmp: no reply" in m.evidence(r | {"route": "1.1.1.1 dev up2 table 102"})
    assert m.evidence(r | {"route": "x"}).endswith("[route: x]")


def test_the_history_keeps_the_last_changes_with_their_reasons():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    answers["up2"] = False
    tick(svc, clock, 3)
    hist = state(svc)["uplinks"][1]["history"]
    assert [h["state"] for h in hist] == ["up", "down"] and "3 rounds" in hist[-1]["reason"]


def test_a_line_that_came_back_but_does_not_answer_is_still_down_and_then_counts():
    svc, k, answers, clock, _ = build()
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    svc.reconcile(False)
    answers["ppp-wan1"] = False
    k.links["up1"]["carrier"] = True
    svc.reconcile(False)
    assert state(svc)["uplinks"][0]["state"] == "down"
    answers["ppp-wan1"] = True
    tick(svc, clock, 4)
    assert state(svc)["uplinks"][0]["state"] == "down"          # four good rounds of five: probes had failed, so it counts
    tick(svc, clock)
    assert state(svc)["uplinks"][0]["state"] == "up"


def test_main_keeps_one_default_of_ours_while_an_uplink_is_away():
    svc, k, _, clock, _ = build()
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    k.drop("ppp-wan1")                              # the session goes with the cable, its routes with it
    svc.reconcile(False)
    assert [r["dev"] for r in k.main if r["dst"] == "default"] == ["up2"]


# ---- a settings file this version cannot read -------------------------------------------------------------------------------

def test_a_settings_file_it_cannot_read_leaves_the_service_waiting_and_the_kernel_alone(tmp_path):
    import json as _json
    from swirlgate.modules import multiwan as mw
    from tests.test_multiwan_render import render
    from tests.test_multiwan_rules import GAME, with_rules
    good = _json.loads(render(mw, with_rules(GAME))[mw.PATH])
    assert good["format"] == multiwan.SETTINGS_FORMAT
    f = tmp_path / "settings.json"
    cases = {
        "an unknown key": good | {"rules": [good["rules"][0] | {"uplink": "wan2"}]},
        "a missing key": {k: v for k, v in good.items() if k != "probe"},
        "another format": good | {"format": multiwan.SETTINGS_FORMAT - 1},
        "no format at all": {k: v for k, v in good.items() if k != "format"},
        "a list": [good],
    }
    for what, doc in cases.items():
        f.write_text(_json.dumps(doc))
        with pytest.raises(multiwan.SettingsError):
            multiwan.parse_settings(f.read_text())
    for text in ("", "{", "not json"):
        with pytest.raises(multiwan.SettingsError):
            multiwan.parse_settings(text)
    assert multiwan.parse_settings(_json.dumps(good)).rules[0].uplinks == ["wan2"]


def test_the_service_logs_one_line_per_unreadable_file_waits_and_goes_on_when_it_is_rewritten(tmp_path):
    import json as _json
    from swirlgate.modules import multiwan as mw
    from tests.test_multiwan_render import render
    good = render(mw, TWO)[mw.PATH]
    f = tmp_path / "settings.json"
    f.write_text("{ half")
    lines, naps = [], []

    def sleep(n):
        naps.append(n)
        if len(naps) == 3:
            f.write_text(_json.dumps(_json.loads(good) | {"format": 99}))        # a render by another version
        if len(naps) == 5:
            f.write_text(good)                                                   # the render that follows
    st = multiwan.read_settings(f, log=lines.append, sleep=sleep, tries=20)
    assert [u.name for u in st.uplinks] == ["wan1", "wan2"]
    assert len(lines) == 2 and "not valid JSON" in lines[0] and "another version" in lines[1] and "format 99" in lines[1]
    assert all("nothing is changed" in ln for ln in lines) and naps[0] == 5


def test_a_file_that_is_not_there_yet_is_waited_for_too(tmp_path):
    f = tmp_path / "settings.json"
    lines = []
    with pytest.raises(multiwan.SettingsError):
        multiwan.read_settings(f, log=lines.append, sleep=lambda n: None, tries=3)
    assert len(lines) == 1 and "No such file" in lines[0]


def test_the_upgrade_restarts_the_service_after_the_re_render_not_before():
    from pathlib import Path
    post = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    assert post.count("systemctl try-restart swirlgate-multiwan.service") == 1
    assert post.index("reactivate_step\n") < post.index("systemctl try-restart swirlgate-multiwan.service")


# ---- the history, the first failed probe after a return, and what cleanup leaves ------------------------------------------

def test_every_history_entry_carries_its_reason_and_a_change_of_cause_is_one_entry_and_one_line():
    lines = []
    svc, k, answers, clock, _ = build()
    svc.log = lines.append
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    svc.reconcile(False)
    k.links["up1"]["carrier"] = True
    answers["ppp-wan1"] = False                      # the line is back and silent
    lines.clear()
    svc.reconcile(False)                             # the fresh probe fails: down for a visible reason -> down because the probes fail
    hist = state(svc)["uplinks"][0]["history"]
    assert [h["state"] for h in hist] == ["up", "down", "down"]
    assert all(h["reason"] for h in hist) and hist[1]["reason"] == "no carrier"
    assert hist[2]["reason"].startswith("no answer from the probe targets: ") and "icmp" in hist[2]["reason"] or "no reply" in hist[2]["reason"]
    changed = [ln for ln in lines if "still down, the cause changed" in ln]
    assert len(changed) == 1 and "[route:" in changed[0]
    n = len(lines)
    tick(svc, clock, 2)
    assert not [ln for ln in lines[n:] if "still down, the cause" in ln]       # once
    assert len(state(svc)["uplinks"][0]["history"]) == 3


def test_the_services_own_routes_in_the_uplinks_tables_carry_its_protocol_and_cleanup_flushes_them(tmp_path):
    svc, k, _, clock, _ = build()
    k.tables[102] = [{"dst": "default", "gateway": "198.51.100.1", "dev": "up2"}]
    tick(svc, clock)
    writes = [c for c in k.calls if c[:3] == ["ip", "route", "replace"] and "table" in c]
    assert writes and all(c[-2:] == ["proto", "250"] for c in writes)
    k.calls.clear()
    settings = tmp_path / "gone.json"
    multiwan.cleanup(k.run, settings, multiwan.Resolver(tmp_path / "r", tmp_path / "k", tmp_path / "d"))
    flushed = [c[4] for c in k.calls if c[:3] == ["ip", "route", "flush"]]
    assert flushed == ["main"] + [str(t) for t in range(101, 109)]
    assert all(c[-2:] == ["proto", "250"] for c in k.calls if c[:3] == ["ip", "route", "flush"])


# ---- every way out of "answering again (1 of 2)" ---------------------------------------------------------------------------

def returned(answers_seq):
    """A service whose first uplink came back from a cable pull; `answers_seq` are the probe results of the fresh probe and the
    rounds after it (True answers, False does not). Returns (service, journal lines, kernel, clock)."""
    lines = []
    svc, k, answers, clock, _ = build()
    svc.log = lines.append
    tick(svc, clock)
    k.links["up1"]["carrier"] = False
    svc.reconcile(False)
    k.links["up1"]["carrier"] = True
    lines.clear()
    first, *rest = answers_seq
    answers["ppp-wan1"] = first
    svc.reconcile(False)                          # the fresh probe, sent as the port and the session are back
    for a in rest:
        answers["ppp-wan1"] = a
        tick(svc, clock)
    return svc, lines, k, clock


def row(svc):
    return state(svc)["uplinks"][0]


def test_return_then_fail_is_one_entry_and_one_line_with_the_evidence():
    svc, lines, _, _ = returned([False, False, False])
    hist = row(svc)["history"]
    assert [h["state"] for h in hist] == ["up", "down", "down"] and all(h["reason"] for h in hist)
    assert hist[2]["reason"].startswith("no answer from the probe targets: ")
    assert len([ln for ln in lines if "still down, the cause changed" in ln]) == 1


def test_return_answer_then_fail_is_logged_once_and_the_reason_is_no_longer_the_stale_one():
    svc, lines, _, _ = returned([True, False])
    r = row(svc)
    assert r["state"] == "down" and r["reason"].startswith("answered once after the return, then stopped: ")
    assert "[route:" in r["reason"]
    assert [h["reason"].split(",")[0] for h in r["history"]][-1] == "answered once after the return"
    changed = [ln for ln in lines if "still down, the cause changed" in ln]
    assert len(changed) == 1 and "answered once after the return, then stopped" in changed[0] and "no reply" in changed[0]


def test_return_answer_fail_then_five_good_rounds_ends_up_after_the_five_round_count():
    svc, lines, _, clock = returned([True, False, True, True, True, True])
    assert row(svc)["state"] == "down" and "answering again (4 of 5 rounds)" in row(svc)["reason"]
    tick(svc, clock)
    assert row(svc)["state"] == "up" and row(svc)["reason"].startswith("answering after 5 good rounds")
    assert len([ln for ln in lines if "still down, the cause changed" in ln]) == 1
    assert len([ln for ln in lines if "down -> up" in ln]) == 1


def test_return_answer_answer_is_up_at_the_second_good_round_with_no_cause_line():
    svc, lines, _, _ = returned([True, True])
    assert row(svc)["state"] == "up" and row(svc)["reason"].startswith("answering after 2 good rounds")
    assert not [ln for ln in lines if "still down" in ln] and len([ln for ln in lines if "down -> up" in ln]) == 1


def test_a_line_that_keeps_failing_after_the_cause_changed_adds_no_more_entries_but_keeps_its_reason_current():
    svc, lines, _, _ = returned([False, False, False, False])
    r = row(svc)
    assert len(r["history"]) == 3 and "in 4 rounds" in r["reason"]
    assert len([ln for ln in lines if "still down, the cause changed" in ln]) == 1


def test_rules_another_program_removed_are_put_back_at_the_next_pass_and_said_once():
    """networkd removes every routing policy rule it did not make when a reload reconfigures a link; without the rules
    a reply on the second uplink fails the reverse path check and that uplink reads as down."""
    lines = []
    svc, k, _, clock, _ = build()
    svc.log = lines.append
    tick(svc, clock, 3)
    wanted = dict(k.rules)
    assert wanted
    lines.clear()
    k.rules = {}
    k.calls.clear()
    tick(svc, clock)
    assert k.rules == wanted
    put_back = [ln for ln in lines if "rules put back, another program had removed them" in ln]
    assert len(put_back) == 1 and all(str(p) in put_back[0] for p in wanted)
    assert not any("rules rewritten" in ln for ln in lines)
    lines.clear()
    k.calls.clear()
    tick(svc, clock, 2)
    assert lines == []
    assert [c for c in k.calls if c[:3] in (["ip", "rule", "add"], ["ip", "rule", "del"])] == []


def test_one_removed_rule_is_put_back_alone():
    svc, k, _, clock, _ = build()
    tick(svc, clock, 3)
    wanted = dict(k.rules)
    prio = sorted(wanted)[-1]
    del k.rules[prio]
    k.calls.clear()
    tick(svc, clock)
    assert k.rules == wanted
    assert [c[4] for c in k.calls if c[:3] == ["ip", "rule", "add"]] == [str(prio)]


def test_the_loop_wakes_on_a_rule_change():
    assert '"route", "rule"]' in Path(multiwan.__file__).read_text()


def test_a_ppp_uplinks_address_is_also_on_the_loopback_device_and_follows_a_new_address():
    """The kernel's WireGuard answers from the best default's address when the address its peer dialled has a peer
    address of its own, as a PPP one has; the copy on the loopback device is what makes it keep the source."""
    svc, k, _, clock, _ = build()
    tick(svc, clock, 2)
    ppp = {k.links[u.device]["address"] for u in svc.s.uplinks if u.kind == "pppoe"}
    assert ppp and k.loopback == ppp
    adds = [c for c in k.calls if c[:3] == ["ip", "addr", "add"]]
    assert all(c[4:] == ["dev", "lo", "scope", "host", "label", multiwan.LOOPBACK_LABEL] for c in adds)
    assert len(adds) == len(ppp)                                              # once, not at every pass
    k.links["ppp-wan1"]["address"] = "203.0.113.99"
    tick(svc, clock)
    assert "203.0.113.99" in k.loopback and "203.0.113.17" not in k.loopback
    k.loopback.clear()                                                        # taken away by something else
    tick(svc, clock)
    assert "203.0.113.99" in k.loopback


def test_an_uplink_that_is_not_ppp_gets_no_loopback_copy():
    svc, k, _, clock, _ = build()
    tick(svc, clock, 2)
    others = {k.links[u.device]["address"] for u in svc.s.uplinks if u.kind != "pppoe"}
    assert not (others & k.loopback)


def test_cleanup_takes_the_loopback_copies_away(tmp_path):
    k = Kernel()
    multiwan.cleanup(k.run, tmp_path / "absent.json")
    assert ["ip", "-4", "addr", "flush", "dev", "lo", "label", multiwan.LOOPBACK_LABEL] in k.calls

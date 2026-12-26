"""The address an isolation holds, and another device on it.

Device A has a static address and a person isolates it. The isolate flushes A's neighbour entry, so nothing ties the
address to a MAC any more. The agent must still treat A as held: it never writes "MAC not known … nothing was
isolated, a person should isolate it" about a device the firewall holds. And when another device B then answers on
that address, the agent must not isolate B on evidence that could only be A's. The rule: "evidence belongs to the
device that could have sent it" (see `defense.claim_of`).

The harness is the `Box` of test_flushed_static_address (the real Pipeline; the firewall's real notify, isolate,
ledger and neighbour reader), with the agent's `neighbours` read going through the firewall's real `_neighbours`
where the mode grants it. `old_fw`: an older firewall, whose answer has no `isolated` field."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_table import D, MAC, SRC  # noqa: E402
from test_decision_and_clock_cases import rnd, severe  # noqa: E402

from swirlagent.channel import ToolRefused  # noqa: E402
from swirlgate import actions, db, mcp  # noqa: E402
from tests.test_brain_act import conn, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import RealFw, state  # noqa: E402,F401  (fixture)
from tests.test_flushed_static_address import ISO_ADDR, TARGET, WARN, Box  # noqa: E402

MAC_B = "02:00:5e:00:77:02"
MODES = ("management", "monitoring", "defense")
MODELS = {"no_model": None, "model_warn": WARN, "model_isolate": ISO_ADDR}


class NeighbourFw(RealFw):
    """RealFw whose `neighbours` (where the mode grants it) is the firewall's own reader; no leases (a static device).
    `old_fw`: the answer as an older firewall gives it (no `isolated`)."""
    old_fw = False

    def call(self, tool, args=None):
        if tool == "neighbours" and any(t["name"] == "neighbours" for t in self.tools()):
            self.calls.append((tool, args))
            try:
                out = run_tool("neighbours", self.ctx, **(args or {}))
            except mcp.ToolError as e:
                raise ToolRefused(str(e)) from None
            if self.old_fw:
                out.pop("isolated", None)
            return out
        if tool == "leases":
            self.calls.append((tool, args))
            return {"leases": list(getattr(self, "lease_rows", []))}
        return super().call(tool, args)


class HeldBox(Box):
    def __init__(self, conn, tmp_path, monkeypatch, mode, answer, old_fw=False):  # noqa: F811
        super().__init__(conn, tmp_path, monkeypatch, mode, answer)
        ch = NeighbourFw(mode, "brain:test", self.ch.since)
        ch.ceiling, ch.ctx, ch.conn_, ch.leases_known, ch.old_fw = self.ch.ceiling, self.ctx, conn, True, old_fw
        self.ch = ch

    def look(self, t, dated, count=8):
        """Evidence dated `dated` (agent = firewall clock) arrives at D + t and one round runs."""
        self.clock.now = max(self.clock.now, D + t)
        self.p.book.add([severe(SRC, dated, targets=(TARGET,), count=count)], D + t - 1)
        rnd(self.p, self.ch, D + t)

    def isolated(self, k=0):
        return [a.get("mac") for t, a in self.ch.calls[k:] if t == "isolate_device"]


def neighbours(b, **args):
    return run_tool("neighbours", b.ctx, **args)


# --- the firewall's `neighbours` names the isolation that flushed the address -----------------------------

def test_the_answer_names_the_running_isolation_that_flushed_the_address(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    a = b.isolate(minutes=10)
    out = neighbours(b, address=SRC)
    assert out["isolated"] == {"action": a.id, "mac": MAC, "until": a.expires_at, "since": a.created_at}
    assert out["neighbours"] == [] and out.get("probed") is not None     # nothing answers on it (the ordinary probe)
    b.table[SRC] = MAC_B                                      # another device answers on it now: rows AND the field
    out = neighbours(b, address=SRC)
    assert [r["mac"] for r in out["neighbours"]] == [MAC_B] and out["isolated"]["mac"] == MAC


@pytest.mark.parametrize("case", ["no_address", "other_address", "released", "expired", "no_note", "damaged_note",
                                  "a_block"])
def test_no_field_otherwise(conn, sent, tmp_path, monkeypatch, case):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    if case == "a_block":
        run_tool("block_ip", b.ctx, address="203.0.113.9", reason="x")
        assert "isolated" not in neighbours(b, address="203.0.113.9")
        return
    a = b.isolate(minutes=10)
    if case == "released":
        actions.release(conn, a.id, actor="root", run=b.engine.nft, now=b.clock.now + 5)
        b.clock.now += 10
    elif case == "expired":
        b.clock.now += 601
    elif case == "no_note":
        db.set_setting(conn, f"isolate_addrs:{a.id}", "")
    elif case == "damaged_note":
        db.set_setting(conn, f"isolate_addrs:{a.id}", "[not json")
    out = neighbours(b) if case == "no_address" else neighbours(b, address="192.168.10.141" if case == "other_address"
                                                                 else SRC)
    assert "isolated" not in out, out


def outcome(b, sent, k=0, m=0):
    """What the owner and the ledger see: the isolates asked for, and the messages about the address / either MAC."""
    msgs = [(x[1], x[2]) for x in sent.msgs[m:] if any(n in x[2] + x[3] for n in (SRC, MAC, MAC_B))]
    return b.isolated(k), msgs


def skew(conn, sent, tmp_path, monkeypatch, case, mode, model, old_fw):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, mode, MODELS[model], old_fw=old_fw)
    b.clock.now = D - 3
    b.isolate()
    if case == "other_device":
        b.table[SRC] = MAC_B
    k = len(b.ch.calls)
    for i in range(3):
        b.look(3 + 30 * i, D - 5)
    return outcome(b, sent, k)


@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("case", ["held", "other_device"])
def test_version_skew_an_answer_without_the_field_behaves_as_before(conn, sent, tmp_path, monkeypatch, case, mode, model):  # noqa: F811
    """An older firewall (no `isolated`): the address question behaves as if nothing were held: a held device isolates nothing, and
    another device on the address (evidence from before the isolation) is isolated."""
    iso, _ = skew(conn, sent, tmp_path, monkeypatch, case, mode, model, old_fw=True)
    assert iso == ([] if case == "held" else [MAC_B]), iso


@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("case", ["held", "other_device"])
def test_an_older_agent_reads_the_new_answer_as_before(conn, sent, tmp_path, monkeypatch, case, mode, model):  # noqa: F811
    """An older agent with the new firewall: the same isolates as with the old one (the new field is one more key it does
    not read). The agent reads it: an agent that does not (`_noted_of` answering None) stands for the older one."""
    from swirlagent import device
    monkeypatch.setattr(device, "_noted_of", lambda v: None)
    iso, msgs = skew(conn, sent, tmp_path, monkeypatch, case, mode, model, old_fw=False)
    assert iso == ([] if case == "held" else [MAC_B]), iso
    assert not [m for m in msgs if "isolated\":" in m[1]]


# --- the held static device: no "MAC not known … nothing was isolated" --------------------------------

UNTRUE = ("not known", "nothing was isolated", "person should isolate", "not a device this incident")


def held_device(conn, sent, tmp_path, monkeypatch, mode, model, rounds=3):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.clock.now = D - 3
    b.isolate()                                               # the person's isolate of A; its entry flushed
    k, m = len(b.ch.calls), len(sent.msgs)
    for i in range(rounds):
        b.look(3 + 30 * i, D - 5)                             # A's alert, from before the isolate
    return b, k, m


def untrue(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if any(w in ln for w in UNTRUE)]


@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
def test_the_held_device_is_said_held_everywhere(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """In every mode and model: no isolate, no message, and no report, not-done entry or end report says "MAC not known …
    nothing was isolated" (or "not a device this incident saw"); the timeline says who holds it; no latch."""
    from swirlagent import defense, incident_report
    b, k, m = held_device(conn, sent, tmp_path, monkeypatch, mode, model)
    inc = next(iter(b.p.book.incidents.values()))
    assert b.isolated(k) == [] and outcome(b, sent, k, m)[1] == []
    reports = [a.get("body", "") for t, a in b.ch.calls[k:] if t == "report"]
    assert [ln for r in reports for ln in untrue(r)] == []
    assert [e["why"] for e in inc.not_done if any(w in e["why"] for w in UNTRUE)] == []
    end = incident_report.render(incident_report.plain(inc, D + 200), inc, False)
    assert untrue(end) == [], end
    assert any(e["what"].endswith(defense.HELD_TAIL) for e in inc.log), [e["what"] for e in inc.log]
    assert not inc.protected_rule and not inc.fallback and not inc.urgent_told


def test_found_held_after_the_raise_says_nothing_and_does_not_count(conn, sent, tmp_path, monkeypatch, state):  # noqa: F811
    """Management, no model: the first held check cannot read the neighbour table; the rule raises defense,
    reads the tie in defense and finds the address held: the held line, nothing sent, the look not counted."""
    b, k, m = held_device(conn, sent, tmp_path, monkeypatch, "management", "no_model", rounds=1)
    inc = next(iter(b.p.book.incidents.values()))
    assert ("mode_set" in [t for t, _ in b.ch.calls[k:]]) and b.isolated(k) == []
    assert [x for x in sent.msgs[m:] if "[brain]" in x[2]] == []
    assert any(name == "held_look_not_counted" for name, _ in state)
    assert inc.rule_pending is None and not inc.told


def test_fallback_rule_held(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The ids.severe + ids.spread rule (no protected target) on a held static device, from management."""
    from swirlagent import defense
    from swirlagent.signals import Signal
    b = HeldBox(conn, tmp_path, monkeypatch, "management", None)
    b.clock.now = D - 3
    b.isolate()
    k, m = len(b.ch.calls), len(sent.msgs)
    b.clock.now = D + 3
    b.p.book.add([severe(SRC, D - 5, targets=("192.168.10.30",), count=8),
                  Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 5)], D + 2)
    rnd(b.p, b.ch, D + 3)
    inc = next(iter(b.p.book.incidents.values()))
    assert b.isolated(k) == [] and [x for x in sent.msgs[m:] if "[brain]" in x[2]] == []
    assert not inc.fallback and inc.not_done == [] and inc.log[-1]["what"].endswith(defense.HELD_TAIL)


def test_a_verdict_isolate_of_the_held_address_is_covered_not_unseen(monkeypatch):
    """`_check`: an isolate of an address a running isolation holds (the incident's host) is "already covered", tested
    before "not a device this incident saw" (no MAC ties the flushed address)."""
    from swirlagent import defense, device
    monkeypatch.setattr(device, "_CONFLICT", {})
    p = defense.Proposal("isolate_device", SRC, 30, "x")
    # the short-cut takes the names a running isolation holds (`held`), not every covered target
    assert defense._check(p, {"isolate_device"}, {SRC}, {SRC}, set(), 0, None, {SRC}) == defense.COVERED
    assert defense._check(p, {"isolate_device"}, {SRC}, {SRC}, set(), 0).startswith(defense.NOT_SEEN)    # a block
    assert defense._check(p, {"isolate_device"}, set(), {SRC}, set(), 0).startswith(defense.NOT_SEEN)


def test_the_note_is_read_only_from_the_firewalls_answer():
    from swirlagent import device
    assert device._noted_of({"action": 3, "mac": MAC.upper(), "since": 1.0, "until": 2}) == \
        {"action": 3, "mac": MAC, "since": 1.0, "until": 2.0}
    for bad in (None, [], {"action": "3", "mac": MAC, "since": 1, "until": 2}, {"action": True, "mac": MAC, "since": 1,
                "until": 2}, {"action": 3, "mac": "x", "since": 1, "until": 2}, {"action": 3, "mac": MAC, "since": None,
                                                                              "until": 2}):
        assert device._noted_of(bad) is None


# --- another device on the held device's address: the evidence belongs to who could have sent it ------

ISO_B = {**ISO_ADDR, "actions": [{"kind": "isolate_device", "target": MAC_B, "minutes": 30, "reason": "x"}]}
MODELS_B = {**MODELS, "model_names_b": ISO_B}
BEFORE, AFTER = D - 5, D + 30           # A's isolate starts at D - 3: before it, and well after it (+ the 5 s margin)


def other_device(conn, sent, tmp_path, monkeypatch, mode, model, dated, rounds=3, old_fw=False):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, mode, MODELS_B[model], old_fw=old_fw)
    b.clock.now = D - 3
    b.isolate()                                               # the person isolates A; its entry flushed and noted
    b.table[SRC] = MAC_B                                      # B answers on the address now
    k, m = len(b.ch.calls), len(sent.msgs)
    for i in range(rounds):
        b.look(40 + 30 * i, dated)
    return b, k, m


@pytest.mark.parametrize("model", list(MODELS_B))
@pytest.mark.parametrize("mode", MODES)
def test_evidence_from_before_as_isolation_never_isolates_b(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """Every acting site (the protected-host rule with and without a verdict, the verdict naming the address or B's
    MAC): nothing isolated; told once, with its own cause, that the evidence predates A's isolation (action 1) and
    another device (B) holds the address now; never "MAC not known"."""
    from swirlagent import defense
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, mode, model, BEFORE)
    assert b.isolated(k) == [], b.isolated(k)
    told = [x for x in sent.msgs[m:] if "[brain]" in x[2] and "evidence is from before" in x[2] + x[3]]
    assert len(told) == 1, [(x[1], x[2]) for x in sent.msgs[m:]]
    assert MAC in told[0][2] + told[0][3] and MAC_B in told[0][2] + told[0][3] and "action 1" in told[0][2] + told[0][3]
    assert "should look" in told[0][2] + told[0][3] and "not known" not in told[0][2] + told[0][3]
    inc = next(iter(b.p.book.incidents.values()))
    assert any(e["why"].startswith(defense.OTHER_DEVICE_WHY) for e in inc.not_done)
    assert not [e for e in inc.not_done if e["why"].startswith(defense.NO_MAC_WHY)]


@pytest.mark.parametrize("model", list(MODELS_B))
@pytest.mark.parametrize("mode", MODES)
def test_evidence_after_as_isolation_began_isolates_b(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """The reverse: A held and silent, B on the address attacks after A's isolation began: B is acted on as
    before (A could not have sent it)."""
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, mode, model, AFTER)
    assert b.isolated(k) == [MAC_B], b.isolated(k)


def test_defense_the_model_names_bs_mac_on_as_evidence(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """A sent its GETs, the owner isolated A 3 s later, quiet B took the address, 47 s later the
    model (defense) named B's MAC from the neighbour table. The evidence predates A's isolate: B is not isolated."""
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, "defense", "model_names_b", D - 6, rounds=1)
    assert b.isolated(k) == []
    assert [x for x in sent.msgs[m:] if "evidence is from before" in x[2] + x[3]]


@pytest.mark.parametrize("dated,iso", [(D + 2, []), (D + 3, [MAC_B])], ids=["within_margin", "after_margin"])
def test_evidence_up_to_5_s_after_the_isolate_began_is_the_isolated_devices(conn, sent, tmp_path, monkeypatch, dated, iso):  # noqa: F811
    """Evidence up to 5 s after A's isolate began (D - 3) is A's (in flight); from 6 s on it is not."""
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, "defense", "no_model", dated, rounds=1)
    assert b.isolated(k) == iso


@pytest.mark.parametrize("model", ["no_model", "model_isolate"])
def test_an_older_firewall_without_the_field_isolates_the_other_device(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, "defense", model, BEFORE, old_fw=True)
    assert b.isolated(k) == [MAC_B]


def test_after_as_isolation_ends_the_tie_rule_stands(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """A's isolation ended (released): the tie's rule (lease and neighbour table agree) acts on B with new evidence."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    b.clock.now = D - 3
    a = b.isolate()
    b.table[SRC] = MAC_B
    actions.release(conn, a.id, actor="root", run=b.engine.nft, now=D)
    k = len(b.ch.calls)
    b.look(40, D + 35)
    assert b.isolated(k) == [MAC_B]


@pytest.mark.parametrize("dated,iso", [(D + 2, []), (D + 60, [MAC_B])], ids=["before", "after"])
def test_the_no_mac_retry(conn, sent, tmp_path, monkeypatch, dated, iso):  # noqa: F811
    """The first look had no tie (the note not seen, the address flushed): the firewall's held refusal
    leaves no no_mac retry, and the rule is not latched; B appears and newer evidence comes: the rule runs again on
    it, and B is isolated only on evidence after A's isolation began."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None, old_fw=True)
    b.clock.now = D - 3
    b.isolate()
    b.look(1, D - 5)                                          # no tie: no_mac (no note seen: an older firewall)
    inc = next(iter(b.p.book.incidents.values()))
    # the firewall refused its message as held: no no_mac cause stays (no retry armed for a held device)
    assert inc.rule_pending is None and not inc.protected_rule
    b.ch.old_fw = False
    b.table[SRC] = MAC_B
    k = len(b.ch.calls)
    from swirlagent.signals import Signal
    b.clock.now = D + 70                                      # the incident due again: a new code (as any incident)
    b.p.book.add([severe(SRC, dated, targets=(TARGET,), count=12),
                  Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=dated)], D + 69)
    rnd(b.p, b.ch, D + 70)
    assert b.isolated(k) == iso


def test_without_a_note_the_incidents_own_isolate_of_a(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The incident's own rule isolated A (no note: nothing flushed); a person isolates A again after the
    rule's ended; B takes the address; a verdict naming the address on A's old evidence does not isolate B."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", ISO_ADDR)
    b.table[SRC] = MAC                                        # A answers on the address
    b.look(0, D - 5)                                          # the verdict isolates A (by the address's tie)
    assert b.isolated() == [MAC]
    run = actions.live(conn, b.clock.now)[0]
    actions.release(conn, run.id, actor="root", run=b.engine.nft, now=D + 10)
    b.clock.now = D + 12
    actions.add(conn, b.cfg, actions.ISOLATE, MAC, 10, actor="root", reason="by hand", run=b.engine.nft, now=D + 12)
    b.table[SRC] = MAC_B
    inc = next(iter(b.p.book.incidents.values()))
    inc.triaged_score = None
    k = len(b.ch.calls)
    b.look(40, D + 13)                                        # within 5 s of the person's isolate: A's evidence
    assert b.isolated(k) == []


@pytest.mark.parametrize("dated,iso", [(BEFORE, []), (AFTER, [MAC_B])], ids=["before", "after"])
def test_other_device_fallback_rule(conn, sent, tmp_path, monkeypatch, dated, iso):  # noqa: F811
    """ids.severe + ids.spread (no protected target), defense, no model."""
    from swirlagent.signals import Signal
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    k = len(b.ch.calls)
    b.clock.now = D + 40
    b.p.book.add([severe(SRC, dated, targets=("192.168.10.30",), count=8),
                  Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=dated)], D + 39)
    rnd(b.p, b.ch, D + 40)
    assert b.isolated(k) == iso


@pytest.mark.parametrize("dated,iso", [(D + 1, []), (D + 60, [MAC_B])], ids=["before", "after"])
def test_other_device_after_a_held_look(conn, sent, tmp_path, monkeypatch, dated, iso):  # noqa: F811
    """`_held_look`: the first look found A held; B then takes the address and newer evidence comes: the look runs
    (the isolation that held it still runs, the device on the address is another), and the ruling decides."""
    b, k, m = held_device(conn, sent, tmp_path, monkeypatch, "defense", "no_model", rounds=1)
    assert b.isolated(k) == []
    b.table[SRC] = MAC_B
    b.look(90, dated)
    assert b.isolated(k) == iso


@pytest.mark.parametrize("during", [True, False], ids=["evidence_during_the_hold", "evidence_only_before"])
def test_the_expiry_rearm_acts_on_the_device_on_the_address_now(conn, sent, tmp_path, monkeypatch, during):  # noqa: F811
    """The rule isolates A (static, on the address) for 30 min; B is on the address when that ends. Evidence dated
    during A's isolation (A could not have sent it) acts on the device there now (B); evidence only from before it
    does not move to another MAC."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    b.table[SRC] = MAC
    b.look(0, D - 5)
    assert b.isolated() == [MAC]
    if during:
        for i in range(1, 6):
            b.look(300 * i, D + 300 * i - 5)
    b.table[SRC] = MAC_B
    k = len(b.ch.calls)
    for i in range(6):
        b.clock.now = D + 1830 + 30 * i
        rnd(b.p, b.ch, D + 1830 + 30 * i)
    assert b.isolated(k) == ([MAC_B] if during else [])


# --- an urgent the firewall refused as held was not sent -------------------------------------------------

@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
def test_a_held_refusal_is_not_told(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """The agent cannot read the neighbour table at all (its reads come back empty, so it never sees the
    field): it writes its "NOT isolated" message, and the firewall refuses it as held. Nothing went out: `urgent_told`
    stays as it was (no quiet flag for a later verdict) and the digest marks the incident held, not "already sent"."""
    from swirlagent import digest
    b = Box(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.clock.now = D - 3
    b.isolate()
    m = len(sent.msgs)
    b.hit(3, dated=D - 5)
    assert [x for x in sent.msgs[m:] if "[brain]" in x[2]] == []             # the firewall held them all back
    inc = next(iter(b.p.book.incidents.values()))
    assert not inc.urgent_told
    rows = [r for r in digest.told_incidents(D + 60, b.p.book) if r["incident"] == inc.id]
    assert all("held" in r for r in rows), (rows, inc.told, inc.protected_rule, inc.fallback, inc.verdict,
                                            [e["what"] for e in inc.log], [x[2] for x in sent.msgs[m:]])


def test_the_untell_helper_restores_only_on_a_held_refusal(monkeypatch):
    from swirlagent import defense, notices

    class Inc:
        id, urgent_told, rule_pending = "20251204-001", True, {"told": ["no_mac"]}
    inc = Inc()
    inc.host, inc.not_done, inc.verdict_pending = SRC, [], None
    monkeypatch.setattr(notices, "LAST_REFUSAL", ["notify budget: at most 10 an hour"])
    defense.untell_if_held(inc, False)
    assert inc.urgent_told is True                            # another refusal: the latch stands
    monkeypatch.setattr(notices, "LAST_REFUSAL", ["about.isolate: 192.168.10.140 has had its action: the firewall's "
                                                  "action 1 holds it now (until 14:13)"])
    defense.untell_if_held(inc, False)
    assert inc.urgent_told is False and inc.rule_pending["told"] == []     # (an empty note empties a no_mac one)


# --- the no-verdict rule notes "acted" only after it acted ----------------------------------------------

@pytest.mark.parametrize("can", [True, False], ids=["acted", "could_not"])
def test_the_no_verdict_rule_notes_what_it_did(conn, sent, tmp_path, monkeypatch, can):  # noqa: F811
    """No model, defense: the rule isolates the device (its MAC in the neighbour table), or cannot (a static address
    nothing ties, an older firewall): the incident's note says "acted" only in the first case."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None, old_fw=True)
    if can:
        b.table[SRC] = MAC
    else:
        b.table.pop(SRC, None)
    b.look(3, D - 5)
    inc = next(iter(b.p.book.incidents.values()))
    said = [e["what"] for e in inc.log if e["what"].startswith("no model verdict: the rule for attacks")]
    assert said == ["no model verdict: the rule for attacks on protected hosts "
                    + ("acted" if can else "wanted to act")], [e["what"] for e in inc.log]
    assert bool(b.isolated()) is can


# --- the re-offer does not repeat a stale "MAC not known" ---------------------------------------------

def test_the_reoffer_says_when_the_mac_was_not_known(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The rule could not act (no tie: "its MAC is not known"), the owner was told; later the address is tied to a
    device, some isolation ended and newer evidence came: the offer again does not say the MAC "is not known"."""
    from swirlagent import defense
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None, old_fw=True)
    b.table.pop(SRC, None)
    b.look(3, D - 5)
    inc = next(iter(b.p.book.incidents.values()))
    assert any(e["why"].startswith(defense.NO_MAC_WHY) for e in inc.not_done)
    inc.rule_pending = None                                   # (the rule's own retry is another path)
    a = actions.add(conn, b.cfg, actions.ISOLATE, MAC_B, 10, actor="root", reason="x", run=b.engine.nft, now=D + 10)
    actions.release(conn, a.id, actor="root", run=b.engine.nft, now=D + 20)
    b.table[SRC] = MAC_B
    b.clock.now = D + 40
    b.p.book.add([severe(SRC, D + 35, targets=(TARGET,), count=12)], D + 39)
    m = len(sent.msgs)
    assert b.p._offer_again(b.ch, D + 40)
    said = [x[2] + " | " + x[3] for x in sent.msgs[m:] if "[brain]" in x[2] or "NOT isolated" in x[2]]
    assert said and not [s for s in said if "is not known" in s], said
    assert [s for s in said if defense.NO_MAC_THEN in s], said


# --- a block's NOT-done notice ------------------------------------------------------------------

def test_a_block_refused_at_the_limit_says_block_and_keys_block(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    from swirlgate import brain_act
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    m = len(sent.msgs)
    brain_act._not_done_notice(conn, "brain:test", brain_act.BLOCK_IP, "203.0.113.77", lambda: "203.0.113.77",
                               "the limit", names=lambda: {"203.0.113.77"})
    [(room, sev, title, text)] = [x[:4] for x in sent.msgs[m:]]
    assert title.endswith("a person should block it") and "a person should block it on Firewall" in text
    assert "isolate" not in title + text.replace("isolate_device", "")
    row = conn.execute("SELECT detail FROM audit WHERE action = 'brain.notify.notdone'").fetchone()[0]
    assert row.startswith("block 203.0.113.77 |")
    # the dedupe is kept: the same address again (a block or an isolate) within the hour: nothing more
    for tool in (brain_act.BLOCK_IP, brain_act.ISOLATE_DEVICE):
        brain_act._not_done_notice(conn, "brain:test", tool, "203.0.113.77", lambda: "203.0.113.77", "the limit",
                                   names=lambda: {"203.0.113.77"})
    assert len(sent.msgs) == m + 1
    with pytest.raises(mcp.CapFull, match="has had such a message"):        # and the brain's own message about it
        mcp._about(b.ctx, {"isolate": "203.0.113.77"}, "brain:test")


def test_an_isolate_refused_at_the_limit_still_says_isolate(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    from swirlgate import brain_act
    HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    m = len(sent.msgs)
    brain_act._not_done_notice(conn, "brain:test", brain_act.ISOLATE_DEVICE, MAC_B, lambda: MAC_B, "the limit",
                               names=lambda: {MAC_B})
    assert sent.msgs[m][2].endswith("a person should isolate it")
    assert conn.execute("SELECT detail FROM audit WHERE action = 'brain.notify.notdone'").fetchone()[0].startswith(
        f"isolate {MAC_B} |")


# --- a held refusal leaves no no_mac record ------------------------------------------------------------------

@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
def test_a_held_refusal_leaves_no_no_mac_record(conn, sent, tmp_path, monkeypatch, state, mode, model):  # noqa: F811
    """The agent cannot read the tie (its reads come back empty), writes "its MAC is not
    known", and the firewall refuses each message as held. Over several looks with new evidence during the hold: no
    no_mac cause in the record, no retry armed for it (no journal rule_retry / "looked at again"), no "MAC not known"
    not-done row, nothing on the phone."""
    from swirlagent import defense, incident_report
    b = Box(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.clock.now = D - 3
    b.isolate(minutes=30)
    m = len(sent.msgs)
    b.hit(3, dated=D - 5)
    for i in range(1, 5):
        b.hit(3 + 120 * i, dated=D + 120 * i)                 # new evidence while the isolation holds the address
    inc = next(iter(b.p.book.incidents.values()))
    assert [x for x in sent.msgs[m:] if "[brain]" in x[2]] == []
    assert (inc.rule_pending or {}).get("cause") != "no_mac" and (inc.verdict_pending or {}).get("cause") != "no_mac"
    assert not [e for e in inc.not_done if e["why"].startswith(defense.NO_MAC_WHY)], inc.not_done
    assert not [k for name, k in state if name == "rule_retry" and k.get("cause") == "no_mac"]
    text = incident_report.render(incident_report.plain(inc, D + 900), inc, False)
    assert "is not known" not in text and "looked at again" not in text, text


def test_identical_not_done_rows_once_with_a_count():
    from swirlagent import incident_report

    class Inc:
        id, host, score, acted, verdict = "20251204-001", SRC, 6, [], None
        not_done = [{"kind": "isolate_device", "target": SRC, "minutes": 30, "why": "x"}] * 4 + \
            [{"kind": "block_ip", "target": SRC, "minutes": 30, "why": "y"}]
    text = incident_report.render({}, Inc(), False)
    assert text.count("isolate_device 192.168.10.140 for 30 min — x") == 1 and "— x (4 times)" in text
    assert "block_ip 192.168.10.140 for 30 min — y\n" in text + "\n" and "y (" not in text



# --- the refused raise (below defense) does not tell a person to isolate the device on the address now ----

@pytest.mark.parametrize("dated", ["before", "after"])
@pytest.mark.parametrize("mode", ["management", "monitoring"])
@pytest.mark.parametrize("rule", ["protected", "fallback"])
def test_the_refused_raise_follows_the_ruling(conn, sent, tmp_path, monkeypatch, rule, mode, dated):  # noqa: F811
    """may_enter keeps the mode below defense (the raise is refused). The incident's own isolate of A ran earlier
    (released); a person isolates A again (live); the address is B's now (monitoring: B's lease, so the message is
    keyed by B's MAC; management: no tie, keyed by the address). Evidence from before the person's isolate: the ruling's
    words, "a person should look", no not-done row naming B; evidence after it: the usual "NOT isolated … a person should
    isolate it"."""
    from swirlagent import defense
    from swirlagent.signals import Signal
    b = HeldBox(conn, tmp_path, monkeypatch, mode, None)
    b.ch.ceiling = mode
    b.ch.lease_rows = [{"mac": MAC_B, "ip": SRC, "hostname": "b"}] if mode == "monitoring" else []
    b.clock.now = D - 3
    b.isolate()                                               # the person's isolate of A (live)
    b.table[SRC] = MAC_B                                      # B answers on the address (the firewall sees it)
    t_ev = D - 5 if dated == "before" else D + 30
    b.clock.now = D + 40
    sig = [severe(SRC, t_ev, targets=(TARGET,) if rule == "protected" else ("192.168.10.30",), count=8)]
    if rule == "fallback":
        sig.append(Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=t_ev))
    b.p.book.add(sig, D + 39)
    inc = next(iter(b.p.book.incidents.values()))
    inc.acted = [{"id": 99, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 600, "by": "calibration",
                  "released": True}]                          # this incident's own earlier isolate of A (its own isolate came first)
    m = len(sent.msgs)
    rnd(b.p, b.ch, D + 40)
    said = [x[2] + " | " + x[3] for x in sent.msgs[m:] if "[brain]" in x[2] and "NOT isolated" in x[2]]
    assert b.isolated() == []
    if dated == "before":
        assert len(said) == 1 and "evidence is from before" in said[0] and "should isolate" not in said[0], said
        assert not [x for x in sent.msgs[m:] if "should isolate" in x[2] + x[3]]
        assert "should look" in said[0]
        assert not [e for e in inc.not_done if defense.norm_target(e["target"]) == MAC_B]
        assert any(e["why"].startswith(defense.OTHER_DEVICE_WHY) for e in inc.not_done)
    else:
        assert said and "should isolate" in said[0] and "evidence is from before" not in said[0], said
        if mode == "monitoring":
            assert MAC_B in said[0]


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_the_other_device_is_told_once_that_the_evidence_is_from_before(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, mode, None)
    b.ch.ceiling = mode
    b.ch.lease_rows = [{"mac": MAC_B, "ip": SRC, "hostname": "b"}] if mode == "monitoring" else []
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    b.clock.now = D + 40
    b.p.book.add([severe(SRC, D - 5, targets=(TARGET,), count=8)], D + 39)
    inc = next(iter(b.p.book.incidents.values()))
    inc.acted = [{"id": 99, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 600, "by": "calibration",
                  "released": True}]
    m = len(sent.msgs)
    for i in range(4):
        b.clock.now = D + 40 + 60 * i
        b.p.book.add([severe(SRC, D - 1, targets=(TARGET,), count=9 + i)], D + 39 + 60 * i)
        rnd(b.p, b.ch, D + 40 + 60 * i)
    said = [x for x in sent.msgs[m:] if "[brain]" in x[2] and "evidence is from before" in x[2] + x[3]]
    assert len(said) == 1, [x[2] for x in sent.msgs[m:]]


# --- only the acting site's codes date the evidence (a benign signal from B is not B's attack) -------------

def benign(b, code, at, attack=False):
    from swirlagent.signals import Signal
    b.clock.now = D + 40
    extra = severe(SRC, at, targets=(TARGET,), count=12) if attack else Signal(code, SRC, 2, {"count": 600}, at=at)
    b.p.book.add([severe(SRC, BEFORE, targets=(TARGET,), count=8), extra], D + 39)
    rnd(b.p, b.ch, D + 40)


@pytest.mark.parametrize("code,model", [("dns.burst", "no_model"), ("login.failures", "no_model"),
                                        ("ids.many", "no_model"), ("dns.burst", "model_isolate")])
def test_a_signal_from_b_the_acting_site_does_not_count_does_not_make_it_the_sender(conn, sent, tmp_path,  # noqa: F811
                                                                                         monkeypatch, code, model):
    """A's ids.severe before A's isolate; quiet B on the address has
    one later signal the acting site does not count (the rules: anything but their attack codes; a verdict: a DNS
    burst): B is not isolated, and the ruling's message goes once."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", MODELS_B[model])
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    m = len(sent.msgs)
    benign(b, code, D + 30)
    assert b.isolated() == []
    told = [x for x in sent.msgs[m:] if "evidence is from before" in x[2] + x[3]]
    assert len(told) == 1, [x[2] for x in sent.msgs[m:]]


@pytest.mark.parametrize("model", ["no_model", "model_isolate"])
def test_an_attack_signal_from_b_after_the_isolate_isolates_b(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", MODELS_B[model])
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    benign(b, None, D + 30, attack=True)
    assert b.isolated() == [MAC_B]


# --- a delivered urgent is not "held, not sent as news" ------------------------------------------------------

def test_a_delivered_urgent_then_a_persons_isolate_is_not_called_held(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The first look's "NOT isolated <address> … its MAC is not known" urgent WAS
    delivered; the person then isolates the device; a later look (alerts from before) writes the held line. The
    digest must not mark the incident held (not sent as news)."""
    from swirlagent import defense, digest
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    b.table.pop(SRC, None)                                    # a static device nothing ties yet
    m = len(sent.msgs)
    b.look(3, D - 5)
    assert [x for x in sent.msgs[m:] if "[brain]" in x[2] and x[1] == "urgent"], [x[2] for x in sent.msgs[m:]]
    b.clock.now = D + 20
    b.isolate()                                               # the person's answer
    inc = next(iter(b.p.book.incidents.values()))
    inc.triaged_score = None                                  # (a look comes: the alerts queued from before)
    b.look(60, D + 10)                                        # alerts from before the isolate: the held look
    assert any(e["what"].endswith(defense.HELD_TAIL) for e in inc.log)
    [row] = [r for r in digest.told_incidents(D + 120, b.p.book) if r["incident"] == inc.id]
    assert "held" not in row, row


# --- no raise below defense when the ruling says the evidence is another device's ---------------------------

@pytest.mark.parametrize("dated", ["before", "after"])
@pytest.mark.parametrize("model", ["no_model", "model_warn"])
@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_no_raise_for_another_devices_evidence(conn, sent, tmp_path, monkeypatch, mode, model, dated):  # noqa: F811
    """may_enter defense, below it: the incident's own earlier isolate of A (released), a person's live isolate of A,
    B on the address. Evidence from before the person's isolate: no mode_set, nothing isolated, the ruling told.
    Evidence after it: the rule raises and isolates B, as it does with nothing held. Without a verdict (no model) and with one (warn)."""
    b = HeldBox(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.ch.lease_rows = [{"mac": MAC_B, "ip": SRC, "hostname": "b"}] if mode == "monitoring" else []
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    t_ev = D - 5 if dated == "before" else D + 30
    b.clock.now = D + 40
    b.p.book.add([severe(SRC, t_ev, targets=(TARGET,), count=8)], D + 39)
    inc = next(iter(b.p.book.incidents.values()))
    inc.acted = [{"id": 99, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 600, "by": "calibration",
                  "released": True}]
    k, m = len(b.ch.calls), len(sent.msgs)
    rnd(b.p, b.ch, D + 40)
    raised = [a for t, a in b.ch.calls[k:] if t == "mode_set" and a.get("mode") == "defense"]
    if dated == "before":
        assert raised == [] and b.isolated(k) == []
        assert [x for x in sent.msgs[m:] if "evidence is from before" in x[2] + x[3]]
    else:
        assert raised and b.isolated(k) == [MAC_B]


# --- the note names the isolation that started last ------------------------------------------------------

def test_two_isolates_in_a_row_on_one_address_the_newest_is_named(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """A1 isolated (its entry flushed); A2 takes the address and is isolated too (flushed again): the field names A2,
    the one whose start the evidence must be compared with."""
    import json as _json
    import subprocess
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", None)
    b.clock.now = D - 60
    a1 = b.isolate(minutes=30)
    rows = [{"dst": SRC, "dev": b.inside, "lladdr": MAC_B, "state": ["REACHABLE"]}]

    def run(cmd, *a, **kw):
        if cmd[:4] == ["ip", "-j", "neigh", "show"]:
            return subprocess.CompletedProcess(cmd, 0, _json.dumps(rows), "")
        if cmd[:3] == ["ip", "neigh", "del"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return b.engine.nft(cmd, *a, **kw)
    b.clock.now = D - 3
    a2 = actions.add(conn, b.cfg, actions.ISOLATE, MAC_B, 30, actor="root", reason="A2", run=run, now=D - 3)
    out = neighbours(b, address=SRC)
    assert out["isolated"]["action"] == a2.id and out["isolated"]["mac"] == MAC_B and a1.id != a2.id
    assert actions.held_flushed(conn, SRC, D).id == a1.id             # the firewall's own held rule: unchanged



# --- at the verdict site B's own login.failures / ids.many count (the model saw them and decides) -----------

@pytest.mark.parametrize("code", ["login.failures", "ids.many"])
def test_a_verdict_isolates_b_on_its_own_later_attack_signal(conn, sent, tmp_path, monkeypatch, code):  # noqa: F811
    """With a verdict that isolates, B's own later login.failures / ids.many and a verdict that
    isolates: B is isolated."""
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", MODELS_B["model_isolate"])
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    benign(b, code, D + 30)
    assert b.isolated() == [MAC_B]


def test_brute_force_from_b_with_a_model_that_says_isolate(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """A's ids.severe before A's isolate; B takes the address and tries logins on the box over 4
    rounds; the model says isolate each round: B is isolated on the first such round, one message about it."""
    from swirlagent.signals import Signal
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", MODELS_B["model_isolate"])
    b.clock.now = D - 3
    b.isolate()
    b.table[SRC] = MAC_B
    b.clock.now = D + 10
    b.p.book.add([severe(SRC, BEFORE, targets=(TARGET,), count=8)], D + 9)
    m = len(sent.msgs)
    firsts = []
    for i in range(4):
        t = D + 40 + 60 * i
        b.clock.now = t
        k = len(b.ch.calls)
        b.p.book.add([Signal("login.failures", SRC, 3, {"count": 10 + 5 * i}, at=t - 5)], t - 1)
        for inc in b.p.book.incidents.values():
            inc.triaged_score = None                          # the model looks each round
        rnd(b.p, b.ch, t)
        firsts.append(b.isolated(k))
    assert firsts[0] == [MAC_B] and firsts[1:] == [[], [], []], firsts
    about_b = [x for x in sent.msgs[m:] if "[brain]" in x[2] and (MAC_B in x[2] + x[3])]
    assert len(about_b) == 1, [(x[1], x[2]) for x in sent.msgs[m:]]


# --- the reports' data says whose the evidence is -------------------------------------------------

@pytest.mark.parametrize("model", list(MODELS_B))
@pytest.mark.parametrize("mode", MODES)
def test_the_report_packets_say_whose_the_evidence_is(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """When the ruling says the evidence is A's, the incident report's and the digest's data carry one line of their own
    (evidence from A, isolated by action N at <time>; B holds the address now and sent nothing that counted)."""
    from swirlagent import digest, incident_report
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, mode, model, BEFORE)
    inc = next(iter(b.p.book.incidents.values()))
    line = incident_report.packet(inc, D + 200)["incident"].get("evidence_of")
    assert line and MAC in line and "action 1" in line and "sent nothing that counted" in line, line
    assert f"{MAC_B} holds the address now" in line or "may be another" in line, line
    rows = [r for r in digest.told_incidents(D + 200, b.p.book) if r["incident"] == inc.id]
    assert rows and all(r.get("evidence_of") == line for r in rows), rows


def test_no_line_when_the_evidence_is_bs(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    from swirlagent import incident_report
    b, k, m = other_device(conn, sent, tmp_path, monkeypatch, "defense", "no_model", AFTER)
    inc = next(iter(b.p.book.incidents.values()))
    assert "evidence_of" not in incident_report.packet(inc, D + 200)["incident"]


# --- the held line once per report ----------------------------------------------------------------

@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
def test_the_held_line_once(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """A held static device over four looks (the rule and the verdict both find it held): every report body and the
    end report hold each held line once."""
    from swirlagent import defense, incident_report
    b, k, m = held_device(conn, sent, tmp_path, monkeypatch, mode, model, rounds=4)
    inc = next(iter(b.p.book.incidents.values()))
    held = [e["what"] for e in inc.log if e["what"].endswith(defense.HELD_TAIL)]
    assert len(held) == len(set(held)) >= 1, held
    texts = [a.get("body", "") for t, a in b.ch.calls if t == "report"]
    texts.append(incident_report.render(incident_report.plain(inc, D + 900), inc, False))
    for text in texts:
        lines = [ln for ln in text.splitlines() if ln.endswith(defense.HELD_TAIL)]
        assert len(lines) == len(set(lines)), text


# --- the evidence line only while the ruling's decision stands --------------------------------------

def _line_after(conn, sent, tmp_path, monkeypatch, model, later):  # noqa: F811
    from swirlagent import defense, digest, incident_report
    from swirlagent.signals import Signal
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", MODELS_B[model])
    b.clock.now = D - 3
    a = b.isolate()
    b.table[SRC] = MAC_B
    k = len(b.ch.calls)
    b.look(40, BEFORE)
    inc = next(iter(b.p.book.incidents.values()))
    first = defense.evidence_of(inc)
    inc.triaged_score = None
    if later == "b_attacks":
        b.look(100, D + 90, count=20)                         # B attacks on its own after A's isolation began
    elif later == "b_dns_burst":
        b.clock.now = D + 100
        b.p.book.add([Signal("dns.burst", SRC, 2, {"count": 600}, at=D + 90)], D + 99)
        rnd(b.p, b.ch, D + 100)
    elif later == "a_again":
        actions.release(conn, a.id, actor="root", run=b.engine.nft, now=D + 60)
        b.table[SRC] = MAC                                    # A is back on its address and attacks again
        b.look(100, D + 90, count=20)
    rows = [r for r in digest.told_incidents(D + 200, b.p.book) if r["incident"] == inc.id]
    return b, k, first, incident_report.packet(inc, D + 200)["incident"].get("evidence_of"), rows


@pytest.mark.parametrize("model", ["no_model", "model_isolate"])
def test_b_attacks_later_and_is_isolated_the_line_goes(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    b, k, first, line, rows = _line_after(conn, sent, tmp_path, monkeypatch, model, "b_attacks")
    assert first and b.isolated(k) == [MAC_B]
    assert line is None and all("evidence_of" not in r for r in rows), (line, rows)


@pytest.mark.parametrize("model", ["no_model", "model_isolate"])
def test_b_only_a_dns_burst_later_the_line_stays(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    b, k, first, line, rows = _line_after(conn, sent, tmp_path, monkeypatch, model, "b_dns_burst")
    assert first and line == first and b.isolated(k) == []


@pytest.mark.parametrize("model", ["no_model", "model_isolate"])
def test_a_isolation_ends_and_a_attacks_again_no_line(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    """A's isolation ended and A attacks again from its address: the newest evidence is no longer from before an
    isolation of another device; the device on the address (A) is the sender: no evidence_of line (A is acted on)."""
    b, k, first, line, rows = _line_after(conn, sent, tmp_path, monkeypatch, model, "a_again")
    assert first and line is None and all("evidence_of" not in r for r in rows), (line, rows)
    assert b.isolated(k) == [MAC]



# --- only a running ISOLATION covers an isolate (a block never does) -----------------------------------

ISO_A = {**ISO_ADDR, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


@pytest.mark.parametrize("target", ["address", "mac"])
def test_held_static_device_a_verdict_naming_it_is_held_with_a_clean_report(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                               target):
    """A held static device in defense; the verdict names the held device by its address or by its MAC: held (covered), the held line,
    no "not a device this incident saw" row."""
    from swirlagent import defense
    b = HeldBox(conn, tmp_path, monkeypatch, "defense", ISO_ADDR if target == "address" else ISO_A)
    b.clock.now = D - 3
    b.isolate()
    inc_ = None
    b.clock.now = D + 3
    b.p.book.add([severe(SRC, D - 5, targets=("192.168.10.30",), count=8)], D + 2)   # no protected target: the verdict
    inc_ = next(iter(b.p.book.incidents.values()))
    held = b.p._held_look
    monkeypatch.setattr(b.p, "_held_look", lambda *a, **k: False)                   # the verdict's own path
    rnd(b.p, b.ch, D + 3)
    monkeypatch.setattr(b.p, "_held_look", held)
    assert b.isolated() == []
    assert not [e for e in inc_.not_done if e["why"].startswith(defense.NOT_SEEN)], inc_.not_done
    assert any(e["what"].endswith(defense.HELD_TAIL) for e in inc_.log), [e["what"] for e in inc_.log]

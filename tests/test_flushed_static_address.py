"""A device with a STATIC address (no lease) sends an alert; the owner isolates its MAC by hand; the isolate's
`forget_neighbours` deletes the address's neighbour entry and the isolated device cannot answer the probe, so nothing
ties the address to the MAC any more. An alert dated before the isolate, looked at during the hold, must not give an
URGENT "NOT isolated <address> … its MAC is not known … a person should isolate it" while the device IS isolated.
So the isolate keeps the addresses it flushed (settings `isolate_addrs:<id>`), and the firewall treats such an
address as held while that isolation runs, only where nothing else ties the address. End to end: the real Pipeline,
the firewall's real notify, isolate, ledger and NOT-done notice."""
import dataclasses
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, NOW, SRC  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import incidents  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlgate import actions, brain_act, db, mcp  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import RealFw, state  # noqa: E402,F401  (fixture)

TARGET = "192.168.10.20"
NEW = "192.168.10.141"
MAC_A = "02:00:5e:00:53:bb"
WARN = {**ISOLATE, "severity": "warn", "actions": []}
ISO_ADDR = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}


class Box:
    """A static-address device (no lease), the neighbour table `table` (address -> MAC), may_enter defense."""

    def __init__(self, conn, tmp_path, monkeypatch, mode, answer):  # noqa: F811
        self.conn = conn
        self.cfg, self.clock, self.engine, self.ctx = limited(conn, 20)
        self.clock.now = D - 60
        monkeypatch.setattr(time, "time", self.clock)
        root = tmp_path / "root"
        (root / "var/lib/swirlgate").mkdir(parents=True)
        (root / "var/lib/swirlgate/dnsmasq.leases").write_text("")
        self.ctx.sys_root = root
        self.table = {SRC: MAC}
        inside = next(n.device for n in self.ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
        real = mcp._helper

        def helper(c, v, *a):
            if v == "neighbours":
                return {"neighbours": [{"dev": inside, "address": ad, "mac": m, "state": "reachable"}
                                       for ad, m in self.table.items()]}
            if v == "neighbour-probe":
                return {"probed": True, "neighbours": []}
            return real(c, v, *a)
        monkeypatch.setattr(mcp, "_helper", helper)
        self.ch = RealFw(mode, "brain:test", NOW - 5000)
        self.ch.ceiling, self.ch.ctx, self.ch.conn_ = "defense", self.ctx, conn
        self.ch.leases_known = False
        self.p = Pipeline(owner_ms(Scripted(answer) if answer else None, protected=(TARGET,)), book=incidents.Book(),
                          save=False)
        self.inside = inside

    def isolate(self, minutes=10, flushed=(SRC,)):
        """The owner's isolate by the CLI; `forget_neighbours` deletes the entries of `flushed` (the real code path)."""
        rows = [{"dst": ad, "dev": self.inside, "lladdr": MAC, "state": ["REACHABLE"]} for ad in flushed]

        def run(cmd, *a, **kw):
            if cmd[:4] == ["ip", "-j", "neigh", "show"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(rows), "")
            if cmd[:3] == ["ip", "neigh", "del"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return self.engine.nft(cmd, *a, **kw)
        a = actions.add(self.conn, self.cfg, actions.ISOLATE, MAC, minutes, actor="root", reason="owner isolate",
                        run=run, now=self.clock.now)
        for ad in flushed:
            self.table.pop(ad, None)                          # flushed; the isolated device does not answer
        return a

    def hit(self, t, dated=None, host=SRC):
        self.clock.now = max(self.clock.now, D + t)
        self.p.book.add([severe(host, dated if dated is not None else D + t - 5, targets=(TARGET,), count=8)],
                        D + t - 1)
        rnd(self.p, self.ch, D + t)

    def about(self, sent, k=0, names=(SRC, MAC)):  # noqa: F811
        return [m for m in sent.msgs[k:] if "[brain]" in m[2] and any(n in m[2] + m[3] for n in names)]


MODES = ("management", "monitoring", "defense")
MODELS = {"no_model": None, "model_warn": WARN, "model_isolate": ISO_ADDR}


@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("late", ["next_round", "late300", "during"])
def test_nothing_on_the_phone_while_the_owners_isolation_holds(conn, sent, tmp_path, monkeypatch, mode, model,  # noqa: F811
                                                                    late):
    b = Box(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.clock.now = D - 3
    b.isolate()
    first = 300 if late == "late300" else 3
    b.hit(first, dated=D - 5)                                 # the alert dated BEFORE the isolate
    for i in range(1, 15):
        if late == "during" and i == 4:
            b.p.book.add([severe(SRC, D + first + 30 * i - 20, targets=(TARGET,), count=9)], D + first + 30 * i - 1)
        b.clock.now = D + first + 30 * i
        rnd(b.p, b.ch, D + first + 30 * i)
    said = b.about(sent)
    assert not [m for m in said if "NOT isolated" in m[2] or "should isolate" in m[3] or m[1] == "urgent"], \
        [(m[1], m[2]) for m in said]
    assert [t for t, a in b.ch.calls if t == "isolate_device"] == []
    inc = next(iter(b.p.book.incidents.values()))
    if MODELS[model] is not None:      # the verdict's refusal note; the rules' path writes none
        assert any("already isolated" in e["what"] for e in inc.log), [e["what"] for e in inc.log]


@pytest.mark.parametrize("model", list(MODELS))
@pytest.mark.parametrize("mode", MODES)
def test_after_the_hold_newer_evidence_is_acted_on(conn, sent, tmp_path, monkeypatch, mode, model):  # noqa: F811
    """The first look comes after the 5-minute isolation ended."""
    b = Box(conn, tmp_path, monkeypatch, mode, MODELS[model])
    b.clock.now = D - 3
    b.isolate(minutes=5)
    k = len(sent.msgs)
    b.table[SRC] = MAC                                        # free again: it answers ARP
    for t in (330, 360, 390):
        b.hit(t)
    iso = [a for t, a in b.ch.calls if t == "isolate_device" and a.get("mac") == MAC]
    told = [m for m in b.about(sent, k) if "NOT isolated" in m[2]]
    if mode == "defense" or MODELS[model] is not None or mode == "management":
        assert iso or told, [m[2] for m in sent.msgs[k:]]
    if not iso:
        assert len(told) == 1, [m[2] for m in sent.msgs[k:]]


def test_the_note_is_not_a_hold_for_another_address(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The device moves to another address during the hold: that address was never flushed: not held."""
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    a = b.isolate()
    assert actions.held_flushed(conn, SRC, b.clock.now).id == a.id
    assert actions.held_flushed(conn, NEW, b.clock.now) is None


def test_two_devices_an_attacker_answering_arp_on_the_address_is_not_silenced(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """Another device answers ARP for the flushed address: the firewall sees it there, so the note is not
    consulted and the message about the address goes."""
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.isolate()
    b.table[SRC] = MAC_A
    b.hit(30)
    assert [m for m in b.about(sent, names=(SRC, MAC_A)) if "NOT isolated" in m[2]]


def test_a_mac_with_several_flushed_addresses_holds_them_all(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    a = b.isolate(flushed=(SRC, NEW))
    assert actions.held_flushed(conn, SRC, b.clock.now).id == a.id
    assert actions.held_flushed(conn, NEW, b.clock.now).id == a.id


def test_the_note_survives_a_firewall_restart(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    a = b.isolate()
    fresh = db.connect()                                      # the console restarted: a new connection, the same file
    try:
        assert actions.held_flushed(fresh, SRC, b.clock.now).id == a.id
    finally:
        fresh.close()


def test_an_isolate_without_a_note_is_told_as_usual(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    a = b.isolate()
    db.set_setting(conn, f"isolate_addrs:{a.id}", "")         # no note: an isolate that kept no flushed addresses
    b.hit(3, dated=D - 5)
    assert [m for m in b.about(sent) if "NOT isolated" in m[2]]     # told, no crash


@pytest.mark.parametrize("end", ["release", "expiry"])
def test_the_note_is_ignored_once_the_isolation_ended(conn, sent, tmp_path, monkeypatch, end):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    a = b.isolate(minutes=5)
    if end == "release":
        actions.release(conn, a.id, actor="root", run=b.engine.nft, now=b.clock.now + 10)
        b.clock.now += 20
    else:
        b.clock.now += 400
    assert actions.held_flushed(conn, SRC, b.clock.now) is None


def test_the_firewalls_own_not_done_notice_uses_the_same_lookup(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.isolate()
    n = len(sent.msgs)
    brain_act._not_done_notice(conn, "brain:test", brain_act.BLOCK_IP, SRC, lambda: SRC, "the limit",
                               names=lambda: {SRC})
    assert sent.msgs[n:] == []
    brain_act._not_done_notice(conn, "brain:test", brain_act.BLOCK_IP, NEW, lambda: NEW, "the limit",
                               names=lambda: {NEW})
    assert len(sent.msgs[n:]) == 1


def test_the_incident_report_and_digest_do_not_say_not_isolated(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    from swirlagent import digest, incident_report
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.clock.now = D - 3
    b.isolate()
    b.hit(3, dated=D - 5)
    inc = next(iter(b.p.book.incidents.values()))
    text = incident_report.render(incident_report.plain(inc, D + 60), inc, False)
    assert "NOT isolated" not in text and "not isolated" not in text.lower().replace("is isolated", ""), text
    rows = digest.told_incidents(D + 60, b.p.book)
    assert "not isolated" not in json.dumps(rows).lower()



def test_the_notdone_notice_is_not_silenced_for_another_device_on_the_address(conn, sent, tmp_path,  # noqa: F811
                                                                              monkeypatch):
    """A (static) isolated by a person; B takes A's address and answers ARP; the brain's block_ip of the
    address is refused for the hourly limit: the firewall's own "NOT blocked" notice and its audit row must appear (the
    same rule as `mcp._about`: the neighbour table names another device, so the flushed-address note does not apply)."""
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.isolate()
    b.table[SRC] = MAC_A                                      # B answers on A's address
    b.engine.answers["neighbours"] = (0, {"neighbours": [{"dev": b.inside, "address": SRC, "mac": MAC_A,
                                                          "state": "reachable"}]})       # the root helper's table too
    for n in range(10, 40):                                   # the hour's limit fills
        try:
            run_tool("block_ip", b.ctx, address=f"203.0.113.{n}", reason=f"20251204-0{n}: other")
        except mcp.ToolError:
            break
    k = len(sent.msgs)
    with pytest.raises(mcp.ToolError):
        run_tool("block_ip", b.ctx, address=SRC, reason="20251204-001: rule")
    notes = [m for m in sent.msgs[k:] if SRC in m[2]]
    assert notes, [m[2] for m in sent.msgs[k:]]
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.notify.notdone' AND detail LIKE ?",
                        (f"block {SRC} |%",)).fetchone()[0] == 1       # a block_ip's key



def test_the_notdone_notice_stays_silent_for_the_isolated_static_device(conn, sent, tmp_path,  # noqa: F811
                                                                               monkeypatch):
    """The other side of the same rule: nothing answers on the flushed address (the isolated device cannot): held, so
    the firewall's own notice is not sent (as `mcp._about`)."""
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.isolate()
    b.engine.answers["neighbours"] = (0, {"neighbours": []})
    for n in range(10, 40):
        try:
            run_tool("block_ip", b.ctx, address=f"203.0.113.{n}", reason=f"20251204-0{n}: other")
        except mcp.ToolError:
            break
    k = len(sent.msgs)
    with pytest.raises(mcp.ToolError):
        run_tool("block_ip", b.ctx, address=SRC, reason="20251204-001: rule")
    assert [m for m in sent.msgs[k:] if SRC in m[2]] == []


def test_a_failed_note_never_turns_a_done_isolation_into_an_error(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The note is written after the COMMIT and the nft load; when it raises ("database
    is locked") the isolation stands, the caller gets it, and a later message about the address is told as usual."""
    import sqlite3
    b = Box(conn, tmp_path, monkeypatch, "management", None)

    def locked(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(db, "set_setting", locked)
    a = b.isolate()                                           # no error although the note could not be written
    assert a is not None and actions.live(conn, b.clock.now)[0].id == a.id
    assert any(MAC in (sc or "") for sc in b.engine.nft.scripts), "the ruleset has the element"
    monkeypatch.undo()
    assert actions.held_flushed(conn, SRC, b.clock.now) is None      # no note was written


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_a_fallback_cause_told_already_sends_no_second_urgent(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    """When the fallback's settle_rule says the cause was told, its NOT-done record must leave the look's list too
    (as backstop.run does), or the verdict's message sends a second urgent for it."""
    from swirlagent.signals import Signal
    b = Box(conn, tmp_path, monkeypatch, mode, WARN)
    b.ch.ceiling = mode                                       # the shadow mode: the rule's raise is refused
    b.p.model_state.owner.__init__  # noqa: B018 — the owner as built (no protected target hit below)
    urgent = 0
    for i in range(8):
        t = 60 * i
        b.p.book.add([severe(SRC, D + t - 5, targets=("192.168.10.30",), count=8 + 5 * i),
                      Signal("ids.spread", SRC, 5, {"inside_targets": 12 + i}, at=D + t - 5)], D + t - 1)
        for inc in b.p.book.incidents.values():
            inc.triaged_score = None                          # a new look each time
        b.clock.now = max(b.clock.now, D + t)
        k = len(sent.msgs)
        rnd(b.p, b.ch, D + t)
        urgent += len([m for m in b.about(sent, k) if m[1] == "urgent" and "NOT isolated" in m[2]])
    assert urgent == 1, urgent


def test_defense_with_the_limit_used_one_urgent(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The same in defense: the rule's isolate refused for the hourly limit (a passing cause, told once), 8 looks."""
    from swirlagent.signals import Signal
    b = Box(conn, tmp_path, monkeypatch, "defense", WARN)
    b.table[SRC] = MAC
    b.ch.leases_known = True
    b.ch.results["neighbours"] = {"neighbours": [{"address": SRC, "mac": MAC, "network": "lan", "state": "reachable"}]}
    for n in range(10, 40):                                   # other attackers fill the hour's limit
        try:
            run_tool("block_ip", b.ctx, address=f"203.0.113.{n}", reason=f"20251204-0{n}: other")
        except mcp.ToolError:
            break
    urgent = 0
    for i in range(8):
        t = 60 * i
        b.p.book.add([severe(SRC, D + t - 5, targets=("192.168.10.30",), count=8 + 5 * i),
                      Signal("ids.spread", SRC, 5, {"inside_targets": 12 + i}, at=D + t - 5)], D + t - 1)
        for inc in b.p.book.incidents.values():
            inc.triaged_score = None
        b.clock.now = max(b.clock.now, D + t)
        k = len(sent.msgs)
        rnd(b.p, b.ch, D + t)
        urgent += len([m for m in b.about(sent, k) if m[1] == "urgent" and "NOT isolated" in m[2]
                       and "[brain]" in m[2]])
    assert urgent <= 1, urgent


def test_the_digest_marks_a_verdict_held_incident_as_held(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The verdict's held line (from the firewall's refusal) must end with HELD_TAIL, full stop included, or the
    digest does not mark the incident held."""
    from swirlagent import digest
    b = Box(conn, tmp_path, monkeypatch, "management", ISO_ADDR)
    b.clock.now = D - 3
    b.isolate()
    b.clock.now = D + 3                                       # an attack on an unprotected host: the verdict's path only
    b.p.book.add([severe(SRC, D - 5, targets=("192.168.10.30",), count=8)], D + 2)
    rnd(b.p, b.ch, D + 3)
    inc = next(iter(b.p.book.incidents.values()))
    assert any("already isolated" in e["what"] for e in inc.log)
    [row] = [r for r in digest.told_incidents(D + 60, b.p.book) if r["incident"] == inc.id]
    assert "held" in row, (row, inc.urgent_told, inc.told, inc.acted, [m[2][:80] for m in sent.msgs])


def test_two_refusals_at_once_send_one_notice(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The notice's neighbour read runs outside the decision lock (it asks the root helper); the decision, the dedupe
    count and the send stay under it: two limit refusals for the same device at the same moment give ONE notice."""
    import threading
    b = Box(conn, tmp_path, monkeypatch, "management", None)
    b.isolate()
    for n in range(10, 40):
        try:
            run_tool("block_ip", b.ctx, address=f"203.0.113.{n}", reason=f"20251204-0{n}: other")
        except mcp.ToolError:
            break
    # The barrier only orders the two threads; its timeout is the bound on a regression that holds the lock over
    # the read (the second thread then never arrives), not a figure the test depends on: a loaded machine may start
    # the second thread far later than a few seconds.
    both = threading.Barrier(2, timeout=60)

    def seen_on(*a, **k):                                     # both threads have read the table before either counts
        both.wait()
        return {MAC_A}
    monkeypatch.setattr(brain_act, "_seen_on", seen_on)
    errs = []

    def one():
        # A request of the console has a connection of its own: one connection is not safe to read from two threads
        # at once (a read can come back empty), so each thread opens its own on the same database.
        own = db.connect()
        try:
            run_tool("block_ip", dataclasses.replace(b.ctx, conn=own), address=SRC, reason="20251204-001: rule")
        except mcp.ToolError as e:
            errs.append(str(e))
        except BaseException as e:                            # noqa: BLE001 — shown by the assertion below
            errs.append(f"{type(e).__name__}: {e}")
        finally:
            own.close()
    ts = [threading.Thread(target=one) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(90)
    assert not any(t.is_alive() for t in ts)
    notices = [(r[0], r[1]) for r in conn.execute(
        "SELECT action, detail FROM audit WHERE action = 'brain.notify.notdone'")]
    sent_notices = [m[2] for m in sent.msgs if f"NOT blocked {SRC}" in m[2]]
    assert len(errs) == 2 and all("actions an hour" in e for e in errs), errs
    assert len([n for n in notices if n[1].startswith(f"block {SRC} |")]) == 1, (notices, sent_notices, errs)
    assert len(sent_notices) == 1, (sent_notices, notices)

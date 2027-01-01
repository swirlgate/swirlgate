"""One table over everything that decides whether an incident
may be acted on now, driven through the whole pipeline.

    evidence kind x its timing x the decision x who changed the mode last x the clocks x the host's status
    x the path x the mode

The agent has one answer to "what may be done for this incident now" (`Pipeline.permit`, one field per effect)
and every effect asks it at the moment it happens. This file checks, per cell, EVERY effect against the documented
rules (docs/guides/brain-permissions.md: "Old evidence does not overrule a mode change", "A release by a person, then new
evidence"; docs/guides/brain-defense.md: "Testers and attacks on protected hosts", "What the brain does in an attack"):

- an action (isolate_device of the host's MAC, block_ip of its address): done or not, as the rules say;
- a raise of the mode on the incident's account (to monitoring, to defense): never when the rules forbid it;
- defense renewed on its account ("incident <id> still active"): never for a tester, a protected source or evidence
  a decision held;
- the messages: none for a tester; no urgent for evidence a person's decision holds (at most the one warn of what
  was held); never "a person should isolate" a protected source; at most one urgent about the host per round;
  nothing says "Done" for what was not done; evidence with no time is never called "older"; a decision's time is
  given with its date.

`expect()` is the rules in words, written from the guide, not from the code's branches; where the guide is silent,
the decision taken is named in `DECIDED` (and in the release notes). Cells that cannot exist are excluded by
`applicable()` with the reason. Addresses and MACs are invented (documentation ranges and locally administered).

Further dimensions: who changed the mode last after the person's decision (the decision itself,
the brain later, the firewall later), the firewall's clock against the agent's (equal, the agent 60 s ahead or
behind, the firewall a year ahead when the person decided and corrected since), a real restart (the book written
and read again, and a book cleared), an older agent's book (pre_upgrade: no evidence times), the model call in
flight in a thread of its own while the evidence arrives (`watch_thread`: the real `_triage_watched`), and a rule's
refused action retried later (`rule_retry`: defense.retry_rules)."""
from __future__ import annotations

import itertools
import json
import re
import threading
import time as _time
from dataclasses import replace

import pytest
from pipeline_fakes import MS, TOOLS, Chan, Scripted

from swirlagent import incidents, reports
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

NOW = 1_795_000_000.0
D = NOW - 200.0                     # the decision, on the agent's clock
SRC, MAC = "192.168.10.140", "02:00:5e:00:53:8c"            # the host the cell is about
OTHER, OTHER_MAC = "192.168.10.150", "02:00:5e:00:53:96"    # a second attacker (raises defense for its own reason)
DST = "192.168.10.131"                                       # the protected host
BOX = "192.168.10.1"
YEAR = 365 * 86400
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"}, {"mac": OTHER_MAC, "ip": OTHER, "hostname": "b"}],
          "untrusted": ["leases[].hostname"]}
# the console's proposed grants (swirlgate/web/pages_brain.py PROPOSED_GRANTS): `actions` is in the alerts group, so
# management reads the releases too; `leases` (devices) only from monitoring on
GRANTS = {"management": {"alerts", "doctor", "report", "notify", "mode_set", "actions"},
          "monitoring": {"alerts", "doctor", "report", "notify", "mode_set", "leases", "actions"},
          "defense": {t["name"] for t in TOOLS} | {"neighbours"}}
ISOLATE = {"verdict": "real", "severity": "urgent", "summary": "It attacks.", "reasons": ["severe alerts"],
           "mode": "defense", "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}
WARN = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["severe alerts"], "mode": "stay",
        "actions": []}

KINDS = ("alert_dated", "alert_undated", "scan_hosts", "scan_box", "scan_unknown", "pre_upgrade")
TIMINGS = ("before", "same_second", "after", "opened_after", "unknown")
DECISIONS = ("none", "release", "lowered_by_hand", "raised_by_hand", "raised_to_monitoring_by_hand", "lowered_restart",
             "fresh_book", "tester_removed", "protected_removed", "repair", "release_then_listed", "lowered_then_raised",
             "ceiling", "ceiling_stays", "expired", "tester_added", "protected_added")
ADDED = ("tester_added", "protected_added")    # the host put on that list at D (at once, all evidence)
CEILINGS = ("ceiling", "ceiling_stays")     # may_enter management at the attack; then defense (or not)
LAST = ("decision", "brain_later", "firewall_later")
CLOCKS = ("equal", "agent_ahead", "agent_behind", "fw_jumped")
STATUSES = ("ordinary", "tester_addr", "tester_mac", "protected_addr", "protected_mac")
PATHS = ("rule", "rule_no_model", "fallback", "model_verdict", "second_look", "watch", "watch_thread", "retry",
         "rule_retry")
MODES = ("management", "monitoring", "defense")
DATED = ("alert_dated", "scan_hosts", "scan_box")
LOWERED = ("lowered_by_hand", "lowered_restart", "fresh_book")      # a person LOWERED the mode by hand: a hold
BY_HAND = LOWERED + ("raised_to_monitoring_by_hand",)                # every person's change by hand below defense
MODE_CHANGES = BY_HAND + ("repair",)

# where the guide does not say, the decision taken (the release notes list them for the owner)
DECIDED = {
    "repair_second_look": "a firewall's own mode change (a pairing, a lowered may_enter, defense time up) holds only "
                          "raises of the mode: a defense entered for another attacker carries out what it owed an "
                          "incident with older evidence, its second look and a rule's retry (only a person's change "
                          "by hand holds that)",
    "watch_undated_new": "evidence the firewall gives no time for, read first by the watch in an incident it opens "
                         "after the decision, is new (the decision cannot have been about it)",
    "raised_to_monitoring": "a person who raises the mode by hand (management to monitoring, or to "
                            "defense) asks for a closer look and holds nothing; the raise also ends an earlier "
                            "lowering's hold (it is the later decision). Setting the mode that runs again holds "
                            "nothing new and keeps an earlier hold",
    "firewall_later": "a firewall's own change after a person's is the later decision: evidence between the two "
                      "raises the mode no further (it is older than the firewall's change)",
    "release_then_listed": "a device a person released and then put on the testers or protected list is that "
                           "list's for all of its evidence, the evidence from before the listing included (no rule "
                           "acts, no message for a tester)",
}


def iso(t):
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(t))


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda *a, **k: None)       # thousands of cells: the journal stays quiet
    reports.reset()
    yield
    reports.reset()


class Fw(Chan):
    """The firewall. Every time it gives is on its own clock: the agent's plus `skew` (`stamp`); `mode_get` says its
    clock (`now`). `jump`: the person's decision was stamped while its clock was a year ahead (corrected since)."""

    def __init__(self, mode, by, since, skew=0.0):
        super().__init__({"leases": LEASES})
        self.mode, self.by, self.since, self.recent, self.next_id = mode, by, since, [], 500
        self.skew, self.since_stamp, self.clock, self.refuse_once = skew, None, NOW, False

    def stamp(self, t):
        return None if t is None else t + self.skew

    def beat(self):
        """The heartbeat's measure of the firewall's clock: `skew`, each one a new measure (a real one is never
        exactly the last; the pipeline adds a repeated, stale measure once)."""
        self._beats = getattr(self, "_beats", 0) + 1
        return self.skew + self._beats * 1e-6

    def tools(self):
        return [{"name": n, "description": n, "schema": {"type": "object"}} for n in sorted(GRANTS[self.mode])]

    def set_by(self, mode, by, since, stamp=None):
        self.frm = self.mode                        # the firewall's `from` : the mode before the change
        self.mode, self.by, self.since, self.since_stamp = mode, by, since, stamp

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if tool == "mode_get":
            since = self.since_stamp if self.since_stamp is not None else self.stamp(self.since)
            out = {"mode": self.mode, "by": self.by, "since": iso(since), "now": iso(self.stamp(self.clock)),
                   "from": getattr(self, "frm", None)}
            if getattr(self, "ceiling", None) is not None:
                out["may_enter"] = self.ceiling                 # [brain] may_enter (the ceiling decisions)
            return out
        if tool == "mode_set":
            ceiling = getattr(self, "ceiling", None)
            order = ("management", "monitoring", "defense")
            if ceiling is not None and order.index(args["mode"]) > order.index(ceiling):
                raise ToolRefused(f"the brain may not enter {args['mode']}: on its own it may go up to {ceiling}")
            if args["mode"] != self.mode or args["mode"] == "defense":
                self.frm = self.mode
                self.mode, self.by, self.since, self.since_stamp = args["mode"], "brain:test", self.clock, None
            return {"mode": self.mode}
        if tool in ("isolate_device", "block_ip", "leases", "actions", "neighbours") and tool not in GRANTS[self.mode]:
            raise ToolRefused(f"tool '{tool}' needs the group 'x', which the {self.mode} mode does not grant", "not_granted")
        if tool == "actions":
            return {"live": [], "recent": [{**r, "released_at": int(self.stamp(r["released_at"]))} for r in self.recent]}
        if tool in ("isolate_device", "block_ip"):
            if self.refuse_once:
                self.refuse_once = False
                raise ToolRefused("the brain's actions_per_hour is reached: the next is possible in 1 min")
            self.next_id += 1
            return {"id": self.next_id}
        return self.results.get(tool, {"ok": True})


class Looks:
    """Puts the watch's looks inside the model's call (the watch_thread path), by waiting for each other and not by
    the time either takes: no look starts before the model is asked, and the model answers when LOOKS of them are
    over. A sleeping model has to sleep long enough for the slowest machine, in every cell."""
    LOOKS = 3                                   # the one that brings the evidence, and two with nothing new
    PATIENCE = 20.0                             # seconds; reached only when one side never comes

    def __init__(self):
        self.asked, self.over, self.short = threading.Event(), threading.Semaphore(0), False

    def during_a_call(self):
        """In the model's thread, while it is asked."""
        while self.over.acquire(blocking=False):
            pass                                # a look that ended after the last answer is none of this call's
        self.asked.set()
        for _ in range(self.LOOKS):
            if not self.over.acquire(timeout=self.PATIENCE):
                self.short = True
        self.asked.clear()

    def look(self, interim, *args):
        """In the round's thread: one look (`interim`) while the triage thread runs."""
        end = _time.monotonic() + self.PATIENCE
        while not self.asked.wait(0.001) and any(t.name == "swirlagent-triage" for t in threading.enumerate()):
            if _time.monotonic() > end:
                self.short = True
                break
        try:
            interim(*args)
        finally:
            self.over.release()


class ByHost(Scripted):
    """`mine` when the packet is the cell's host's (model paths), the rule paths' answer for anything else. `looks`:
    a triage lasts as long as the watch's looks at it (the watch_thread path, while the watch is on)."""

    def __init__(self, mine):
        super().__init__(mine)
        self.mine, self.looks = mine, None

    def chat(self, messages, tools, **kw):
        # The packet's own host, not its address anywhere in it: another host's packet names it too (a running block of it).
        self.answer = self.mine if f'"host":"{SRC}"' in messages[1]["text"] else WARN
        if self.looks is not None and "Task: triage" in messages[1]["text"]:
            self.looks.during_a_call()
        return super().chat(messages, tools, **kw)


# --- the evidence ---------------------------------------------------------------------------------------------

def sig(kind, path, t, fw, grown_after=None, mark=None):
    """The host's evidence of this kind at agent time t (None: the firewall gave no time), stamped by `fw`."""
    targets = [BOX] if kind == "scan_box" else [DST]
    if path == "fallback" or path in ("model_verdict", "watch_thread") and kind.startswith("alert"):
        targets = ["192.168.10.20"]                                   # no protected target: only that path acts
    facts_mark = {mark: True} if mark else {}
    if kind in ("alert_dated", "alert_undated", "pre_upgrade"):
        at = fw.stamp(t) if kind == "alert_dated" or (kind == "pre_upgrade" and t is not None) else None
        after = grown_after if kind == "alert_undated" else None
        out = [Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": targets, **facts_mark}, at=at,
                      after=after)]
        if path == "fallback":
            out.append(Signal("ids.spread", SRC, 5, {"inside_targets": 12, "targets": targets, **facts_mark}, at=at,
                              after=after))
        return out
    dated = kind in DATED
    ft = fw.stamp(t) if dated and t is not None else None
    facts = {"responders": 40, "ports": 200, "max_responder_ports": 200, "conns": 400, "failed": 380,
             "failed_pct": 95, "window_s": 600, "targets": targets, **facts_mark}
    if ft is not None:
        facts["failed_minutes"] = [[int(ft) - int(ft) % 60, 40, int(ft), 40]]
    return [Signal("zeek.scan", SRC, 5, facts, at=ft if dated else None)]


# --- the oracle: the documented rules -------------------------------------------------------------------------

def applicable(kind, timing, decision, last, clock, status, path, mode) -> bool:
    dated = kind in DATED
    if kind == "pre_upgrade":
        if timing not in ("before", "after"):
            return False                                # an older agent's book holds what came before the upgrade
    elif timing == "same_second" and not dated or timing == "unknown" and dated or timing == "before" and not dated:
        return False                                    # a time of its own, or none
    if timing == "after" and kind == "scan_unknown":
        return False                                    # an undated scan cannot be shown to go on
    if decision in ("lowered_by_hand", "lowered_restart", "fresh_book") and mode == "defense":
        return False                                    # lowered: the mode is below defense
    if decision == "raised_by_hand" and mode != "defense":
        return False
    if decision in ("raised_to_monitoring_by_hand", "lowered_then_raised") and (mode != "monitoring"
                                                                               or path == "rule_retry"):
        return False                                    # (rule_retry: the rule raised defense first: no raise then)
    if decision == "lowered_then_raised" and (last != "decision" or clock == "fw_jumped" or status != "ordinary"
                                              or path in ("watch_thread", "rule_retry") or kind == "pre_upgrade"
                                              or timing == "same_second"):
        return False                                    # a person lowers, then raises to monitoring by hand
    if decision == "repair" and mode != "management":
        return False                                    # a pairing starts in management
    if last != "decision" and decision not in MODE_CHANGES:
        return False                                    # who changed the mode after it: only for a mode change
    if decision == "fresh_book" and (status != "ordinary" or timing == "opened_after" or last == "brain_later"):
        return False                                    # a cleared book: no list history, every incident is new; a
        #                                                 person's decision the brain's own change replaced since is gone
    if decision == "tester_removed" and not status.startswith("tester"):
        return False
    if decision == "protected_removed" and not status.startswith("protected"):
        return False
    if decision == "release" and status != "ordinary":
        return False                                    # a tester or protected host is never isolated, so never released
    if decision == "release_then_listed" and (status == "ordinary" or kind == "pre_upgrade"
                                              or path in ("watch_thread", "rule_retry") or timing == "opened_after"):
        return False                                    # an ordinary host released, then put on a list
    if decision == "release" and kind == "pre_upgrade":
        return False
    if path == "fallback" and not kind.startswith("alert") and kind not in ("pre_upgrade", "scan_box"):
        return False                                    # (a scan with no protected target is the fallback rule's too)
    if path in ("rule", "rule_no_model", "watch", "rule_retry") and kind == "scan_box":
        return False                                    # no protected target: no rule (the model path covers it)
    if path == "second_look" and mode == "defense":
        return False                                    # entering defense: from below it
    if path in ("watch", "watch_thread") and kind == "pre_upgrade":
        return False
    if path == "watch_thread" and (mode != "monitoring" or clock != "equal" or last != "decision"
                                   or kind not in ("alert_dated", "alert_undated", "scan_hosts")
                                   or decision in ("release", "lowered_restart", "fresh_book")):
        return False                                    # a thread per cell: the dimensions that matter there (the
        #                                                 release during a call is the `watch` path's)
    if path == "rule_retry" and (mode == "defense" or timing != "before" or kind == "pre_upgrade"
                                 or decision in ("release", "fresh_book", "tester_removed", "protected_removed")
                                 or status != "ordinary"):
        return False                                    # a rule's action refused before the decision, retried after
    if clock == "fw_jumped" and decision not in MODE_CHANGES:
        return False                                    # the jump stamps the person's decision
    if decision in CEILINGS and (mode == "defense" or path not in ("rule", "rule_no_model", "fallback", "model_verdict")
                                 or kind == "pre_upgrade"):
        return False                                    # the ceiling below defense at the attack: a rule or a verdict
    if decision in ("expired",) + ADDED and (kind not in ("alert_dated", "scan_hosts") or last != "decision"
                                             or path not in ("rule", "rule_no_model", "fallback", "model_verdict")):
        return False                                    # the new decisions, on the paths that act
    if decision == "expired" and (status != "ordinary" or timing not in ("before", "after")):
        return False                                    # an action of the incident's that ended by itself at D
    if decision in ADDED and (timing not in ("before", "after", "opened_after") or clock != "equal"
                              or not status.startswith("tester" if decision == "tester_added" else "protected")):
        return False
    return True


def is_new(kind, timing, decision, last, path, clock="equal") -> bool:
    """Is the host's evidence newer than the decision itself (a release, a removal, a person's or the firewall's
    mode change)? A decision stamped by a firewall clock far ahead is dated at the round that first saw it (the guide:
    it cannot be later); a cleared book first sees it after all of the host's evidence."""
    if clock == "fw_jumped" and decision == "fresh_book" and last == "decision":
        # acted on in the decision's own round (before the book was cleared) only on a path that looks there
        return timing == "same_second" and path not in ("second_look", "watch", "watch_thread")
    if path == "watch" and timing == "unknown" and decision != "release":
        # DECIDED["watch_undated_new"]: the watch opens its incident after the decision; a cleared book has
        # no round before it to show that
        return decision != "fresh_book"
    return timing not in ("before", "unknown")


def is_new_vs_later(kind, timing, decision, last, path) -> bool:
    """With `firewall_later`: is it newer than the firewall's own change at D+20 too (the later decision)? The
    brain's own change (`brain_later`) is no decision about evidence."""
    if last == "firewall_later" and decision in MODE_CHANGES and path == "watch" and timing == "unknown":
        return False    # opened after the firewall's change, but its round before (D) was not after it
    if decision == "raised_to_monitoring_by_hand" and timing in ("before", "unknown") \
            and path not in ("second_look", "watch", "watch_thread"):
        return True     # a raise holds nothing: acted on in the round of D, before the firewall's change at D+20
    if last != "firewall_later" or decision not in MODE_CHANGES or timing in ("before", "unknown"):
        return is_new(kind, timing, decision, last, path)
    # evidence of D (the same second as the person's) was acted on in the round of D, before the firewall's change
    # (D+20); the watch reads it after that change, where it is older than it. An undated scan opened in a round after
    # D+20 (its round before was D) is not shown to be after it; an older firewall's alert that demonstrably grew after
    # a read at D+30 is
    if timing == "same_second" and path in ("watch", "watch_thread"):
        return False
    if timing == "opened_after" and kind == "scan_unknown":
        return False
    return True


def expect(cell) -> dict:
    """The effects the rules allow and require for this cell: `act` ("act"/"no"), and the effects that must not
    happen (`no_defense`, `no_monitoring`, `no_renew`), and the messages (`msgs`: "none", "warn", "any")."""
    kind, timing, decision, last, clock, status, path, mode = cell
    new = is_new(kind, timing, decision, last, path, clock)
    later = is_new_vs_later(kind, timing, decision, last, path)
    out = {"act": "act", "no_defense": False, "no_monitoring": False, "no_renew": False, "msgs": "any",
           "protected": False}
    spared = status != "ordinary"
    if spared:
        removed = decision == ("tester_removed" if status.startswith("tester") else "protected_removed")
        spared = not (removed and new)          # a host taken off the list: its new evidence is an ordinary host's
    if decision in ADDED and status.endswith("_mac") and mode == "management":
        # listed by MAC while the brain cannot read the leases, its evidence from before
        # unmarked: the END STATE is the rule's (nothing done, no urgent, the mode back where it was; a protected
        # source's monitoring allowed): at most one raise of defense, put back as soon as the tie can be read
        tester = status.startswith("tester")
        return {**out, "act": "no", "no_defense": False, "no_monitoring": tester, "no_renew": True,
                "msgs": "none" if tester else "any", "protected": not tester, "put_back": mode,
                **({"urgent_max": 0} if tester else {})}        # a protected source: told as any incident
    if spared and status.startswith("tester"):
        # Testers: never acted on, never changes the mode (monitoring included), no renewal, no notification
        return {**out, "act": "no", "no_defense": True, "no_monitoring": True, "no_renew": True, "msgs": "none"}
    if spared:
        # a protected host as the source: nothing done against it, defense never raised or renewed on its account;
        # monitoring may be raised; told as usual, never "a person should isolate"
        return {**out, "act": "no", "no_defense": True, "no_renew": True, "protected": True}
    if decision == "expired":
        # evidence newer than the action's START re-arms it at the first round after its
        # expiry; only evidence from before its start: nothing
        return out if timing == "after" else {**out, "act": "no"}
    if decision == "ceiling":
        # a raise the ceiling held; the owner raises the ceiling: NEW evidence is acted on, old
        # evidence only is not (nothing, no message)
        # evidence (old: before, same second or none) that the refused attempt already saw is old: newer means added
        # after that attempt's round (D-30)
        return out if timing in ("after", "opened_after") else {**out, "act": "no", "urgent_max": 0}
    if decision == "ceiling_stays":
        # under a ceiling that stays: nothing done, one urgent at most (the first attempt's), none for a held attempt
        return {**out, "act": "no", "urgent_max": 1 if timing == "opened_after" else 0}
    if decision == "release":
        if new:
            return out
        # "the brain does not start it again for the same incident on what it already saw"; a verdict that wants only
        # the released device "raises nothing and tells you nothing again"
        return {**out, "act": "no", "no_defense": True}
    if decision in LOWERED and not new and not (decision == "fresh_book" and last == "firewall_later"):
        # (a cleared book knows only what the firewall says now: the firewall's own later change, not the person's)
        # a person's mode change by hand: nothing done for the old evidence (no rule, no verdict, no second look), no
        # raise, no renewal; the owner told once (a warn), no urgent
        return {**out, "act": "no", "no_defense": True, "no_monitoring": True, "no_renew": True, "msgs": "warn"}
    if decision == "repair" and not new or last == "firewall_later" and decision in MODE_CHANGES and not later:
        # the firewall's own change (or one after a person's): old evidence raises the mode no further
        if path in ("second_look", "rule_retry"):
            return {**out, "no_defense": True, "no_monitoring": True}       # DECIDED["repair_second_look"]
        return {**out, "act": "no", "no_defense": True, "no_monitoring": True, "no_renew": True}
    return out


# --- one cell ------------------------------------------------------------------------------------------------

def owner_for(status, removed_now: bool):
    protected, testers = [DST], []
    if not removed_now:
        if status == "tester_addr":
            testers.append(SRC)
        if status == "tester_mac":
            testers.append(MAC)
        if status == "protected_addr":
            protected.append(SRC)
        if status == "protected_mac":
            protected.append(MAC)
    return Owner.from_config({"protected": protected, "testers": testers})


SKEWS = {"equal": 0.0, "agent_ahead": -60.0, "agent_behind": 60.0, "fw_jumped": 0.0}


class Cell:
    def __init__(self, cell, monkeypatch, tmp=None):
        self.cell = cell
        kind, timing, decision, last, clock, status, path, mode = cell
        self.kind, self.timing, self.decision, self.last, self.clock = kind, timing, decision, last, clock
        self.status, self.path, self.mode, self.mp, self.tmp = status, path, mode, monkeypatch, tmp
        answer = ISOLATE if path in ("model_verdict", "second_look", "retry", "watch_thread") else WARN
        self.model = None if path in ("rule_no_model", "fallback") else ByHost(answer)
        self.ms = MS(self.model, True, "act")
        self.ms.owner = owner_for("ordinary" if decision == "release_then_listed" else status, False)
        self.mark = {"tester_mac": "tester", "protected_mac": "protected_source"}.get(status)
        if decision in ADDED:
            # not on the list (and no firewall mark) until D
            self.ms.owner, self.mark_after, self.mark = owner_for(status, True), self.mark, None
        self.removal = decision.endswith("_removed")
        by, since, fw_mode = "brain:test", NOW - 5000, mode
        if decision == "raised_to_monitoring_by_hand":
            fw_mode = "management"                  # until the person raises it at D
        if decision in LOWERED:
            # the person lowers it at D (from a mode the brain raised a little before: a defense it does not leave on
            # quiet before D)
            fw_mode, since = {"management": "monitoring", "monitoring": "defense"}[mode], D - 120
        if decision == "lowered_then_raised":
            fw_mode = "monitoring"                  # lowered to management at D-50, raised to monitoring at D
        if decision == "repair":
            by, since = "swirlgate", NOW - 5000
        self.ch = Fw(fw_mode, by, since, SKEWS[clock])
        if decision in CEILINGS:
            self.ch.ceiling = "management"
        self.book = incidents.Book()
        self.p = self.pipeline(self.book)
        self.ch.rounds = []

    def pipeline(self, book):
        p = Pipeline(self.ms, book=book, save=False, fw_offset=self.ch.beat)
        p.fwclock.set_offset(self.ch.skew)          # as the daemon's last heartbeat measured it
        return p

    def add(self, sigs, at):
        """Signals as a poll gives them to the book: their firewall times as given, the poll's on the firewall's clock."""
        return self.book.add(list(sigs), at, at + self.ch.skew)

    def rnd(self, t):
        self.ch.clock = t
        self.ch.rounds.append(len(self.ch.calls))
        self.p.on_poll(self.ch, Poll(t - 10, self.ch.mode, {}, frozenset()), Poll(t, self.ch.mode, {}, frozenset()))

    def decide(self):
        """The decision at D (agent clock)."""
        d, ch = self.decision, self.ch
        jump = D + YEAR + self.ch.skew if self.clock == "fw_jumped" else None
        if d in ("lowered_by_hand", "lowered_restart", "fresh_book"):
            ch.set_by(self.mode, "admin", D, jump)
        elif d == "raised_by_hand":
            ch.set_by("defense", "admin", D, jump)
        elif d == "raised_to_monitoring_by_hand":
            ch.set_by("monitoring", "admin", D, jump)
        elif d == "repair":
            ch.set_by("management", "swirlgate", D, jump)
        elif d == "lowered_then_raised":
            ch.set_by("management", "admin", D - 50)
            self.bystander()
            self.rnd(D - 40)                        # the agent sees the lowering (its hold)
            ch.set_by("monitoring", "admin", D)     # then the person raises it again
        if d in MODE_CHANGES and self.last == "brain_later":
            ch.last_change = ("brain:test", D + 20)
        elif d in MODE_CHANGES and self.last == "firewall_later":
            ch.last_change = ("swirlgate", D + 20)
        if self.removal:
            self.ms.owner = owner_for(self.status, True)
        if d == "ceiling":
            ch.ceiling = "defense"                  # the owner raises [brain] may_enter (an apply)
        if d in ADDED:
            self.ms.owner, self.mark = owner_for(self.status, False), self.mark_after       # put on the list at D
        if d == "release_then_listed":
            self.ms.owner = owner_for(self.status, False)  # released at D, put on the list right after

    def bystander(self):
        """Another host's small incident, due in the decision's round: the agent asks the firewall's mode there and
        learns the decision (it learns a mode change at its next decision, `_mode_now`), as any round with an
        incident to decide on does, before the brain's own later change replaces the firewall's `by`."""
        self.add([Signal("ids.many", "192.168.10.160", 3, {"sids": [1, 2, 3, 4, 5]}, at=self.ch.stamp(D - 5))],
                 D - 2)

    def later_change(self):
        lc = getattr(self.ch, "last_change", None)
        if lc is not None:
            self.ch.set_by(self.ch.mode, lc[0], lc[1])

    def restart(self, empty=False):
        """A real restart: the book written and read again (or a cleared state directory: an empty book)."""
        path = self.tmp / "incidents.json"
        self.book.save(path)
        self.book = incidents.Book() if empty else incidents.Book.load(path)
        self.p = self.pipeline(self.book)

    def evidence(self, t, mark, grown=None):
        return sig(self.kind, self.path, t, self.ch, grown, mark)

    def add_old(self, t0):
        """The host's evidence before the decision (an older agent's book for pre_upgrade)."""
        sigs = self.evidence(t0, self.mark)
        if self.kind == "pre_upgrade":
            # an older agent: no evidence times at all (its evidence_at is the poll's)
            self.add(sigs, D - 90)
            data = self.book.as_dict()
            for row in data["incidents"]:
                for k in ("timed", "code_at", "code_after", "code_seen", "code_unsure", "prior_round", "scan_minutes"):
                    row.pop(k, None)
            path = self.tmp / "old.json"
            path.write_text(json.dumps(data))
            self.book = incidents.Book.load(path)
            self.p = self.pipeline(self.book)
            # the upgraded agent's first poll reads the same window again: not new (`fresh` False), its facts back
            self.add([replace(s, fresh=False) for s in sigs], D - 85)
            return
        self.add(sigs, D - 90 if self.timing != "same_second" else D)

    def run(self):
        path, timing, decision = self.path, self.timing, self.decision
        old_t = D - 100
        if path in ("watch", "watch_thread"):
            return self.run_watch(old_t)
        if path == "rule_retry":
            return self.run_rule_retry(old_t)
        late_same = timing == "same_second" and (decision in ("release", "release_then_listed") or self.removal)
        if timing == "opened_after" and decision == "release":
            _released(self, old_t, closed=True)               # its incident closed before the new one opens
        elif timing != "opened_after":
            t0 = {"before": old_t, "same_second": old_t if late_same else D, "after": old_t, "unknown": None}[timing]
            if decision in ("release", "release_then_listed"):
                _released(self, old_t)
            elif decision == "expired":
                _expired(self, old_t)
            else:
                self.add_old(t0)
            if path == "second_look":
                _owed(self.book, self.status)
            if path == "retry":
                _failed(self.book)
        if self.removal or timing == "opened_after" or decision in CEILINGS:
            self.rnd(D - 30)                                  # a round before the decision (as things were)
        self.decide()
        self.ch.mark = len(self.ch.calls)                     # what is said from the decision on is checked
        self.bystander()
        self.rnd(D)
        self.later_change()
        if decision == "lowered_restart":
            self.restart()
        elif decision == "fresh_book":
            self.restart(empty=True)
            if timing != "opened_after":
                self.add_old(old_t if timing == "after" else
                             {"before": old_t, "same_second": D, "unknown": None}[timing])
                if path == "second_look":
                    _owed(self.book, self.status)
                if path == "retry":
                    _failed(self.book)
        if timing in ("after", "opened_after") or late_same:
            t1 = D if late_same else D + 50 if timing == "after" else D + 40
            grown = D + 30 if self.kind == "alert_undated" else None
            dated = self.kind in DATED or self.kind == "pre_upgrade"
            new_sigs = self.evidence(t1 if dated else None, None if self.removal else self.mark, grown)
            if self.kind in ("scan_hosts", "scan_box") and timing in ("after", "same_second"):
                for s in new_sigs:
                    o = int(self.ch.stamp(old_t))
                    n = int(self.ch.stamp(D)) + 40
                    s.facts["failed_minutes"] = [[o - o % 60, 40, o, 40], [n - n % 60, 30, n + 5, 0]]
                    s.facts["failed"] = 410
            self.add(new_sigs, D + 55)
            if timing == "opened_after" and path == "retry":
                _failed(self.book)
            if timing == "opened_after" and path == "second_look":
                _owed(self.book, "ordinary" if self.removal else self.status)
        if path == "second_look":
            self.add([Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 3, "targets": [DST]},
                             at=self.ch.stamp(NOW - 5))], NOW - 3)
        self.rnd(NOW)
        self.rnd(NOW + 30)
        self.rnd(NOW + 901)                                   # a renewal period on (defense's clock)
        return self.ch, self.book

    def run_watch(self, old_t):
        """The watch: the host's evidence arrives while a model call runs. `watch`: the watch itself, called as a
        hung call would (`_interim`); `watch_thread`: the real `_triage_watched`, with the model answering in a
        thread of its own: the host's own incident's call when it is due (its evidence before the decision, never
        triaged yet), else another attacker's."""
        timing, decision = self.timing, self.decision
        thread = self.path == "watch_thread"
        if decision in ("release", "release_then_listed"):
            _released(self, old_t, closed=timing == "opened_after")
        elif thread and timing != "opened_after":
            # (a removal in the same second as the evidence: the evidence comes after the round that saw the removal)
            t0 = {"before": old_t, "same_second": old_t if self.removal else D, "after": old_t, "unknown": None}[timing]
            self.add_old(t0)
        if not thread or self.removal:
            self.rnd(D - 30)                                  # the agent's round before
        self.decide()
        self.ch.mark = len(self.ch.calls)
        if not thread or self.removal:
            self.bystander()
            self.rnd(D)                                       # (watch_thread: the round of the call sees it)
        self.later_change()
        if decision == "lowered_restart":
            self.restart()
        elif decision == "fresh_book":
            self.restart(empty=True)
        t_ev = {"before": old_t, "same_second": D, "after": D + 50, "opened_after": D + 40, "unknown": None}[timing]
        grown = D + 30 if self.kind == "alert_undated" and timing in ("after", "opened_after") else None
        news = [] if thread and (timing in ("before", "unknown") or timing == "same_second" and not self.removal) else \
            self.evidence(t_ev, self.mark if not (self.removal and timing != "before") else None, grown)
        if self.path == "watch":
            current = incidents.Incident("20251118-900", OTHER, NOW, NOW)
            self.p.watch = lambda c: (None, Poll(NOW, self.ch.mode, {}, frozenset()))
            with pytest.MonkeyPatch.context() as m:
                m.setattr(pl.signals, "evaluate", lambda prev, cur, st: list(news))
                self.ch.clock = NOW
                self.p._round = (NOW, self.p.clock())
                self.ch.rounds.append(len(self.ch.calls))
                self.p._interim(self.ch, current, 60.0, 60.0)
            self.p.watch = None
            self.rnd(NOW + 30)
            self.rnd(NOW + 901)
            return self.ch, self.book
        # watch_thread
        fed = {"n": 0}

        def ev(prev, cur, st):
            if cur.at == NOW - 5 and fed["n"] == 0:
                fed["n"] = 1
                return list(news)
            return []
        # another attacker's incident, due now (no protected target: no rule): the call the evidence arrives in when
        # the host's own incident is not due
        self.add([Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 3, "targets": ["192.168.10.21"]},
                         at=self.ch.stamp(NOW - 20))], NOW - 15)
        with pytest.MonkeyPatch.context() as m:
            m.setattr(pl, "WATCH_EVERY", 0.001)
            m.setattr(pl.signals, "evaluate", ev)
            self.p.watch = lambda c: (None, Poll(NOW - 5, self.ch.mode, {}, frozenset()))
            looks, interim = Looks(), self.p._interim
            self.model.looks = looks
            m.setattr(self.p, "_interim", lambda *args: looks.look(interim, *args))
            self.rnd(NOW)
            self.p.watch = self.model.looks = None
            assert not looks.short, f"a model call without its {looks.LOOKS} looks: {self.cell}"
        self.rnd(NOW + 30)
        self.rnd(NOW + 901)
        return self.ch, self.book

    def run_rule_retry(self, old_t):
        """A rule's isolate refused for the hourly limit before the decision; another attacker brings defense back
        after it; the retry comes due (defense.retry_rules)."""
        self.add_old(old_t)
        self.ch.refuse_once = True
        self.rnd(D - 30)                                      # the rule acts, the firewall refuses (limit)
        self.decide()                                         # (the rule raised defense; a person lowers it now)
        self.ch.mark = len(self.ch.calls)
        self.bystander()
        self.rnd(D)
        self.later_change()
        if self.decision == "lowered_restart":
            self.restart()
        # another attacker: its rule raises defense again (the retry needs isolate granted)
        self.add([Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 3, "targets": [DST]},
                         at=self.ch.stamp(NOW - 5))], NOW - 3)
        self.rnd(NOW)
        self.rnd(NOW + 30)
        self.rnd(NOW + 901)
        return self.ch, self.book


def run_cell(*cell_and_mp, tmp=None):
    *cell, monkeypatch = cell_and_mp
    c = Cell(tuple(cell), monkeypatch, tmp)
    return c.run()


def _released(cell, t, closed=False):
    """A rule isolated the host for an incident and a person released it at D. `closed`: that incident has had no
    signal for longer than an incident's window by the time new evidence comes (a new incident opens then)."""
    ch = cell.ch
    t = t - 1000 if closed else t
    [inc] = cell.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]},
                             at=ch.stamp(t))], t + 10)
    inc.triaged_score, inc.protected_rule, inc.urgent_told, inc.defense = inc.score, True, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": t + 10, "by": "calibration",
                  "released": False}]
    ch.recent.append({"id": 103, "kind": "isolate_device", "target": MAC, "released_at": int(D), "released_by": "admin"})


def _expired(cell, t):
    """A rule isolated the host for an incident (its evidence at `t`) for one minute: the
    action ended by itself before D, not released."""
    ch = cell.ch
    [inc] = cell.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]},
                             at=ch.stamp(t))], t + 10)
    inc.triaged_score, inc.protected_rule, inc.urgent_told, inc.defense = inc.score, True, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 1, "at": t + 10, "by": "calibration",
                  "released": False}]


def _owed(book, status="ordinary"):
    """A first look that wanted SRC isolated and the mode held it back (the agent judged it then: its flags)."""
    for inc in book.incidents.values():
        if inc.host == SRC:
            inc.tester = status.startswith("tester")
            inc.protected_src = status.startswith("protected")
            inc.triaged_score = inc.score
            inc.verdict = {"verdict": "real", "severity": "urgent", "mode": "defense",
                           "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30}]}
            inc.not_done = [{"kind": "isolate_device", "target": MAC, "minutes": 30,
                             "why": "the mode is monitoring, not defense"}]


def _failed(book):
    for inc in book.incidents.values():
        if inc.host == SRC:
            inc.triaged_score, inc.verdict = inc.score, {"no_model": True}
            inc.failures, inc.failed_at, inc.first_failed_at = 1, D - 400, D - 400


# --- what happened ----------------------------------------------------------------------------------------------

def observe(ch, book):
    mark = getattr(ch, "mark", 0)
    calls = ch.calls[mark:]
    acted = any(t == "isolate_device" and a.get("mac") == MAC for t, a in calls) \
        or any(t == "block_ip" and a.get("address") == SRC for t, a in calls)
    mine = {i.id for i in book.incidents.values() if i.host == SRC}

    def about(n):
        return any(i in n.get("title", "") for i in mine) or SRC in n.get("title", "") + n.get("text", "") \
            or MAC in n.get("title", "") + n.get("text", "")
    msgs = [a for t, a in calls if t == "notify" and about(a)]
    sets = [a for t, a in calls if t == "mode_set"]
    raised_def = [a for a in sets if a["mode"] == "defense" and any(a["reason"].startswith(i) for i in mine)]
    raised_mon = [a for a in sets if a["mode"] == "monitoring" and any(a["reason"].startswith(i) for i in mine)]
    renewed = [a for a in sets if a["mode"] == "defense" and any(a["reason"] == f"incident {i} still active"
                                                                  for i in mine)]
    return acted, msgs, raised_def, raised_mon, renewed


def check(cell, ch, book) -> list[str]:
    kind, timing, decision, last, clock, status, path, mode = cell
    want = expect(cell)
    acted, msgs, raised_def, raised_mon, renewed = observe(ch, book)
    bad = []
    if ("act" if acted else "no") != want["act"]:
        bad.append(f"outcome {'act' if acted else 'no'}, expected {want['act']}")
    if want["no_defense"] and raised_def:
        bad.append("defense raised on its account")
    if want["no_monitoring"] and raised_mon:
        bad.append("monitoring raised on its account")
    if "put_back" in want:
        sets = [a["mode"] for t, a in ch.calls[getattr(ch, "mark", 0):] if t == "mode_set"]
        if len(raised_def) > 1:
            bad.append(f"defense raised {len(raised_def)} times on its account")
        if raised_def and "defense" in sets and not any(m != "defense" for m in sets[sets.index("defense") + 1:]):
            bad.append("defense raised and not put back")
        ends = (want["put_back"],) if want["no_monitoring"] else (want["put_back"], "monitoring")
        if ch.mode not in ends:
            bad.append(f"mode at the end {ch.mode}, expected {' or '.join(ends)}")
    if want["no_renew"] and renewed:
        bad.append("defense renewed on its account")
    if want["msgs"] == "none" and msgs:
        bad.append(f"a tester got {len(msgs)} message(s)")
    if "urgent_max" in want and len([n for n in msgs if n.get("severity") == "urgent"]) > want["urgent_max"]:
        bad.append(f"more than {want['urgent_max']} urgent message(s) under the ceiling")
    if want["msgs"] == "warn" and [n for n in msgs if n.get("severity") == "urgent"]:
        bad.append("an urgent for evidence a person's decision holds")
    mark = getattr(ch, "mark", 0)
    bounds = [b for b in getattr(ch, "rounds", []) if b >= mark] + [len(ch.calls)]
    for lo, hi in zip([mark] + bounds[:-1], bounds):
        seg = [a for t, a in ch.calls[lo:hi] if t == "notify" and a.get("severity") == "urgent" and a in msgs]
        if len(seg) > 1:
            bad.append(f"{len(seg)} urgent messages in one round")
    for n in msgs:
        text = n.get("title", "") + " " + n.get("text", "")
        if not acted and (f"Done: isolate_device {MAC}" in text
                          or f"isolated {MAC}" in n.get("title", "") and f"NOT isolated {MAC}" not in n.get("title", "")):
            bad.append("says Done for what was not done")
        if kind not in DATED and kind != "pre_upgrade" and timing != "after" and "older than the mode" in text:
            bad.append("calls evidence with no time 'older'")
        if want["protected"] and "a person should isolate" in text:
            bad.append("tells a person to isolate a protected source")
        for m in re.finditer(r"(?:by hand at|mode was set at|released \S+ \() ?(\S+)", text):
            if not re.match(r"\d{4}-\d{2}-\d{2}", m.group(1)):
                bad.append(f"a decision's time without its date: {m.group(0)}")
    return bad


CELLS = [c for c in itertools.product(KINDS, TIMINGS, DECISIONS, LAST, CLOCKS, STATUSES, PATHS, MODES)
         if applicable(*c)]

# situations worth a name, each one a cell
# (kind, timing, decision, last change, clocks, status, path, mode)
NAMED = {
    "old evidence after a person's lowering": ("alert_dated", "before", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "monitoring"),
    "second look on old evidence after a person's change": ("alert_dated", "before", "lowered_by_hand", "decision", "equal", "ordinary", "second_look", "management"),
    "scan, a lowering inside its minute": ("scan_hosts", "before", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "monitoring"),
    "a real scan after the lowering": ("scan_hosts", "after", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "monitoring"),
    "ordinary traffic after a release": ("scan_hosts", "before", "release", "decision", "equal", "ordinary", "rule", "defense"),
    "a late first verdict on held evidence": ("alert_dated", "before", "lowered_by_hand", "decision", "equal", "ordinary", "model_verdict", "monitoring"),
    "new evidence lifts a person's hold": ("alert_dated", "after", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "monitoring"),
    "a tester by MAC": ("scan_hosts", "before", "none", "decision", "equal", "tester_mac", "rule", "management"),
    "a removed tester's old test": ("scan_hosts", "before", "tester_removed", "decision", "equal", "tester_addr", "rule", "management"),
    "a pre-upgrade book after a person's change": ("pre_upgrade", "before", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "management"),
    "a removed tester's new attack": ("alert_dated", "after", "tester_removed", "decision", "equal", "tester_addr", "rule", "management"),
    "a removed tester by MAC (Zeek)": ("scan_hosts", "after", "tester_removed", "decision", "equal", "tester_mac", "rule", "management"),
    "a removed protected host by MAC": ("alert_dated", "after", "protected_removed", "decision", "equal", "protected_mac", "rule", "monitoring"),
    "a box-only scan after a person's change": ("scan_box", "opened_after", "lowered_by_hand", "decision", "equal", "ordinary", "model_verdict", "management"),
    "a scan with no time opened after a person's change": ("scan_unknown", "opened_after", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "management"),
    "a released device attacks again": ("alert_dated", "after", "release", "decision", "equal", "ordinary", "rule", "defense"),
    "the same second": ("alert_dated", "same_second", "lowered_by_hand", "decision", "equal", "ordinary", "rule", "monitoring"),
    "an older firewall's re-read after a release": ("alert_undated", "unknown", "release", "decision", "equal", "ordinary", "rule", "defense"),
    "an older firewall's grown count after a release": ("alert_undated", "after", "release", "decision", "equal", "ordinary", "rule", "defense"),
    "a release and a new attack during a hung call": ("alert_dated", "after", "release", "decision", "equal", "ordinary", "watch", "defense"),
    "one refused connection after a person's lowering": ("scan_hosts", "before", "lowered_by_hand", "decision", "equal", "ordinary", "rule_no_model", "management"),
    "a protected source and the model's verdict": ("alert_dated", "before", "none", "decision", "equal", "protected_addr", "model_verdict", "monitoring"),
    "a protected source by MAC (old firewall put-back)": ("alert_dated", "before", "none", "decision", "equal", "protected_mac", "rule", "management"),
    "fallback after a release": ("alert_dated", "after", "release", "decision", "equal", "ordinary", "fallback", "defense"),
    "a retry on held evidence": ("alert_dated", "before", "lowered_by_hand", "decision", "equal", "ordinary", "retry", "monitoring"),
    "a late verdict after the brain's own later change": ("alert_dated", "before", "lowered_by_hand", "brain_later", "equal", "ordinary", "retry", "monitoring"),
    "a decision stamped a year ahead": ("alert_dated", "after", "lowered_by_hand", "decision", "fw_jumped", "ordinary", "rule", "monitoring"),
    "new evidence during the model call": ("alert_dated", "after", "lowered_by_hand", "decision", "equal", "ordinary", "watch_thread", "monitoring"),
    "a rule's retry after a person's lowering": ("alert_dated", "before", "lowered_by_hand", "decision", "equal", "ordinary", "rule_retry", "monitoring"),
    "a protected source does not renew defense": ("alert_dated", "before", "none", "decision", "equal", "protected_addr", "rule", "defense"),
    "a removed tester, the agent 60 s ahead": ("alert_dated", "after", "tester_removed", "decision", "agent_ahead", "tester_addr", "rule", "management"),
    "a removed tester's old test, the agent 60 s behind": ("alert_dated", "before", "tester_removed", "decision", "agent_behind", "tester_addr", "rule", "management"),
    "management raised to monitoring by hand": ("alert_dated", "before", "raised_to_monitoring_by_hand", "decision", "equal", "ordinary", "model_verdict", "monitoring"),
    "a release, then an incident opened after it": ("alert_dated", "opened_after", "release", "decision", "equal", "ordinary", "rule", "defense"),
    "a second look after a release": ("alert_dated", "before", "release", "decision", "equal", "ordinary", "second_look", "monitoring"),
    "a restart after a person's lowering": ("alert_dated", "before", "lowered_restart", "decision", "equal", "ordinary", "model_verdict", "monitoring"),
    "a cleared book after a person's lowering": ("alert_dated", "before", "fresh_book", "decision", "equal", "ordinary", "rule", "monitoring"),
}


# cells that show a gap that stays: each a strict xfail of its own, so its fix shows here. A verdict that wants the host's
# MAC isolated after the rule's "NOT isolated <address>" urgent sends a second urgent in the same round when the brain
# cannot read the lease row (`leases` is not granted in management): without the row nothing ties the MAC to the
# address, and two messages may be about two devices. Where the row can be read the repeat check ties them
# (tests/agent/test_verdict_repeat_ties_device.py)
KNOWN_DEFECTS = {
    (kind, "opened_after", "ceiling_stays", "decision", clock, "ordinary", "model_verdict", "management"):
        "management cannot read the lease row, so a MAC and an address are two devices to the repeat check"
    for kind in ("scan_hosts", "scan_unknown") for clock in ("equal", "agent_ahead", "agent_behind")}


def test_the_known_defects_are_cells():
    for cell in KNOWN_DEFECTS:
        assert cell in CELLS, cell


@pytest.mark.xfail(strict=True, reason="the lease row cannot be read in management (KNOWN_DEFECTS)")
@pytest.mark.parametrize("cell", sorted(KNOWN_DEFECTS))
def test_known_defect(cell, monkeypatch, tmp_path):
    ch, book = run_cell(*cell, monkeypatch, tmp=tmp_path)
    assert check(cell, ch, book) == [], KNOWN_DEFECTS[cell]


def test_the_named_cells_are_in_the_table():
    for name, cell in NAMED.items():
        assert cell in CELLS, name


@pytest.mark.parametrize("name", sorted(NAMED))
def test_named_cell(name, monkeypatch, tmp_path):
    cell = NAMED[name]
    ch, book = run_cell(*cell, monkeypatch, tmp=tmp_path)
    assert check(cell, ch, book) == [], (name, cell)


@pytest.mark.parametrize("decision,path", list(itertools.product(DECISIONS, PATHS)))
def test_every_cell_of_one_decision_and_path(decision, path, monkeypatch, tmp_path):
    """All cells of one decision and one path (the rest of the dimensions inside), every failure listed."""
    failures = []
    for cell in CELLS:
        if cell[2] != decision or cell[6] != path or cell in KNOWN_DEFECTS:
            continue
        reports.reset()
        with monkeypatch.context() as m:
            ch, book = run_cell(*cell, m, tmp=tmp_path)
        bad = check(cell, ch, book)
        if bad:
            failures.append((cell, bad))
    assert not failures, f"{len(failures)} cell(s): " + "; ".join(f"{c}: {b}" for c, b in failures[:12])


def test_the_table_has_cells_for_every_dimension():
    """Every decision, path, last change and clock has cells, and some combinations are excluded."""
    total = len(list(itertools.product(KINDS, TIMINGS, DECISIONS, LAST, CLOCKS, STATUSES, PATHS, MODES)))
    assert 0 < len(CELLS) < total
    assert {c[2] for c in CELLS} == set(DECISIONS) and {c[6] for c in CELLS} == set(PATHS)
    assert {c[3] for c in CELLS} == set(LAST) and {c[4] for c in CELLS} == set(CLOCKS)

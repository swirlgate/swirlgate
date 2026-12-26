"""Whose evidence is this: the incident's address may belong, by the record, to another device.

When a running isolation of another device A flushed the incident's address (the firewall's note on `neighbours`) or
the incident itself isolated A once and A is isolated now, evidence dated no later than that isolation began (plus a
margin) is A's, and the device on the address now is not acted on (`other_device`, the ruling). The not-done entry
carries the claim (`other_entry`, `other_record`), and `evidence_of` turns it into the one line the reports' model
reads, while the ruling still stands. The time comparison is `incidents.judge_new`, the one place for "newer".
"""
from __future__ import annotations

import time

from . import calibration, device, incidents
from .channel import ToolRefused
from .device import NOTED_FRESH_S, listed_to_act, neighbour_macs, norm_addr, norm_mac, norm_target
from .loop import shorten, when_text


# Evidence dated no later than this after another device's isolation began is that device's (an alert in flight
# when the isolation took hold).
EVIDENCE_MARGIN_S = 5
OTHER_DEVICE_WHY = "its evidence is from before "      # the not-done entry's why (person_should, the cause)
# At the verdict site, the codes whose evidence can be the device's on the address now.
VERDICT_CODES = tuple(dict.fromkeys(calibration.ATTACK_CODES + calibration.FALLBACK_CODES
                                    + ("ids.many", "login.failures", "ban.local")))


def claim_of(channel, incident, mac: str | None, ledger=None, unknown_ok: bool = False) -> dict | None:
    """Another device A that the incident's address belongs to by the record: a running isolate of A that (i) the
    firewall says flushed the address (the `isolated` field of `neighbours`, `_NOTED`), or (ii) this incident itself
    isolated A once (its `acted`, any state) and A is isolated now. `mac` is the MAC the caller would act on now (the
    tie); A must differ from it. The newest such isolate: {"action", "mac", "since"} (since: its start, the
    firewall's clock), or None. `unknown_ok` (the refused raise below defense): the MAC on the address now may be
    unknown (None: no tie in this mode); then any such claim counts."""
    addr, mac = norm_addr(incident.host), norm_mac(mac)
    if addr is None or (mac is None and not unknown_ok):
        return None
    if ledger is None and "actions" in listed_to_act(channel):
        try:
            ledger = channel.call("actions")
        except ToolRefused:
            ledger = None
    live = [a for a in (ledger.get("live") or []) if isinstance(a, dict) and a.get("kind") == "isolate_device"] \
        if isinstance(ledger, dict) else []
    found = []
    # the note as the firewall gives it NOW (a read of this look; none where the mode does not grant the table)
    noted = None
    if "neighbours" in listed_to_act(channel):
        if time.monotonic() - device._READ_AT.get(addr, float("-inf")) > NOTED_FRESH_S:
            neighbour_macs(channel, addr)       # not read in this look yet: read it now
        noted = device._NOTED.get(addr)
    if noted is not None and noted["mac"] != mac and (not isinstance(ledger, dict) or any(
            a.get("id") == noted["action"] for a in live)):
        found.append({"action": noted["action"], "mac": noted["mac"], "since": noted["since"]})
    own = {m for a in getattr(incident, "acted", []) if a.get("kind") == "isolate_device"
           for m in (norm_mac(a.get("target")),) if m and m != mac}
    for a in live:
        since = a.get("created_at")
        if norm_mac(a.get("target")) in own and isinstance(since, (int, float)) and not isinstance(since, bool):
            found.append({"action": a.get("id"), "mac": norm_mac(a.get("target")), "since": float(since)})
    return max(found, key=lambda c: c["since"]) if found else None


def other_device(channel, incident, mac: str | None, ledger=None, unknown_ok: bool = False,
                 codes=None, seen: dict | None = None) -> dict | None:
    """The claim of another device (`claim_of`) when the incident's newest evidence is dated no later than that
    device's isolation began (+ EVIDENCE_MARGIN_S): the evidence is that device's, and the device on the address now
    (`mac`) is not acted on. Evidence after it (that device could not have sent it): None, the device there now is
    acted on; once that isolation ends, `claim_of` finds nothing. `codes`, the acting site's codes (as
    `_retry_rules`): only evidence of those can be the device's on the address now (a DNS burst or a mistyped login
    from it never makes it the sender of another's attack). `seen`, when given, receives the claim of the isolation
    (`seen["claim"]`) whether or not the evidence was older than it: a caller that wants to know a mixed case reads it
    without a second read of the firewall."""
    claim = claim_of(channel, incident, mac, ledger, unknown_ok)
    if seen is not None:
        seen["claim"] = claim
    if claim is None or incidents.judge_new(incident, claim["since"] + EVIDENCE_MARGIN_S + 1, None,
                                            list(codes) if codes is not None else None):
        return None
    return claim


def other_why(claim: dict, mac: str | None) -> str:
    """The not-done entry's why for the ruling's case: whose evidence, who holds the address now; with no tie read, that the device on it now may be another."""
    now = (f"another device ({mac}) holds the address now and was not isolated" if mac else
           "nothing was isolated (the device on the address now may be another)")
    return shorten(f"{OTHER_DEVICE_WHY}{claim['mac']} was isolated by action {claim['action']}; {now}", 300)


def other_entry(incident, claim: dict, mac: str | None, minutes: int) -> dict:
    """The not-done entry (about the address: a person should look at it). With the claim
    itself (`other`), so the reports can say whose the evidence is (`evidence_of`)."""
    return {"kind": "isolate_device", "target": norm_target(incident.host) or incident.host, "minutes": minutes,
            "why": other_why(claim, mac), "other": other_record(claim, mac)}


def other_record(claim: dict, mac: str | None) -> dict:
    return {"mac": claim["mac"], "action": claim["action"], "since": claim["since"], "now": mac}


def split_record(incident, claim: dict, mac: str | None) -> dict | None:
    """The mixed case: another device A's isolation (`claim`) began between the incident's evidence, so some codes' newest
    evidence is dated no later than it (A's, `old`) and some is newer (the device on the address now, `new`). None when
    all of it is on one side (`other_device` rules the old side; the new one is acted on without a word about A)."""
    since = claim["since"] + EVIDENCE_MARGIN_S + 1
    here = [c for c in VERDICT_CODES if c in incident.codes]
    old = [c for c in here if not incidents.judge_new(incident, since, None, [c])]
    new = [c for c in here if c not in old]
    if not old or not new:
        return None
    return {"mac": claim["mac"], "action": claim["action"], "since": claim["since"], "now": mac, "old": old, "new": new}


def split_line(incident) -> str | None:
    """For the mixed case (`Incident.split`), one line: which of the evidence is A's and which came after A was isolated,
    from the device on the address now. Only while the first part is still older than A's isolation."""
    rec = getattr(incident, "split", None)
    if not isinstance(rec, dict) or not isinstance(rec.get("since"), (int, float)):
        return None
    since = rec["since"] + EVIDENCE_MARGIN_S + 1
    old = [c for c in rec.get("old") or [] if c in incident.codes and not incidents.judge_new(incident, since, None, [c])]
    new = [c for c in rec.get("new") or [] if c in incident.codes]
    if not old or not new:
        return None
    now = rec.get("now") or "the device on the address now"
    return (f"Part of the evidence ({', '.join(old)}) is from {rec.get('mac')}, isolated by action {rec.get('action')} at "
            f"{when_text(rec['since'])}; the rest ({', '.join(new)}) came after that, from {now}. Name each device only "
            f"for its own part: never {rec.get('mac')} as the sender of the rest, never {now} as the sender of the first.")


def evidence_of(incident) -> str | None:
    """When the ruling said the incident's evidence is another device's, one line for the reports' model (the
    digest, the incident report, the triage): whose evidence it is, and that the device on the address now sent nothing
    that counted; or, when the evidence is partly the isolated device's and partly newer (`split_line`), which part is
    whose; None otherwise."""
    rec = next((e["other"] for e in reversed(incident.not_done) if isinstance(e.get("other"), dict)), None)
    if rec is None:
        return split_line(incident)                     # the mixed case, when the verdict recorded one
    if not isinstance(rec.get("since"), (int, float)):
        return None
    # Only while the ruling's decision still stands: no evidence of the acting kinds newer than the other device's
    # isolation (+ the margin: the ruling's own judgement), and no isolate of the device on the address since (it
    # attacked on its own and was acted on: it is the sender now).
    now_mac = norm_mac(rec.get("now"))
    if now_mac is not None and any(a.get("kind") == "isolate_device" and norm_mac(a.get("target")) == now_mac
                                   for a in getattr(incident, "acted", [])):
        return None
    if incidents.judge_new(incident, rec["since"] + EVIDENCE_MARGIN_S + 1, None, list(VERDICT_CODES)):
        return None
    now = (f"{rec['now']} holds the address now" if rec.get("now") else "the device on the address now may be another")
    return (f"The evidence is from {rec.get('mac')}, isolated by action {rec.get('action')} at {when_text(rec['since'])};"
            f" {now} and sent nothing that counted: never name it as the sender.")

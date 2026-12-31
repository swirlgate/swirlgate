"""Rules the paired brain would silence, for a person to pick from.

A person presses a button on the Suricata page; `ask` stores a table of the last 24 hours' alerts by rule. The brain
sees in its heartbeat's answer that a request is open, reads it with `silence_request` (`for_brain`) and answers with
`propose_silence` (`answer`). The page shows the list (`view`), and the rules a person ticks become a staged change
through the page's own code (`pick`, `record_pick`). Nothing here writes the configuration, and nothing the brain calls
can. The design and its reasons: dev/NOTES-brain-proposals.md.

The guard is `answer`, and `pick` once more: a SID that was not in the stored table and a SID of a severe rule
(swirlgate/addons/suricata_rules.py) never enter the list, whatever the model answered.

One record, in `settings`: the next request replaces it."""
from __future__ import annotations

import ipaddress
import json
import secrets
import sqlite3
import time
from collections.abc import Callable

from swirlgate import actions, audit, brain, config, db
from swirlgate.addons import suricata_alerts
from swirlgate.addons.suricata_rules import rule_kind, severe
from swirlgate.mcp_tokens import Client

GROUP = "propose"
KEY = "suricata_proposals"             # settings: the one request and its answer
PICKED_KEY = "suricata_proposals_picked"     # settings: {sid: {request, by}} staged from a list, not yet confirmed
ANSWER_S = 480                         # a beat (15 s), a wait for the model slot and one task's budget
LIVES_S = 3600                         # after this the table a list was made from says too little about now
PER_HOUR = 6
RULES_MAX = 50                         # rules sent that may be proposed, the loudest first
JUDGE_MAX = 20                         # severe rules sent and listed for a person
REASON_MAX = 200
NAME_MAX, CLASS_MAX = 120, 60
DEVICES_SHOWN = 5
WINDOW_MIN = 1440
SID_MAX = 2**32 - 1
# Why the brain says it cannot: words, never its own text. The page has a sentence for each.
CANNOT = ("incident", "busy", "no_model", "model_failed")
ASK = "suricata.proposal.ask"

NO_BRAIN = "no brain is paired and online"
NOT_GRANTED = "the brain may not prepare proposals in its current mode: tick propose for it on Brain → Permissions"
IN_DEFENSE = "the brain is in defense mode: the incident goes first, ask again when it is over"
NO_MODEL = "the brain has no model: set one on Brain → Model"
OPEN = "the brain is already working on a request"
TOO_MANY = "the brain was asked too often in the last hour: try again later"
NOTHING_TO_SEND = "no rule in the table is one the brain may propose to silence"
NO_LIST = "there is no list of proposals to pick from any more: ask the brain again"
PICK_ONE = "tick at least one rule"
NONE_LEFT = "nothing was staged: none of the rules you ticked can be turned off from this list any more"


class ProposalError(ValueError):
    """A person's request that cannot be done; the message is a sentence."""


class AnswerRefused(ValueError):
    """An answer of the brain that was not taken; the message is what it is told."""


def _load(conn: sqlite3.Connection, key: str = KEY) -> dict:
    try:
        data = json.loads(db.get_setting(conn, key) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _store(conn: sqlite3.Connection, data: dict, key: str = KEY) -> None:
    db.set_setting(conn, key, json.dumps(data) if data else "")


def _age(rec: dict, now: float) -> float:
    """Seconds since the table was read. A time after now (the clock was set back) says nothing: as old as can be."""
    at = rec.get("at")
    if not isinstance(at, (int, float)) or at > now + actions.SLACK:
        return float("inf")
    return max(0.0, now - at)


def _open(rec: dict, now: float) -> bool:
    return rec.get("state") == "asked" and _age(rec, now) <= ANSWER_S


def _live(rec: dict, now: float) -> bool:
    return rec.get("state") == "answered" and _age(rec, now) <= LIVES_S


# What the table is

def _listed(cfg: config.Config | None, key: str) -> set[int]:
    section = cfg.extra.get("suricata") if cfg is not None else None
    items = section.get(key) if isinstance(section, dict) else None
    return {int(m) for m in items or [] if not isinstance(m, bool) and str(m).isascii() and str(m).isdigit()}


def _window(priv: Callable, cfg: config.Config) -> dict | None:
    """Per rule the inside devices of the last 24 hours, and the devices a severe rule's alert came from; None when
    the helper has no answer. `complete`: the read reached 24 hours back and nothing was cut."""
    code, out = priv("suricata-window", str(WINDOW_MIN), "any")
    if code or not isinstance(out, dict) or out.get("available") is False or not isinstance(out.get("rows"), list):
        return None
    inside = suricata_alerts.inside_networks(cfg)
    known: dict[object, str | None] = {}

    def device(value) -> str | None:
        if not isinstance(value, str):
            return None
        if value not in known:
            try:
                ip = ipaddress.ip_address(value)
                known[value] = str(ip) if any(ip.version == n.version and ip in n for n in inside) else None
            except ValueError:
                known[value] = None
        return known[value]
    devices: dict[int, set[str]] = {}
    bad_rules: set[int] = set()
    bad_devices: set[str] = set()
    for r in out["rows"]:
        sid = r.get("signature_id") if isinstance(r, dict) else None
        if isinstance(sid, bool) or not isinstance(sid, int):
            continue
        ours = {d for d in (device(r.get("src_ip")), device(r.get("dest_ip"))) if d}
        devices.setdefault(sid, set()).update(ours)
        if severe(r):
            bad_rules.add(sid)
            bad_devices |= ours
    for s in out.get("severe_sources") or []:
        d = device(s.get("src")) if isinstance(s, dict) else None
        if d:
            bad_devices.add(d)
    return {"devices": devices, "severe_rules": bad_rules, "severe_devices": bad_devices,
            "complete": out.get("complete") is True and not out.get("rows_cut")}


def _order(address: str):
    ip = ipaddress.ip_address(address)
    return ip.version, ip


def table(by_rule: list[dict], running: config.Config, staged: config.Config | None, priv: Callable) -> tuple[list[dict], list[dict]]:
    """(the rules that may be proposed, the severe ones), the loudest first, each with the facts beside a reason."""
    skip = set()
    for cfg in (running, staged):
        for key in ("disable", "drop", "enable"):
            skip |= _listed(cfg, key)
    seen = [r for r in by_rule if isinstance(r, dict) and isinstance(r.get("sid"), int) and not isinstance(r["sid"], bool)
            and 0 < r["sid"] <= SID_MAX and isinstance(r.get("count"), int) and r["count"] > 0]
    total = sum(r["count"] for r in seen)
    seen = sorted((r for r in seen if r["sid"] not in skip), key=lambda r: (-r["count"], r["sid"]))
    if not any(not severe(r) for r in seen):
        return [], []                                     # nothing to ask about: the log is not read for it
    win = _window(priv, running)
    rules, judge = [], []
    for r in seen:
        name = str(r.get("signature") or "")
        row = {"sid": r["sid"], "name": name[:NAME_MAX], "class": str(r.get("category") or "")[:CLASS_MAX],
               "kind": rule_kind(name), "severity": r.get("severity"), "count": r["count"],
               "share": round(100.0 * r["count"] / total, 1), "devices": None, "who": [], "at_least": True,
               "severe_too": None}
        if win is not None:
            devices = win["devices"].get(r["sid"], set())
            both = bool(devices & win["severe_devices"])
            row |= {"devices": len(devices), "who": sorted(devices, key=_order)[:DEVICES_SHOWN],
                    "at_least": not win["complete"],
                    "severe_too": True if both else False if win["complete"] else None}
        if severe(r) or (win is not None and r["sid"] in win["severe_rules"]):
            judge.append(row)
        else:
            rules.append(row)
    return rules[:RULES_MAX], judge[:JUDGE_MAX]


# The person asks

def _ready(conn: sqlite3.Connection, cfg: config.Config | None, now: float) -> tuple[sqlite3.Row | None, str | None]:
    """The brain's row and why it cannot be asked now (None: it can)."""
    row = brain.get(conn)
    if row is None or cfg is None or cfg.brain is None or brain.state(row, cfg, now) != "online":
        return row, NO_BRAIN
    if row["mode"] == "defense":
        return row, IN_DEFENSE
    if GROUP not in brain.groups_for(cfg, row["mode"]):
        return row, NOT_GRANTED
    if cfg.brain.model is None:
        return row, NO_MODEL
    if _open(_load(conn), now):
        return row, OPEN
    asked = conn.execute("SELECT COUNT(*) FROM audit WHERE action = ? AND at > ? AND at <= ?",
                         (ASK, int(now) - 3600, int(now) + actions.SLACK)).fetchone()[0]
    return row, TOO_MANY if asked >= PER_HOUR else None


def ask(conn: sqlite3.Connection, running: config.Config | None, staged: config.Config | None, by_rule: list[dict],
        priv: Callable, *, actor: str, now: float | None = None) -> str:
    now = time.time() if now is None else now
    why = _ready(conn, running, now)[1]
    if why:
        raise ProposalError(why)
    rules, judge = table(by_rule, running, staged, priv)            # outside the transaction: it asks the root helper
    if not rules:
        raise ProposalError(NOTHING_TO_SEND)
    with brain._txn(conn):
        why = _ready(conn, running, now)[1]                         # two clicks at once: the second finds it open
        if why:
            raise ProposalError(why)
        rid = secrets.token_hex(8)
        _store(conn, {"id": rid, "state": "asked", "at": int(now), "by": actor, "taken": None, "rules": rules,
                      "judge": judge})
        audit.record(conn, actor, ASK, f"{rid}: {len(rules)} rules sent, {len(judge)} severe ones for a person")
    return rid


# The brain reads and answers

def open_id(conn: sqlite3.Connection, client: Client | None, now: float) -> str | None:
    """The open request's id for the heartbeat's answer, only for a brain that may answer it."""
    if client is None or client.kind != "brain" or not client.allows(GROUP):
        return None
    rec = _load(conn)
    return rec.get("id") if _open(rec, now) else None


def for_brain(conn: sqlite3.Connection, now: float) -> dict:
    """The open request as the brain reads it: counts and rule names, never an address."""
    with brain._txn(conn):
        rec = _load(conn)
        if not _open(rec, now):
            return {"request": None}
        if rec.get("taken") is None:
            rec["taken"] = int(now)
            _store(conn, rec)
    said = {True: "yes", False: "no", None: "unknown"}

    def row(r: dict, may: bool) -> dict:
        return {"sid": r["sid"], "name": r["name"], "class": r["class"], "kind": r["kind"], "severity": r["severity"],
                "count": r["count"], "share_pct": r["share"], "devices": r["devices"],
                "devices_at_least": r["at_least"], "severe_alert_from_same_device": said[r["severe_too"]],
                "may_propose": may}
    return {"request": rec["id"], "hours": WINDOW_MIN // 60, "reason_max": REASON_MAX,
            "rules": [row(r, True) for r in rec["rules"]] + [row(r, False) for r in rec["judge"]],
            "untrusted": ["rules[].name", "rules[].class"]}


def _item(value) -> tuple[int, str] | None:
    """(SID, reason) of one proposal, None when it does not have exactly that shape."""
    if not isinstance(value, dict) or set(value) != {"sid", "reason"}:
        return None
    sid, reason = value["sid"], value["reason"]
    if isinstance(sid, bool) or not isinstance(sid, int) or not 0 < sid <= SID_MAX or not isinstance(reason, str):
        return None
    reason = reason.strip()
    return (sid, reason) if 1 <= len(reason) <= REASON_MAX and reason.isprintable() else None


def _sids(sids) -> str:
    return ", ".join(str(s) for s in sids)


def answer(conn: sqlite3.Connection, client: Client | None, args: dict, now: float) -> dict:
    """`propose_silence`: keep of the answer what the stored table allows. Returns what became of it, as counts."""
    if client is None or client.kind != "brain" or not client.allows(GROUP):
        raise AnswerRefused("no brain with the group propose is asking")
    rid, items, cannot = args.get("request"), args.get("proposals"), args.get("cannot")
    if (items is None) == (cannot is None):
        raise AnswerRefused("either proposals or cannot, not both and not neither")
    if cannot is not None and cannot not in CANNOT:
        raise AnswerRefused(f"cannot: one of {', '.join(CANNOT)}")
    if items is not None and (not isinstance(items, list) or len(items) > RULES_MAX + JUDGE_MAX):
        raise AnswerRefused(f"proposals: a list of at most {RULES_MAX + JUDGE_MAX} items, each a sid and a reason")
    actor = f"brain:{client.name}"
    with brain._txn(conn):
        rec = _load(conn)
        if not isinstance(rid, str) or rid != rec.get("id") or not _open(rec, now):
            raise AnswerRefused("there is no open request with that id: it was answered, replaced or ran out of time")
        rec["answered"] = int(now)
        if cannot is not None:
            rec |= {"state": "declined", "cannot": cannot}
            _store(conn, rec)
            audit.record(conn, actor, "brain.propose", f"{rid}: cannot, {cannot}")
            return {"taken": True, "proposed": 0}
        may, judged = {r["sid"] for r in rec["rules"]}, {r["sid"] for r in rec["judge"]}
        kept: dict[int, str] = {}
        bad_severe: list[int] = []
        not_sent = malformed = 0
        for value in items:
            got = _item(value)
            if got is None or got[0] in kept:
                malformed += 1
            elif got[0] in judged:
                bad_severe.append(got[0])
            elif got[0] not in may:
                not_sent += 1
            else:
                kept[got[0]] = got[1]
        bad_severe = sorted(set(bad_severe))
        rec |= {"state": "answered", "reasons": {str(s): why for s, why in kept.items()},
                "dropped": {"severe": len(bad_severe), "not_sent": not_sent, "malformed": malformed}}
        _store(conn, rec)
        detail = f"{rid}: proposed {_sids(sorted(kept)) or 'nothing'}"
        if bad_severe:
            detail += f"; dropped as severe {_sids(bad_severe)}"
        if not_sent:
            detail += f"; dropped {not_sent} not in the table"
        if malformed:
            detail += f"; dropped {malformed} malformed"
        audit.record(conn, actor, "brain.propose", detail)
    return {"taken": True, "proposed": len(kept), "dropped": len(bad_severe) + not_sent + malformed}


# The page, and the person's pick

def view(conn: sqlite3.Connection, running: config.Config | None, staged: config.Config, now: float | None = None) -> dict | None:
    """What the Suricata page shows; None without a paired brain."""
    now = time.time() if now is None else now
    row, why = _ready(conn, running, now)
    if row is None:
        return None
    rec = _load(conn)
    out = {"state": "none", "can_ask": why is None, "why": why, "online": why != NO_BRAIN, "by": rec.get("by"),
           "at": rec.get("at"), "minutes": ANSWER_S // 60}
    if not rec.get("id") or rec.get("state") not in ("asked", "answered", "declined"):
        return out if out["online"] else None
    if rec["state"] == "asked":
        out["state"] = "waiting" if _open(rec, now) else "no_answer" if _age(rec, now) <= LIVES_S else "none"
        out["taken"] = rec.get("taken") is not None
        out["held_up"] = why if why in (IN_DEFENSE, NOT_GRANTED) else None      # the mode changed since it was asked
    elif _age(rec, now) > LIVES_S:
        out["state"] = "stale" if rec["state"] == "answered" else "none"
    elif rec["state"] == "declined":
        out |= {"state": "declined", "cannot": rec.get("cannot")}
    else:
        off = _listed(staged, "disable")
        names = {h.ip: h.name for h in staged.hosts if h.ip}

        def shown(r: dict) -> dict:
            return r | {"who": [{"address": a, "name": names.get(a)} for a in r["who"]],
                        "more": max(0, (r["devices"] or 0) - len(r["who"])), "off": r["sid"] in off,
                        "reason": rec["reasons"].get(str(r["sid"]))}
        out |= {"state": "ready", "id": rec["id"], "proposals": [shown(r) for r in rec["rules"] if str(r["sid"]) in rec["reasons"]],
                "judge": [shown(r) for r in rec["judge"]], "dropped": sum(rec["dropped"].values()),
                "until": rec["at"] + LIVES_S, "pick": rec.get("pick")}
    return out if out["online"] or out["state"] == "ready" else None


def pick(conn: sqlite3.Connection, rid: str, ticked: list[int], by_rule: list[dict], staged: config.Config,
         now: float | None = None) -> tuple[list[int], list[list]]:
    """(the SIDs to turn off, [[SID, why it is left out]]): what the person ticked against the table as it is now."""
    now = time.time() if now is None else now
    rec = _load(conn)
    if not _live(rec, now) or rid != rec.get("id"):
        raise ProposalError(NO_LIST)
    if not ticked:
        raise ProposalError(PICK_ONE)
    current = {r["sid"]: r for r in by_rule if isinstance(r, dict) and isinstance(r.get("sid"), int)}
    off, drops, on = (_listed(staged, k) for k in ("disable", "drop", "enable"))
    take, left = [], []
    for sid in sorted(set(ticked)):
        why = ("not_listed" if str(sid) not in rec["reasons"] else "off" if sid in off else "drops" if sid in drops
               else "enabled" if sid in on else "gone" if sid not in current
               else "severe" if severe(current[sid]) else None)
        if why is None:
            take.append(sid)
        else:
            left.append([sid, why])
    if not take:
        raise ProposalError(NONE_LEFT)
    return take, left


def record_pick(conn: sqlite3.Connection, rid: str, staged: list[int], left: list[list], *, actor: str,
                now: float | None = None) -> None:
    now = time.time() if now is None else now
    with brain._txn(conn):
        rec = _load(conn)
        if rec.get("id") == rid:
            rec["pick"] = {"by": actor, "at": int(now), "staged": staged, "left": left}
            _store(conn, rec)
        waiting = _load(conn, PICKED_KEY)
        waiting |= {str(s): {"request": rid, "by": actor} for s in staged}
        _store(conn, waiting, PICKED_KEY)
        audit.record(conn, actor, "suricata.proposal.pick", f"{rid}: staged {_sids(staged)}"
                     + (f"; left out {_sids(s for s, _ in left)}" if left else ""))


def forget_picks(conn: sqlite3.Connection, sids: set[int]) -> None:
    """These rules are no longer off because of a list: whoever turns one off now does it in their own name."""
    if not db.get_setting(conn, PICKED_KEY):
        return
    with brain._txn(conn):
        _store(conn, {s: v for s, v in _load(conn, PICKED_KEY).items() if int(s) not in sids}, PICKED_KEY)


def forget_discarded(conn: sqlite3.Connection, running: config.Config | None) -> None:
    """The staged copy was discarded: its picks go with it. One that is off in the running configuration stays: it is
    part of a change on trial, whose confirm still has to say who picked it."""
    forget_picks(conn, {int(s) for s in _load(conn, PICKED_KEY)} - _listed(running, "disable"))


def forget_list(conn: sqlite3.Connection) -> None:
    """The brain was unpaired: its request and its answer go with it. What a person already picked stays theirs."""
    _store(conn, {})


def confirmed(conn: sqlite3.Connection, running: config.Config | None, staged: config.Config | None, *, actor: str) -> None:
    """A change was confirmed: the picked rules that are off now get their audit row. One that is neither in the
    running configuration nor still staged was discarded and is forgotten."""
    if running is None or not db.get_setting(conn, PICKED_KEY):
        return
    with brain._txn(conn):
        waiting = _load(conn, PICKED_KEY)
        off, still = _listed(running, "disable"), _listed(staged, "disable")
        done: dict[tuple[str, str], list[int]] = {}
        for sid, v in waiting.items():
            if int(sid) in off:
                done.setdefault((v["request"], v["by"]), []).append(int(sid))
        for (rid, by), sids in sorted(done.items()):
            audit.record(conn, actor, "suricata.proposal.applied", f"{rid}: {_sids(sorted(sids))} off, picked by {by}")
        _store(conn, {s: v for s, v in waiting.items() if int(s) in still - off}, PICKED_KEY)

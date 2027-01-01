"""The level of the brain's model: what the owner set, what the agent measured, and a person's request to measure.

The agent asks the model about incidents whose right answer is known and leaves the counts here, as the `report` tool's
kind `score`. The Brain page shows them. The level narrows what the agent does with the model's answers; the firewall
enforces nothing by it and believes nothing it says: grants, modes and limits hold whatever the level (swirlgate/brain_act.py).

`ask` stores a person's request. The agent sees it as `measure` in brain_config, which it fetches again because the
heartbeat's configuration stamp counts the request in (`stamp`). Two records in `settings`, each the newest only."""
from __future__ import annotations

import json
import secrets
import sqlite3
import time

from swirlgate import actions, audit, brain, brain_act, config, db

KIND = "score"                          # the `report` tool's kind; not one of the reports the page lists
KEY = "brain_score"                     # settings: the agent's newest result
ASK_KEY = "brain_score_ask"             # settings: a person's newest request
GROUPS = ("attack", "noise", "unclear", "device_text", "one_path")          # the agent's, as the page orders them
CALLS = 113                             # what one measurement asks the model at least (tests hold it to the agent's set)
ASK_AGAIN_S = 6 * 3600                  # the agent makes two measurements for one reason at least this far apart
ASK_LIVES_S = 86400                     # after a day a request the agent did not take is dropped: its calls may be paid
PER_HOUR = 12
ASK = "brain.model.measure"
TEXT_MAX, COUNT_MAX = 512, 100_000

NO_BRAIN = "no brain is paired and online: switch it on first"
NO_MODEL = "no model is applied: stage one and apply it first"
OLD_AGENT = "the brain's agent is too old to measure a model: upgrade swirlagent"
ASKED = "a measurement was asked for less than six hours ago: ask again later"


class ScoreError(ValueError):
    """What a person or the agent is told, a sentence."""


class ScoreLimit(ScoreError):
    """Refused only because the hour's cap is full."""


def _load(conn: sqlite3.Connection, key: str) -> dict:
    try:
        data = json.loads(db.get_setting(conn, key) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _count(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= COUNT_MAX:
        raise ScoreError(f"body: a count is a whole number, 0-{COUNT_MAX}")
    return value


def clean(body) -> dict:
    """The agent's result with nothing in it but what the page shows: fixed words, bounded numbers, and the model's
    settings, which are the owner's own. A group this version does not know is left out."""
    try:
        raw = json.loads(body) if isinstance(body, str) else None
    except (ValueError, RecursionError):
        raw = None
    if not isinstance(raw, dict):
        raise ScoreError("body: a JSON object")
    out = {}
    for key in ("api", "url", "model"):
        if not isinstance(raw.get(key), str) or not 1 <= len(raw[key]) <= TEXT_MAX:
            raise ScoreError(f"body: {key} is 1-{TEXT_MAX} characters")
        out[key] = raw[key]
    out["set"] = _count(raw.get("set"))
    last = raw.get("last")
    if raw.get("level") not in (None, *config.BRAIN_LEVELS) or not (last is None or isinstance(last, dict)) \
            or (last is not None and last.get("level") not in config.BRAIN_LEVELS):
        raise ScoreError(f"body: a level is one of {', '.join(config.BRAIN_LEVELS)}")
    out["level"], out["last"] = raw["level"], None
    if last is not None:
        if isinstance(last.get("at"), bool) or not isinstance(last.get("at"), int) or not 0 <= last["at"] < 2 ** 40:
            raise ScoreError("body: at is a time")
        groups = last.get("groups") if isinstance(last.get("groups"), dict) else {}
        out["last"] = {"at": last["at"], "level": last["level"], "answers": _count(last.get("answers")),
                       "first_try": _count(last.get("first_try")),
                       "groups": {g: {k: _count(groups[g].get(k)) for k in ("asked", "right", "false_alarm")}
                                  for g in GROUPS if isinstance(groups.get(g), dict)}}
    return out


def take(conn: sqlite3.Connection, body, *, actor: str, now: float | None = None) -> None:
    """Store the agent's result in place of the last one, with an audit row (`brain.report`, detail `score …`)."""
    now = int(time.time() if now is None else now)
    rec = clean(body)
    used = conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.report' AND detail LIKE 'score %' AND at > ? "
                        "AND at <= ?", (now - 3600, now + actions.SLACK)).fetchone()[0]
    if used >= PER_HOUR:
        raise ScoreLimit(f"at most {PER_HOUR} score reports an hour: this one was not taken")
    db.set_setting(conn, KEY, json.dumps(rec))
    audit.record(conn, actor, "brain.report", f"score info: the model's level by measurement: {rec['level'] or 'not measured'}")


def forget(conn: sqlite3.Connection) -> None:
    """The brain was switched off: the next one finds neither its score nor a request made of it."""
    db.set_setting(conn, KEY, "")
    db.set_setting(conn, ASK_KEY, "")


def _names(m: config.BrainModel) -> dict:
    return {"api": m.api, "url": m.url, "model": m.model}


def _model(cfg: config.Config | None) -> config.BrainModel | None:
    return cfg.brain.model if cfg is not None and cfg.brain is not None else None


def outside(m: config.BrainModel) -> bool:
    """Is every question to the model a call to somebody else's machine?"""
    return config.model_location(m.url) != "private"


def _about(rec: dict, m: config.BrainModel) -> bool:
    return all(rec.get(k) == v for k, v in _names(m).items())


def _age(rec: dict, now: float) -> float:
    """Seconds since the request; a time ahead of now is of a clock that was set back, and says nothing."""
    at = rec.get("at")
    return now - at if isinstance(at, (int, float)) and at <= now + actions.SLACK else float("inf")


def refusal(conn: sqlite3.Connection, cfg: config.Config | None, now: float) -> str | None:
    """Why a measurement cannot be asked for now, None when it can."""
    row, m = brain.get(conn), _model(cfg)
    if row is None or brain.state(row, cfg, now) != "online":
        return NO_BRAIN
    if m is None:
        return NO_MODEL
    if not brain_act.agent_knows(row["agent_version"] or ""):
        return OLD_AGENT
    rec = _load(conn, ASK_KEY)
    return ASKED if _about(rec, m) and _age(rec, now) < ASK_AGAIN_S else None


def ask(conn: sqlite3.Connection, cfg: config.Config | None, *, actor: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    with brain._txn(conn):
        if (why := refusal(conn, cfg, now)) is not None:
            raise ScoreError(why)
        m = _model(cfg)
        db.set_setting(conn, ASK_KEY, json.dumps({"id": secrets.token_hex(8), "at": int(now), "by": actor, **_names(m)}))
        audit.record(conn, actor, ASK, f"{m.model} at {config.model_endpoint(m.url)[0]}"[:200])


def stamp(conn: sqlite3.Connection | None, cfg: config.Config | None, now: float) -> str | None:
    """The id of a person's request about the model that is applied now."""
    m = _model(cfg)
    if conn is None or m is None:
        return None
    rec = _load(conn, ASK_KEY)
    return rec.get("id") if _about(rec, m) and _age(rec, now) <= ASK_LIVES_S else None


def for_brain(conn: sqlite3.Connection | None, cfg: config.Config, now: float) -> dict | None:
    """`powers` in brain_config: the owner's setting, where the model is, and the open request."""
    m = _model(cfg)
    return None if m is None else {"setting": m.powers, "outside": outside(m), "measure": stamp(conn, cfg, now)}


def view(conn: sqlite3.Connection, cfg: config.Config | None, now: float) -> dict | None:
    """What the Brain page shows about the applied model; None without one."""
    m = _model(cfg)
    if m is None:
        return None
    rec = _load(conn, KEY)
    if not _about(rec, m):
        rec = {}
    asked = _load(conn, ASK_KEY)
    last = rec.get("last")
    by_hand = m.powers in config.BRAIN_LEVELS
    waiting = _about(asked, m) and _age(asked, now) <= ASK_LIVES_S and (last is None or last["at"] < asked["at"])
    return {"level": m.powers if by_hand else rec.get("level") or config.BRAIN_LEVEL_UNMEASURED, "by_hand": by_hand,
            "measured": rec.get("level"), "last": last, "outside": outside(m), "calls": CALLS,
            "asked_at": asked["at"] if waiting else None, "refusal": refusal(conn, cfg, now)}

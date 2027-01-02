"""The closed tool loop: the one place the model is called with tools.

  run(task, packet, *, channel, model, budget=None) -> Outcome(ok, why, answer, steps, tools, tokens, seconds)

The model sees exactly the tools the firewall lists *now* (`channel.tools()`), minus an agent-side deny
list per task, plus `finish`, whose input schema is the answer's shape. The agent defines no tool of its
own: nothing here runs a command, opens a file for the model or makes an HTTP request for it. Whatever
the firewall refuses goes back to the model as the tool's result (a refusal is an answer). A reply with
neither a tool call nor `finish`, and a `finish` whose arguments do not fit the schema, are each given
one more try; then the task fails with `Outcome(ok=False, why=…)` and the caller takes its own,
deterministic path. A refused answer's why names what the schema refused (`invalid answer:
answer.verdict: one of …`, at most 200 characters), never the model's text. A failure never raises.

A reply cut at the length limit (`Reply.cut`) with no complete tool call in it — a thinking model spends
part of `max_tokens` thinking, and a long `finish` is then cut off — is dropped and the same step is asked
once more with double the `max_tokens` (at most `MAX_TOKENS_CAP`, kept for the rest of the task), with a
`model_cut_at_length` log line. The retry is a step like any other: it counts against the steps, and it is
not made when it would not fit in the time left (twice the cut step's time). A second cut fails the task
with `why="cut at the length limit"`.
Free text in an answer (`TRIM`: a summary, a reason, a line of a report, never an enum, a target or a number) that
runs past its `maxLength` is cut to it at a word boundary (`shorten`), ending in "…", before the answer is checked,
with an `answer_trimmed` log line: a long summary must not throw a verdict and its actions away. Everything else
in the schema stays strict.

Limits: steps (model calls) and wall clock per task (`BUDGETS`; each call's read timeout is at most what is left
of the budget, so a hung server cannot hold the model slot past it), and the context: each tool result is
cut to its share of `context_tokens` (4 characters to the token) with `[cut N characters]` appended, and
the whole conversation is kept under 90 % of it.

Untrusted text: a result may list, under `untrusted`, paths of fields that devices or attackers wrote
(`leases[].hostname`); before the result enters the context each such string becomes
`{"untrusted_text": "<value>"}`, control characters removed and capped at 300 characters. The system
prompt (prompts/base.md) says once what that means.

Every run appends one line to `runs.jsonl` in the state directory (rotated at 5 MB, one old file): the
task, the outcome, the steps, the tool names, the token counts and the seconds: `seconds` is the whole time from the
call, `wait_seconds` the part of it spent waiting for the one model slot (before the first step, and between steps
while a triage went first) and `run_seconds` the rest, the time the task itself ran. A triage that asked
the firewall for its host's evidence (triage.py) also has `evidence_bytes`, its size in the packet (0: refused), and
`evidence_ms`, how long the firewall took. No prompt, no result."""
from __future__ import annotations

import json
import re
import os
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import log, paths
from .channel import ChannelDown, ToolRefused
from .model import FINISH, Model, ModelError

PROMPTS = Path(__file__).parent / "prompts"
RUNS_MAX = 5 * 1024 * 1024
UNTRUSTED_MAX = 300
WHY_MAX = 200                          # an Outcome's why, in runs.jsonl and the journal
CONTEXT_USE = 0.9                      # of context_tokens, the conversation may fill this much
CHARS_PER_TOKEN = 4

# The firewall decides what the brain may do; this is the agent's own second belt. These never reach the
# model in any task: the model's key (`brain_config`), the heartbeat, and the tools the *agent* uses
# to report and to answer a request (the model's words go out through the caller's code, not by the model's hand).
NEVER = frozenset({"brain_config", "heartbeat", "wait", "report", "notify", "silence_request", "propose_silence"})
ACT = frozenset({"block_ip", "block_pair", "isolate_device", "action_extend", "action_release", "mode_set", "maintain"})
DENY = {"checkup": NEVER | ACT, "digest": NEVER | ACT, "triage": NEVER | ACT, "incident_report": NEVER | ACT}
TOOLLESS = frozenset({"silence"})       # tasks whose packet is all there is: the model gets `finish` and nothing else

SEVERITIES = ("info", "warn", "urgent")
TRIAGE_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["verdict", "severity", "summary", "reasons", "mode", "actions"],
    "properties": {
        "verdict": {"type": "string", "enum": ["real", "false_alarm", "unclear"]},
        "severity": {"type": "string", "enum": list(SEVERITIES)},
        "summary": {"type": "string", "minLength": 1, "maxLength": 400},
        "reasons": {"type": "array", "maxItems": 5, "items": {"type": "string", "minLength": 1, "maxLength": 200}},
        "mode": {"type": "string", "enum": ["stay", "management", "monitoring", "defense"]},
        "actions": {"type": "array", "maxItems": 3, "items": {
            "type": "object", "additionalProperties": False, "required": ["kind", "target", "minutes", "reason"],
            "properties": {"kind": {"type": "string", "enum": ["block_ip", "block_pair", "isolate_device"]},
                           "target": {"type": "string", "minLength": 1, "maxLength": 64},
                           # A block_pair's outside end (its `target` is the inside one). Not required: the other kinds have
                           # none, and the gate says what a pair without it lacks
                           "outside": {"type": "string", "minLength": 1, "maxLength": 64},
                           "minutes": {"type": "integer", "minimum": 1, "maximum": 1440},
                           "reason": {"type": "string", "minLength": 1, "maxLength": 200}}}}}}
SCHEMAS = {
    "triage": TRIAGE_SCHEMA,
    "checkup": {"type": "object", "additionalProperties": False, "required": ["summary", "first_step"],
                "properties": {"summary": {"type": "string", "minLength": 1, "maxLength": 600},
                               "first_step": {"type": "string", "minLength": 1, "maxLength": 300}}},
    "digest": {"type": "object", "additionalProperties": False, "required": ["title", "body", "severity"],
               "properties": {"title": {"type": "string", "minLength": 1, "maxLength": 120},
                              "body": {"type": "string", "minLength": 1, "maxLength": 3000},
                              "severity": {"type": "string", "enum": list(SEVERITIES)}}},
    "incident_report": {"type": "object", "additionalProperties": False,
                        "required": ["title", "timeline", "done", "open", "for_a_person"],
                        "properties": {"title": {"type": "string", "minLength": 1, "maxLength": 120},
                                       **{k: {"type": "array", "maxItems": n,
                                              "items": {"type": "string", "minLength": 1, "maxLength": 200}}
                                          for k, n in (("timeline", 20), ("done", 10), ("open", 10), ("for_a_person", 5))}}},
    "silence": {"type": "object", "additionalProperties": False, "required": ["proposals"],
                "properties": {"proposals": {"type": "array", "maxItems": 50, "items": {
                    "type": "object", "additionalProperties": False, "required": ["sid", "reason"],
                    "properties": {"sid": {"type": "integer", "minimum": 1, "maximum": 2**32 - 1},
                                   "reason": {"type": "string", "minLength": 1, "maxLength": 200}}}}}},
}

# The free-text fields of each answer: trimmed to their maxLength rather than refused. Only these; an
# action's `target` and `outside`, every enum and every number stay strict.
TRIM = {
    "triage": ("summary", "reasons[]", "actions[].reason"),
    "checkup": ("summary", "first_step"),
    "digest": ("title", "body"),
    "incident_report": ("title", "timeline[]", "done[]", "open[]", "for_a_person[]"),
    "silence": ("proposals[].reason",),
}
# A field's name a model is seen to write for another one: read as that one when the right name is absent. Only where the
# two cannot be told apart by their place: a triage's `reasons` sits beside actions that each carry a `reason`.
ALIASES = {"triage": {"reason": "reasons"}}


def quoted(text, limit: int = 300) -> str:
    """Text the agent did not write (the model's words, which may quote what a device
    chose) in a marked form for a message BODY: control characters and line breaks removed, whitespace collapsed, cut
    at `limit`, in double quotes (a double quote inside becomes a single one). Never for a title or a reason."""
    flat = " ".join(re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).split()).replace('"', "'")
    return f'"{shorten(flat, limit)}"'


def shorten(text: str, limit: int) -> str:
    """`text` in at most `limit` characters: when it is longer, cut at the last word boundary that fits and end in
    "…" (a reason cut mid-address could read as another, real host). A single word longer than half the room is
    cut where it must be, still ending in "…"."""
    text = str(text)
    if len(text) <= limit:
        return text
    if limit < 2:
        return text[:limit]
    room = text[:limit - 1]
    if not text[limit - 1].isspace():
        space = max(room.rfind(" "), room.rfind("\n"), room.rfind("\t"))
        if space >= (limit - 1) // 2:
            room = room[:space]
    return room.rstrip() + "…"


def when_text(at: float) -> str:
    """A decision's time for a message, with its date (a time of day alone would hide a stamp far ahead)."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))


@dataclass(frozen=True)
class Budget:
    steps: int
    seconds: float
    max_tokens: int = 4096            # the model's answer per step, thinking included: room for a thinking model


# A digest's answer runs past 4096 tokens (thinking included) with a thinking model: it gets the report's room.
BUDGETS = {"checkup": Budget(12, 240), "digest": Budget(20, 300, 8192),
           # For a packet that holds the evidence a model reads first; one without it gets triage.WITHOUT_EVIDENCE
           "triage": Budget(6, 90),
           # A final report (title, timeline, done, open) with a thinking model needs more than 4096 tokens: 8192 fits it,
           # and the retry stays.
           "incident_report": Budget(20, 300, 8192),
           # One packet, one answer: the steps are for a cut or an answer that does not fit. Its wait for the slot and
           # its run together fit the firewall's deadline for the request (8 minutes), unless a triage takes the slot.
           "silence": Budget(4, 200, 8192)}
MAX_TOKENS_CAP = 16384                # the retry after a cut asks for double, never more than this
GIVE_WAY_MAX_S = 600                  # how long a task that gave the slot to a triage waits to get it back

class _Slot:
    """The brain's one model slot. A waiting `triage` goes ahead of any waiting task that is not triage (a digest
    that has waited longest does not get in front of an incident); a task already running is never interrupted in a
    step, but one that is not triage gives the slot to a waiting triage between its steps (`give_way`) and goes on
    after it, its budget not counting the wait."""

    def __init__(self) -> None:
        self._cv = threading.Condition()
        self._busy = False
        self._urgent = 0                  # triage tasks waiting

    def acquire(self, urgent: bool = False, timeout: float = -1) -> bool:
        deadline = None if timeout is None or timeout < 0 else time.monotonic() + timeout
        with self._cv:
            if urgent:
                self._urgent += 1
            try:
                while self._busy or (not urgent and self._urgent):
                    left = None if deadline is None else deadline - time.monotonic()
                    if left is not None and left <= 0:
                        return False
                    self._cv.wait(left)
                self._busy = True
                return True
            finally:
                if urgent:
                    self._urgent -= 1
                    self._cv.notify_all()

    def release(self) -> None:
        with self._cv:
            self._busy = False
            self._cv.notify_all()

    def busy(self) -> bool:
        """Is a model call holding the slot now?"""
        with self._cv:
            return self._busy

    def give_way(self, timeout: float) -> float | None:
        """The holder of a task that is not triage, between two of its steps: when a triage waits, the
        slot goes to it and this task waits behind it (up to `timeout`). Returns the seconds waited (0.0: nobody was
        waiting), or None when the slot did not come back in time (it is then NOT held: the caller must not release
        it). A step already running is never interrupted; a final report, a digest or a checkup only waits longer."""
        with self._cv:
            if not self._urgent:
                return 0.0
            self._busy = False
            self._cv.notify_all()
        started = time.monotonic()
        if not self.acquire(urgent=False, timeout=timeout):
            return None
        return time.monotonic() - started


_LOCK = _Slot()                       # one model call at a time on the brain; triage first
_mono = time.monotonic


def slot_busy() -> bool:
    return _LOCK.busy()


@dataclass
class Outcome:
    ok: bool
    why: str = ""
    answer: dict | None = None
    steps: int = 0
    tools: list[str] = field(default_factory=list)
    tokens: dict = field(default_factory=lambda: {"input": 0, "output": 0})
    seconds: float = 0.0
    waited: float = 0.0                 # of `seconds`, the time spent waiting for the model slot
    peers: list[str] = field(default_factory=list)      # a triage's: the outside addresses its evidence showed (triage.py)


def clean_text(value: str, cap: int = UNTRUSTED_MAX) -> str:
    """Control and format characters out (newlines become spaces), at most `cap` characters."""
    out = "".join(" " if c in "\r\n\t" else c for c in value if c in "\r\n\t" or unicodedata.category(c)[0] != "C")
    return out[:cap]


def _wrap_path(node, parts: list[str]) -> None:
    if not parts:
        return
    head, rest = parts[0], parts[1:]
    many = head.endswith("[]")
    name = head[:-2] if many else head
    if not isinstance(node, dict) or name not in node:
        return
    child = node[name]
    targets = child if many and isinstance(child, list) else [child]
    if not rest:                                   # the field itself
        if many and isinstance(child, list):
            node[name] = [{"untrusted_text": clean_text(v)} if isinstance(v, str) else v for v in child]
        elif isinstance(child, str):
            node[name] = {"untrusted_text": clean_text(child)}
        return
    for t in targets:
        _wrap_path(t, rest)


def wrap_untrusted(result: dict) -> dict:
    """A copy of `result` with every field listed in its `untrusted` paths wrapped."""
    out = json.loads(json.dumps(result))
    listed = out.get("untrusted")
    for path in listed if isinstance(listed, list) else []:
        if isinstance(path, str):
            _wrap_path(out, path.split("."))
    return out


def compact(value) -> str:
    """JSON as the model is given it."""
    return json.dumps(value, separators=(",", ":"))


def _window(model) -> int:
    """The characters a whole conversation may take."""
    return max(1024, int(model.context_tokens * CHARS_PER_TOKEN * CONTEXT_USE))


def packet_room(model, task: str) -> int:
    """The characters of a packet's JSON that are not cut: half the window, or what the task's prompt leaves of a small
    one (a packet of half would end the task before its first step)."""
    window = _window(model)
    return min(window // 2, max(500, window - len(system_prompt(task)) - 500))


def cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + f"[cut {len(text) - limit} characters]"


def schema_error(schema: dict, value, where: str = "answer", *, name_extra: bool = True) -> str | None:
    """What is wrong with `value`, or None. The text names the schema's fields, indexes and limits, never a
    value; with `name_extra=False` not even a field name the model made up (the text for a log line)."""
    t = schema.get("type")
    if t == "object":
        if not isinstance(value, dict):
            return f"{where}: an object"
        for k in schema.get("required", []):
            if k not in value:
                return f"{where}.{k}: missing"
        props = schema.get("properties", {})
        for k, v in value.items():
            if k in props:
                if (e := schema_error(props[k], v, f"{where}.{k}", name_extra=name_extra)):
                    return e
            elif schema.get("additionalProperties") is False:
                return f"{where}.{k}: not a field of the answer" if name_extra else f"{where}: a field that is not in the answer"
        return None
    if t == "string":
        if not isinstance(value, str):
            return f"{where}: a string"
        if len(value) > schema.get("maxLength", 10 ** 9) or len(value) < schema.get("minLength", 0):
            return f"{where}: {schema.get('minLength', 0)}-{schema.get('maxLength', 'any')} characters"
    elif t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{where}: an integer"
        if not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            return f"{where}: {schema.get('minimum', 'any')}-{schema.get('maximum', 'any')}"
    elif t == "array":
        if not isinstance(value, list):
            return f"{where}: a list"
        if len(value) > schema.get("maxItems", 10 ** 9):
            return f"{where}: at most {schema['maxItems']} items"
        for n, item in enumerate(value):
            if (e := schema_error(schema.get("items", {}), item, f"{where}[{n}]", name_extra=name_extra)):
                return e
    if "enum" in schema and value not in schema["enum"]:
        return f"{where}: one of {', '.join(map(str, schema['enum']))}"
    return None


def _trim_at(node, schema: dict, parts: list[str], where: str, trimmed: list) -> None:
    if not parts or not isinstance(node, dict):
        return
    head, rest = parts[0], parts[1:]
    many = head.endswith("[]")
    name = head[:-2] if many else head
    sub = schema.get("properties", {}).get(name)
    if sub is None or name not in node:
        return
    if many:
        items, item_schema = node[name], sub.get("items", {})
        if not isinstance(items, list):
            return
        for n in range(len(items)):
            if rest:
                _trim_at(items[n], item_schema, rest, f"{where}{name}[{n}].", trimmed)
            else:
                items[n] = _trim_one(items[n], item_schema, f"{where}{name}[{n}]", trimmed)
    elif rest:
        _trim_at(node[name], sub, rest, f"{where}{name}.", trimmed)
    else:
        node[name] = _trim_one(node[name], sub, f"{where}{name}", trimmed)


def _trim_one(value, schema: dict, where: str, trimmed: list):
    limit = schema.get("maxLength")
    if schema.get("type") != "string" or "enum" in schema or not isinstance(limit, int) or limit < 2 \
            or not isinstance(value, str) or len(value) <= limit:
        return value
    trimmed.append((where, len(value)))
    return shorten(value, limit)


def rename_fields(task: str, answer: dict) -> tuple[dict, list[str]]:
    """`answer` with the top-level fields of `ALIASES[task]` under their right names; and the names that were wrong. A
    field whose right name is there too stays as it is, and the schema refuses it."""
    if not isinstance(answer, dict):
        return answer, []
    wrong = [a for a, name in ALIASES.get(task, {}).items() if a in answer and name not in answer]
    if not wrong:
        return answer, []
    names = ALIASES[task]
    return {names[k] if k in wrong else k: v for k, v in answer.items()}, wrong


def trim_answer(task: str, schema: dict, answer: dict) -> tuple[dict, list[tuple[str, int]]]:
    """A copy of `answer` with its free-text fields (`TRIM[task]`) cut to their maxLength; and what was cut
    (the field's path, its length before)."""
    if not isinstance(answer, dict):
        return answer, []
    out, trimmed = json.loads(json.dumps(answer)), []
    for path in TRIM.get(task, ()):
        _trim_at(out, schema, path.split("."), "", trimmed)
    return out, trimmed


def system_prompt(task: str) -> str:
    try:
        return (PROMPTS / "base.md").read_text().strip() + "\n\n" + (PROMPTS / f"{task}.md").read_text().strip()
    except OSError:
        raise ValueError(f"no prompt for the task '{task}'") from None


def runs_file() -> Path:
    return paths.state_dir() / "runs.jsonl"


def record_run(task: str, out: Outcome, *, wall: Callable[[], float] = time.time, figures: dict | None = None) -> None:
    """One line, names and counts only (`figures`: the caller's own numbers, by name). A failure to write is a log line,
    never a failed task."""
    append_line(runs_file(), {"at": int(wall()), "task": task, "ok": out.ok, "why": out.why[:WHY_MAX], "steps": out.steps,
                              "tools": out.tools, "tokens_in": out.tokens["input"], "tokens_out": out.tokens["output"],
                              "seconds": round(out.seconds, 1), "wait_seconds": round(out.waited, 1),
                              "run_seconds": round(max(out.seconds - out.waited, 0.0), 1), **(figures or {})}, "runs_not_written")


def append_line(path: Path, record: dict, failed: str) -> None:
    """One JSON line at the end of a log in the state directory, rotated at RUNS_MAX with one old file. `failed`: the
    log event when it cannot be written; it never raises for that."""
    line = json.dumps(record) + "\n"
    try:
        try:
            if path.stat().st_size >= RUNS_MAX:
                os.replace(path, path.with_name(path.name + ".1"))
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)   # root appends here too
        if os.geteuid() == 0:                       # `swirlagent checkup` as root must not lock the daemon out
            st = path.parent.stat()
            os.fchown(fd, st.st_uid, st.st_gid)
        with os.fdopen(fd, "a") as f:
            f.write(line)
    except OSError as e:
        log.event(failed, error=type(e).__name__)


def _size(messages: list[dict]) -> int:
    return sum(len(m.get("text") or "") + sum(len(json.dumps(c.args)) + len(c.name) for c in m.get("tool_calls") or [])
               for m in messages)


def run(task: str, packet: dict, *, channel, model: Model, budget: Budget | None = None,
        clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
        on_slot: Callable[[], None] | None = None, slot_wait: float | None = None,
        figures: dict | None = None) -> Outcome:
    """Run one task to an answer or a failure. Waits for the one model slot (up to `slot_wait`, else the budget's
    seconds). `on_slot` is called once the slot is this task's: the time before it was another task's call. `figures`:
    numbers for its line in runs.jsonl."""
    budget = budget or BUDGETS.get(task) or BUDGETS["checkup"]
    started = clock()
    out = Outcome(False)
    asked_at = _mono()                  # the real clock, so a task's own `clock` sees no extra reading
    got = _LOCK.acquire(urgent=task == "triage", timeout=budget.seconds if slot_wait is None else slot_wait)
    out.waited = _mono() - asked_at
    if not got:
        out.why = "busy"
    else:
        if on_slot is not None:
            try:
                on_slot()
            except Exception:                       # noqa: BLE001 — a caller's note never costs the task
                pass
        slot = {"held": True}
        try:
            # The budget counts the task's own time: what it spent waiting for the slot was another task's call (whole
            # seconds: the wait is read on the real clock, the budget on the task's own)
            _run(task, packet, channel, model, budget, out, clock, started + round(out.waited), slot)
        except Exception as e:                      # nothing may escape: the caller has its own path
            out.ok, out.why = False, f"error: {type(e).__name__}"
        finally:
            if slot["held"]:
                _LOCK.release()
    out.seconds = clock() - started
    record_run(task, out, wall=wall, figures=figures)
    return out


class _NoTools:
    """The channel of a task that is asked without a firewall."""

    @staticmethod
    def tools() -> list[dict]:
        return []


def ask(task: str, packet: dict, *, model: Model, budget: Budget, slot_wait: float) -> Outcome:
    """One packet through the task's own prompt, schema and limits, with nothing but `finish` to call: no tool, no
    firewall, no line in runs.jsonl. It waits for the model slot behind every triage, whatever the task."""
    out = Outcome(False)
    asked_at = _mono()
    if not _LOCK.acquire(urgent=False, timeout=slot_wait):
        out.why = "busy"
        return out
    out.waited = _mono() - asked_at
    started = _mono()
    try:
        _run(task, packet, _NoTools, model, budget, out, _mono, started)
    except Exception as e:                          # noqa: BLE001 — as in `run`
        out.ok, out.why = False, f"error: {type(e).__name__}"
    finally:
        _LOCK.release()
    out.seconds = _mono() - started
    return out


def _fail(out: Outcome, why: str) -> None:
    out.ok, out.why = False, why


def _run(task, packet, channel, model, budget, out, clock, started, slot=None) -> None:
    schema = SCHEMAS[task]
    system = system_prompt(task)
    try:
        listed = channel.tools()
    except ChannelDown:
        return _fail(out, "firewall: tools not listed")
    deny = DENY.get(task, NEVER | ACT)
    tools = [t for t in listed if t["name"] != FINISH and t["name"] not in deny and task not in TOOLLESS]
    allowed = {t["name"] for t in tools}
    window = _window(model)
    share = max(500, model.context_tokens * CHARS_PER_TOKEN // (2 * budget.steps))
    body = compact(wrap_untrusted(packet))
    messages: list[dict] = [{"role": "system", "text": system},
                            {"role": "user", "text": f"Task: {task}\n\nThe packet (JSON):\n"
                                                     + cut(body, packet_room(model, task))}]
    if task == "triage":
        # A packet full of evidence leaves less for the results of the tools: their shares together still fit
        share = max(500, min(share, (window - _size(messages)) // budget.steps))
    nudged = retried = widened = False
    max_tokens = budget.max_tokens
    while True:
        if slot is not None and task != "triage" and out.steps:
            # A triage that waits goes first; the time spent waiting is not this task's own
            waited = _LOCK.give_way(GIVE_WAY_MAX_S)
            if waited is None:
                slot["held"] = False
                return _fail(out, "busy")
            if waited:
                log.event("model_slot_given_way", task=task, waited=round(waited, 1))
                started += waited
                out.waited += waited
        if out.steps >= budget.steps:
            return _fail(out, "steps")
        if clock() - started > budget.seconds:
            return _fail(out, "time")
        if _size(messages) > window:
            return _fail(out, "context")
        out.steps += 1
        asked = clock()
        left = budget.seconds - (asked - started)       # no call outlives the task's budget
        try:
            reply = model.chat(messages, tools, max_tokens=max_tokens, json_schema=schema, timeout=max(1.0, left))
        except ModelError as e:
            return _fail(out, f"model: {e}"[:80])
        took = clock() - asked
        out.tokens["input"] += reply.usage.get("input", 0)
        out.tokens["output"] += reply.usage.get("output", 0)
        if getattr(reply, "cut", False) and all(c.invalid for c in reply.tool_calls):
            if widened:
                return _fail(out, "cut at the length limit")
            widened = True
            log.event("model_cut_at_length", task=task, max_tokens=max_tokens)
            max_tokens = min(max_tokens * 2, MAX_TOKENS_CAP)
            if clock() - started + 2 * took > budget.seconds:
                return _fail(out, "time")
            continue
        if not reply.tool_calls:
            if nudged:
                return _fail(out, "no answer")
            nudged = True
            messages.append({"role": "assistant", "text": reply.text or "(no answer)"})
            messages.append({"role": "user", "text": "Call one of the tools to look further, or call `finish` "
                                                     "with your answer. Do not answer in plain text."})
            continue
        messages.append({"role": "assistant", "text": reply.text, "tool_calls": reply.tool_calls})
        done = False
        for call in reply.tool_calls:
            if done:
                break
            if call.name == FINISH:
                args = call.args
                if not call.invalid:
                    args, wrong = rename_fields(task, args)
                    for name in wrong:
                        log.event("answer_field_renamed", task=task, field=name)
                    args, trimmed = trim_answer(task, schema, args)
                    for where, before in trimmed:
                        log.event("answer_trimmed", task=task, field=where, **{"from": before})
                err = "the arguments were not a JSON object" if call.invalid else schema_error(schema, args)
                if err is None:
                    out.ok, out.answer, done = True, args, True
                    continue
                if retried:              # why: the schema's words only, never the model's text
                    why = err if call.invalid else schema_error(schema, args, name_extra=False)
                    return _fail(out, f"invalid answer: {why}"[:WHY_MAX])
                retried = True
                messages.append({"role": "tool", "id": call.id, "name": call.name, "is_error": True,
                                 "text": f"Not accepted: {err}. Call `finish` again with arguments that fit."})
                continue
            out.tools.append(call.name[:64])
            if call.name not in allowed:
                messages.append({"role": "tool", "id": call.id, "name": call.name, "is_error": True,
                                 "text": json.dumps({"refused": "there is no such tool for this task"})})
            elif call.invalid:
                messages.append({"role": "tool", "id": call.id, "name": call.name, "is_error": True,
                                 "text": json.dumps({"refused": "the arguments were not a JSON object"})})
            else:
                try:
                    result, error = wrap_untrusted(channel.call(call.name, call.args)), False
                except ToolRefused as e:
                    result, error = {"refused": str(e)}, True
                except ChannelDown:
                    return _fail(out, "firewall: tool call failed")
                messages.append({"role": "tool", "id": call.id, "name": call.name, "is_error": error,
                                 "text": cut(json.dumps(result, separators=(",", ":")), share)})
        if done:
            return

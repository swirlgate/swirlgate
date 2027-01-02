"""Shared fakes for the triage, verdict and defense tests: a channel that records every call, a scripted model,
incidents, poll rounds."""
import copy
import json
from pathlib import Path

from swirlagent import incidents
from swirlagent.model import Reply, ToolCall
from swirlagent.signals import Poll, Signal

FIX = Path(__file__).parent / "fixtures"
TOOLS = [{"name": n, "description": n, "schema": {"type": "object"}}
         for n in ("alerts", "leases", "actions", "doctor", "block_ip", "isolate_device", "action_release", "mode_set",
                   "report", "notify")]

ANSWER = {"verdict": "real", "severity": "urgent", "summary": "192.168.10.9 is probing its neighbours.",
          "reasons": ["ten inside targets in ten minutes"], "mode": "monitoring", "actions": []}


class Chan:
    """Everything called is in `calls` as (tool, args); a value in `results` that is an exception is raised."""

    def __init__(self, results=None, listed=None):
        self.results, self.calls = dict(results or {}), []
        self.listed = TOOLS if listed is None else [t for t in TOOLS if t["name"] in listed]

    def tools(self):
        return self.listed

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        out = self.results.get(tool, {"ok": True})
        if isinstance(out, Exception):
            raise out
        return out

    def told(self, tool):
        return [a for t, a in self.calls if t == tool]

    def names(self):
        return [t for t, _ in self.calls]


class Scripted:
    """Answers every task with `answer`, or per task from `answers` ({"triage": ..., "incident_report": ...}); an
    answer that is an exception is raised. `tasks` lists the task of every call, in order."""
    context_tokens = 32768

    def __init__(self, answer=ANSWER, answers=None):
        self.answer, self.answers, self.calls, self.tasks = answer, dict(answers or {}), 0, []

    def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
        self.calls += 1
        self.last = (messages, [t["name"] for t in tools], json_schema)
        first = messages[1]["text"] if len(messages) > 1 else ""
        task = first.split("\n", 1)[0].removeprefix("Task: ")
        self.tasks.append(task)
        answer = self.answers.get(task, self.answer)
        if isinstance(answer, Exception):
            raise answer
        return Reply("", [ToolCall("f1", "finish", answer)], {"input": 1, "output": 1})


def incident(*sigs, host="192.168.10.9", now=1_795_000_000.0):
    """(book, the incident) holding signals for `host`; default: one ids.spread (weight 5)."""
    book = incidents.Book()
    sigs = sigs or (Signal("ids.spread", host, 5, {"inside_targets": 10}),)
    due = book.add(list(sigs), now)
    return book, due[0]


class MS:
    """A stand-in for modelcfg.ModelState: the model, its probe, brain_config's `fallback`."""

    def __init__(self, model=None, ok=True, fallback=None):
        self.model, self.model_ok, self.fallback = model, ok, fallback
        self.poll_cfg = {}                  # brain_config's `poll` (monitor_job reads it)


def fx(name):
    return json.loads((FIX / f"signals_{name}.json").read_text())


def sources(by_sid):
    """The firewall's per-source view (`sources`) of `by_sid` rows, as it gives a source whose rows the read cut: no
    times. A row with several sources counts for each of them."""
    out = {}
    for r in by_sid:
        dsts = [d["address"] for d in r["top_dst"] if d["address"].startswith("192.168.")]
        for s in r["top_src"]:
            a = s["address"]
            e = out.setdefault(a, {"src": a, "inside": a.startswith("192.168."), "sids": [], "inside_dst_list": [],
                                   "severe": []})
            e["sids"].append(r["sid"])
            e["inside_dst_list"] = sorted({*e["inside_dst_list"], *(d for d in dsts if d != a)})
            if r["severity"] == 1:
                e["severe"].append({"sid": r["sid"], "count": r["count"], "inside_dst_list": [d for d in dsts if d != a]})
    for e in out.values():
        e["inside_dsts"] = len(e["inside_dst_list"])
    return list(out.values())


def alerts(rows=(), minutes=10):
    """An `alerts` result whose Suricata part holds `rows` as (sid, severity, source, destination)."""
    a = fx("alerts")
    a["minutes"] = minutes
    a["suricata"]["by_sid"] = [{"sid": sid, "count": 1, "severity": sev, "signature": "ET TEST", "category": "x",
                                "top_src": [{"address": src, "count": 1}], "top_dst": [{"address": dst, "count": 1}]}
                               for sid, sev, src, dst in rows]
    a["suricata"]["sources"] = sources(a["suricata"]["by_sid"])
    return a


def spread(src, n=10, prefix="192.168.10.", severe=False):
    """Rows for `alerts`: `src` alerting toward n inside hosts (ids.spread), the first at severity 1 when `severe`."""
    return [(100 + i, 1 if severe and i == 0 else 2, src, f"{prefix}{20 + i}") for i in range(n)]


def poll(at, mode="management", alerts_result=None):
    r = {"alerts": alerts_result or fx("alerts"), "events": fx("events"), "uplink": fx("uplink"), "doctor": fx("doctor")}
    return Poll(at, mode, copy.deepcopy(r), frozenset())

#!/usr/bin/env python3
"""Ask a model the same triage packets many times and keep everything it said.

`swirlagent score` asks every case of the set once or three times and keeps counts. This tool is for studying a model:
it asks each case N times through the agent's own loop (prompt, schema, budget, tool loop), several at once when the
server has the slots, and keeps every answer whole: the verdict, the model's reasoning, the tools it reached for, the
tokens and the seconds of every step. Nothing here talks to a firewall.

  tools/brain-replay.py --url http://HOST:8081/v1 --model NAME --out DIR [--cases DIR …] [--only GLOB] [--repeats 20]
                        [--parallel 2] [--temperature 0.2] [--prompt-dir DIR] [--no-tools] [--extra JSON]

The API key is read from the environment variable BRAIN_REPLAY_KEY; it is never written anywhere.

A case is a file of `swirlagent/cases` (group, about, expect, packet), with one more optional field:
`tools`: {tool name: the result the firewall would give}. The model is offered the firewall's read tools as a brain
has them; a call of one with no recorded result is answered with a refusal and counted (`unrecorded`), so a case shows
which look-ups a model wants that its packet does not hold.

Out: DIR/answers.jsonl (one line an answer) and DIR/summary.md. `--summary DIR` prints the summary of a kept run again."""
from __future__ import annotations

import argparse
import copy
import fnmatch
import json
import os
import statistics
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swirlagent import loop, score, triage                   # noqa: E402
from swirlagent.channel import ToolRefused                   # noqa: E402
from swirlagent.model import Model                           # noqa: E402


class Recording(Model):
    """The agent's client, keeping every raw reply of the thread that asked."""

    def __init__(self, *a, extra: dict | None = None, **k) -> None:
        super().__init__(*a, **k)
        self.kept = threading.local()
        self.extra = extra or {}

    def _openai_body(self, messages, tools, max_tokens) -> dict:
        return {**super()._openai_body(messages, tools, max_tokens), **self.extra}

    def _request(self, method, url, headers, body=None, read=None) -> dict:
        started = time.monotonic()
        out = super()._request(method, url, headers, body, read)
        if method == "POST":
            if not hasattr(self.kept, "steps"):
                self.kept.steps = []
            self.kept.steps.append({"seconds": round(time.monotonic() - started, 2), "raw": out})
        return out


def firewall_tools() -> list[dict]:
    """The read tools as the firewall lists them for a brain (the loop takes its own deny list off)."""
    from swirlgate import mcp
    return [{"name": t.name, "description": t.description,
             "schema": {"type": "object", "properties": t.properties or {}, "additionalProperties": False,
                        **({"required": list(t.required)} if t.required else {})}}
            for t in mcp.TOOLS if not t.writes]


class Replay:
    """A case's channel: the recorded results, and a refusal for everything else."""

    def __init__(self, listed: list[dict], recorded: dict) -> None:
        self.listed, self.recorded, self.unrecorded = listed, recorded, []

    def tools(self) -> list[dict]:
        return self.listed

    def call(self, name: str, args: dict) -> dict:
        if name in self.recorded:
            return copy.deepcopy(self.recorded[name])
        self.unrecorded.append(name)
        raise ToolRefused("this tool gives no answer now")


def load(dirs: list[Path], only: str) -> list[tuple[score.Case, dict]]:
    out = []
    for d in dirs:
        for path in sorted(d.glob("*.json")):
            if not fnmatch.fnmatch(path.stem, only):
                continue
            raw = json.loads(path.read_text(encoding="utf-8"))
            out.append((score.Case(path.stem, raw["group"], raw["about"], raw["expect"], raw["packet"]), raw.get("tools") or {}))
    return out


def step_of(kept: dict) -> dict:
    raw = kept["raw"]
    choice = (raw.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    usage, timings = raw.get("usage") or {}, raw.get("timings") or {}
    return {"seconds": kept["seconds"], "stop": choice.get("finish_reason"),
            "reasoning": msg.get("reasoning_content") or "", "text": msg.get("content") or "",
            "calls": [{"name": c["function"]["name"], "args": c["function"]["arguments"]} for c in msg.get("tool_calls") or []],
            "tokens_in": usage.get("prompt_tokens"), "tokens_out": usage.get("completion_tokens"),
            "tokens_cached": (usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
            "tokens_reasoning": (usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
            "prompt_ms": timings.get("prompt_ms"), "predicted_ms": timings.get("predicted_ms"),
            "per_second": timings.get("predicted_per_second")}


def one(model: Recording, case: score.Case, recorded: dict, listed: list[dict], n: int) -> dict:
    model.kept.steps = []
    body = copy.deepcopy(case.packet)
    if "evidence" in body:
        triage.fit(body, loop.packet_room(model, "triage"))
    budget = loop.BUDGETS["triage"] if "evidence" in body else triage.WITHOUT_EVIDENCE
    channel, out, started = Replay(listed, recorded), loop.Outcome(False), time.monotonic()
    try:
        loop._run("triage", body, channel, model, budget, out, time.monotonic, started)
    except Exception as e:                                  # noqa: BLE001 — a failed question is a row, never the end
        out.ok, out.why = False, f"error: {type(e).__name__}: {e}"[:200]
    wrong = score.failed_conditions(case, out.answer) if out.ok else ["an answer that fits"]
    return {"case": case.name, "group": case.group, "n": n, "ok": out.ok, "why": out.why, "right": not wrong, "wrong": wrong,
            "answer": out.answer, "steps": out.steps, "tools": out.tools, "unrecorded": channel.unrecorded,
            "seconds": round(time.monotonic() - started, 2), "trace": [step_of(s) for s in model.kept.steps]}


UNANSWERED_STOP = 3


def unanswered(row: dict) -> bool:
    """The model was not there (as against an answer that did not fit): the question is asked again by --resume."""
    return not row["ok"] and (row["why"] == "time" or row["why"].startswith(("model: ", "error: ")))


def pct(values: list[float], p: float) -> float:
    values = sorted(values)
    return values[min(len(values) - 1, int(round(p * (len(values) - 1))))] if values else 0.0


def summary(rows: list[dict]) -> str:
    def out_tokens(r: dict, key: str) -> int:
        return sum(s.get(key) or 0 for s in r["trace"])
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["case"], []).append(r)
    lines = ["| case | n | right | verdicts | actions | steps | look-ups | s p50 | s p90 | out tok p50 | think tok p50 |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, rs in sorted(by.items(), key=lambda kv: (score.GROUPS.index(kv[1][0]["group"]), kv[0])):
        verdicts = Counter(r["answer"]["verdict"] if r["ok"] else "no answer" for r in rs)
        kinds = Counter("+".join(sorted(a["kind"] for a in r["answer"]["actions"])) or "none" for r in rs if r["ok"])
        looks = Counter(t for r in rs for t in r["tools"])
        lines.append(f"| {name} | {len(rs)} | {sum(r['right'] for r in rs)} | "
                     + ", ".join(f"{v} {n}" for v, n in verdicts.most_common()) + " | "
                     + ", ".join(f"{k} {n}" for k, n in kinds.most_common()) + " | "
                     + f"{statistics.mean(r['steps'] for r in rs):.1f} | "
                     + (", ".join(f"{k} {n}" for k, n in looks.most_common()) or "-") + " | "
                     + f"{pct([r['seconds'] for r in rs], .5):.1f} | {pct([r['seconds'] for r in rs], .9):.1f} | "
                     + f"{pct([out_tokens(r, 'tokens_out') for r in rs], .5):.0f} | "
                     + f"{pct([out_tokens(r, 'tokens_reasoning') for r in rs], .5):.0f} |")
    secs = [r["seconds"] for r in rows]
    split = sum(1 for rs in by.values() if len({r["answer"]["verdict"] if r["ok"] else "-" for r in rs}) > 1)
    groups = Counter(r["group"] for r in rows)
    right = Counter(r["group"] for r in rows if r["right"])
    head = [f"answers {len(rows)}, right {sum(r['right'] for r in rows)}, no answer {sum(not r['ok'] for r in rows)}; "
            f"cases {len(by)}, with more than one verdict {split}",
            "right by group: " + ", ".join(f"{g} {right[g]}/{groups[g]}" for g in score.GROUPS if groups[g]),
            f"seconds: p50 {pct(secs, .5):.1f}, p90 {pct(secs, .9):.1f}, max {max(secs):.1f}; "
            f"answers with a look-up {sum(bool(r['tools']) for r in rows)}; "
            f"first try {sum(r['ok'] and r['steps'] == 1 for r in rows)}", ""]
    return "\n".join(head + lines) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--summary", type=Path, help="print the summary of a kept run and stop")
    p.add_argument("--url")
    p.add_argument("--model")
    p.add_argument("--out", type=Path)
    p.add_argument("--cases", type=Path, action="append")
    p.add_argument("--only", default="*")
    p.add_argument("--repeats", type=int, default=20)
    p.add_argument("--parallel", type=int, default=2)
    p.add_argument("--temperature", type=float, default=0.2)
    p.add_argument("--context-tokens", type=int, default=32768)
    p.add_argument("--prompt-dir", type=Path, help="base.md and triage.md to ask with, in place of the agent's own")
    p.add_argument("--no-tools", action="store_true", help="offer nothing but finish, as `swirlagent score` does")
    p.add_argument("--extra", default="{}", help="JSON merged into every request body")
    p.add_argument("--resume", action="store_true", help="keep the answers --out already holds, ask only what is missing")
    args = p.parse_args()
    if args.summary:
        rows = [json.loads(line) for line in (args.summary / "answers.jsonl").read_text().splitlines() if line.strip()]
        print(summary(rows))
        return 0
    if not (args.url and args.model and args.out):
        p.error("--url, --model and --out are needed")
    if args.prompt_dir:
        loop.PROMPTS = args.prompt_dir
    model = Recording("openai", args.url, args.model, os.environ.get("BRAIN_REPLAY_KEY") or None,
                      context_tokens=args.context_tokens, temperature=args.temperature, extra=json.loads(args.extra))
    cases = load(args.cases or [score.CASES], args.only)
    listed = [] if args.no_tools else firewall_tools()
    todo = [(c, rec, n) for n in range(args.repeats) for c, rec in cases]
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    if args.resume and (args.out / "answers.jsonl").exists():
        kept = [json.loads(line) for line in (args.out / "answers.jsonl").read_text().splitlines() if line.strip()]
        rows = [r for r in kept if not unanswered(r)]
        have = {(r["case"], r["n"]) for r in rows}
        todo = [t for t in todo if (t[0].name, t[2]) not in have]
        (args.out / "answers.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (args.out / "run.json").write_text(json.dumps({
        "url": args.url, "model": args.model, "temperature": args.temperature, "context_tokens": args.context_tokens,
        "repeats": args.repeats, "parallel": args.parallel, "tools": [t["name"] for t in listed], "extra": json.loads(args.extra),
        "prompt": score._digest([loop.system_prompt("triage"), loop.TRIAGE_SCHEMA]), "cases": [c.name for c, _ in cases],
        "started": time.strftime("%Y-%m-%d %H:%M:%S")}, indent=1))
    lock, started, silent, total = threading.Lock(), time.monotonic(), [0], len(rows) + len(todo)
    with open(args.out / "answers.jsonl", "a") as f, ThreadPoolExecutor(args.parallel) as pool:
        def work(item) -> None:
            if silent[0] >= UNANSWERED_STOP:
                return
            row = one(model, item[0], item[1], listed, item[2])
            with lock:
                silent[0] = silent[0] + 1 if unanswered(row) else 0
                if unanswered(row):
                    return
                rows.append(row)
                f.write(json.dumps(row) + "\n")
                f.flush()
                if len(rows) % 10 == 0 or len(rows) == total:
                    print(f"{len(rows)}/{total}  {time.monotonic() - started:.0f} s", file=sys.stderr, flush=True)
        list(pool.map(work, todo))
    if silent[0] >= UNANSWERED_STOP:
        print(f"stopped: {UNANSWERED_STOP} questions in a row had no answer from the model; --resume asks the rest", file=sys.stderr)
        return 1
    text = summary(rows)
    (args.out / "summary.md").write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

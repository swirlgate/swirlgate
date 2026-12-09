#!/usr/bin/env python3
"""Repeated runs of one box → one table (the medians, the spread, what was busy).

    summarize.py RUN.json … [--md]

Run files of the same box name are the repeats; each scenario and direction is summarised over them. For a
VM rig (box.virtual) the generator, the sink and the hypervisor were sampled too, and "limited by" says
which of the box, the generator and the sink had a vCPU with no room left (90 %); the host's own load is
shown beside it and is never named as the limit.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

CORE_FULL = 90.0        # a vCPU this busy (mean of the busiest one each second) has no room left
SPREAD_NOTE = 10.0      # a spread above this (max − min, % of the median) is said out loud


def limited_by(r: dict) -> str:
    """Which part of the rig had no room left in one result."""
    if (r.get("suricata") or {}).get("drop_pct", 0) and r["suricata"]["drop_pct"] > 1.0:
        return "suricata"
    if r["cpu"]["busiest_core_pct"] is not None and r["cpu"]["busiest_core_pct"] >= CORE_FULL:
        return "box"
    for key, name in (("generator_cpu", "generator"), ("sink_cpu", "sink")):
        c = (r.get(key) or {}).get("busiest_core_pct")
        if c is not None and c >= CORE_FULL:
            return name
    return "unknown"          # no vCPU was full: the host's own threads (shown beside it) or a virtio queue


def med(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs), 1) if xs else None


def summarise(runs: list[dict]) -> dict:
    """{scenario: {direction: {...}}} over runs of one box."""
    out: dict = {}
    for run in runs:
        for sc in run["scenarios"]:
            for r in sc.get("results", []):
                if r.get("mbit") is None:
                    continue
                out.setdefault(sc["id"], {}).setdefault(r["direction"], []).append(r)
    table = {}
    for sid, dirs in out.items():
        table[sid] = {}
        for d, rs in dirs.items():
            rates = [r["mbit"] for r in rs]
            m = statistics.median(rates)
            lim = [limited_by(r) for r in rs]
            table[sid][d] = {
                "n": len(rs), "mbit": round(m, 1), "min": min(rates), "max": max(rates),
                "spread_pct": round(100 * (max(rates) - min(rates)) / m, 1) if m else None,
                "busiest": med([r["cpu"]["busiest_core_pct"] for r in rs]),
                "avg": med([r["cpu"]["avg_pct"] for r in rs]),
                "generator": med([(r.get("generator_cpu") or {}).get("busiest_core_pct") for r in rs]),
                "sink": med([(r.get("sink_cpu") or {}).get("busiest_core_pct") for r in rs]),
                "host_avg": med([(r.get("host_cpu") or {}).get("avg_pct") for r in rs]),
                "drop_pct": med([(r.get("suricata") or {}).get("drop_pct") for r in rs]),
                "retransmits": med([r.get("retransmits") for r in rs]),
                "limited_by": max(set(lim), key=lim.count) if len(set(lim)) == 1 else "/".join(sorted(set(lim))),
            }
    return table


def markdown(box: str, table: dict, order: list[str]) -> str:
    rows = ["| Scenario | Down Mbit/s (min–max) | Up Mbit/s (min–max) | Busiest vCPU down / up | All vCPUs down / up "
            "| Host threads down / up | Limited by down / up |", "|---|---|---|---|---|---|---|"]
    for sid in [s for s in order if s in table] + [s for s in table if s not in order]:
        d, u = table[sid].get("down"), table[sid].get("up")
        if not d or not u:
            continue
        drop = lambda x: f" (IDS drops {x['drop_pct']} %)" if x["drop_pct"] is not None else ""
        rows.append(f"| {sid} | {d['mbit']}{drop(d)} ({d['min']}–{d['max']}) | {u['mbit']}{drop(u)} ({u['min']}–{u['max']}) "
                    f"| {d['busiest']} / {u['busiest']} % | {d['avg']} / {u['avg']} % "
                    f"| {d['host_avg']} / {u['host_avg']} % | {d['limited_by']} / {u['limited_by']} |")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--md", action="store_true", help="markdown table rows instead of JSON")
    a = ap.parse_args(argv)
    by_box: dict[str, list[dict]] = {}
    for f in sorted(a.runs):
        data = json.loads(f.read_text())
        by_box.setdefault(data["box"]["name"], []).append(data)
    result = {box: summarise(runs) for box, runs in by_box.items()}
    if a.md:
        order = ["nat", "cake", "routed", "routed_ids", "routed_ips", "routed_zeek", "routed_trunk", "routed_trunk_ips"]
        for box, table in result.items():
            print(f"### {box} ({len(by_box[box])} runs)\n\n{markdown(box, table, order)}\n")
    else:
        json.dump(result, sys.stdout, indent=2)
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Sizing: the pure parts — no SSH, no clock — so they are tested without a rig.

/proc/stat → per-core busy, iperf3 -J → rate, a scenario + rig → the config text, run files →
coefficients. run.py does the talking to hosts and calls these.
"""
from __future__ import annotations

import json
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA = 1
LINE_SHARE = 0.9          # a rate at ≥ 90 % of the link, with the busiest core under BOX_BUSY…
BOX_BUSY = 90.0           # …was limited by the line, not the box
MIN_CORE_FOR_RATIO = 50.0  # below this busiest-core share mbit_per_core is noise
MAX_SURICATA_DROP = 1.0    # % of captured packets: above it Suricata did not keep up with that rate


# --- CPU ---

def parse_proc_stat(text: str) -> dict[str, list[int]]:
    """`cpuN user nice system idle iowait irq softirq steal …` → {"cpu0": [..], …} (the per-core
    lines only, not the `cpu` total)."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0].startswith("cpu") and parts[0] != "cpu":
            out[parts[0]] = [int(x) for x in parts[1:]]
    return out


def core_usage(a: list[int], b: list[int]) -> tuple[float, float]:
    """(busy %, softirq %) of one core between two samples. Idle = idle + iowait; guest time is
    already inside user/nice, so the first eight fields are the total."""
    d = [y - x for x, y in zip(a[:8], b[:8])]
    total = sum(d)
    if total <= 0:
        return 0.0, 0.0
    idle = d[3] + d[4]
    return 100.0 * (total - idle) / total, 100.0 * d[6] / total


def cpu_summary(samples: list[str]) -> dict:
    """Consecutive /proc/stat texts (one a second) → the run's CPU figures:
    busiest_core_pct: the mean, over the intervals, of the busiest core in each;
    avg_pct: all cores, all intervals; softirq_pct: the same for softirq;
    per_core_pct: each core's mean busy %."""
    stats = [parse_proc_stat(s) for s in samples]
    if len(stats) < 2:
        return {"busiest_core_pct": None, "avg_pct": None, "softirq_pct": None, "per_core_pct": []}
    cores = sorted(stats[0], key=lambda c: int(c[3:]))
    busiest, every, soft = [], [], []
    per_core = {c: [] for c in cores}
    for a, b in zip(stats, stats[1:]):
        step = []
        for c in cores:
            if c in a and c in b:
                busy, si = core_usage(a[c], b[c])
                step.append(busy)
                soft.append(si)
                per_core[c].append(busy)
        if step:
            busiest.append(max(step))
            every += step
    mean = lambda xs: round(sum(xs) / len(xs), 1) if xs else None
    return {"busiest_core_pct": mean(busiest), "avg_pct": mean(every), "softirq_pct": mean(soft),
            "per_core_pct": [mean(per_core[c]) for c in cores]}


# --- iperf3 ---

def parse_iperf3(text: str) -> dict:
    """iperf3 -J → {"mbit", "retransmits"}: the receiver's rate (what got through), and the
    sender's retransmits. An iperf3 error comes back as {"error": "..."}."""
    data = json.loads(text)
    if data.get("error"):
        return {"error": data["error"]}
    end = data.get("end", {})
    recv = end.get("sum_received") or end.get("sum") or {}
    sent = end.get("sum_sent") or {}
    return {"mbit": round(recv.get("bits_per_second", 0) / 1e6, 1),
            "retransmits": sent.get("retransmits")}


# --- scenarios ---

def load_scenarios(path: Path = HERE / "scenarios.toml") -> list[dict]:
    return tomllib.loads(path.read_text())["scenario"]


def placeholders(rig: dict, scenario: dict | None = None) -> dict[str, str]:
    """The values a scenario's fragments are filled with. The segment scenarios (scenarios-vm.toml)
    add a third, management segment, and a scenario may name its own ports (`ports = {lan = …}`):
    the VLAN layout puts the same segments on VLANs of one trunk port."""
    own = (scenario or {}).get("ports", {})
    dut = rig["dut"]
    return {"wan_port": own.get("wan", dut["wan_port"]), "lan_port": own.get("lan", dut["lan_port"]),
            "mgmt_port": own.get("mgmt", dut.get("mgmt_port", "")),
            "trunk_port": dut.get("trunk_port", ""),
            "wan_address": rig["wan"]["address"], "lan_address": rig["lan"]["address"],
            "mgmt_address": rig.get("mgmt", {}).get("address", ""),
            "pppoe_username": rig.get("pppoe", {}).get("username", ""),
            "sqm_mbit": str(rig.get("test", {}).get("sqm_mbit", 900))}


def scenario_config(running: str, scenario: dict, rig: dict, root: Path = HERE / "scenarios") -> str:
    """The DUT's running config with the scenario's fragments appended, the rig's values filled in.
    `{name}` is the only placeholder form (str.format_map), so TOML's own braces must not appear in
    a fragment — none does."""
    values = placeholders(rig, scenario)
    if scenario.get("target") == "pppoe":
        running = without_gateways(running)
    parts = [running.rstrip() + "\n"]
    for frag in scenario["fragments"]:
        text = (root / frag).read_text().format_map(values)
        parts.append(f"\n# --- sizing: {frag} ---\n{text}")
    return "".join(parts)


def without_gateways(running: str) -> str:
    """PPPoE brings its own default route and swirlgate allows one: the management network's
    gateway goes for the PPPoE scenarios. The runner reaches the DUT on the management subnet itself,
    so nothing it needs leaves through that gateway; the restore puts it back."""
    from swirlgate import config
    cfg, errors = config.loads(running)
    if errors:
        raise ValueError(f"the DUT's running config does not load: {errors[0]}")
    for n in cfg.networks:
        n.gateway = None
    return config.dumps(cfg)


def scrub(text: str, rig: dict) -> str:
    """An error as it goes into a run file: each rig host's SSH address (user@host) becomes its
    role, so a committed run file names no operator's host."""
    for role in ("dut", "generator", "sink", "pppoe", "host"):
        host = rig.get(role, {}).get("ssh")
        if host:
            text = text.replace(host, f"<{role}>")
    return text


def target_address(scenario: dict, rig: dict) -> str:
    return rig["pppoe"]["server"] if scenario.get("target") == "pppoe" else rig["wan"]["sink"]


# --- derive ---

def limited_by(mbit: float | None, busiest: float | None, link_mbit: int) -> str:
    if mbit is None or busiest is None:
        return "unknown"
    if busiest >= BOX_BUSY:
        return "box"
    if mbit >= LINE_SHARE * link_mbit:
        return "line"
    return "unknown"          # neither the core nor the line was full: the generator, the sink, or a lock


def is_virtual(run: dict) -> bool:
    """A run on a VM (box.virtual): its rate is memory-speed switching inside one host, not a line,
    so it says nothing the calculator may scale by."""
    return bool(run.get("box", {}).get("virtual"))


def derive(runs: list[tuple[str, dict]]) -> dict:
    """Run files → coefficients. For each scenario and box the best direction (the higher rate)
    is kept; mbit_per_core only where a core was at least MIN_CORE_FOR_RATIO busy."""
    out = {"schema": SCHEMA, "from": [name for name, _ in runs], "boxes": {}, "scenarios": {}}
    for _, run in runs:
        box = run["box"]
        out["boxes"][box["name"]] = {"cpu": box.get("cpu"), "cores": box.get("cores"),
                                     "mem_mib": box.get("mem_mib")}
        for sc in run.get("scenarios", []):
            res = [r for r in sc.get("results", []) if r.get("mbit") is not None]
            if not res:
                continue
            # ids mode forwards at line rate even while its capture drops: a rate Suricata could not
            # inspect is not one the box carries with Suricata on
            kept = [r for r in res if (r.get("suricata") or {}).get("drop_pct") is None
                    or r["suricata"]["drop_pct"] <= MAX_SURICATA_DROP]
            best = max(kept or res, key=lambda r: r["mbit"])
            busiest = best["cpu"]["busiest_core_pct"]
            entry = {"mbit": best["mbit"], "direction": best["direction"], "busiest_core_pct": busiest,
                     "avg_pct": best["cpu"]["avg_pct"], "mem_used_mib": best.get("mem_used_mib"),
                     "rss_mib": best.get("rss_mib", {}),
                     "limited_by": limited_by(best["mbit"], busiest, sc.get("link_mbit") or box.get("link_mbit", 0)),
                     "swirlgate": run.get("swirlgate")}
            drop = (best.get("suricata") or {}).get("drop_pct")
            if drop is not None:
                entry["suricata_drop_pct"] = drop
                if drop > MAX_SURICATA_DROP:
                    entry["limited_by"] = "suricata"
            if busiest and busiest >= MIN_CORE_FOR_RATIO:
                entry["mbit_per_core"] = round(best["mbit"] * 100 / busiest, 1)
            # both directions as measured: the busier one is what a box must carry (PPPoE + cake:
            # download 1.83 Gbit/s at 93 % of a core, upload 1.89 at 57 %)
            entry["directions"] = {r["direction"]: {
                "mbit": r["mbit"], "busiest_core_pct": r["cpu"]["busiest_core_pct"],
                "limited_by": limited_by(r["mbit"], r["cpu"]["busiest_core_pct"],
                                         sc.get("link_mbit") or box.get("link_mbit", 0)),
                **({"suricata_drop_pct": r["suricata"]["drop_pct"]} if (r.get("suricata") or {}).get("drop_pct") is not None else {}),
            } for r in res}
            out["scenarios"].setdefault(sc["id"], {})[box["name"]] = entry
    return out

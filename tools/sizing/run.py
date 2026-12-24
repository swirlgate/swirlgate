#!/usr/bin/env python3
"""Sizing runner: apply each scenario on the DUT, push iperf3 through it, sample the DUT, put
the original config back. See README.md (the rig, the run file's format).

    run.py RIG.toml [--only nat,pppoe] [--scenarios FILE] [--dry-run] [--out dev/sizing/runs]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import threading
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
SPLIT = "=== sizing-sample ==="
REQUIRES = {"suricata": "command -v suricata >/dev/null", "zeek": "test -x /opt/zeek/bin/zeekctl"}
# An add-on that is still starting (Suricata loading 50 000 rules takes most of a minute on a small box)
# would put its start-up into the first measurement: wait until it says it runs, then a little more.
READY = {"suricata": "sudo grep -q 'Engine started' /var/log/suricata/suricata.log",
         "zeek": "sudo -u swirlgate-zeek /opt/zeek/bin/zeekctl status 2>/dev/null | grep -q running"}
SETTLE_SECONDS = 15


class RigError(Exception):
    pass


def ssh(host: str, cmd: str, input: str | None = None, timeout: int = 300, check: bool = True) -> str:
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, cmd],
                       input=input, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RigError(f"{host}: {cmd.split()[0]}… exited {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


def ok(host: str, cmd: str) -> bool:
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, cmd],
                          capture_output=True, timeout=60).returncode == 0


def sampler_script(seconds: int) -> str:
    """Runs on the DUT for the test's length: /proc/stat every second; at the midpoint the memory,
    the conntrack count and the add-ons' resident memory."""
    mid = max(seconds // 2, 1)
    return (f"for i in $(seq 0 {seconds}); do echo '{SPLIT}'; cat /proc/stat; "
            f"if [ $i -eq {mid} ]; then echo '=== mem ==='; free -m | awk '/^Mem:/{{print $3}}'; "
            "cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0; "
            "ps -C Suricata-Main,suricata,zeek,crowdsec -o comm=,rss= 2>/dev/null; echo '=== end mem ==='; fi; "
            "sleep 1; done")


# Suricata's capture counters, before and after a test: in ids mode it can fall behind silently (the
# box forwards at line rate while the capture drops), so the rate alone says nothing. They come from
# its control socket (dump-counters), whose values move only when the stats thread syncs them —
# every `stats.interval`, 60 s (modules/suricata.py), counted from the engine's start,
# while `uptime` in the same reply is live. So: one read before the test (taken after a first sync),
# and after it a wait for the next sync before the second; the delta then covers the test and a few
# idle seconds around it.
SURI_SOCKET = "/var/run/suricata-command.socket"
SURI_SYNC = 60
SURI_READ = ("u(){ sudo suricatasc -c dump-counters " + SURI_SOCKET + " 2>/dev/null; }; "
             "up(){ u | python3 -c 'import json,sys\ntry:\n m=json.load(sys.stdin)[\"message\"]; print(int(m[\"uptime\"]))\n"
             "except Exception:\n print(-1)'; }; ")


def suricata_read_script(after_test: bool) -> str:
    """Wait for a sync the counters can be read at, then print them between the suri markers. Before
    the test: past the first sync after the engine started (a fresh engine answers NOK). After it:
    past the next sync."""
    wait = (f"t=$(up); [ \"$t\" -ge 0 ] && sleep $(( {SURI_SYNC} - t % {SURI_SYNC} + 3 )); " if after_test else
            f"for k in $(seq 40); do t=$(up); [ \"$t\" -ge {SURI_SYNC + 3} ] && break; sleep 3; done; ")
    return (f"[ -S {SURI_SOCKET} ] || exit 0; " + SURI_READ + wait +
            "echo '=== suri ==='; u; echo; echo '=== end suri ==='")


def suricata_counters(line: str) -> dict | None:
    """`suricatasc -c dump-counters` (or an eve.json stats event, the same counters) → the capture
    counters, cumulative since Suricata started."""
    try:
        data = json.loads(line)
        stats = data["message"] if "message" in data else data["stats"]
    except (ValueError, KeyError, TypeError):
        return None
    if not isinstance(stats, dict):
        return None
    cap = stats.get("capture", {})
    return {"packets": cap.get("kernel_packets", 0), "drops": cap.get("kernel_drops", 0),
            "decoder": stats.get("decoder", {}).get("pkts", 0)}


def parse_sampler(text: str) -> tuple[list[str], dict]:
    samples, mem = [], {"mem_used_mib": None, "conntrack": None, "rss_mib": {}}
    suri = []
    while "=== suri ===" in text:
        before, rest = text.split("=== suri ===", 1)
        block, after = rest.split("=== end suri ===", 1) if "=== end suri ===" in rest else (rest, "")
        c = suricata_counters(block.strip())
        if c is not None:
            suri.append(c)
        text = before + after
    if len(suri) >= 2:
        packets = suri[-1]["packets"] - suri[0]["packets"]
        drops = suri[-1]["drops"] - suri[0]["drops"]
        mem["suricata"] = {"kernel_packets": packets, "kernel_drops": drops,
                           "drop_pct": round(100.0 * drops / packets, 2) if packets > 0 else None,
                           "decoder_pkts": suri[-1]["decoder"] - suri[0]["decoder"]}
    if "=== mem ===" in text:
        block = text.split("=== mem ===", 1)[1].split("=== end mem ===", 1)[0].strip().splitlines()
        if block:
            mem["mem_used_mib"] = int(block[0])
        if len(block) > 1:
            mem["conntrack"] = int(block[1])
        for line in block[2:]:
            comm, rss = line.split()
            mem["rss_mib"][comm] = mem["rss_mib"].get(comm, 0) + round(int(rss) / 1024)
        text = text.split("=== mem ===", 1)[0] + text.split("=== end mem ===", 1)[-1]
    for chunk in text.split(SPLIT):
        if "cpu0" in chunk:
            samples.append(chunk)
    return samples, mem


def box_info(rig: dict) -> dict:
    h = rig["dut"]["ssh"]
    out = ssh(h, "lscpu | sed -n 's/^Model name: *//p'; nproc; awk '/MemTotal/{print int($2/1024)}' /proc/meminfo; "
                 "dpkg-query -W -f '${Version}' swirlgate")
    cpu, cores, mem, version = (out.splitlines() + ["", "", "", ""])[:4]
    info = {"name": rig["dut"]["name"], "cpu": cpu.strip(), "cores": int(cores or 0), "mem_mib": int(mem or 0),
            "wan_port": rig["dut"]["wan_port"], "lan_port": rig["dut"]["lan_port"],
            "link_mbit": rig["dut"]["link_mbit"], "swirlgate": version.strip()}
    if rig["dut"].get("virtual"):
        info["virtual"] = True
    return info


def hypervisor_info(rig: dict) -> dict:
    """VM rigs: what the VMs ran on and how they were set up, read from the hypervisor (Proxmox) at the
    start of the run. MAC addresses are dropped; the other guests are counted, not named."""
    import re
    h = rig.get("host", {})
    if not h.get("ssh"):
        return {}
    out = ssh(h["ssh"], "lscpu | sed -n 's/^Model name: *//p'; nproc; uname -r; pveversion | cut -d/ -f1,2; "
                        "qemu-system-x86_64 --version | head -1; awk '/MemTotal/{print int($2/1024)}' /proc/meminfo; "
                        "qm list | awk '$3==\"running\"{print $1}' | tr '\\n' ' '", check=False)
    cpu, threads, kernel, pve, qemu, mem, running = (out.splitlines() + [""] * 7)[:7]
    ours = {str(v) for v in [*h.get("vmids", {}).values(), *h.get("own_vmids", [])]}
    info = {"cpu": cpu.strip(), "threads": int(threads or 0), "mem_mib": int(mem or 0), "kernel": kernel.strip(),
            "hypervisor": pve.strip(), "qemu": qemu.strip(),
            "other_vms_running": len([i for i in running.split() if i not in ours]), "vms": {}}
    for role, vmid in h.get("vmids", {}).items():
        conf = ssh(h["ssh"], f"qm config {vmid}", check=False)
        keep = {}
        for line in conf.splitlines():
            k, _, v = line.partition(": ")
            if k in ("cores", "sockets", "cpu", "memory", "affinity", "machine", "bios", "scsihw"):
                keep[k] = v
            elif re.fullmatch(r"net\d+", k):
                keep[k] = re.sub(r"=([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", "", v)
        info["vms"][role] = keep
    return info


def apply_config(rig: dict, text: str, name: str, pppoe: bool) -> None:
    h = rig["dut"]["ssh"]
    path = f"/tmp/sizing-{name}.toml"
    ssh(h, f"cat > {path}", input=text)
    ssh(h, f"sudo swirlgate validate {path}")
    if pppoe:
        pw = Path(rig["pppoe"]["password_file"]).expanduser().read_text().strip()
        ssh(h, "sudo swirlgate pppoe-password", input=pw + "\n")
    ssh(h, f"sudo swirlgate apply {path}", timeout=600)
    ssh(h, "sudo swirlgate confirm", timeout=600)


def wait_reachable(rig: dict, target: str, pppoe: bool) -> None:
    h = rig["dut"]["ssh"]
    # a ppp device's operstate is UNKNOWN even when the session is up: wait for its peer address
    probe = ("for i in $(seq 90); do ip -br addr show ppp-wan 2>/dev/null | grep -q peer && "
             f"ping -c1 -W1 {target} >/dev/null && exit 0; sleep 1; done; exit 1") if pppoe else \
            f"for i in $(seq 20); do ping -c1 -W1 {target} >/dev/null && exit 0; sleep 1; done; exit 1"
    ssh(h, probe, timeout=120)


def one_direction(rig: dict, target: str, direction: str, server: str | None = None) -> dict:
    """`server`: the PPPoE scenarios' far end, sampled too, so a ceiling on its side shows."""
    t = rig.get("test", {})
    streams, seconds = int(t.get("streams", 4)), int(t.get("seconds", 30))
    holder: dict = {}
    before = ssh(rig["dut"]["ssh"], suricata_read_script(False), timeout=180, check=False)

    def sample():
        holder["text"] = ssh(rig["dut"]["ssh"], sampler_script(seconds + 2), timeout=seconds + 60)

    def sample_server():
        holder["server"] = ssh(server, sampler_script(seconds + 2), timeout=seconds + 60, check=False)

    def sampler_of(key: str, host: str):
        def go():
            holder[key] = ssh(host, sampler_script(seconds + 2), timeout=seconds + 60, check=False)
        return threading.Thread(target=go)

    threads = [threading.Thread(target=sample)] + ([threading.Thread(target=sample_server)] if server else [])
    # On a VM rig the generator and the sink are vCPUs of the same host as the box: a rate that one of
    # them (or the hypervisor's threads) capped says nothing about the box. Sample them all.
    extra = {"generator_cpu": rig["generator"]["ssh"], "sink_cpu": rig["sink"]["ssh"]} if rig["dut"].get("virtual") else {}
    if rig.get("host", {}).get("ssh"):
        extra["host_cpu"] = rig["host"]["ssh"]
    threads += [sampler_of(k, h) for k, h in extra.items()]
    for th in threads:
        th.start()
    bind = f" -B {rig['lan']['generator']}" if rig["lan"].get("generator") else ""
    cmd = f"iperf3 -c {target}{bind} -P {streams} -t {seconds} -J" + (" -R" if direction == "down" else "")
    raw = ssh(rig["generator"]["ssh"], cmd, timeout=seconds + 60, check=False)
    for th in threads:
        th.join()
    rate = measure.parse_iperf3(raw) if raw.strip().startswith("{") else {"error": raw.strip()[:300] or "no output"}
    after = ssh(rig["dut"]["ssh"], suricata_read_script(True), timeout=SURI_SYNC + 60, check=False) if before.strip() else ""
    samples, mem = parse_sampler(before + holder.get("text", "") + after)
    out = {"direction": direction, "streams": streams, "seconds": seconds, **rate,
           "cpu": measure.cpu_summary(samples), **mem}
    if server:
        out["server_cpu"] = measure.cpu_summary(parse_sampler(holder.get("server", ""))[0])
    for key in extra:
        out[key] = measure.cpu_summary(parse_sampler(holder.get(key, ""))[0])
    return out


def run(rig: dict, only: set[str] | None, dry: bool, out_dir: Path, scenarios_file: Path | None = None) -> Path | None:
    scenarios = [s for s in measure.load_scenarios(scenarios_file or measure.HERE / "scenarios.toml")
                 if not only or s["id"] in only]
    h = rig["dut"]["ssh"]
    running = ssh(h, "sudo cat /etc/swirlgate/swirlgate.toml")
    if dry:
        for sc in scenarios:
            print(f"### {sc['id']}: {sc['desc']} → {measure.target_address(sc, rig)}")
            print(measure.scenario_config(running, sc, rig))
        return None
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    started = dt.datetime.now(dt.timezone.utc)
    box = box_info(rig)
    result = {"schema": measure.SCHEMA, "swirlgate": box.pop("swirlgate"), "commit": commit,
              "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "box": box,
              "rig": {"generator": rig["generator"].get("label", ""), "sink": rig["sink"].get("label", ""),
                      "note": rig.get("note", "")},
              "scenarios": []}
    if rig.get("vm"):
        result["vm"] = rig["vm"]                          # the layout, as the operator describes it
    hv = hypervisor_info(rig)
    if hv:
        result["hypervisor"] = hv
    servers = [rig["sink"]["ssh"]] + ([rig["pppoe"]["ssh"]] if rig.get("pppoe", {}).get("ssh") else [])
    for host in servers:                      # the PPPoE scenarios talk to the pppoe-server's host
        ssh(host, "pkill -x iperf3; iperf3 -s -D", check=False)
    try:
        for sc in scenarios:
            entry = {"id": sc["id"], "desc": sc["desc"], "error": None, "results": []}
            result["scenarios"].append(entry)
            missing = [a for a in sc.get("requires", []) if not ok(h, REQUIRES[a])]
            if missing:
                entry["error"] = f"skipped: add-on not installed: {', '.join(missing)}"
                print(f"-- {sc['id']}: {entry['error']}")
                continue
            pppoe = sc.get("target") == "pppoe"
            target = measure.target_address(sc, rig)
            if pppoe and rig.get("pppoe", {}).get("link_mbit"):
                entry["link_mbit"] = rig["pppoe"]["link_mbit"]     # the pppoe-server's own line
            print(f"-- {sc['id']}: {sc['desc']}")
            try:
                if "suricata" in sc.get("requires", []):        # READY must not find the last run's line
                    ssh(h, "sudo truncate -s0 /var/log/suricata/suricata.log", check=False)
                apply_config(rig, measure.scenario_config(running, sc, rig), sc["id"], pppoe)
                wait_reachable(rig, target, pppoe)
                for addon in sc.get("requires", []):
                    ssh(h, f"for i in $(seq 180); do {READY[addon]} && exit 0; sleep 1; done; exit 1", timeout=240)
                if sc.get("requires"):
                    ssh(h, f"sleep {SETTLE_SECONDS}", timeout=SETTLE_SECONDS + 30)
                for direction in ("down", "up"):
                    r = one_direction(rig, target, direction, rig["pppoe"].get("ssh") if pppoe else None)
                    entry["results"].append(r)
                    far = f", server's busiest core {r['server_cpu']['busiest_core_pct']} %" if "server_cpu" in r else ""
                    print(f"   {direction}: {r.get('mbit')} Mbit/s, busiest core {r['cpu']['busiest_core_pct']} %{far}")
            except (RigError, subprocess.TimeoutExpired, OSError) as e:
                entry["error"] = measure.scrub(str(e), rig)
                print(f"   failed: {e}")
            finally:
                apply_config(rig, running, "restore", False)
    finally:
        for host in servers:
            ssh(host, "pkill -x iperf3", check=False)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{rig['dut']['name']}-{result['swirlgate']}-{started:%Y-%m-%dT%H%M}Z.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"wrote {path}")
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("rig", type=Path)
    ap.add_argument("--only", help="comma-separated scenario ids")
    ap.add_argument("--dry-run", action="store_true", help="print each scenario's config; change nothing")
    ap.add_argument("--scenarios", type=Path, help="scenario list (default scenarios.toml; scenarios-vm.toml for a VM rig)")
    ap.add_argument("--out", type=Path, default=REPO / "dev" / "sizing" / "runs")
    a = ap.parse_args(argv)
    rig = tomllib.loads(a.rig.read_text())
    only = set(a.only.split(",")) if a.only else None
    try:
        run(rig, only, a.dry_run, a.out, a.scenarios)
    except RigError as e:
        print(f"run.py: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

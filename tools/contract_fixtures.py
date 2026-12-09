"""The firewall answers (`scans`, `alerts`) an older firewall gives for the contract scenarios, so the
agent's reading of mixed versions is pinned (tests/agent/test_contract_chain.py). Run with PYTHONPATH at an export of
that version's tree (what `git archive` writes for it), from anywhere:

    PYTHONPATH=<export> python tools/contract_fixtures.py <export> <label> <out.json>

<label> describes the recorded answer of the older firewall (the fixtures are named for what that firewall lacks,
as in `firewall-no-scan-times.json`); it is stored as the file's "version" field.

It writes the synthetic Zeek and Suricata lines into a temporary directory, runs that version's own minute timer and
MCP tool code on them, and saves the answers per step. Addresses are invented."""
import json
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

tree, label, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
from swirlgate import addon_summary, mcp  # noqa: E402  (the version under PYTHONPATH)
from swirlgate.addons import suricata_alerts  # noqa: E402

SRC, DST, BOX = "192.168.40.140", "192.168.40.131", "192.168.40.1"
T0 = 1_795_000_000.0 - 1_795_000_000.0 % 60
tmp = Path(tempfile.mkdtemp(prefix="contract-"))
root = tmp / "fw"
for d in ("etc/swirlgate", "var/lib/swirlgate", "var/log/suricata", "opt/zeek/logs/current"):
    (root / d).mkdir(parents=True)
text = ((tree / "tests/fixtures/reference.toml").read_text() + '\n[zeek]\nenabled = true\nnetworks = ["home"]\n'
        + f'\n[actions]\nprotected = ["{DST}"]\n')
(root / "etc/swirlgate/swirlgate.toml").write_text(text)
eve, logs = root / "var/log/suricata/eve.json", root / "opt/zeek/logs"
eve.write_text("")
state = {"now": T0}


def conn(t, resp, port=445, st="S0", rb=0):
    with (logs / "current/conn.log").open("a") as f:
        f.write(json.dumps({"ts": t, "uid": "C1", "id.orig_h": SRC, "id.orig_p": 40000, "id.resp_h": resp,
                            "id.resp_p": port, "proto": "tcp", "conn_state": st, "local_orig": True,
                            "local_resp": True, "orig_bytes": 0, "resp_bytes": rb}, separators=(",", ":")) + "\n")


def alert(t):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
    with eve.open("a") as f:
        f.write(json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": SRC, "src_port": 40000, "dest_ip": DST,
                            "dest_port": 445, "proto": "TCP", "alert": {"severity": 1, "signature_id": 2019232,
                            "signature": "ET TEST", "category": "x"}}, separators=(",", ":")) + "\n")


def priv(verb, *args, input=None):
    if verb == "zeek-scans":
        return 0, addon_summary.read_scans(root / "var/lib/swirlgate/zeek-scans.json")
    if verb == "suricata-window":
        return 0, suricata_alerts.window(int(args[0]), None if args[1] == "any" else args[1], eve=eve,
                                         now=state["now"], index=None)
    if verb == "suricata-alerts":
        return 0, {"alerts": suricata_alerts.recent(eve)}
    return 2, {"error": "none"}


def answer(name, args):
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=root, clock=lambda: state["now"])
    tool = next(t for t in mcp.TOOLS if t.name == name)
    with mock.patch.object(mcp.time, "time", lambda: state["now"]):
        try:
            return tool.run(ctx, args)
        except Exception as e:                       # noqa: BLE001 — an answer the tool refused is the answer
            return {"error": f"{type(e).__name__}: {e}"}


def tick(t):
    state["now"] = t
    addon_summary.update(t, root / "var/lib/swirlgate/cursor.json", root / "var/lib/swirlgate/addon-summary.json",
                         eve, logs, root, scans_file=root / "var/lib/swirlgate/zeek-scans.json")
    return {"t": t, "scans": answer("scans", {}), "alerts": answer("alerts", {"minutes": 2})}


steps = {}
for i in range(40):                                  # scan: a sweep with the protected host, then (after a release
    conn(T0 + 5 + i * 0.5, f"192.168.40.{100 + i}")   # at T0+100) a sweep that goes on, then ordinary lookups
conn(T0 + 30, DST)
steps["scan_1"] = tick(T0 + 60)
steps["scan_2_reread"] = tick(T0 + 120)
for k in range(10):
    conn(T0 + 125 + k, BOX, 53)
conn(T0 + 140, "192.168.40.77", 9100, "REJ")
steps["scan_3_ordinary"] = tick(T0 + 180)
for i in range(20):
    conn(T0 + 185 + i * 0.5, f"192.168.42.{1 + i}")
conn(T0 + 200, DST)
steps["scan_4_goes_on"] = tick(T0 + 240)
for k in range(3):                                   # alerts: severe alerts, re-read after a release, then new ones
    alert(T0 + 600 + k)
steps["alert_1"] = tick(T0 + 630)
steps["alert_2_reread"] = tick(T0 + 690)
alert(T0 + 700)
steps["alert_3_again"] = tick(T0 + 720)
out.write_text(json.dumps({"version": label, "t0": T0, "steps": steps}, indent=1, sort_keys=True))
print(out, len(json.dumps(steps)))

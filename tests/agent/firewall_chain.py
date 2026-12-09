"""The REAL chain from the firewall's logs to the agent's decisions, in-process.

    synthetic Zeek conn.log lines / Suricata eve.json lines
      -> the firewall's own summary code (swirlgate.addon_summary.update: the minute timer, its cursor, the scans file)
      -> the firewall's own MCP tool code (swirlgate.mcp `scans` and `alerts`, with the root helper's verbs answered
         by the firewall's own readers: addon_summary.read_scans, suricata_alerts.window)
      -> the agent's poller (swirlagent.monitor.Poller) and signals.evaluate
      -> the incident book and the pipeline (swirlagent.pipeline.Pipeline)

No `Signal` is built by hand anywhere in this chain. Only the firewall's control tools (mode_get / mode_set, the
actions, isolate_device, notify, report, leases) are a fake (`Control`), as in test_decision_table.py; the alerts and
the scans the agent reads are the firewall's own answers. The firewall's clock may run ahead of or behind the
agent's (`skew`), and the heartbeat's measure of it is a real midpoint sample with jitter (`jitter`).

All temporary data lives under the test's tmp_path (pytest cleans it). Addresses and MACs are invented."""
from __future__ import annotations

import json
import time
from pathlib import Path
from unittest import mock

from pipeline_fakes import MS, TOOLS, Chan

from swirlagent import fwclock, incidents, monitor
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll
from swirlgate import addon_summary, mcp
from swirlgate.addons import suricata_alerts
from tests.conftest import EXAMPLE

BOX = "192.168.40.1"                     # the reference configuration's `home` network
SRC, MAC = "192.168.40.140", "02:00:5e:00:53:8c"
OTHER, OTHER_MAC = "192.168.40.150", "02:00:5e:00:53:96"
DST = "192.168.40.131"                   # a protected host
T0 = 1_795_000_000.0 - 1_795_000_000.0 % 60     # a minute's start (both clocks equal unless `skew`)
GRANTS = {"management": {"alerts", "scans", "doctor", "report", "notify", "mode_set", "actions"},
          "monitoring": {"alerts", "scans", "doctor", "report", "notify", "mode_set", "leases", "actions"},
          "defense": {t["name"] for t in TOOLS} | {"neighbours", "scans"}}


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class Firewall:
    """The firewall's side: its logs, its minute timer, its two tools."""

    def __init__(self, tmp: Path, protected=(DST,), testers=(), leases=()):
        self.root = tmp / "fw"
        (self.root / "etc/swirlgate").mkdir(parents=True)
        (self.root / "var/lib/swirlgate").mkdir(parents=True)
        (self.root / "var/log/suricata").mkdir(parents=True)
        self.logs = self.root / "opt/zeek/logs"
        (self.logs / "current").mkdir(parents=True)
        self.eve = self.root / "var/log/suricata/eve.json"
        self.eve.write_text("")
        self.cursor = self.root / "var/lib/swirlgate/cursor.json"
        self.summary = self.root / "var/lib/swirlgate/addon-summary.json"
        self.scans_file = self.root / "var/lib/swirlgate/zeek-scans.json"
        actions = "\n[actions]\nprotected = %s\ntesters = %s\n" % (json.dumps(list(protected)), json.dumps(list(testers)))
        self.text = EXAMPLE.read_text() + '\n[zeek]\nenabled = true\nnetworks = ["home"]\n' + actions
        (self.root / "etc/swirlgate/swirlgate.toml").write_text(self.text)
        (self.root / "var/lib/swirlgate/dnsmasq.leases").write_text(
            "".join(f"{int(T0) + 86400} {mac} {ip} h{i} *\n" for i, (ip, mac) in enumerate(leases)))
        self.now = T0

    # --- the firewall's inputs --------------------------------------------------------------------------------
    def conn(self, t, resp, port=445, state="S0", resp_bytes=0, orig=SRC):
        with (self.logs / "current/conn.log").open("a") as f:
            f.write(json.dumps({"ts": t, "uid": "C1", "id.orig_h": orig, "id.orig_p": 40000, "id.resp_h": resp,
                                "id.resp_p": port, "proto": "tcp", "conn_state": state, "local_orig": True,
                                "local_resp": True, "orig_bytes": 0, "resp_bytes": resp_bytes},
                               separators=(",", ":")) + "\n")

    def alert(self, t, src=SRC, dst=DST, sid=2019232, severity=1):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
        with self.eve.open("a") as f:
            f.write(json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 40000,
                                "dest_ip": dst, "dest_port": 445, "proto": "TCP",
                                "alert": {"severity": severity, "signature_id": sid, "signature": "ET TEST",
                                          "category": "Attempted Administrator Privilege Gain"}},
                               separators=(",", ":")) + "\n")       # (Suricata writes compact JSON)

    def tick(self, t):
        """The firewall's minute timer at its time t."""
        self.now = t
        addon_summary.update(t, self.cursor, self.summary, self.eve, self.logs, self.root, scans_file=self.scans_file)

    # --- the firewall's tools -----------------------------------------------------------------------------------
    def priv(self, verb, *args, input=None):
        if verb == "zeek-scans":
            return 0, addon_summary.read_scans(self.scans_file)
        if verb == "suricata-window":
            minutes, host = int(args[0]), (None if args[1] == "any" else args[1])
            return 0, suricata_alerts.window(minutes, host, eve=self.eve, now=self.now, index=None)
        return 2, {"error": "not in this chain"}

    def tool(self, name, args):
        ctx = mcp.Context(running_text=lambda: self.text, priv=self.priv, sys_root=self.root, clock=lambda: self.now)
        tool = next(t for t in mcp.TOOLS if t.name == name)
        with mock.patch.object(mcp.time, "time", lambda: self.now):
            return tool.run(ctx, args or {})


class Control(Chan):
    """The firewall's control tools, a fake as in test_decision_table.py; `alerts` and `scans` are the real Firewall's."""

    def __init__(self, fw: Firewall, mode="monitoring", skew=0.0):
        super().__init__({"leases": {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"},
                                                {"mac": OTHER_MAC, "ip": OTHER, "hostname": "b"}],
                                     "untrusted": ["leases[].hostname"]}})
        self.fw, self.mode, self.by, self.since, self.recent, self.next_id = fw, mode, "brain:test", T0 - 5000, [], 500
        self.skew, self.clock = skew, T0

    def tools(self):
        return [{"name": n, "description": n, "schema": {"type": "object"}} for n in sorted(GRANTS[self.mode])]

    def set_by(self, mode, by, since_fw):
        self.frm, self.mode, self.by, self.since = self.mode, mode, by, since_fw

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if tool in ("alerts", "scans"):
            return self.fw.tool(tool, args)
        if tool == "mode_get":
            return {"mode": self.mode, "by": self.by, "since": iso(self.since), "now": iso(self.fw.now),
                    "clock": self.fw.now, "from": getattr(self, "frm", None)}
        if tool == "mode_set":
            if args["mode"] != self.mode or args["mode"] == "defense":
                self.frm = self.mode
                self.mode, self.by, self.since = args["mode"], "brain:test", self.fw.now
            return {"mode": self.mode}
        if tool in ("isolate_device", "block_ip", "leases", "actions", "neighbours") and tool not in GRANTS[self.mode]:
            raise ToolRefused(f"tool '{tool}' needs the group 'x', which the {self.mode} mode does not grant", "not_granted")
        if tool == "actions":
            return {"live": [], "recent": list(self.recent)}
        if tool in ("isolate_device", "block_ip"):
            self.next_id += 1
            return {"id": self.next_id}
        if tool == "events":
            return {"events": [], "last_id": 0}
        return self.results.get(tool, {"ok": True})

    def release(self, aid, at_fw, by="admin"):
        """A person releases action `aid` on the Actions page at the firewall's time `at_fw`."""
        self.recent.append({"id": aid, "kind": "isolate_device", "target": MAC, "released_at": int(at_fw),
                            "released_by": by})

    def isolated(self, since=0):
        return [a["mac"] for t, a in self.calls[since:] if t == "isolate_device"]


class Agent:
    """The agent's side: the real poller and pipeline. `skew`: the firewall's clock minus the agent's; `jitter`:
    the heartbeat samples' spread around it (a real measure is never exact)."""

    def __init__(self, fw: Firewall, model=None, mode="monitoring", owner=None, skew=0.0, jitter=(0.0,)):
        self.fw, self.skew = fw, skew
        self.ch = Control(fw, mode, skew)
        self.ms = MS(model, True, "act")
        self.ms.owner = owner or Owner.from_config({"protected": [DST], "testers": []})
        self.book = incidents.Book()
        self.samples, self.k = list(jitter), 0
        self.p = Pipeline(self.ms, book=self.book, save=False, fw_offset=self._sample)
        self.poller = monitor.Poller()

    def _sample(self):
        self.k += 1
        return self.skew + self.samples[self.k % len(self.samples)] + self.k * 1e-6   # each beat a new measure

    def round(self, t):
        """One poll round at the agent's time t (the firewall's minute timer ran at its own time just before)."""
        self.fw.tick(t + self.skew)
        self.ch.clock = t + self.skew
        cur = self.poller.poll_once(self.ch, self.ch.mode, t)
        prev = self.poller.prev or Poll(t - 10, self.ch.mode, {}, frozenset())
        self.p.on_poll(self.ch, prev, cur)
        return cur

    def incident(self, host=SRC):
        found = [i for i in self.book.incidents.values() if i.host == host]
        return max(found, key=lambda i: i.opened_at) if found else None


def fwclock_reset():
    return fwclock.FwClock()

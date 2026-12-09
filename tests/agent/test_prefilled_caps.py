"""With every cap filled first by lower-value traffic, the owner still gets the action that was taken, the
action that was NOT taken, and the notice that the brain is kept busy / held back.

End to end in one process: the agent's Pipeline (the rules, at the hourly triage limit), the firewall's MCP tools
(mcp.handle on a real database), the root helper's action verbs (actions.add as priv.py runs it, and its
announcement), the notification spool and the sender with a fake channel. Nothing leaves the process."""
import functools
import json
import time

import pytest
from pipeline_fakes import MS, Scripted

from swirlagent import calibration, incidents, reports, triage
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal
from swirlgate import actions, brain, brain_act, brain_reports, config, db, mcp, notify
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_notify import Net

PROT = "192.168.40.131"
REAL = [("02:5a:b2:00:01:01", "192.168.40.140"), ("02:5a:b2:00:01:02", "192.168.40.141")]
DECOYS = [(f"02:5a:b1:00:00:{n:02x}", f"192.168.40.{200 + n}") for n in range(1, 23)]


class Nft:
    def __call__(self, argv, input=None, **kw):
        import subprocess
        return subprocess.CompletedProcess(argv, 0, "", "")


class Helper:
    """priv.py's action verbs in process: actions.add, then the announcement with the device's other half."""
    def __init__(self, conn, cfg, root):
        self.conn, self.cfg, self.root = conn, cfg, root

    def __call__(self, verb, *args, input=None):
        now = time.time()
        if verb == "actions-status":
            return 0, {"live": [a.as_dict(now) for a in actions.live(self.conn, now)], "recent": []}
        if verb != "action-add":
            return 2, {"error": "no answer"}
        req = json.loads(input)
        try:
            a = actions.add(self.conn, self.cfg, req["kind"], req["target"], req.get("minutes", 30),
                            actor=req["actor"], reason=req.get("reason", ""), run=Nft(), now=now)
        except actions.ActionError as e:
            return 2, {"error": str(e)}
        notify.emit("actions", actions.severity("action.add", a),
                    *actions.announcement("action.add", a, actions.peer_of(a.kind, a.target, self.cfg, self.root)),
                    also=("brain",), source="actions")
        return 0, {"action": a.as_dict(now)}


class Wire:
    """The agent's channel, straight into mcp.handle (the console's HTTP side is tested elsewhere)."""
    def __init__(self, ctx):
        self.ctx = ctx

    def tools(self):
        return [{"name": t.name} for t in mcp.tools_for(self.ctx.client)]

    def call(self, tool, args=None):
        self.ctx.refused = self.ctx.unknown = None
        resp, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": tool, "arguments": args or {}}}, self.ctx.client, self.ctx)
        if "error" in resp:
            raise ToolRefused(resp["error"]["message"])
        r = resp["result"]
        if r["isError"]:
            raise ToolRefused(r["content"][0]["text"])
        return r["structuredContent"]


class Full(triage.Guard):
    """The hourly triage limit, spent by the decoys (12 runs)."""
    def allow(self, now):
        return False


@pytest.fixture
def box(tmp_path, monkeypatch):
    spool, state = tmp_path / "spool", tmp_path / "notify" / "state.json"
    monkeypatch.setattr(notify, "emit", functools.partial(notify.emit, spool=spool, state=state))
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    brain_act.reset()
    reports.reset()
    (tmp_path / "var/lib/swirlgate").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/dnsmasq.leases").write_text(
        "".join(f"0 {m} {ip} tv *\n" for m, ip in REAL + DECOYS))
    text = (EXAMPLE.read_text() + LINK.replace("address", "actions_per_hour = 1\nmax_action_minutes = 10\naddress")
            + f'\n[actions]\nprotected = ["{PROT}"]\n' + GRANTS
            + '\n[[notify]]\nname = "phone"\nkind = "webhook"\nurl = "https://hooks.example.net/h"\n'
              'events = ["system", "actions", "brain"]\nmin_severity = "info"\n')
    cfg, errors = config.loads(text)
    assert errors == [], errors
    conn = db.connect(tmp_path / "console")
    client = Client(1, "example-brain", "brain", kind="brain", mode="defense", groups=brain.groups_for(cfg, "defense"))
    ctx = mcp.Context(running_text=lambda: text, priv=Helper(conn, cfg, tmp_path), sys_root=tmp_path, conn=conn,
                      client=client)
    net = Net()

    def send():
        return notify.send(cfg, net, spool=spool, state=state, secrets_dir=tmp_path, host="gw-test")
    yield Wire(ctx), conn, net, send
    conn.close()
    brain_act.reset()
    reports.reset()


def scan(host, now):
    return Signal("zeek.scan", host, 5, {"targets": [PROT], "responders": 1, "ports": 60})


def test_with_every_cap_pre_filled_the_owner_still_hears_what_matters(box):
    wire, conn, net, send = box
    now = time.time()
    # --- the decoys spend every cap first -----------------------------------------------------
    for i in range(notify.HOURLY_CAP):                      # the channel's 30 for this clock hour
        notify.emit("system", "warn", f"noise {i}", "a noisy hour")
    send()
    assert len(net.reqs) == notify.HOURLY_CAP
    for i in range(mcp.NOTIFY_ROUTINE_PER_HOUR):            # the brain's routine 8 ...
        wire.call("notify", {"severity": "info", "title": f"digest {i}", "class": "routine"})
    for i in range(mcp.NOTIFY_PER_HOUR - mcp.NOTIFY_ROUTINE_PER_HOUR):   # ... and the rest of its 20, decoy verdicts
        wire.call("notify", {"severity": "warn", "title": f"Incident decoy {i}: a 60-port sweep"})
    for n in range(brain_reports.PER_HOUR):                                # the 30 reports
        wire.call("report", {"kind": "incident", "severity": "warn", "title": f"decoy {n}", "body": "signals only",
                             "incident": f"20251128-{n + 1:03d}"})
    with pytest.raises(ToolRefused, match="30 reports an hour"):
        wire.call("report", {"kind": "note", "severity": "info", "title": "one more", "body": "x"})

    # --- the real attacks, the triage limit spent: the rule acts, the limit refuses the second ---------------
    ms = MS(Scripted(), ok=True)
    ms.owner = calibration.Owner.from_config({"protected": [PROT]})
    ms.ceiling = None                    # the agent has not read the ceiling yet: the firewall's refusal teaches it
    pl = Pipeline(ms, book=incidents.Book(), guard=Full(), save=False)
    for n, (mac, ip) in enumerate(REAL):
        [inc] = pl.book.add([scan(ip, now + n)], now + n)
        pl._one(wire, inc, "defense", now + n)
    with pytest.raises(ToolRefused, match="at most 20"):              # one more decoy verdict: over the 20
        wire.call("notify", {"severity": "warn", "title": "Incident decoy 99: a 60-port sweep"})
    reports.round_end(wire)
    send()

    bodies = net.bodies()[notify.HOURLY_CAP:]
    titles = [b["title"] for b in bodies]
    first, second = REAL

    # the action taken: which device (MAC and address), how long, by whom (the rule), why
    [taken] = [b for b in bodies if b["title"].startswith("Isolated ")]
    assert taken["severity"] == "urgent"
    assert taken["title"] == f"Isolated {first[0]} (address {first[1]}) for 10 min (the brain)"
    assert "rule: an inside scan of a protected host" in taken["text"]
    ledger = conn.execute("SELECT target, reason FROM actions").fetchall()
    assert [r["target"] for r in ledger] == [first[0]]        # 30 min refused (lifetime), asked again at 10: one action

    # the action NOT taken: the device, the rule that refused, "a person should isolate it" — first
    refused = [b for b in bodies if b["title"].startswith(f"NOT isolated {second[0]}")]
    assert refused and refused[0]["severity"] == "urgent" and "limit" in refused[0]["title"]
    assert f"address {second[1]}" in refused[0]["title"] and "a person should isolate it" in refused[0]["title"]
    assert refused[0]["text"].startswith(f"NOT isolated: {second[0]} (address {second[1]})") and "rule limit" in refused[0]["text"]
    assert len(refused) == 1                         # the firewall's, once; the brain's own copy is deduped by it

    # the brain is kept busy, and its messages are held back: both delivered past the channel's 30
    assert "[brain] The brain is being kept busy" in titles
    assert mcp.HELD_TITLE in titles

    # the decisive words are never cut: every delivered title and first line within the limits
    assert all(len(b["title"]) <= notify.TITLE_MAX for b in bodies)
    # the rule's incident report got in through the reserve, though the 30 were spent
    stored = {r["incident"] for r in conn.execute("SELECT incident FROM brain_reports")}
    assert len(pl.book.incidents) == 2 and all(i in stored for i in pl.book.incidents)   # the acted and the refused


def test_with_the_brains_20_spent_the_owner_still_hears_that_the_brain_is_framed(box):
    """The notice "the brain's own address is the source: impersonated or framed? a person should
    look", naming the MAC behind that address, goes out under the `about isolate` class: the ordinary 20, spent
    by decoy verdicts, do not swallow it, and the firewall accepts that MAC (not the brain's) as its subject."""
    from tests.test_brain import BRAIN_IP
    wire, conn, net, send = box
    now = time.time()
    impostor, brain_mac = "02:5a:b3:00:00:66", "02:5a:b3:00:00:07"
    leases = wire.ctx.sys_root / "var/lib/swirlgate/dnsmasq.leases"
    leases.write_text(leases.read_text() + f"0 {impostor} {BRAIN_IP} brain *\n")    # ARP-spoofed, as the lease says
    for i in range(notify.HOURLY_CAP):                      # the channel's 30 for this clock hour
        notify.emit("system", "warn", f"noise {i}", "a noisy hour")
    send()
    for i in range(mcp.NOTIFY_PER_HOUR):                    # the brain's ordinary 20, decoy verdicts
        wire.call("notify", {"severity": "warn", "title": f"Incident decoy {i}: a 60-port sweep"})
    with pytest.raises(ToolRefused, match="at most 20"):
        wire.call("notify", {"severity": "warn", "title": "Incident decoy 99"})

    ms = MS(Scripted(), ok=True)
    ms.owner = calibration.Owner.from_config({"protected": [PROT], "brain": [BRAIN_IP, brain_mac]})
    pl = Pipeline(ms, book=incidents.Book(), save=False)
    [inc] = pl.book.add([Signal("ids.spread", BRAIN_IP, 5, {"inside_targets": 10}),
                         Signal("zeek.scan", BRAIN_IP, 5, {"targets": [PROT], "responders": 20})], now)
    pl._one(wire, inc, "defense", now)
    send()

    bodies = net.bodies()[notify.HOURLY_CAP:]
    [framed] = [b for b in bodies if "impersonated or framed" in b["title"]]
    assert framed["severity"] == "urgent" and framed["title"].startswith("[brain] ")
    assert impostor in framed["text"] and "isolate it on Firewall" in framed["text"]
    [row] = conn.execute("SELECT detail FROM audit WHERE action = 'brain.notify.act'").fetchall()
    assert row["detail"].startswith(f"isolate {impostor} | urgent: ")
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0                 # nothing was done

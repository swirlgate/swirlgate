"""What the brain may do (swirlgate/brain_act.py, the tools of swirlgate/mcp.py) — block_ip and isolate_device
through the engine, the brain's own limits, the groups. The engine runs in the test process on a temp database
with a recording nft runner; nothing touches a machine."""
import contextlib
import io
import json
import re
import subprocess
import time
import sys
from pathlib import Path

import pytest

from swirlgate import actions, brain, brain_act, config, db, mcp, notify, priv
from swirlgate.apply import Paths
from swirlgate.mcp_tokens import SCOPE_GROUPS, Client
from tests.conftest import EXAMPLE

LINK = "\n[brain]\n"
GRANTS = ('\n[brain.grants]\nmanagement = ["health", "config", "alerts", "notify", "maintain"]\n'
          'monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]\n'
          'defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]\n')
PROTECTED = '\n[actions]\nprotected = ["198.51.100.0/24", "02:00:00:00:00:01"]\n'
T0 = 1_800_000_000


class Nft:
    """What actions.nft_run is: records the nft scripts, answers `ip -j` with no addresses."""
    def __init__(self):
        self.scripts = []

    def __call__(self, argv, input=None):
        if argv[:2] == ["ip", "-j"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        self.scripts.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")


class Clock:
    current = None            # the clock the box's monotonic time follows (see `conn`)

    def __init__(self, now=T0):
        self.now = now
        Clock.current = self

    def __call__(self):
        return self.now


class EnginePriv:
    """The root helper's action verbs, in process: the same actions.add / actions.release the helper runs, on the
    caller's database, at the fake clock. Other verbs answer what the test set."""
    def __init__(self, conn, cfg, clock, answers=None):
        self.conn, self.cfg, self.clock, self.answers, self.calls = conn, cfg, clock, answers or {}, []
        self.nft = Nft()

    def __call__(self, verb, *args, input=None):
        self.calls.append((verb, args, input))
        now = self.clock()
        try:
            if verb == "action-add":
                req = json.loads(input)
                a = actions.add(self.conn, self.cfg, req["kind"], req["target"], req.get("minutes", 30),
                                actor=req.get("actor", "root"), reason=req.get("reason", ""), run=self.nft,
                                force=req.get("force", False), now=now)
                return 0, {"action": a.as_dict(now)}
            if verb == "action-extend":
                a = actions.extend(self.conn, run=self.nft, now=now, **{"action_id": (r := json.loads(input)).pop("id")}, **r)
                return 0, {"action": a.as_dict(now)}
            if verb == "action-release":
                a = actions.release(self.conn, int(args[0]), actor=input.strip(), run=self.nft, now=now)
                return 0, {"action": a.as_dict(now)}
        except actions.ActionError as e:
            return 2, {"error": str(e)}
        return self.answers.get(verb, (2, {"error": "no answer"}))


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    # the time an action has left is counted on the box's monotonic clock: it runs as the fake clock does
    monkeypatch.setattr(actions, "_mono", lambda: Clock.current.now if Clock.current else time.monotonic())
    c = db.connect()
    yield c
    c.close()


def make_cfg(extra=""):
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK + extra + GRANTS)
    assert errors == [], errors
    return cfg


def brain_client(cfg, mode="defense", name="test"):
    return Client(1, name, "brain", kind="brain", mode=mode, groups=brain.groups_for(cfg, mode), agent_version="0.0.67")


def make_ctx(conn, cfg, client, priv_, clock=None):
    text = config.dumps(cfg)
    return mcp.Context(running_text=lambda: text, priv=priv_, sys_root=Path("/"), conn=conn, client=client,
                       clock=clock or Clock())


def run_tool(name, ctx, **args):
    return next(t for t in mcp.TOOLS if t.name == name).run(ctx, args)


def refusals(conn):
    return [(r["actor"], r["detail"]) for r in conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.refused' ORDER BY id")]


def ledger(conn):
    return [(r["kind"], r["target"], r["actor"], r["reason"]) for r in conn.execute("SELECT * FROM actions ORDER BY id")]


@pytest.fixture
def rig(conn):
    cfg, clock = make_cfg(PROTECTED), Clock()
    engine = EnginePriv(conn, cfg, clock)
    return cfg, clock, engine, make_ctx(conn, cfg, brain_client(cfg), engine, clock)


def test_the_real_helper_writes_the_ledger_the_audit_row_and_the_notification_with_the_brains_actor(conn, tmp_path):
    cfg = make_cfg()
    paths = Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(config.dumps(cfg))
    nft = Nft()

    def helper(verb, *args, input=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), pytest.MonkeyPatch.context() as m:
            m.setattr(sys, "stdin", io.StringIO(input or ""))
            code = priv.main([verb, *args], paths, nft)
        return code, json.loads(out.getvalue())

    ctx = make_ctx(conn, cfg, brain_client(cfg), helper)
    out = run_tool("block_ip", ctx, address="203.0.113.7", minutes=15, reason="port scan of the DMZ")
    assert (out["kind"], out["target"], out["minutes"], out["actor"]) == ("block_ip", "203.0.113.7", 15, "brain:test")
    assert ledger(conn) == [("block_ip", "203.0.113.7", "brain:test", "port scan of the DMZ")]
    assert nft.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 900s }\n"]
    audited = conn.execute("SELECT actor, detail FROM audit WHERE action = 'action.add'").fetchall()
    assert [(a["actor"], a["detail"]) for a in audited] == [("brain:test", "block_ip 203.0.113.7 15 — port scan of the DMZ")]
    spooled = [json.loads(f.read_text()) for f in paths.real(notify.SPOOL_DIR).glob("*.json")]
    assert len(spooled) == 1 and spooled[0]["event"] == "actions"
    assert "brain:test" in spooled[0]["text"] and "203.0.113.7" in spooled[0]["title"]


def test_isolate_device_defaults_to_30_minutes(rig, conn):
    _, _, engine, ctx = rig
    out = run_tool("isolate_device", ctx, mac="02:00:00:AA:BB:CC", reason="beaconing to a known C2")
    assert (out["kind"], out["target"], out["minutes"]) == ("isolate_device", "02:00:00:aa:bb:cc", 30)
    assert ledger(conn) == [("isolate_device", "02:00:00:aa:bb:cc", "brain:test", "beaconing to a known C2")]
    assert engine.nft.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 1800s }\n"]


def test_the_request_to_the_helper_never_carries_force(rig):
    _, _, engine, ctx = rig
    run_tool("block_ip", ctx, address="203.0.113.7", reason="x")
    verb, _, stdin = engine.calls[0]
    assert verb == "action-add" and json.loads(stdin) == {"kind": "block_ip", "target": "203.0.113.7", "minutes": 30,
                                                          "reason": "x", "actor": "brain:test"}


@pytest.mark.parametrize("tool", ["block_ip", "isolate_device"])
def test_no_schema_has_a_force_argument_and_an_unknown_argument_is_refused(rig, conn, tool):
    _, _, engine, ctx = rig
    spec = next(t for t in mcp.TOOLS if t.name == tool)
    assert "force" not in spec.properties and set(spec.required) <= set(spec.properties)
    target = {"block_ip": {"address": "198.51.100.9"}, "isolate_device": {"mac": "02:00:00:00:00:01"}}[tool]
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": tool, "arguments": {**target, "reason": "x", "force": True}}}
    response, _ = mcp.handle(msg, ctx.client, ctx)
    assert response["error"]["message"] == "unknown arguments"
    assert engine.calls == [] and ledger(conn) == []


def test_minutes_above_the_ceiling_is_refused_not_clamped(rig, conn):
    cfg, _, engine, ctx = rig
    assert cfg.brain.max_action_minutes == 240
    with pytest.raises(mcp.ToolError, match=r"ceiling for the brain is 240.*you asked for 241"):
        run_tool("block_ip", ctx, address="203.0.113.7", minutes=241, reason="x")
    with pytest.raises(mcp.ToolError, match="240"):
        run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=1440, reason="x")
    assert engine.calls == [] and ledger(conn) == []
    assert [d.split(" — ")[0] for _, d in refusals(conn)] == ["block_ip: lifetime", "isolate_device: lifetime"]
    run_tool("block_ip", ctx, address="203.0.113.7", minutes=240, reason="x")          # exactly the ceiling is fine
    assert ledger(conn)[0][1] == "203.0.113.7"


def test_the_ceiling_is_the_configured_one(conn):
    cfg = config.loads(EXAMPLE.read_text() + LINK + 'max_action_minutes = 10\n' + GRANTS)[0]
    engine = EnginePriv(conn, cfg, Clock())
    ctx = make_ctx(conn, cfg, brain_client(cfg), engine)
    with pytest.raises(mcp.ToolError, match="ceiling for the brain is 10"):
        run_tool("block_ip", ctx, address="203.0.113.7", minutes=11, reason="x")
    assert run_tool("block_ip", ctx, address="203.0.113.7", minutes=10, reason="x")["minutes"] == 10


@pytest.mark.parametrize("tool, target", [
    ("block_ip", {"address": "198.51.100.9"}),             # inside a protected prefix
    ("block_ip", {"address": "198.51.100.0/25"}),          # a smaller prefix of it
    ("block_ip", {"address": "198.51.0.0/16"}),            # a wider one that contains it
    ("isolate_device", {"mac": "02:00:00:00:00:01"}),      # a protected MAC
    ("isolate_device", {"mac": "02:00:00:00:00:01".upper()}),
])
def test_a_protected_target_is_refused_by_the_engine_and_the_owners_list_is_not_repeated(rig, conn, tool, target):
    _, _, engine, ctx = rig
    with pytest.raises(mcp.ToolError) as e:
        run_tool(tool, ctx, reason="x", **target)
    assert "198.51.100.0/24" not in str(e.value) and "02:00:00:00:00:01" not in str(e.value)
    assert ledger(conn) == [] and engine.nft.scripts == []
    assert len(engine.calls) == 1                                        # the engine was asked, and said no
    (actor, detail), = refusals(conn)
    assert actor == "brain:test" and detail.startswith(f"{tool}: protected")


def test_the_boxs_own_address_and_a_hopeless_target_are_refused_with_their_own_rule(rig, conn):
    cfg, _, _, ctx = rig
    own = str(cfg.networks[0].interface.ip)
    for target, rule in ((own, "protected"), ("127.0.0.1", "engine"), ("not-an-address", "engine")):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=target, reason="x")
        assert refusals(conn)[-1][1].startswith(f"block_ip: {rule}"), target
    assert ledger(conn) == []


def test_a_mode_without_the_group_has_no_tool_and_a_call_is_refused_and_audited(conn):
    cfg, clock = make_cfg(), Clock()
    engine = EnginePriv(conn, cfg, clock)
    for mode, absent in (("management", {"block_ip", "isolate_device"}), ("monitoring", {"block_ip", "isolate_device"})):
        client = brain_client(cfg, mode)
        assert not absent & {t.name for t in mcp.tools_for(client)}
        ctx = make_ctx(conn, cfg, client, engine, clock)
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "block_ip", "arguments": {"address": "203.0.113.7", "reason": "x"}}}
        response, tool = mcp.handle(msg, client, ctx)
        assert "does not grant" in response["error"]["message"] and tool == "block_ip"
        with pytest.raises(mcp.ToolError, match="does not grant block"):               # the tool's own lock
            run_tool("block_ip", ctx, address="203.0.113.7", reason="x")
        with pytest.raises(mcp.ToolError, match="does not grant isolate"):
            run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", reason="x")
    assert engine.calls == [] and ledger(conn) == []
    assert {d.split(" — ")[0] for _, d in refusals(conn)} == {"block_ip: group", "isolate_device: group"}
    defense = {t.name for t in mcp.tools_for(brain_client(cfg, "defense"))}
    assert {"block_ip", "isolate_device"} <= defense


def test_block_without_isolate_lists_only_what_is_granted(conn):
    cfg = config.loads(EXAMPLE.read_text() + LINK + '\n[brain.grants]\ndefense = ["health", "block"]\n')[0]
    names = {t.name for t in mcp.tools_for(brain_client(cfg, "defense"))}
    assert "block_ip" in names and "isolate_device" not in names


@pytest.mark.parametrize("scope", sorted(SCOPE_GROUPS))
def test_a_plain_token_of_any_scope_sees_and_calls_no_act_tool(conn, scope):
    cfg = make_cfg()
    engine = EnginePriv(conn, cfg, Clock())
    token = Client(5, "viewer", scope)
    ctx = make_ctx(conn, cfg, token, engine)
    assert not {"block_ip", "isolate_device"} & {t.name for t in mcp.tools_for(token)}
    for name, args in (("block_ip", {"address": "203.0.113.7", "reason": "x"}),
                       ("isolate_device", {"mac": "02:00:00:aa:bb:cc", "reason": "x"})):
        response, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": name, "arguments": args}}, token, ctx)
        assert "error" in response and "needs scope" in response["error"]["message"]
        with pytest.raises(mcp.ToolError):                                 # and the tool itself says no
            run_tool(name, ctx, **args)
    assert engine.calls == [] and ledger(conn) == []


@pytest.mark.parametrize("over", [
    {"reason": ""}, {"reason": "   "}, {"reason": "r" * 201}, {"reason": "two\nlines"}, {"reason": 5}, {"reason": None},
    {"minutes": 0}, {"minutes": -5}, {"minutes": True}, {"minutes": "30"}, {"minutes": 30.5},
    {"address": ""}, {"address": "a" * 65}, {"address": 7}, {"address": None}])
def test_arguments_are_checked_before_the_engine(rig, conn, over):
    _, _, engine, ctx = rig
    args = {"address": "203.0.113.7", "minutes": 30, "reason": "scan"} | over
    with pytest.raises(mcp.ToolError):
        run_tool("block_ip", ctx, **args)
    assert engine.calls == [] and ledger(conn) == []
    assert refusals(conn)[-1][1].startswith("block_ip: arguments")


def test_a_reason_is_kept_as_text_and_a_200_character_one_is_fine(rig, conn):
    _, _, _, ctx = rig
    run_tool("block_ip", ctx, address="203.0.113.7", reason="<script>alert(1)</script> " + "x" * 174)
    assert ledger(conn)[0][3].startswith("<script>alert(1)</script>") and len(ledger(conn)[0][3]) == 200


def test_a_helper_that_does_not_answer_refuses_and_starts_nothing(conn):
    cfg = make_cfg()
    ctx = make_ctx(conn, cfg, brain_client(cfg), lambda *a, **k: (2, {}))
    with pytest.raises(mcp.ToolError, match="did not answer"):
        run_tool("block_ip", ctx, address="203.0.113.7", reason="x")
    assert refusals(conn)[-1][1].startswith("block_ip: helper")


# --- the hourly limit ----------------------------------------------------------------------

class Sent:
    """A recording stand-in for notify.emit."""
    def __init__(self):
        self.msgs = []

    def __call__(self, event, severity, title, text, **kw):
        self.msgs.append((event, severity, title, text, kw))
        return True


@pytest.fixture
def sent(monkeypatch):
    s = Sent()
    monkeypatch.setattr(notify, "emit", s)
    return s


def limited(conn, per_hour=3):
    cfg = config.loads(EXAMPLE.read_text() + LINK + f"actions_per_hour = {per_hour}\n"
                       + PROTECTED + GRANTS)[0]
    clock = Clock()
    engine = EnginePriv(conn, cfg, clock)
    return cfg, clock, engine, make_ctx(conn, cfg, brain_client(cfg), engine, clock)


def block(ctx, n, **kw):
    return run_tool("block_ip", ctx, address=f"203.0.113.{n}", reason=f"scan {n}", **kw)


def test_the_hourly_limit_counts_block_and_isolate_together_and_refuses_the_next(conn, sent):
    _, clock, engine, ctx = limited(conn, 3)
    block(ctx, 1)
    clock.now += 60
    run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:01", reason="a")
    clock.now += 60
    out = block(ctx, 2)
    assert out["limit"] == {"per_hour": 3, "used": 3}
    asked = len(engine.calls)
    with pytest.raises(mcp.ToolError, match=r"3 actions an hour.*has started 3.*next is possible in 58 min"):
        block(ctx, 3)
    # the engine was asked for no action; the notice's held rule may read the neighbour table (an isolation runs)
    assert [c[0] for c in engine.calls[asked:]] in ([], ["neighbours"]) and len(ledger(conn)) == 3
    assert refusals(conn)[-1][1].startswith("block_ip: limit")


def test_the_window_rolls_to_the_second(conn, sent):
    _, clock, _, ctx = limited(conn, 2)
    block(ctx, 1)
    clock.now += 100
    block(ctx, 2)
    clock.now = T0 + 3599                                    # the first is still inside the hour
    with pytest.raises(mcp.ToolError, match="next is possible in 1 s"):
        block(ctx, 3)
    clock.now = T0 + 3600                                    # exactly an hour old: out of the window
    assert block(ctx, 3)["limit"] == {"per_hour": 2, "used": 2}
    with pytest.raises(mcp.ToolError, match=r"next is possible in 2 min"):   # the second one leaves at T0+3700
        block(ctx, 4)
    clock.now = T0 + 3700
    block(ctx, 4)
    assert len(ledger(conn)) == 4


def test_rows_dated_after_now_hold_the_limit_for_at_most_an_hour(conn, sent):
    """The clock steps back a year: the ledger's rows are dated in the future. They still count (the limit is a
    brake), but only as of the moment they were first seen to be in the future, so they leave the window an hour
    later and the refusal never names a longer wait."""
    _, clock, _, ctx = limited(conn, 2)
    block(ctx, 1)
    block(ctx, 2)
    clock.now -= 365 * 86400
    with pytest.raises(mcp.ToolError, match=r"counts 2 \(2 of them dated after the box's own clock.*next is possible in 60 min"):
        block(ctx, 3)
    clock.now += 1800
    with pytest.raises(mcp.ToolError, match=r"next is possible in 30 min"):
        block(ctx, 3)
    clock.now += 1801
    assert block(ctx, 3)["limit"]["per_hour"] == 2


def test_a_refusal_never_names_a_wait_longer_than_the_window(conn, sent):
    _, clock, _, ctx = limited(conn, 1)
    block(ctx, 1)
    clock.now -= 10 * 365 * 86400
    with pytest.raises(mcp.ToolError) as e:
        block(ctx, 2)
    minutes = int(re.search(r"next is possible in (\d+) min", str(e.value)).group(1))
    assert minutes <= 60


def test_only_this_brains_actions_count_and_a_release_does_not_give_the_place_back(conn, sent):
    cfg, clock, engine, ctx = limited(conn, 2)
    actions.add(conn, cfg, "block_ip", "203.0.113.50", 30, actor="alice", reason="by a person", run=engine.nft, now=T0)
    actions.add(conn, cfg, "block_ip", "203.0.113.51", 30, actor="brain:other", reason="not ours", run=engine.nft, now=T0)
    first = block(ctx, 1)
    block(ctx, 2)
    actions.release(conn, first["id"], actor="brain:test", run=engine.nft, now=T0)     # released: still counted
    with pytest.raises(mcp.ToolError, match="the next is possible"):
        block(ctx, 3)


def test_a_refusal_by_the_engine_is_not_counted(conn, sent):
    _, _, _, ctx = limited(conn, 2)
    for _ in range(5):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address="198.51.100.9", reason="protected")
    block(ctx, 1)
    block(ctx, 2)                                            # still two places: the five refusals took none
    assert len(ledger(conn)) == 2 and not sent.msgs


def test_the_first_refusal_in_an_hour_notifies_once_and_urgent(conn, sent):
    _, clock, _, ctx = limited(conn, 1)
    block(ctx, 1)
    assert sent.msgs == []
    for _ in range(3):
        with pytest.raises(mcp.ToolError):
            block(ctx, 2)
    (event, severity, title, text, kw), = sent.msgs
    assert (event, severity) == ("brain", "urgent")
    # the device it did NOT act on comes first, and the message is the box's own
    assert title.startswith("NOT blocked ") and title.endswith("action limit — a person should block it")
    assert text.startswith("NOT blocked: ") and "brain:test" in text and "1 of 1" in text and "rule limit" in text
    assert kw["source"] == "swirlgate" and kw["also"] == ("actions",)
    assert len(refusals(conn)) == 1                                          # one row a minute for the same refusal, one notification
    # the hour after the first notification: the next refusal notifies again
    clock.now += 3600 + 1                                                    # the first action is out of the window...
    block(ctx, 3)                                                            # ...and one place is used again
    clock.now += 30
    with pytest.raises(mcp.ToolError):
        block(ctx, 4)
    assert len(sent.msgs) == 2


def test_the_count_comes_from_the_ledger_so_a_new_process_knows_it(conn, sent):
    cfg, clock, engine, ctx = limited(conn, 1)
    block(ctx, 1)
    again = make_ctx(conn, cfg, brain_client(cfg), engine, clock)           # a fresh Context: nothing remembered in memory
    with pytest.raises(mcp.ToolError, match="the next is possible"):
        block(again, 2)


# --- action_release and maintain ---------------------------------------------------------------

def mode_ctx(conn, groups, extra_priv=None):
    """A defense-mode brain with exactly `groups` (plus its own)."""
    cfg = config.loads(EXAMPLE.read_text() + LINK + f'\n[brain.grants]\ndefense = {json.dumps(groups)}\n')[0]
    clock = Clock()
    engine = EnginePriv(conn, cfg, clock, extra_priv)
    return cfg, clock, engine, make_ctx(conn, cfg, brain_client(cfg), engine, clock)


def test_the_brain_releases_an_action_it_started(rig, conn):
    cfg, clock, engine, ctx = rig
    started = run_tool("block_ip", ctx, address="203.0.113.7", reason="scan")
    clock.now += 60
    out = run_tool("action_release", ctx, id=started["id"], reason="the scan stopped")
    assert out == {"released": True, "id": started["id"]}
    assert engine.calls[-1] == ("action-release", (str(started["id"]),), "brain:test\n")
    row = conn.execute("SELECT released_by, released_at FROM actions").fetchone()
    assert (row["released_by"], row["released_at"]) == ("brain:test", T0 + 60)
    assert engine.nft.scripts[-1] == "delete element inet swirlgate act_block_v4 { 203.0.113.7 }\n"
    audited = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.release'").fetchall()
    assert [(a["actor"], a["detail"]) for a in audited] == [("brain:test", f"{started['id']}: the scan stopped")]


def test_an_action_a_person_or_another_actor_started_is_refused_and_untouched(rig, conn):
    cfg, clock, engine, ctx = rig
    ids = [actions.add(conn, cfg, "block_ip", f"203.0.113.{n}", 30, actor=actor, reason="x", run=engine.nft, now=T0).id
           for n, actor in ((1, "alice"), (2, "root"), (3, "brain:other"), (4, "brain:another"), (5, "brain"))]
    before = len(engine.calls)
    for i in ids:
        with pytest.raises(mcp.ToolError, match="was not started by this brain"):
            run_tool("action_release", ctx, id=i, reason="tidy up")
    assert len(engine.calls) == before                                  # the engine was never asked
    assert all(r["released_at"] is None for r in conn.execute("SELECT * FROM actions"))
    assert {d.split(" — ")[0] for _, d in refusals(conn)} == {"action_release: not_own"}


@pytest.mark.parametrize("args", [{"id": 0}, {"id": -1}, {"id": True}, {"id": "1"}, {"id": 1.0}, {"id": None},
                                  {"id": 1, "reason": ""}, {"id": 1, "reason": "a\nb"}, {"id": 1, "reason": "r" * 201}])
def test_release_arguments_are_checked(rig, conn, args):
    _, _, engine, ctx = rig
    run_tool("block_ip", ctx, address="203.0.113.7", reason="scan")
    n = len(engine.calls)
    with pytest.raises(mcp.ToolError):
        run_tool("action_release", ctx, **({"reason": "ok"} | args))
    assert len(engine.calls) == n and conn.execute("SELECT released_at FROM actions").fetchone()[0] is None


def test_release_of_an_unknown_ended_or_released_action_is_refused(rig, conn):
    cfg, clock, engine, ctx = rig
    with pytest.raises(mcp.ToolError, match="there is no action 99"):
        run_tool("action_release", ctx, id=99, reason="x")
    first = run_tool("block_ip", ctx, address="203.0.113.7", minutes=1, reason="x")
    second = run_tool("block_ip", ctx, address="203.0.113.8", reason="x")
    run_tool("action_release", ctx, id=second["id"], reason="x")
    with pytest.raises(mcp.ToolError, match="already released"):
        run_tool("action_release", ctx, id=second["id"], reason="x")
    clock.now += 61
    with pytest.raises(mcp.ToolError, match="already ended by itself"):
        run_tool("action_release", ctx, id=first["id"], reason="x")
    assert {d.split(" — ")[0] for _, d in refusals(conn)} == {"action_release: unknown", "action_release: engine"}


def test_the_brain_lengthens_an_action_it_started(rig, conn):
    cfg, clock, engine, ctx = rig
    started = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="a hold")
    clock.now += 60
    out = run_tool("action_extend", ctx, id=started["id"], minutes=30, reason="the model's verdict")
    assert out == {"extended": True, "id": started["id"], "kind": "isolate_device", "target": "02:00:00:aa:bb:cc",
                   "minutes": 30, "expires_at": T0 + 60 + 1800, "actor": "brain:test"}
    verb, args, stdin = engine.calls[-1]
    assert (verb, args) == ("action-extend", ()) and json.loads(stdin) == {
        "id": started["id"], "minutes": 30, "reason": "the model's verdict", "actor": "brain:test", "max_total_minutes": 240}
    assert engine.nft.scripts[-1] == ("delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"
                                      "add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 1800s }\n")
    assert len(ledger(conn)) == 1 and refusals(conn) == []


def test_a_lengthening_takes_no_place_of_the_hourly_limit(conn):
    cfg, clock = make_cfg("actions_per_hour = 1\n"), Clock()
    ctx = make_ctx(conn, cfg, brain_client(cfg), EnginePriv(conn, cfg, clock), clock)
    a = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="x")
    for n in (10, 20, 30):
        clock.now += 1
        run_tool("action_extend", ctx, id=a["id"], minutes=n, reason="x")
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    with pytest.raises(mcp.ToolError, match="may start 1 actions an hour"):
        run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cd", reason="x")


def test_a_lengthening_stays_within_the_ceiling_and_is_never_cut_to_it(conn):
    cfg, clock = make_cfg("max_action_minutes = 60\n"), Clock()
    engine = EnginePriv(conn, cfg, clock)
    ctx = make_ctx(conn, cfg, brain_client(cfg), engine, clock)
    a = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="x")
    clock.now += 120
    with pytest.raises(mcp.ToolError, match=r"the ceiling for the brain is 60 \(\[brain\] max_action_minutes\); you asked for 61"):
        run_tool("action_extend", ctx, id=a["id"], minutes=61, reason="x")
    assert [c[0] for c in engine.calls] == ["action-add"]
    with pytest.raises(mcp.ToolError, match="whole length would be above the ceiling of 60 min"):
        run_tool("action_extend", ctx, id=a["id"], minutes=59, reason="x")
    assert run_tool("action_extend", ctx, id=a["id"], minutes=58, reason="x")["minutes"] == 58
    assert [d.split(" \u2014 ")[0] for _, d in refusals(conn)] == ["action_extend: lifetime", "action_extend: engine"]


@pytest.mark.parametrize("args", [{"id": 0}, {"id": True}, {"id": "1"}, {"id": None}, {"minutes": 4}, {"minutes": None},
                                  {"minutes": True}, {"minutes": "30"}, {"minutes": 30.0}, {"reason": ""},
                                  {"reason": "a\nb"}, {"reason": "r" * 201}])
def test_the_arguments_of_a_lengthening_are_checked(rig, conn, args):
    _, _, engine, ctx = rig
    a = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="x")
    with pytest.raises(mcp.ToolError):
        run_tool("action_extend", ctx, **({"id": a["id"], "minutes": 30, "reason": "ok"} | args))
    assert len(engine.calls) == 1 and refusals(conn)[-1][1].startswith("action_extend: arguments")


def test_what_the_brain_may_not_lengthen_is_refused_in_the_words_of_a_release(rig, conn):
    cfg, clock, engine, ctx = rig
    person = actions.add(conn, cfg, "block_ip", "203.0.113.1", 30, actor="alice", reason="x", run=engine.nft, now=T0)
    ended = run_tool("block_ip", ctx, address="203.0.113.7", minutes=1, reason="x")
    released = run_tool("block_ip", ctx, address="203.0.113.8", reason="x")
    long = run_tool("block_ip", ctx, address="203.0.113.9", minutes=60, reason="x")
    run_tool("action_release", ctx, id=released["id"], reason="x")
    clock.now += 61
    for action_id, match in ((person.id, "was not started by this brain: only its own actions can be lengthened here"),
                             (ended["id"], "already ended by itself"), (released["id"], "already released"),
                             (99, "there is no action 99"), (long["id"], "is not longer. To end it early, release it")):
        with pytest.raises(mcp.ToolError, match=match):
            run_tool("action_extend", ctx, id=action_id, minutes=30, reason="x")
    assert {d.split(" \u2014 ")[0] for _, d in refusals(conn)} == {
        "action_extend: not_own", "action_extend: engine", "action_extend: unknown"}


def test_a_lengthening_needs_the_group_of_the_actions_kind(conn):
    cfg, clock, engine, ctx = mode_ctx(conn, ["health", "block", "isolate"])
    b = run_tool("block_ip", ctx, address="203.0.113.7", minutes=5, reason="x")["id"]
    i = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="x")["id"]
    for group, can, cannot in (("block", b, i), ("isolate", i, b)):
        narrow = make_ctx(conn, cfg, Client(1, "test", "brain", kind="brain", mode="defense",
                                            groups=frozenset({"brain", group})), engine, clock)
        with pytest.raises(mcp.ToolError, match="does not grant"):
            run_tool("action_extend", narrow, id=cannot, minutes=30, reason="x")
        assert run_tool("action_extend", narrow, id=can, minutes=30, reason="x")["extended"]


def test_the_real_helper_audits_a_lengthening_with_both_ends_and_announces_it(conn, tmp_path):
    cfg = make_cfg()
    paths = Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(config.dumps(cfg))
    leases = tmp_path / "root/var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True, exist_ok=True)
    leases.write_text("0 02:00:00:aa:bb:cc 192.168.40.77 cam *\n")

    def helper(verb, *args, input=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), pytest.MonkeyPatch.context() as m:
            m.setattr(sys, "stdin", io.StringIO(input or ""))
            m.setattr(actions, "_mono", time.monotonic)
            code = priv.main([verb, *args], paths, Nft())
        return code, json.loads(out.getvalue())

    ctx = make_ctx(conn, cfg, brain_client(cfg), helper)
    a = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", minutes=5, reason="a hold")
    was = conn.execute("SELECT expires_at FROM actions").fetchone()[0]
    out = run_tool("action_extend", ctx, id=a["id"], minutes=30, reason="the model's verdict")
    ends = [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) for t in (was, out["expires_at"])]
    audited = conn.execute("SELECT actor, detail FROM audit WHERE action = 'action.extend'").fetchall()
    assert [tuple(r) for r in audited] == [(
        "brain:test", f"action 1: isolate_device 02:00:00:aa:bb:cc, end {ends[0]} -> {ends[1]} \u2014 the model's verdict")]
    sent = [m for m in (json.loads(f.read_text()) for f in paths.real(notify.SPOOL_DIR).glob("*.json"))
            if "from now" in m["title"]]
    assert [(m["event"], m["severity"], m["title"]) for m in sent] == [
        ("actions", "warn", "Isolated 02:00:00:aa:bb:cc (address 192.168.40.77) for 30 min from now (the brain)")]
    assert "Its reason: the model's verdict." in sent[0]["text"]


def test_release_needs_the_group_of_the_actions_kind(conn):
    cfg, clock, engine, ctx = mode_ctx(conn, ["health", "block", "isolate"])
    b = run_tool("block_ip", ctx, address="203.0.113.7", reason="x")["id"]
    i = run_tool("isolate_device", ctx, mac="02:00:00:aa:bb:cc", reason="x")["id"]
    for groups, can, cannot in ((["block"], b, i), (["isolate"], i, b)):
        narrow = make_ctx(conn, cfg, Client(1, "test", "brain", kind="brain", mode="defense",
                                            groups=frozenset({"brain", *groups})), engine, clock)
        assert "action_release" in {t.name for t in mcp.tools_for(narrow.client)}
        with pytest.raises(mcp.ToolError, match="does not grant"):
            run_tool("action_release", narrow, id=cannot, reason="x")
        assert run_tool("action_release", narrow, id=can, reason="x")["released"]
        actions.add(conn, cfg, "block_ip" if can == b else "isolate_device", "203.0.113.9" if can == b else "02:00:00:aa:bb:dd",
                    30, actor="brain:test", reason="again", run=engine.nft, now=T0)
        b, i = (conn.execute("SELECT id FROM actions WHERE kind = ? AND released_at IS NULL", (k,)).fetchone()[0]
                for k in ("block_ip", "isolate_device"))


def test_release_has_no_tool_in_a_mode_with_neither_group(conn):
    cfg, _, engine, ctx = mode_ctx(conn, ["health", "maintain"])
    assert {"block_ip", "isolate_device", "action_release"}.isdisjoint(t.name for t in mcp.tools_for(ctx.client))
    with pytest.raises(mcp.ToolError, match="does not grant block or isolate"):
        run_tool("action_release", ctx, id=1, reason="x")
    response, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "action_release", "arguments": {"id": 1, "reason": "x"}}}, ctx.client, ctx)
    assert "does not grant" in response["error"]["message"]
    assert engine.calls == []


VERBS = {"refresh_dns_blocklists": "blocklist-update", "refresh_block_feeds": "blockfeed-update",
         "refresh_update_lists": "updates-refresh"}


@pytest.mark.parametrize("task, verb", sorted(VERBS.items()))
def test_each_task_runs_exactly_the_consoles_verb_and_nothing_else(conn, task, verb):
    _, _, engine, ctx = mode_ctx(conn, ["health", "maintain"], {verb: (0, {"ok": True})})
    assert run_tool("maintain", ctx, task=task) == {"task": task, "done": True}
    assert engine.calls == [(verb, (), None)]
    row = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.maintain'").fetchone()
    assert (row["actor"], row["detail"]) == ("brain:test", f"{task}: done")


def test_the_verbs_are_ones_the_console_pages_call():
    page_text = "".join(p.read_text() for p in (Path(mcp.__file__).parent / "web").glob("pages_*.py"))
    for verb in VERBS.values():
        assert f'priv("{verb}")' in page_text


def test_each_task_runs_at_most_once_in_ten_minutes(conn):
    answers = {v: (0, {"ok": True}) for v in VERBS.values()}
    _, clock, engine, ctx = mode_ctx(conn, ["health", "maintain"], answers)
    run_tool("maintain", ctx, task="refresh_block_feeds")
    clock.now += 599
    with pytest.raises(mcp.ToolError, match="at most once every 10 minutes, try again in 1 min"):
        run_tool("maintain", ctx, task="refresh_block_feeds")
    run_tool("maintain", ctx, task="refresh_dns_blocklists")            # another task has its own clock
    assert [c[0] for c in engine.calls] == ["blockfeed-update", "blocklist-update"]
    clock.now += 1
    run_tool("maintain", ctx, task="refresh_block_feeds")
    assert [c[0] for c in engine.calls] == ["blockfeed-update", "blocklist-update", "blockfeed-update"]
    assert refusals(conn)[-1][1].startswith("maintain: cooldown")


def test_a_task_that_failed_or_was_refused_still_counts_as_a_run(conn):
    busy = {"ok": False, "refused": "apt is busy: another package manager is running"}
    _, clock, engine, ctx = mode_ctx(conn, ["maintain"], {"updates-refresh": (2, busy)})
    with pytest.raises(mcp.ToolError, match="apt is busy"):
        run_tool("maintain", ctx, task="refresh_update_lists")
    with pytest.raises(mcp.ToolError, match="at most once every 10 minutes"):
        run_tool("maintain", ctx, task="refresh_update_lists")
    assert len(engine.calls) == 1
    assert conn.execute("SELECT detail FROM audit WHERE action = 'brain.maintain'").fetchone()[0] \
        == "refresh_update_lists: did not finish"


@pytest.mark.parametrize("task", [None, "", "reboot", "backup_now", "install_updates", "refresh_block_feeds ", 5, ["refresh_block_feeds"]])
def test_an_unknown_task_is_refused(conn, task):
    _, _, engine, ctx = mode_ctx(conn, ["maintain"])
    with pytest.raises(mcp.ToolError, match="task: one of"):
        run_tool("maintain", ctx, task=task)
    assert engine.calls == []


def test_maintain_needs_its_group_and_no_token_has_it(conn):
    cfg, clock, engine, ctx = mode_ctx(conn, ["health", "block"])
    assert "maintain" not in {t.name for t in mcp.tools_for(ctx.client)}
    with pytest.raises(mcp.ToolError, match="does not grant maintain"):
        run_tool("maintain", ctx, task="refresh_block_feeds")
    for scope in SCOPE_GROUPS:
        token = Client(9, "t", scope)
        assert "maintain" not in {t.name for t in mcp.tools_for(token)}
        response, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": {"name": "maintain", "arguments": {"task": "refresh_block_feeds"}}},
                                 token, make_ctx(conn, cfg, token, engine, clock))
        assert "needs scope" in response["error"]["message"]
    assert engine.calls == []


# --- the enumerating test, the annotations ----------------------------------------------------

# Adding a tool is a deliberate diff here. The brain's own few tools, then the groups' tools.
BRAIN_OWN = {"heartbeat", "mode_get", "mode_set", "brain_config", "report", "wait"}
EVERY_TOOL_A_BRAIN_MAY_SEE = sorted(BRAIN_OWN | {
    # health
    "status", "doctor", "ipv6", "updates", "backup", "snapshots", "storage", "services", "uplink",
    # config
    "config", "history",
    # alerts
    "alerts", "scans", "events", "actions",
    # any of alerts, devices, dns, traffic: a section for each
    "host_view",
    # devices, dns, traffic
    "leases", "neighbours", "dns_queries", "counters",
    # notify
    "notify",
    # propose: rules to silence, for a person to pick from
    "silence_request", "propose_silence",
    # the act groups
    "maintain", "block_ip", "block_pair", "isolate_device", "action_extend", "action_release"})
BY_GROUP = {"maintain": {"maintain"}, "block": {"block_ip", "block_pair", "action_extend", "action_release"},
            "isolate": {"isolate_device", "action_extend", "action_release"}}


def test_the_exact_tool_names_a_brain_sees_with_every_group_granted():
    cfg = config.loads(EXAMPLE.read_text() + LINK + '\n[brain.grants]\ndefense = ' + json.dumps(list(config.GRANTABLE)) + "\n")[0]
    client = brain_client(cfg, "defense")
    assert client.groups == {"brain", *config.GRANTABLE}
    assert sorted(t.name for t in mcp.tools_for(client)) == EVERY_TOOL_A_BRAIN_MAY_SEE
    assert sorted(t.name for t in mcp.TOOLS) == EVERY_TOOL_A_BRAIN_MAY_SEE          # no tool exists that no grant reaches
    listed = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, client, make_ctx(None, cfg, client, None))[0]
    assert sorted(t["name"] for t in listed["result"]["tools"]) == EVERY_TOOL_A_BRAIN_MAY_SEE


def test_what_the_brain_never_gets_has_no_tool_at_all():
    names = {t.name for t in mcp.TOOLS}
    for forbidden in ("apply", "stage", "propose", "config_set", "config_apply", "install", "updates_run", "reboot",
                      "poweroff", "user_add", "token_create", "notify_secret", "channel_add", "grants_set",
                      "set_grants", "brain_unpair", "action_add", "release_any", "backup_now"):
        assert forbidden not in names


@pytest.mark.parametrize("group", sorted(BY_GROUP))
def test_each_act_group_adds_exactly_its_tools(group):
    cfg = config.loads(EXAMPLE.read_text() + LINK + f'\n[brain.grants]\ndefense = {json.dumps([group])}\n')[0]
    assert {t.name for t in mcp.tools_for(brain_client(cfg, "defense"))} == BRAIN_OWN | BY_GROUP[group]


def test_no_plain_token_of_any_scope_has_an_act_or_say_tool():
    act = {"maintain", "block_ip", "block_pair", "isolate_device", "action_extend", "action_release", "notify", "silence_request", "propose_silence",
           *BRAIN_OWN}
    for scope in SCOPE_GROUPS:
        assert not act & {t.name for t in mcp.tools_for(Client(1, "t", scope))}, scope


def test_the_act_tools_say_they_change_something_harmlessly_and_the_read_tools_say_they_only_read():
    by = {t.name: t.annotations for t in mcp.TOOLS}
    for name in ("block_ip", "block_pair", "isolate_device", "action_extend", "action_release", "maintain"):
        assert by[name] == {"readOnlyHint": False, "destructiveHint": False}, name
    for name in ("status", "alerts", "actions", "leases", "config", "history", "mode_get", "brain_config"):
        assert by[name] == {"readOnlyHint": True}, name
    assert by["report"] == by["notify"] == by["mode_set"] == by["propose_silence"] == {"readOnlyHint": False}
    cfg = make_cfg()
    client = brain_client(cfg)
    listed = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, client, make_ctx(None, cfg, client, None))[0]
    assert {t["name"]: t["annotations"] for t in listed["result"]["tools"]} == {n: by[n] for n in
                                                                                 (t.name for t in mcp.tools_for(client))}


def test_every_act_tool_is_the_only_kind_with_a_destructive_hint():
    assert {t.name for t in mcp.TOOLS if "destructiveHint" in t.annotations} == {"block_ip", "block_pair", "isolate_device",
                                                                                 "action_extend", "action_release", "maintain"}


@pytest.mark.parametrize("tool", ["block_ip", "block_pair", "isolate_device", "action_extend", "action_release", "maintain"])
def test_no_act_schema_can_carry_force_or_a_target_the_model_could_widen(tool):
    spec = next(t for t in mcp.TOOLS if t.name == tool)
    assert set(spec.properties) <= {"address", "mac", "inside", "outside", "minutes", "reason", "id", "task"}
    assert all(k in spec.properties for k in spec.required)
    assert not any("force" in k or "protect" in k for k in spec.properties)


def test_maintain_has_exactly_three_tasks_and_no_backup():
    spec = next(t for t in mcp.TOOLS if t.name == "maintain")
    assert spec.properties["task"]["enum"] == ["refresh_dns_blocklists", "refresh_block_feeds", "refresh_update_lists"]
    assert "backup" not in spec.description


@pytest.mark.parametrize("address", ["2001:db8::1%x }\nflush ruleset\n#", "2001:db8::1%eth0", "2001:db8::1%x}", "203.0.113.7\nflush ruleset"])
def test_a_zone_id_or_a_newline_in_an_address_is_refused_audited_and_never_reaches_nft(rig, conn, address):
    _, _, engine, ctx = rig
    with pytest.raises(mcp.ToolError, match="not an IP address or prefix"):
        run_tool("block_ip", ctx, address=address, reason="x")
    assert ledger(conn) == [] and engine.nft.scripts == []
    assert refusals(conn)[-1][1].startswith("block_ip: engine") and "\n" not in refusals(conn)[-1][1]


def test_an_ipv4_mapped_address_is_blocked_as_the_ipv4_address_and_meets_the_protected_list(rig, conn):
    _, _, engine, ctx = rig
    with pytest.raises(mcp.ToolError, match="protected"):
        run_tool("block_ip", ctx, address="::ffff:198.51.100.9", reason="x")           # protected as 198.51.100.0/24
    assert run_tool("block_ip", ctx, address="::ffff:203.0.113.7", reason="x")["target"] == "203.0.113.7"
    assert engine.nft.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 1800s }\n"]


# --- security: the refusal rows cannot flood the audit table ---------------------------------------------

class Mono:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def mono(monkeypatch):
    m = Mono()
    monkeypatch.setattr(brain_act, "_mono", m)
    return m


def test_the_same_refusal_over_and_over_is_one_row_a_minute_then_one_counted_row(rig, conn, mono):
    _, _, engine, ctx = rig
    for _ in range(25):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address="198.51.100.9", reason="x")           # protected
    assert len(refusals(conn)) == 1 and len(engine.calls) == 25
    mono.t += 61
    with pytest.raises(mcp.ToolError):
        run_tool("block_ip", ctx, address="198.51.100.9", reason="x")
    rows = [d for _, d in refusals(conn)]
    assert len(rows) == 3 and rows[1].endswith("\u00d724 more in that minute") and rows[1].startswith("block_ip: protected")
    assert rows[2].startswith("block_ip: protected \u2014 that target")


def test_each_tool_and_rule_has_its_own_row_and_shutdown_writes_what_is_pending(rig, conn, mono):
    _, _, _, ctx = rig
    for _ in range(3):
        for kw in ({"address": "198.51.100.9"}, {"address": "203.0.113.7", "minutes": 241}, {"address": ""}):
            with pytest.raises(mcp.ToolError):
                run_tool("block_ip", ctx, reason="x", **kw)
    assert sorted(d.split(" \u2014 ")[0] for _, d in refusals(conn)) == ["block_ip: arguments", "block_ip: lifetime",
                                                                         "block_ip: protected"]
    brain_act.flush_refused(conn, force=True)                                         # what the console does when it stops
    assert [d for _, d in refusals(conn)].count("block_ip: protected \u2014 \u00d72 more in that minute") == 1
    assert len(refusals(conn)) == 6
    brain_act.flush_refused(conn, force=True)
    assert len(refusals(conn)) == 6                                                    # nothing is written twice


# --- security: the root helper is not held, and a brain that guesses at targets is cut off -------------------

def test_the_engine_turning_a_brain_down_again_and_again_is_cut_off_before_the_helper(rig, conn, sent, mono):
    """Past the cut-off a target already turned down is refused without the helper; one the
    engine never saw still goes to it, so a model drawing refusals cannot switch off the rules' isolation."""
    cfg, clock, engine, ctx = rig
    for i in range(30):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")             # all inside a protected /24
    assert len(engine.calls) == 30 and sent.msgs == []
    for _ in range(3):
        with pytest.raises(mcp.ToolError, match="turned down 30 of the brain's requests"):
            run_tool("block_ip", ctx, address="198.51.100.3", reason="again")
    assert len(engine.calls) == 30 and ledger(conn) == []                              # the helper was not asked again
    assert [(m[0], m[1]) for m in sent.msgs] == [("brain", "urgent")]                  # one notice for the three
    assert "keeps asking for what is refused" in sent.msgs[0][2] and sent.msgs[0][4]["source"] == "swirlgate"
    assert any(d.startswith("block_ip: refusals") for _, d in refusals(conn))
    # a rule's isolation of another device, inside the window: it reaches the engine and runs
    assert run_tool("block_ip", ctx, address="203.0.113.7", reason="rule: x")["target"] == "203.0.113.7"
    assert len(engine.calls) == 31 and len(sent.msgs) == 1
    clock.now += 601                                                                   # ten minutes later it is asked again
    with pytest.raises(mcp.ToolError, match="protected"):
        run_tool("block_ip", ctx, address="198.51.100.3", reason="again")
    assert len(engine.calls) == 32


def test_a_malformed_target_is_refused_without_the_helper(rig, conn, sent):
    _, _, engine, ctx = rig
    for bad in ("fe80::1%eth0", "not-an-address", "10.0.0.1 ; rm"):
        with pytest.raises(mcp.ToolError, match="not an IP address"):
            run_tool("block_ip", ctx, address=bad, reason="x")
    with pytest.raises(mcp.ToolError, match="not a MAC"):
        run_tool("isolate_device", ctx, mac="zz:zz", reason="x")
    assert engine.calls == []
    assert all(" engine " in f" {d.split(':')[1]} " for _, d in refusals(conn))


def test_a_refusal_before_the_engine_does_not_count_against_that_budget(rig, conn, sent):
    _, _, engine, ctx = rig
    for _ in range(40):
        with pytest.raises(mcp.ToolError, match="ceiling"):
            run_tool("block_ip", ctx, address="203.0.113.7", minutes=9999, reason="x")
    assert run_tool("block_ip", ctx, address="203.0.113.7", reason="x")["target"] == "203.0.113.7" and sent.msgs == []


def test_a_request_in_flight_takes_a_place_and_the_lock_is_not_held_while_the_helper_works(conn, sent):
    cfg, clock, engine, _ = limited(conn, 1)
    seen = {}

    def slow(verb, *args, input=None):
        # the root helper is "working": a second request arrives now, in the same thread. A lock held over this call
        # would deadlock; a place not counted would let both through.
        with pytest.raises(mcp.ToolError, match="still being handled"):
            run_tool("block_ip", ctx, address="203.0.113.9", reason="second")
        seen["asked"] = True
        return engine(verb, *args, input=input)
    ctx = make_ctx(conn, cfg, brain_client(cfg), slow, clock)
    assert run_tool("block_ip", ctx, address="203.0.113.8", reason="first")["target"] == "203.0.113.8"
    assert seen == {"asked": True} and len(ledger(conn)) == 1
    with pytest.raises(mcp.ToolError, match="the next is possible"):
        run_tool("block_ip", ctx, address="203.0.113.10", reason="third")


def test_a_hung_helper_does_not_stop_other_threads_of_the_console(conn, tmp_path, monkeypatch):
    import threading
    cfg, clock = make_cfg(), Clock()
    gate_open, entered = threading.Event(), threading.Event()

    def hung(verb, *args, input=None):
        entered.set()
        gate_open.wait(10)
        return 2, {"error": "gave up"}
    engine = EnginePriv(conn, cfg, clock)
    other = []
    t = threading.Thread(target=lambda: other.append(
        _call_quietly(make_ctx(db.connect(), cfg, brain_client(cfg), hung, clock))))
    t.start()
    assert entered.wait(5)
    try:
        assert run_tool("block_ip", make_ctx(conn, cfg, brain_client(cfg), engine, clock), address="203.0.113.7",
                        reason="while the other waits")["target"] == "203.0.113.7"
    finally:
        gate_open.set()
        t.join(10)
    assert other and "gave up" in other[0]


def _call_quietly(ctx):
    try:
        run_tool("block_ip", ctx, address="203.0.113.50", reason="slow")
    except mcp.ToolError as e:
        return str(e)


# --- security: what the brain can never block, even if the owner forgot to list it -------------------------

def test_the_gateway_and_the_dns_upstream_in_the_config_are_never_a_target_for_the_brain(rig, conn):
    cfg, _, engine, ctx = rig
    assert cfg.networks[0].gateway == "100.64.0.1" and cfg.dns.upstream == ["100.64.0.1"]
    for target in ("100.64.0.1", "100.64.0.0/16", "::ffff:100.64.0.1", "100.64.0.1/32"):
        with pytest.raises(mcp.ToolError) as e:
            run_tool("block_ip", ctx, address=target, reason="x")
        assert str(e.value) == brain_act.PROTECTED_MESSAGE and "100.64" not in str(e.value)
    assert engine.calls == [] and ledger(conn) == []                                  # refused before the helper
    assert {d.split(" — ")[0] for _, d in refusals(conn)} == {"block_ip: protected"}
    assert run_tool("block_ip", ctx, address="100.65.0.1", reason="next door")["target"] == "100.65.0.1"
    # a person is not held to it (the owner's own decision): the engine itself does not know this list
    actions.add(conn, cfg, "block_ip", "100.64.0.1", 5, actor="alice", reason="x", run=engine.nft, now=T0)


def test_the_always_protected_set_lists_every_kind_of_fixed_peer(rig):
    from types import SimpleNamespace as NS
    cfg, _, _, _ = rig
    cfg.routes = [config.Route(target="203.0.113.0/24", via="192.168.30.254")]
    cfg.dns.upstream = ["198.51.100.9", "2001:db8::53"]
    cfg.dns.doh = [config.DohServer(name="d", url="https://doh.example/dns", ip="198.51.100.53")]
    cfg.ntp = config.Ntp(servers=["198.51.100.123", "pool.example"])
    cfg.wireguard_peers = [config.WireguardPeer(interface="wg0", name="p", public_key="k", allowed_ips=["10.8.0.2/32"],
                                                endpoint="198.51.100.200:51820"),
                           config.WireguardPeer(interface="wg0", name="q", public_key="k2", allowed_ips=["10.8.0.3/32"],
                                                endpoint="vpn.example:51820")]
    cfg.ipsec = [NS(remote="198.51.100.77"), NS(remote="peer.example")]
    found = {str(n) for n in brain_act.always_protected(cfg)}
    assert {"100.64.0.1/32", "192.168.30.254/32", "198.51.100.9/32", "2001:db8::53/128", "198.51.100.53/32",
            "198.51.100.123/32", "198.51.100.200/32", "198.51.100.77/32"} <= found
    assert not any("example" in n for n in found)                                     # names are not addresses


# --- security: odd ids, and a clock that was set back ------------------------------------------------------

@pytest.mark.parametrize("big", [2**63, 2**63 + 5, 2**64, 10**30])
def test_a_huge_action_id_is_refused_as_an_argument_not_a_crash(rig, conn, big):
    _, _, engine, ctx = rig
    with pytest.raises(mcp.ToolError, match="id: the number of an action"):
        run_tool("action_release", ctx, id=big, reason="x")
    assert refusals(conn)[-1][1].startswith("action_release: arguments") and engine.calls == []
    with pytest.raises(mcp.ToolError, match="there is no action"):
        run_tool("action_release", ctx, id=2**63 - 1, reason="x")                     # the largest id sqlite takes


def test_a_clock_set_back_keeps_the_maintain_cooldown_and_the_limit_notice_throttle(conn, sent):
    answers = {v: (0, {"ok": True}) for v in VERBS.values()}
    _, clock, engine, ctx = mode_ctx(conn, ["maintain"], answers)
    run_tool("maintain", ctx, task="refresh_block_feeds")
    clock.now -= 3600                                                                   # the clock steps back an hour
    with pytest.raises(mcp.ToolError, match="at most once every 10 minutes, try again in 10 min"):
        run_tool("maintain", ctx, task="refresh_block_feeds")
    assert len(engine.calls) == 1
    # the notice: sent at T0, a refusal "before" it (negative delta) does not send another
    _, clock2, _, ctx2 = limited(conn, 1)
    block(ctx2, 1)
    for _ in range(2):
        with pytest.raises(mcp.ToolError):
            block(ctx2, 2)
    clock2.now -= 1800
    with pytest.raises(mcp.ToolError):
        block(ctx2, 2)
    assert len(sent.msgs) == 1                              # once an hour per device


# --- the device is named by MAC and address ---------------------------------------------

def test_the_limit_urgent_names_the_device_by_mac_and_its_address(conn, sent, tmp_path):
    from dataclasses import replace
    _, clock, engine, ctx = limited(conn, 1)
    (tmp_path / "var/lib/swirlgate").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/dnsmasq.leases").write_text(
        "1800009999 02:00:5e:00:53:41 192.168.50.180 tv 01:02:00:5e:00:53:41\n")
    ctx = replace(ctx, sys_root=tmp_path)
    run_tool("isolate_device", ctx, mac="02:00:00:00:00:31", reason="first")
    with pytest.raises(mcp.ToolError):
        run_tool("isolate_device", ctx, mac="02:00:5E:00:53:41", reason="second")
    (_, severity, title, text, _), = sent.msgs
    assert severity == "urgent"
    assert title.startswith("NOT isolated 02:00:5e:00:53:41 (address 192.168.50.180): ")
    assert text.startswith("NOT isolated: 02:00:5e:00:53:41 (address 192.168.50.180).")


def test_the_action_announcement_names_the_device_and_when_it_ends():
    from swirlgate import actions
    a = actions.Action(id=3, kind="isolate_device", target="02:00:00:aa:bb:cc", created_at=0, expires_at=1800,
                       actor="brain:test", reason="20251128-002: rule: severe IDS alerts at a protected host",
                       released_at=None, released_by=None)
    title, text = actions.announcement("action.add", a, "address 192.168.40.140")
    assert title == "Isolated 02:00:00:aa:bb:cc (address 192.168.40.140) for 30 min (the brain)"
    assert text.startswith("The brain (brain:test) isolated 02:00:00:aa:bb:cc (address 192.168.40.140) for 30 min; it ends by itself after that. ")
    assert "until" not in text.split("Its reason")[0]
    assert "Its reason: 20251128-002: rule: severe IDS alerts" in text


def test_peer_of_reads_leases_and_static_hosts(tmp_path):
    from swirlgate import actions
    cfg = make_cfg()
    (tmp_path / "var/lib/swirlgate").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/dnsmasq.leases").write_text("0 02:00:00:00:00:07 192.168.40.77 * *\n")
    assert actions.peer_of("isolate_device", "02:00:00:00:00:07", cfg, tmp_path) == "address 192.168.40.77"
    assert actions.peer_of("block_ip", "192.168.40.77", cfg, tmp_path) == "MAC 02:00:00:00:00:07"
    assert actions.peer_of("block_ip", "203.0.113.9", cfg, tmp_path) is None
    assert actions.peer_of("isolate_device", "02:00:00:00:00:08", cfg, tmp_path / "nowhere") is None


def test_an_act_request_notes_its_incident_for_the_report_reserve_even_when_refused(conn, sent):
    import json
    from swirlgate import brain_reports
    _, _, _, ctx = limited(conn, 3)
    today = time.strftime("%Y%m%d", time.gmtime())       # only today's or yesterday's ids are noted
    with pytest.raises(mcp.ToolError):
        run_tool("isolate_device", ctx, mac="02:00:00:00:00:41", minutes=9999, reason=f"{today}-005: scanning")
    seen = json.loads(db.get_setting(conn, brain_reports.ACT_INCIDENTS_KEY))
    assert set(seen) == {f"{today}-005"}


# --- the firewall refuses a declared tester itself --------------------------------------

def test_a_declared_tester_is_refused_by_the_firewall_by_address_mac_and_lease(conn, sent, tmp_path):
    from dataclasses import replace
    cfg = make_cfg('\n[actions]\ntesters = ["192.168.50.124", "02:00:5e:00:53:21"]\n')
    clock = Clock()
    engine = EnginePriv(conn, cfg, clock)
    (tmp_path / "var/lib/swirlgate").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/dnsmasq.leases").write_text(
        "0 02:00:5e:00:53:22 192.168.50.124 scanner *\n0 02:00:5e:00:53:21 192.168.50.186 scanner *\n")
    ctx = replace(make_ctx(conn, cfg, brain_client(cfg), engine, clock), sys_root=tmp_path)
    for tool, arg, target in (("block_ip", "address", "192.168.50.124"),          # a tester address
                              ("isolate_device", "mac", "02:00:5E:00:53:21"),     # a tester MAC
                              ("isolate_device", "mac", "02:00:5e:00:53:22"),     # the MAC holding a tester address
                              ("block_ip", "address", "192.168.50.186")):          # the address of a tester MAC
        with pytest.raises(mcp.ToolError, match="declared tester"):
            run_tool(tool, ctx, **{arg: target}, reason="20251129-012: scanning")
    assert engine.calls == [] and ledger(conn) == []
    assert [d.split(" — ")[0] for _, d in refusals(conn)] == ["block_ip: tester", "isolate_device: tester"]
    assert run_tool("isolate_device", ctx, mac="02:00:00:00:00:51", reason="another")["target"] == "02:00:00:00:00:51"


def test_a_protected_mac_is_refused_by_the_engine_itself(rig, conn, sent):
    """The engine itself refuses `[actions] protected` (here the MAC); the agent adds no check of its own."""
    _, _, engine, ctx = rig
    with pytest.raises(mcp.ToolError, match="protected"):
        run_tool("isolate_device", ctx, mac="02:00:00:00:00:01", reason="x")
    assert ledger(conn) == [] and any(d.startswith("isolate_device: protected") for _, d in refusals(conn))


def test_a_target_only_the_change_on_trial_protects_is_refused_with_the_plain_text_and_a_note(rig, conn, sent):
    """The refusal starts as every protected refusal does (the agent reads it by that start) and says the protection is
    not confirmed yet; it never names the entry."""
    from dataclasses import replace
    cfg, clock, engine, ctx = rig
    trial = make_cfg('\n[actions]\nprotected = ["02:00:00:00:00:77"]\n')

    class OnTrial(EnginePriv):
        def __call__(self, verb, *args, input=None):
            if verb != "action-add":
                return super().__call__(verb, *args, input=input)
            self.calls.append((verb, args, input))
            req = json.loads(input)
            try:
                actions.add(self.conn, self.cfg, req["kind"], req["target"], req.get("minutes", 30), actor=req["actor"],
                            reason=req.get("reason", ""), run=self.nft, now=self.clock(), on_trial=trial)
            except actions.ActionError as e:
                return 2, {"error": str(e)}
            return 0, {}

    ctx = replace(ctx, priv=OnTrial(conn, cfg, clock))
    with pytest.raises(mcp.ToolError) as e:
        run_tool("isolate_device", ctx, mac="02:00:00:00:00:77", reason="x")
    assert str(e.value) == brain_act.PROTECTED_ON_TRIAL_MESSAGE
    assert str(e.value).startswith(brain_act.PROTECTED_MESSAGE) and "02:00:00:00:00:77" not in str(e.value)
    assert ledger(conn) == [] and any(d.startswith("isolate_device: protected") for _, d in refusals(conn))
    with pytest.raises(mcp.ToolError) as e:                                   # protected by the running config
        run_tool("isolate_device", ctx, mac="02:00:00:00:00:01", reason="x")
    assert str(e.value) == brain_act.PROTECTED_MESSAGE


def test_a_target_with_spaces_around_it_is_the_plain_target(rig, conn, sent):
    """Stripped, as the guide says, for an address and a MAC alike."""
    _, _, engine, ctx = rig
    assert run_tool("block_ip", ctx, address=" 203.0.113.9 ", reason="x")["target"] == "203.0.113.9"
    assert run_tool("isolate_device", ctx, mac=" 02:00:00:00:00:61\t", reason="x")["target"] == "02:00:00:00:00:61"


def test_every_device_refused_at_the_limit_is_named_once_an_hour_up_to_a_ceiling(conn, sent):
    """The brain's isolate budget can be spent by decoys; the firewall names each refused device itself."""
    from swirlgate import brain_act
    _, _, _, ctx = limited(conn, 1)
    block(ctx, 1)
    for n in range(2, 2 + brain_act.NOT_DONE_PER_HOUR + 5):
        with pytest.raises(mcp.ToolError):
            block(ctx, n)
    titles = [m[2] for m in sent.msgs]
    assert len(titles) == brain_act.NOT_DONE_PER_HOUR and titles[0].startswith("NOT blocked 203.0.113.2:")
    assert all(m[4]["source"] == "swirlgate" for m in sent.msgs)
    with pytest.raises(mcp.ToolError, match="has had such a message"):          # the brain's own copy is deduped
        run_tool("notify", ctx, severity="urgent", title="x", about={"isolate": "203.0.113.2"})


def test_past_the_cut_off_unseen_targets_reach_the_helper_slowly_and_not_at_all_in_a_flood(rig, conn, sent, mono):
    """A loop over the addresses of a protected range must not keep the root helper busy."""
    from swirlgate import brain_act
    cfg, clock, engine, ctx = rig
    for i in range(30):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")
    asked = len(engine.calls)
    for i in range(30, 60):                                    # same second: one reaches the helper, the rest wait
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")
    assert len(engine.calls) == asked + 1
    clock.now += brain_act.UNSEEN_EVERY
    with pytest.raises(mcp.ToolError, match="protected"):
        run_tool("block_ip", ctx, address="198.51.100.200", reason="x")
    assert len(engine.calls) == asked + 2
    for i in [i for i in range(61, 256) if i != 200]:         # every address of the protected /24, slowly
        clock.now += brain_act.UNSEEN_EVERY
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")
    n = len(engine.calls)
    clock.now += brain_act.UNSEEN_EVERY
    with pytest.raises(mcp.ToolError, match="turned down"):
        run_tool("block_ip", ctx, address="203.0.113.50", reason="x")
    assert len(engine.calls) == n
    assert len(brain_act._ENGINE_REFUSED["brain:test"]["seen"]) <= brain_act.SEEN_MAX


def test_a_tester_mac_is_spared_inside_a_blocked_range_too(conn, sent, tmp_path):
    from dataclasses import replace
    cfg = make_cfg('\n[actions]\ntesters = ["02:00:5e:00:53:21"]\n')
    clock = Clock()
    engine = EnginePriv(conn, cfg, clock)
    (tmp_path / "var/lib/swirlgate").mkdir(parents=True)
    (tmp_path / "var/lib/swirlgate/dnsmasq.leases").write_text("0 02:00:5e:00:53:21 192.168.50.124 scanner *\n")
    ctx = replace(make_ctx(conn, cfg, brain_client(cfg), engine, clock), sys_root=tmp_path)
    with pytest.raises(mcp.ToolError, match="declared tester"):
        run_tool("block_ip", ctx, address="192.168.50.120/29", reason="x")


def test_at_the_limit_no_notice_names_an_owner_protected_target(conn, sent):
    """At the limit, a request for the owner's protected MAC or prefix is refused (limit) and the firewall does not
    send "NOT isolated <that MAC> … a person should isolate it": nothing is said about it."""
    _, clock, engine, ctx = limited(conn, 1)
    block(ctx, 1)
    for tool, arg, target in (("isolate_device", "mac", "02:00:00:00:00:01"), ("block_ip", "address", "198.51.100.9")):
        with pytest.raises(mcp.ToolError, match="actions an hour"):
            run_tool(tool, ctx, **{arg: target}, reason="20251129-014: steered")
    assert not any(m[2].startswith("NOT ") for m in sent.msgs)
    with pytest.raises(mcp.ToolError, match="actions an hour"):
        run_tool("isolate_device", ctx, mac="02:00:00:00:00:53", reason="20251129-015: real")
    assert [m[2] for m in sent.msgs if m[2].startswith("NOT ")][:1] and \
        "02:00:00:00:00:53" in [m[2] for m in sent.msgs if m[2].startswith("NOT ")][0]

"""In shadow mode the owner is told *which device*. A refused `mode_set defense` leaves the mode in management,
where the brain has no `devices` grant, so the model and the protected-host rule know only the address; the
firewall adds the MAC to the owner's copy (`notify`'s `device`), and nothing claims "acted". This runs the setup end to end, the agent's pipeline against the firewall's real `notify`
tool with a lease on the box, for both paths (the model's verdict, the rule) in management and in monitoring: the
title and the text's first line say NOT isolated, with the MAC."""
from pathlib import Path

import pytest

from swirlgate import db, mcp, notify
from swirlgate.mcp_tokens import Client
from swirlagent import incidents
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal
from tests.agent.pipeline_fakes import MS, TOOLS, Scripted
from tests.conftest import EXAMPLE

NOW = 1_795_000_000.0
ATTACKER, ATTACKER_MAC = "192.168.40.197", "02:00:5e:00:53:97"     # invented test values
PROTECTED = "192.168.40.131"
REFUSAL = "the brain may not enter defense: [brain] may_enter is monitoring"


class Shadow:
    """The firewall for the brain: `may_enter = "monitoring"` (defense refused), `leases`/`neighbours` granted
    in monitoring and not in management, and `notify` answered by the firewall's own tool, which sees the lease."""

    def __init__(self, tmp_path, mode):
        self.mode, self.calls, self.sent = mode, [], []
        leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
        leases.parent.mkdir(parents=True, exist_ok=True)
        leases.write_text(f"0 {ATTACKER_MAC} {ATTACKER} attacker *\n")
        self.conn = db.connect(tmp_path)
        text = EXAMPLE.read_text()
        self.tmp = tmp_path
        self.text = text

    def ctx(self):
        return mcp.Context(running_text=lambda: self.text, priv=lambda *a, **k: (2, {}), sys_root=self.tmp,
                           conn=self.conn, client=Client(1, "test", "brain", kind="brain", mode=self.mode,
                                                         groups=frozenset({"brain", "notify"})))

    def tools(self):
        hidden = ("leases", "neighbours") if self.mode == "management" else ()
        return [t for t in TOOLS if t["name"] not in hidden and t["name"] != "isolate_device"]

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if tool == "mode_set":
            if args["mode"] == "defense":
                raise ToolRefused(REFUSAL)
            self.mode = args["mode"]
            return {"ok": True}
        if tool == "notify":
            try:
                return next(t for t in mcp.TOOLS if t.name == "notify").run(self.ctx(), args)
            except (mcp.ToolError, mcp.CapFull) as e:      # as the channel hands a tool's refusal to the agent
                raise ToolRefused(str(e)) from None
        if tool == "leases":
            if self.mode == "management":
                raise ToolRefused("not granted")
            return {"leases": [{"mac": ATTACKER_MAC, "ip": ATTACKER, "hostname": "attacker"}],
                    "untrusted": ["leases[].hostname"]}
        if tool == "actions":
            return {"live": [], "recent": []}
        if tool == "neighbours":
            return {"neighbours": []}
        return {"ok": True}

    def urgents(self):
        return [(t, x) for _, sev, t, x, _ in self.sent if sev == "urgent"]


@pytest.fixture
def emitted(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda event, severity, title, text, **kw: out.append(
        (event, severity, title, text, kw)) or True)
    return out


def attack():
    book = incidents.Book()
    [i] = book.add([Signal("ids.severe", ATTACKER, 5, {"sids": [2019232], "count": 3, "targets": [PROTECTED]}),
                    Signal("zeek.scan", ATTACKER, 5, {"responders": 14, "targets": [PROTECTED]})], NOW)
    return book, i


def verdict(actions=()):
    return {"verdict": "real", "severity": "urgent", "summary": "192.168.40.x scanned and attacked a protected host.",
            "reasons": ["severe signatures"], "mode": "defense", "actions": list(actions)}


def run(tmp_path, emitted, mode, model, over_limit=False):
    ch = Shadow(tmp_path, mode)
    ch.sent = emitted
    book, i = attack()
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [PROTECTED]})
    p = Pipeline(ms, book=book, save=False)
    if over_limit:
        p.guard.allow = lambda now: False                      # the hour's triages are spent
    p._one(ch, i, mode, NOW)
    return ch, i


def assert_not_isolated_with_the_mac(ch, i, mode):
    heads = [(t, x) for t, x in ch.urgents() if "NOT isolated" in t]
    assert heads, ch.urgents()
    for title, text in heads:
        assert title.startswith(f"[brain] Incident {i.id}: NOT isolated {ATTACKER_MAC} (address {ATTACKER})"), title
        first = text.splitlines()[0]
        assert first.startswith("NOT isolated") and f"the mode is {mode}, where the brain may not act" in first
        assert ATTACKER_MAC in first or f"Device: MAC {ATTACKER_MAC}" in text.splitlines()[1]
    assert not any(t for t, _ in ch.urgents() if " acted on " in t)       # nothing was done: never "acted"
    assert all(tool != "isolate_device" for tool, _ in ch.calls)


@pytest.mark.parametrize("mode", ["management", "monitoring"])
@pytest.mark.parametrize("actions", [(), ({"kind": "isolate_device", "target": ATTACKER, "minutes": 30,
                                           "reason": "attacking a protected host"},)])
def test_the_models_verdict_path_says_not_isolated_with_the_mac(tmp_path, emitted, mode, actions):
    """The model wants defense and an isolation, the firewall refuses defense. The model may name the address (it cannot read the lease) or nothing."""
    ch, i = run(tmp_path, emitted, mode, Scripted(verdict(actions)))
    assert_not_isolated_with_the_mac(ch, i, mode)


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_the_rule_path_without_a_verdict_says_not_isolated_with_the_mac(tmp_path, emitted, mode):
    """The triage limit is spent, so the rule for attacks on protected hosts takes the incident; the firewall
    refuses defense."""
    ch, i = run(tmp_path, emitted, mode, Scripted(verdict()), over_limit=True)
    assert_not_isolated_with_the_mac(ch, i, mode)


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_the_rule_path_after_a_verdict_without_an_action_says_not_isolated_with_the_mac(tmp_path, emitted, mode):
    """The model said real, warn, no action: the protected-host rule takes over and the firewall refuses defense."""
    answer = {**verdict(), "severity": "warn", "mode": "stay"}
    ch, i = run(tmp_path, emitted, mode, Scripted(answer))
    assert_not_isolated_with_the_mac(ch, i, mode)


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_the_rule_path_with_the_model_off_says_not_isolated_with_the_mac(tmp_path, emitted, mode):
    ch, i = run(tmp_path, emitted, mode, None)
    assert_not_isolated_with_the_mac(ch, i, mode)


def test_the_refused_defense_is_not_a_second_warn_when_the_urgent_already_says_it(tmp_path, emitted):
    """The model's NOT-isolated urgent already says "Mode: wanted defense, not permitted"; no warn repeats it."""
    ch, i = run(tmp_path, emitted, "management", Scripted(verdict()))
    assert not any("wanted defense, not permitted" in t for _, sev, t, _, _ in ch.sent if sev == "warn")
    assert any("wanted defense" in x for _, x in ch.urgents())

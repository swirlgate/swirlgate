"""The 32 put-back combinations: the put-back outcomes (landed, kept, failed, person) x tester / protected source
x the agent's own put-back (its list spares the MAC) or the firewall's refusal (its list lacks it) x start
management / monitoring. Real Pipeline; the Fw fake of test_decision_table.py. Each message's severity and mode
line is checked against the firewall's mode."""
import re
import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, SRC, Fw
from test_put_back_record import quiet  # noqa: F401
from test_decision_and_clock_cases import owner_ms, severe
from swirlagent import incidents
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll

ISO = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}
ROWS = []


def make_fw(base_mode, outcome, refuse_as):
    class F(Fw):
        def call(self, tool, args=None):
            if tool == "isolate_device" and refuse_as and self.mode == "defense" and args.get("mac", args.get("target")) == MAC:
                self.calls.append((tool, args))
                raise ToolRefused(f"isolate_device refused: that target is {'a declared tester ([actions] testers)' if refuse_as == 'tester' else 'protected ([actions] protected)'}")
            if tool == "mode_set" and outcome == "failed" and args.get("mode") in ("management", "monitoring") \
                    and self.mode == "defense":
                self.calls.append((tool, args))
                raise ToolRefused("the mode could not be set: the firewall is busy")
            out = super().call(tool, args)
            if tool == "mode_set" and outcome == "person" and args.get("mode") == "defense" and self.by.startswith("brain:"):
                self.set_by("defense", "admin", self.clock)
            return out
    return F(base_mode, "brain:test", NOW - 5000)


CASES = [(path, kind, outcome, start) for path in ("agent_list", "firewall_list") for kind in ("tester", "protected")
         for outcome in ("landed", "failed", "person", "kept") for start in ("management", "monitoring")]


@pytest.mark.parametrize("path, kind, outcome, start", CASES, ids=["-".join(c) for c in CASES])
def test_put_back_combination(quiet, path, kind, outcome, start):
    if path == "agent_list":
        owner = Owner.from_config({"protected": [DST] + ([MAC] if kind == "protected" else []),
                                   "testers": [MAC] if kind == "tester" else []})
    else:
        owner = Owner.from_config({"protected": [DST], "testers": []})
    ms = owner_ms(Scripted(ISO), protected=())
    ms.owner = owner
    ch = make_fw(start, outcome, kind if path == "firewall_list" else None)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    other = None
    if outcome == "kept":
        # another open incident in defense with fresh evidence (score >= 5): it holds defense
        p.book.add([severe(OTHER, D - 40, count=30)], D - 39)
        other = next(iter(p.book.incidents.values()))
        other.defense = True
        other.triaged_score = 10_000
    prev = Poll(D - 30, ch.mode, {"events": {"events": []}}, frozenset())
    p.on_poll(ch, Poll(D - 60, ch.mode, {}, frozenset()), prev)
    rows = [{"id": i, "action": "login.fail", "actor": "sshd", "detail": SRC, "time": int(D - 60 + i)} for i in range(1, 13)]
    for k in range(3):
        ch.clock = D + 30 * k
        if other is not None:
            p.book.add([severe(OTHER, D + 30 * k - 5, count=40 + k)], D + 30 * k - 4)
        cur = Poll(D + 30 * k, ch.mode, {"events": {"events": rows if k == 0 else []}}, frozenset())
        p.on_poll(ch, prev, cur)
        prev = cur
    msgs = [a for t, a in ch.calls if t == "notify" and (SRC in a["title"] + a["text"] or MAC in a["title"] + a["text"])]
    modes = [(a["mode"], a["reason"][:45]) for t, a in ch.calls if t == "mode_set"]
    out = [f"== {path} {kind} {outcome} start={start}: fw mode {ch.mode} by {ch.by}; mode_set {modes}"]
    for m in msgs:
        ml = [ln for ln in re.split(r"\n|(?<=\.) (?=Mode)", m["text"]) if ln.startswith("Mode")]
        out.append(f"   [{m['severity']}] {m['title'][:90]}")
        for ln in ml:
            out.append(f"      {ln[:260]}")
        if not ml:
            out.append("      (no mode line) " + m["text"][:200].replace("\n", " / "))
    mine = [m for m in msgs if SRC in m["title"]]               # this incident's own messages (the other's names MAC)
    for m in mine:
        lines = [ln for ln in re.split(r"\n|(?<=\.) (?=Mode)", m["text"]) if ln.startswith("Mode")]
        assert len(lines) <= 1, lines                            # one mode line
        for ln in lines:
            if ch.mode == "defense":
                assert "put back to" not in ln, (ln, ch.mode)
            if "put back to " in ln:
                assert ln.split("put back to ", 1)[1].startswith(ch.mode), (ln, ch.mode)
        if path == "firewall_list" or kind == "protected":
            if outcome == "failed" and kind == "protected" and start == "management":
                assert m["severity"] == "urgent" and "could not be put back" in m["text"]
            if outcome in ("person", "kept"):
                assert "could not be put back" not in m["text"]
    if kind == "tester":
        assert not mine

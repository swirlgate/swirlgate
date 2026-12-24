"""A look's link to the firewall can drop at any call it makes: before the firewall took the call, or after it did
and its answer was lost. Whatever the call, once the link is back each message the owner is owed arrives exactly
once and each action is issued exactly once. The calls of a look are found by running it once with an intact link; the
link is then cut at every call of every tool, by tool and ordinal."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, ISOLATE, SRC  # noqa: E402
from test_hold_end_to_end import TARGET, rig  # noqa: E402

from swirlagent import log, pipeline, reports  # noqa: E402
from swirlagent.channel import ChannelDown  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import db  # noqa: E402
from tests.test_brain_act import Sent  # noqa: E402
from tests.test_verdict_survives_link_drop import Link, TWO  # noqa: E402

from swirlgate import notify  # noqa: E402

PEER = "203.0.113.7"
ISOLATING_TOOLS = ("isolate_device", "block_ip", "mode_set")


class Tape(Link):
    """The link, writing down every call it passes (tool, ordinal of that tool)."""

    def __init__(self, ch):
        super().__init__(ch)
        self.seq = []
        self.answered = None
        listed = ch.tools

        def tools():
            n = self.count["tools"] = self.count.get("tools", 0) + 1
            if self.plan and self.plan[:2] == ("tools", n):
                self.down, self.plan = True, None
            if self.down:
                raise ChannelDown("gone")
            self.seq.append(("tools", n))
            return listed()
        ch.tools = tools

    def cut(self, tool, nth=1, after=False):
        """`after` "answered": the call goes through and its answer arrives; the link is down from the next call."""
        if after == "answered":
            self.answered = (tool, nth)
        else:
            super().cut(tool, nth, after)

    def call(self, tool, args=None):
        n = self.count.get(tool, 0) + 1
        out = super().call(tool, args)
        self.seq.append((tool, n))
        if self.answered == (tool, n):
            self.down, self.answered = True, None
        return out


def signals(kind):
    if kind == "protected":
        return [severe(SRC, D - 5, targets=(TARGET,), count=8)]
    if kind == "fallback":
        return [severe(SRC, D - 5, targets=("192.168.10.20",), count=8),
                Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 4)]
    return [severe(SRC, D - 5, targets=(TARGET, PEER), count=8)]


ANSWERS = {"protected": None, "fallback": None, "verdict": ISOLATE, "verdict_two": TWO}


def run(root, monkeypatch, kind, mode, cut=None, down_s=0, polls=0):
    """One incident, one look; the link cut as `cut` says (tool, nth, after), kept down for `down_s` seconds while
    `polls` more rounds run (the daemon keeps polling), then given back and the rounds go on."""
    root.mkdir()
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(root / "console"))
    monkeypatch.setenv("SWIRLAGENT_STATE", str(root / "agent"))
    (root / "agent").mkdir()
    reports.reset()
    sent = Sent()
    monkeypatch.setattr(notify, "emit", sent)
    conn = db.connect()
    try:
        cfg, clock, engine, ctx, ch, p = rig(conn, root, monkeypatch, mode, "defense", ANSWERS[kind])
        link = ch.link = Tape(ch)
        stamped = []
        real = link.real

        def timed(tool, args=None):
            out = real(tool, args)
            stamped.append((tool, (args or {}).get("mac") or (args or {}).get("address"), clock.now))
            return out
        link.real = timed
        clock.now = D
        p.book.add(signals(kind), D - 3)
        if cut:
            link.cut(*cut)
        down = False
        try:
            rnd(p, ch, D)
        except ChannelDown:
            down = True
        owed = [i.verdict_owed for i in p.book.incidents.values() if i.verdict_owed is not None]
        at_cut = {"verdict": any(o.get("answer") is not None for o in owed), "rule": any(o.get("answer") is None for o in owed),
                  "triages": getattr(p.model_state.model, "tasks", []).count("triage")}
        for i in range(polls):
            clock.now = D + down_s * (i + 1) / polls
            try:
                rnd(p, ch, clock.now)
            except ChannelDown:
                pass
        link.up()
        link.plan = link.answered = None        # a cut that never came is not cut later
        for i in range(8):
            clock.now = D + down_s + 30 + 30 * i
            rnd(p, ch, clock.now)
        live = [a for a in ch.link.real("actions")["live"] if a["kind"] in ("isolate_device", "block_ip")]
        issued = [(t, (a or {}).get("mac") or (a or {}).get("address")) for t, a in ch.calls
                  if t in ("isolate_device", "block_ip")]
        told = [(m[1], m[2], m[3]) for m in sent.msgs if "[brain]" in m[2]]
        model = p.model_state.model
        return {"told": told, "live": live, "issued": issued, "seq": list(link.seq), "down": down,
                "book": next(iter(p.book.incidents.values())), "at_cut": at_cut, "triages": getattr(model, "tasks", []).count("triage"),
                "issued_at": [(t, x, at - D) for t, x, at in stamped if t in ("isolate_device", "block_ip")]}
    finally:
        conn.close()
        log.event  # noqa: B018


def points(seq):
    seen = {}
    for tool, n in seq:
        seen[(tool, n)] = True
    return [(t, n, after) for (t, n) in seen for after in ((False, True, "answered") if t in ISOLATING_TOOLS else (False,))]


def judge(base, got, cut=None):
    """What is wrong with one run's messages and actions, against the run with an intact link. A cut on the model's
    own read of the tool list fails its triage: the verdict then comes in a later round, in which the mode the rule
    raised is no stale one any more, so the verdict's own urgent message is not held back as old evidence and may be
    one more than the intact run's."""
    problems = []
    later = 1 if cut and cut[0] == "tools" else 0
    if sorted(got["issued"]) != sorted(base["issued"]):
        problems.append(f"issued {got['issued']}")
    if len(got["live"]) != len(base["live"]):
        problems.append(f"live {len(got['live'])}")
    titles = [(s, t) for s, t, _ in got["told"]]
    if len(set(titles)) != len(titles):
        problems.append("a message twice: " + " | ".join(f"{s}:{t[24:60]}" for s, t in titles))
    urgent = [s for s, _, _ in got["told"] if s == "urgent"]
    base_urgent = [s for s, _, _ in base["told"] if s == "urgent"]
    if not urgent or len(urgent) > len(base_urgent) + later:
        problems.append(f"{len(urgent)} urgent against {len(base_urgent)}")
    if sum(s == "warn" for s, _, _ in got["told"]) != sum(s == "warn" for s, _, _ in base["told"]):
        problems.append("warn " + " | ".join(f"{s}:{t[24:60]}" for s, t, _ in got["told"]))
    said = " ".join(t + x for _, t, x in got["told"])
    for _, target in got["issued"]:
        if target not in said:
            problems.append(f"{target} is not in any message")
    return problems


@pytest.mark.parametrize("kind", ["fallback", "protected", "verdict", "verdict_two"])
@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_cut_at_any_call_leaves_each_message_once_and_each_action_once(tmp_path, monkeypatch, kind, mode):
    base = run(tmp_path / "base", monkeypatch, kind, mode)
    assert base["issued"] and base["told"], base
    bad = []
    for i, cut in enumerate(points(base["seq"])):
        problems = judge(base, run(tmp_path / f"cut{i}", monkeypatch, kind, mode, cut), cut)
        if problems:
            bad.append((cut, problems))
    assert not bad, "\n" + "\n".join(f"{c}: {p}" for c, p in bad)


def judge_late(base, got, lapsed):
    """The same, for a link that stayed down (rounds went on meanwhile): every message once, every action at most once
    and as the intact run did it, and no model call the intact run did not make. A verdict the model had given before
    the cut is not carried out once the lapse time has passed, the model is not asked about it again, and the owner
    is told what was not done. A look cut before the model answered (a rule's, or none at all) is a first look when
    the link is back: the model answers it then."""
    problems = []
    if sorted(got["issued"]) != sorted(set(got["issued"])) or not set(got["issued"]) <= set(base["issued"]):
        problems.append(f"issued {got['issued']}")
    if len(got["live"]) > len(base["live"]):
        problems.append(f"live {len(got['live'])}")
    titles = [(s, t) for s, t, _ in got["told"]]
    if len(set(titles)) != len(titles):
        problems.append("a message twice: " + " | ".join(f"{s}:{t[24:60]}" for s, t in titles))
    if got["triages"] > base["triages"]:
        problems.append(f"{got['triages']} model calls against {base['triages']}")
    said = " ".join(t + x for _, t, x in got["told"])
    for _, target in got["issued"]:
        if target not in said:
            problems.append(f"{target} is not in any message")
    if got["at_cut"]["verdict"]:
        if got["triages"] != got["at_cut"]["triages"]:
            problems.append(f"the model was asked again: {got['at_cut']['triages']} -> {got['triages']}")
        if lapsed:
            late = [x for x in got["issued_at"] if x[2] > pipeline.OWED_ACT_S]
            if late:
                problems.append(f"done after the lapse time: {late}")
            if set(base["issued"]) - set(got["issued"]) and "NOT " not in said:
                problems.append("something was not done and the owner was not told")
    return problems


@pytest.mark.parametrize("window", [(300, 4), (1020, 0), (1020, 4)], ids=["5min_polling", "17min_silent", "17min_polling"])
@pytest.mark.parametrize("kind", ["fallback", "protected", "verdict", "verdict_two"])
@pytest.mark.parametrize("mode", ["management", "defense"])
def test_a_link_that_stays_down_after_any_call_acts_once_or_lapses_and_never_asks_the_model_again(
        tmp_path, monkeypatch, kind, mode, window):
    down_s, polls = window
    base = run(tmp_path / "base", monkeypatch, kind, mode)
    bad = []
    for i, cut in enumerate(points(base["seq"])):
        got = run(tmp_path / f"cut{i}", monkeypatch, kind, mode, cut, down_s, polls)
        problems = judge_late(base, got, lapsed=down_s > pipeline.OWED_ACT_S)
        if problems:
            bad.append((cut, problems))
    assert not bad, "\n" + "\n".join(f"{c}: {p}" for c, p in bad)

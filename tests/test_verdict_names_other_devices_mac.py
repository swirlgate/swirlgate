"""A verdict (real, urgent, mode defense) proposes isolate_device of a MAC that belongs to ANOTHER device with a
live isolate (the triage packet's `running_actions` carries it; the model names the first MAC it sees). The check
must say "not a device this incident saw" before it says "already covered": otherwise the verdict is left with
nothing undone that needs anyone, no second look runs, and the attacker is never isolated and never told. With
the right order the second look under defense runs at once and the attacker is isolated. End to end: the real
Pipeline, the firewall's real notify / isolate / ledger."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Reply, ToolCall  # noqa: E402
from test_decision_table import D, MAC, NOW, SRC  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd  # noqa: E402

from swirlagent import defense, incidents  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import actions  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import RealFw, state  # noqa: E402,F401  (fixture)

OTHER_DEV = "02:6d:7a:09:53:b4"         # another device, isolated by the brain before the incident


def verdict(mac):
    return {"verdict": "real", "severity": "urgent", "summary": "one host scans the srv network.",
            "reasons": ["ten inside targets"], "mode": "defense",
            "actions": [{"kind": "isolate_device", "target": mac, "minutes": 30, "reason": "scan"}]}


class Seq:
    """A model that answers the triage calls in turn from `answers` (the last one repeats), anything else `report`."""
    context_tokens = 32768

    def __init__(self, answers):
        self.answers, self.calls, self.tasks = list(answers), 0, []

    def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
        self.calls += 1
        task = (messages[1]["text"] if len(messages) > 1 else "").split("\n", 1)[0].removeprefix("Task: ")
        self.tasks.append(task)
        if task == "triage":
            n = len([t for t in self.tasks if t == "triage"])
            answer = self.answers[min(n, len(self.answers)) - 1]
        else:
            answer = {"title": "t", "timeline": ["x"], "done": [], "open": [], "for_a_person": ["x"],
                      "severity": "info", "body": "x"}
        return Reply("", [ToolCall("f1", "finish", answer)], {"input": 1, "output": 1})


def harness(conn, tmp_path, monkeypatch, mode, answers):  # noqa: F811
    cfg, clock, engine, ctx = limited(conn, 20)
    clock.now = D - 600
    monkeypatch.setattr(time, "time", clock)
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(D) + 86400} {MAC} {SRC} a *\n")
    ctx.sys_root = root
    # another device the brain isolated earlier, still running
    actions.add(conn, cfg, actions.ISOLATE, OTHER_DEV, 60, actor="brain:test", reason="an earlier incident",
                run=engine.nft, now=D - 300)
    ch = RealFw(mode, "brain:test", NOW - 5000)
    ch.ceiling, ch.ctx, ch.conn_ = "defense", ctx, conn
    p = Pipeline(owner_ms(Seq(answers), protected=()), book=incidents.Book(), save=False)
    return clock, ch, p


def scan(p, ch, clock, t):
    """The leased attacker scans ten inside hosts (ids.many + ids.spread: no protected host, no rule of its own)."""
    clock.now = t
    p.book.add([Signal("ids.many", SRC, 3, {"sids": [1, 2, 3, 4, 5]}, at=t - 5),
                Signal("ids.spread", SRC, 5, {"inside_targets": 10}, at=t - 5)], t - 3)
    rnd(p, ch, t)


@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
def test_a_verdict_naming_another_devices_covered_mac_still_gets_the_attacker(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                                   mode):
    """The first verdict names the other (isolated) device's MAC; under defense the second look's
    verdict names the attacker's. From management or monitoring (the start) the verdict raises defense and the
    second look runs at once: the attacker is isolated in the same round, one brain message about it. Started in
    defense there is no raise and no second look: that verdict's urgent says what was not done, and the next
    look's verdict isolates the attacker."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, mode, [verdict(OTHER_DEV), verdict(MAC)])
    m = len(sent.msgs)
    scan(p, ch, clock, D)
    if mode == "defense":
        assert [a for t, a in ch.calls if t == "isolate_device"] == []
        assert [x for x in sent.msgs[m:] if "[brain]" in x[2] and x[1] == "urgent" and "not done" in x[3]], \
            [x[2] for x in sent.msgs[m:]]
        inc = next(iter(p.book.incidents.values()))
        inc.triaged_score = None                              # the next look (new evidence)
        m = len(sent.msgs)
        scan(p, ch, clock, D + 30)
    isolated = [a.get("mac") for t, a in ch.calls if t == "isolate_device"]
    assert isolated == [MAC], isolated
    inc = next(iter(p.book.incidents.values()))
    assert not [e for e in inc.not_done if e["why"] == defense.COVERED and e["target"] == OTHER_DEV]
    brain = [x for x in sent.msgs[m:] if "[brain]" in x[2] and SRC in x[2] + x[3]]
    assert len(brain) == 1, [(x[1], x[2]) for x in sent.msgs[m:]]


@pytest.mark.parametrize("covered", [True, False], ids=["other_mac_covered", "other_mac_free"])
@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
def test_a_verdict_naming_a_mac_not_the_incidents_never_ends_with_nothing_done_and_nothing_told(
        conn, sent, tmp_path, monkeypatch, mode, covered):  # noqa: F811
    """The guard: the verdict always names a MAC that is not the incident's (covered by a running isolate, or free):
    the incident never ends with nothing done AND nothing told."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, mode,
                         [verdict(OTHER_DEV if covered else "02:00:5e:00:53:99")])
    m = len(sent.msgs)
    for i in range(3):
        scan(p, ch, clock, D + 30 * i)
    inc = next(iter(p.book.incidents.values()))
    done = [a for a in inc.acted if a["kind"] == "isolate_device"]
    # told: an urgent brain message that says what was not done (the NOT-isolated lead, or the verdict's own "not
    # done" line); a model that keeps naming the wrong MAC gets no action either (the owner is told)
    told = [x for x in sent.msgs[m:] if "[brain]" in x[2] and x[1] == "urgent"
            and ("NOT isolated" in x[2] or "not done" in x[3])]
    assert done or told, (inc.not_done, [(x[1], x[2]) for x in sent.msgs[m:]])
    # and never "already covered" for a MAC that is not the incident's (nobody's job, no second look)
    names = defense.device_names_of(inc)
    assert not [e for e in inc.not_done if e["why"] == defense.COVERED and e["target"] not in names], inc.not_done


# --- a running block of the address never covers an isolate ----------------------------------------

class NoDev(RealFw):
    """No `devices` group (no leases, no neighbour table) in any mode."""
    def tools(self):
        return [t for t in super().tools() if t["name"] not in ("leases", "neighbours")]


@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
@pytest.mark.parametrize("prior", ["block_same_addr", "none"])
def test_a_block_of_the_address_does_not_cover_an_isolate(conn, sent, tmp_path, monkeypatch, state, mode, prior):  # noqa: F811
    """No devices grant; an earlier (closed) incident of the address blocked it, the block still
    runs in the book; a new incident at the address; the model says isolate the address, then (second look) its MAC.
    With the block as without it: "not a device this incident saw", never "already covered"; from below defense
    the second look runs."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, mode, [verdict(SRC), verdict(MAC)])
    ch.__class__ = NoDev
    if prior == "block_same_addr":
        old = incidents.Incident("20251118-090", SRC, D - 4000, D - 4000)
        old.codes = {"ids.severe": 5}
        old.acted = [{"kind": "block_ip", "target": SRC, "minutes": 240, "at": D - 3900, "released": False,
                      "by": "model", "id": 9}]
        old.closed_at = D - 700
        p.book.incidents[old.id] = old
    for i in range(2):
        scan(p, ch, clock, D + 30 * i)
    inc = [i for i in p.book.incidents.values() if i.id != "20251118-090"][0]
    assert not [e for e in inc.not_done if e["why"] == defense.COVERED], inc.not_done
    assert any(e["why"].startswith(defense.NOT_SEEN) for e in inc.not_done), inc.not_done
    if mode != "defense":
        assert [n for n, _ in state if n == "second_look_at_once"]


@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
def test_the_incidents_own_running_block_does_not_cover_an_isolate(conn, sent, tmp_path, monkeypatch, state, mode):  # noqa: F811
    """This incident's own block_ip of its address still runs; the verdict proposes isolating the address:
    "not a device this incident saw" with no devices grant, never "already covered"."""
    clock, ch, p = harness(conn, tmp_path, monkeypatch, mode, [verdict(SRC), verdict(MAC)])
    ch.__class__ = NoDev
    clock.now = D - 1
    p.book.add([Signal("ids.many", SRC, 3, {"sids": [1, 2, 3, 4, 5]}, at=D - 6)], D - 4)
    inc = next(iter(p.book.incidents.values()))
    inc.acted = [{"kind": "block_ip", "target": SRC, "minutes": 240, "at": D - 60, "released": False, "by": "model",
                  "id": 9}]
    scan(p, ch, clock, D)
    assert not [e for e in inc.not_done if e["why"] == defense.COVERED], inc.not_done

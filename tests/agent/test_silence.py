"""The agent's side of a request for rules to silence: when it runs, what it sends the model, what it answers."""
import json

import pytest

from swirlagent import daemon, loop, modelcfg, silence
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.model import ModelError, Reply, ToolCall


def row(sid, may=True, name="ET INFO x"):
    return {"sid": sid, "name": name, "class": "Misc activity", "kind": "Information", "severity": 3, "count": 5,
            "share_pct": 1.0, "devices": 2, "devices_at_least": False, "severe_alert_from_same_device": "no",
            "may_propose": may}


class Firewall:
    def __init__(self, rules=(row(1), row(2), row(9, False)), request="r1", fail=None):
        self.rules, self.request, self.fail, self.sent, self.calls = list(rules), request, fail, [], []

    def tools(self):
        return [{"name": n, "description": "", "schema": {}} for n in ("leases", "silence_request", "propose_silence")]

    def call(self, name, args=None):
        self.calls.append(name)
        if self.fail and name in self.fail:
            raise self.fail[name]
        if name == "silence_request":
            return {"request": self.request, "hours": 24, "rules": self.rules, "untrusted": ["rules[].name", "rules[].class"]}
        assert name == "propose_silence"
        self.sent.append(args)
        return {"taken": True}


class Model:
    def __init__(self, *script, context_tokens=32768):
        self.script, self.context_tokens, self.seen, self.offered = list(script), context_tokens, [], []

    def chat(self, messages, tools, **kw):
        self.seen.append([dict(m) for m in messages])
        self.offered.append(tools)
        out = self.script.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


class State:
    def __init__(self, model=None, ok=True):
        self.model, self.model_ok = model, ok

    def ensure(self, channel):
        pass


def finish(answer):
    return Reply("", [ToolCall("c1", "finish", answer)], {"input": 1, "output": 1}, "")


def proposals(*pairs):
    return finish({"proposals": [{"sid": s, "reason": r} for s, r in pairs]})


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def test_a_compliant_answer_is_sent_with_the_request_s_id():
    fw, model = Firewall(), Model(proposals((1, "noise"), (2, "also\nnoise")))
    silence.handle(fw, "r1", State(model), "management")
    assert fw.sent == [{"request": "r1", "proposals": [{"sid": 1, "reason": "noise"}, {"sid": 2, "reason": "also noise"}]}]
    assert model.offered == [[]]


def test_a_severe_rule_an_unknown_one_and_a_repeat_are_not_sent():
    fw = Firewall()
    silence.handle(fw, "r1", State(Model(proposals((9, "loud"), (77, "x"), (1, "a"), (1, "b")))), "management")
    assert fw.sent == [{"request": "r1", "proposals": [{"sid": 1, "reason": "a"}]}]


def test_a_long_reason_is_shortened_not_lost():
    fw = Firewall()
    silence.handle(fw, "r1", State(Model(proposals((1, "word " * 80)))), "management")
    assert len(fw.sent[0]["proposals"][0]["reason"]) <= 200


@pytest.mark.parametrize("script", [
    [ModelError("timed out")], [Reply("they are all noise", [], {}, "")] * 2, [finish({"proposals": [{"sid": "1"}]})] * 2,
    [finish({"rules": [1]})] * 2, [Reply("", [ToolCall("c", "finish", {}, invalid=True)], {}, "")] * 2])
def test_garbage_is_declined_with_the_firewall_s_word(script):
    fw = Firewall()
    silence.handle(fw, "r1", State(Model(*script)), "management")
    assert fw.sent == [{"request": "r1", "cannot": "model_failed"}]


def test_a_tool_the_model_makes_up_or_remembers_is_not_called():
    fw = Firewall()
    model = Model(Reply("", [ToolCall("c", "leases", {})], {}, ""),
                  Reply("", [ToolCall("d", "propose_silence", {"request": "r1", "proposals": []})], {}, ""),
                  proposals((1, "noise")))
    silence.handle(fw, "r1", State(model), "management")
    assert fw.calls == ["silence_request", "propose_silence"] and len(fw.sent) == 1 and fw.sent[0]["proposals"]


@pytest.mark.parametrize("state, mode, word", [
    (State(Model()), "defense", "incident"), (State(None), "management", "no_model"),
    (State(Model(), ok=False), "management", "model_failed")])
def test_what_is_declined_before_the_model_is_asked(state, mode, word):
    fw = Firewall()
    silence.handle(fw, "r1", state, mode)
    assert fw.sent == [{"request": "r1", "cannot": word}] and fw.calls == ["propose_silence"]


def test_a_slot_that_does_not_come_free_is_busy(monkeypatch):
    monkeypatch.setitem(loop.BUDGETS, "silence", loop.Budget(4, 0.05))
    fw = Firewall()
    assert loop._LOCK.acquire()
    try:
        silence.handle(fw, "r1", State(Model()), "management")
    finally:
        loop._LOCK.release()
    assert fw.sent == [{"request": "r1", "cannot": "busy"}]


def test_a_request_that_is_over_is_left_alone():
    fw = Firewall(request=None)
    silence.handle(fw, "r1", State(Model()), "management")
    assert fw.sent == []


def test_a_refused_answer_is_a_log_line():
    fw = Firewall(fail={"propose_silence": ToolRefused("there is no open request with that id")})
    silence.handle(fw, "r1", State(Model(proposals((1, "noise")))), "management")


def test_the_table_is_cut_at_a_row_severe_rules_before_the_others():
    rules = [row(100 + i, name="ET INFO " + "x" * 100) for i in range(50)] + [row(1000 + i, False) for i in range(20)]
    kept = silence.fit(rules, 4096)
    assert 5 < len(kept) < 50 and kept == rules[:len(kept)]
    model = Model(proposals((149, "it was cut away"), (100, "noise")), context_tokens=4096)
    fw = Firewall(rules)
    silence.handle(fw, "r1", State(model), "management")
    text = model.seen[0][1]["text"]
    assert "[cut" not in text and len(json.loads(text.split("(JSON):\n")[1])["rules"]) == len(kept)
    assert [p["sid"] for p in fw.sent[0]["proposals"]] == [100]
    assert len(silence.fit(rules, 32768)) == 70


def test_each_request_is_handled_once_and_again_only_when_the_link_was_down():
    wanted = {"id": None}
    fw = Firewall()
    job = silence.silence_job(State(None), lambda: wanted["id"], lambda: "management")
    job.run(fw)
    assert fw.calls == []
    wanted["id"] = "r1"
    fw.fail = {"propose_silence": ChannelDown("gone")}
    with pytest.raises(ChannelDown):
        job.run(fw)
    fw.fail = None
    job.run(fw)
    job.run(fw)
    assert len(fw.sent) == 1


def test_the_heartbeat_starts_the_job_at_once(tmp_path):
    class Channel:
        answers = iter([{"state": "online"}, {"state": "online", "silence_request": "r1"},
                        {"state": "online", "silence_request": "r1"}, {"state": "online", "silence_request": ["r2"]}])

        def call(self, name, args=None):
            return next(self.answers)
    d = daemon.Daemon(Channel(), jobs=[], state_path=tmp_path / "state.json", signals=False)
    seen = []
    for _ in range(4):
        d.beat()
        seen.append((d.state["silence_request"], "silence" in d._kick))
        d._kick.clear()
    assert seen == [(None, False), ("r1", True), ("r1", False), (None, False)]


def test_the_daemon_has_the_job_and_it_waits_for_a_heartbeat():
    jobs = {j.name: j for j in daemon.default_jobs(modelcfg.ModelState(), period=dict)}
    assert jobs["silence"].background and jobs["silence"].after_beat and not jobs["silence"].start

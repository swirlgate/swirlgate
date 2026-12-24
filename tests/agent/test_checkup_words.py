"""The model's words on top of the checkup, and the fall-back to the plain output."""
import json

from agent_fakes import FakeTools
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)
from test_checkup_tell import STATE, trouble
from test_checkup_rules import results

from swirlagent import checkup, modelcfg, words
from swirlagent.model import Model

WORDS = {"summary": "One disk is nearly full and updates wait.", "first_step": "Free space on /."}
TOOLS = [{"name": n, "description": n, "schema": {"type": "object"}} for n in ("status", "doctor", "report", "notify")]


class Chan(FakeTools):
    def tools(self):
        return TOOLS


class Scripted:
    """Stands in for the Model: answers `finish` with WORDS (or raises); counts calls."""
    context_tokens = 32768

    def __init__(self, answer=WORDS):
        self.answer, self.calls = answer, 0

    def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
        from swirlagent.model import Reply, ToolCall
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return Reply("", [ToolCall("f1", "finish", self.answer)])


def state(model, ok=True):
    st = modelcfg.ModelState()
    st.model, st.model_ok = model, ok
    return st


def cycle(tmp_path, ch, st, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "s"))
    (tmp_path / "s").mkdir(exist_ok=True)
    return checkup.cycle(ch, state_path=tmp_path / STATE, words=words.provider(st))


def test_the_report_has_summary_and_first_step_in_front_of_the_unchanged_list(tmp_path, monkeypatch):
    plain = Chan(trouble())
    checkup.cycle(plain, state_path=tmp_path / "plain.json")
    ch = Chan(trouble())
    cycle(tmp_path, ch, state(Scripted()), monkeypatch)
    [report] = ch.told("report")
    [original] = plain.told("report")
    lines = report["body"].splitlines()
    # the agent's own list first, unchanged; then the model's words, marked
    assert "\n".join(lines[:-3]) == original["body"]
    assert lines[-3].startswith("The model's words") and lines[-2] == f'Summary: "{WORDS["summary"]}"' \
        and lines[-1] == f'Do this first: "{WORDS["first_step"]}"'
    assert report["title"] == original["title"] and report["severity"] == original["severity"]


def test_the_notification_uses_the_summary_as_its_text(tmp_path, monkeypatch):
    ch = Chan(trouble())
    cycle(tmp_path, ch, state(Scripted()), monkeypatch)
    [n] = ch.told("notify")
    assert n["text"].endswith(f'The model\'s words (a suggestion, not the brain\'s checks):\nSummary: "{WORDS["summary"]}"')
    assert n["text"].startswith("[urgent]") and n["severity"] == "urgent"


def test_no_notification_when_nothing_is_new_even_with_words(tmp_path, monkeypatch):
    st = state(Scripted())
    cycle(tmp_path, Chan(trouble()), st, monkeypatch)
    ch = Chan(trouble())
    cycle(tmp_path, ch, st, monkeypatch)
    assert ch.told("notify") == [] and 'Summary: "' in ch.told("report")[0]["body"]


def test_a_model_that_fails_leaves_the_plain_report_and_one_line(tmp_path, monkeypatch):
    plain = Chan(trouble())
    checkup.cycle(plain, state_path=tmp_path / "plain.json")
    from swirlagent.model import ModelError
    ch = Chan(trouble())
    cycle(tmp_path, ch, state(Scripted(ModelError("down"))), monkeypatch)
    [report] = ch.told("report")
    assert report["body"] == plain.told("report")[0]["body"] + "\n" + checkup.DID_NOT_ANSWER
    assert ch.told("notify")[0]["text"] == plain.told("notify")[0]["text"]


def test_a_probe_that_failed_says_so_without_asking_the_model(tmp_path, monkeypatch):
    m = Scripted()
    ch = Chan(trouble())
    cycle(tmp_path, ch, state(m, ok=False), monkeypatch)
    assert m.calls == 0 and checkup.DID_NOT_ANSWER in ch.told("report")[0]["body"]


def test_no_model_or_nothing_at_warn_means_the_plain_report_and_no_model_call(tmp_path, monkeypatch):
    for st in (state(None, ok=None), None):
        ch = Chan(trouble())
        monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
        checkup.cycle(ch, state_path=tmp_path / "x.json", words=words.provider(st))
        body = ch.told("report")[0]["body"]
        assert "Summary" not in body and checkup.DID_NOT_ANSWER not in body
    m = Scripted()
    ch = Chan(results())                              # a quiet firewall: info notes at most
    cycle(tmp_path, ch, state(m), monkeypatch)
    assert m.calls == 0 and "Summary" not in ch.told("report")[0]["body"]


def test_the_packet_is_the_checkups_and_the_model_tools_are_the_read_tools(tmp_path, monkeypatch):
    seen = {}

    class Spy(Scripted):
        def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
            seen["names"] = [t["name"] for t in tools]
            seen["user"] = messages[1]["text"]
            return super().chat(messages, tools, max_tokens=max_tokens, json_schema=json_schema)

    ch = Chan(trouble())
    cycle(tmp_path, ch, state(Spy()), monkeypatch)
    assert seen["names"] == ["status", "doctor"]            # report and notify are the agent's, never the model's
    assert '"worst":"urgent"' in seen["user"] and "Filesystem" in seen["user"]


def test_end_to_end_against_a_fake_endpoint_and_the_key_stays_out_of_the_report(tmp_path, monkeypatch, fake_model):
    finish = json.loads(fixture("openai_finish.json"))
    fake_model.queue = [(200, json.dumps(finish).encode())]
    m = Model.from_config({"api": "openai", "url": fake_model.url + "/v1", "model": "m", "key": FAKE_KEY})
    ch = Chan(trouble())
    cycle(tmp_path, ch, state(m), monkeypatch)
    body = ch.told("report")[0]["body"]
    # the fixture's "One warning" is not the findings' count: the report's own count stands, the first step stays
    assert "One warning" not in body and "Summary (the report's own count): " in body
    assert body.endswith('Do this first: "Install the updates."')
    assert FAKE_KEY not in json.dumps(ch.calls)
    assert fake_model.requests[0][2]["authorization"] == "Bearer " + FAKE_KEY


def test_a_one_shot_checkup_fetches_the_model_itself_and_only_when_there_is_a_warning(tmp_path, monkeypatch, fake_model):
    fake_model.queue = [(200, b"{}")]
    cfg = {"model": {"api": "openai", "url": fake_model.url + "/v1", "model": "m", "context_tokens": 8192, "key": None},
           "fallback": "act", "poll": {}}
    quiet = Chan({**results(), "brain_config": cfg})
    st = modelcfg.ModelState()
    cycle(tmp_path, quiet, st, monkeypatch)
    assert quiet.told("brain_config") == []                 # nothing to explain: no fetch, no probe
    ch = Chan({**trouble(), "brain_config": cfg})
    st = modelcfg.ModelState()
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "s"))
    words.provider(st)(ch, checkup.run(ch))
    assert len(ch.told("brain_config")) == 1 and st.model is not None and st.model_ok is True

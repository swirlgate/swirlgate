"""The two model adapters against fake servers that replay hand-written, recorded-shape answers."""
import json

import pytest
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)

from swirlagent.model import Model, ModelError, ToolCall

TOOLS = [{"name": "status", "description": "health", "schema": {"type": "object", "properties": {"detail": {"type": "boolean"}}}},
         {"name": "doctor", "description": "checks", "schema": {"type": "object"}}]
SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}, "first_step": {"type": "string"}},
          "required": ["summary", "first_step"]}
MSGS = [{"role": "system", "text": "You are the agent."}, {"role": "user", "text": "Check."}]


def model(fake, api, key=FAKE_KEY, **kw):
    return Model.from_config({"api": api, "url": fake.url + ("/v1" if api == "openai" else ""), "model": "test-model",
                              "context_tokens": 8192, "key": key}, **kw)


@pytest.fixture(params=["openai", "anthropic"])
def api(request):
    return request.param


def serve(fake, api, name, status=200):
    fake.queue = [(status, fixture(f"{api}_{name}.json"))]


def test_a_text_reply(fake_model, api):
    serve(fake_model, api, "text")
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
    assert r.text == "All quiet." and r.tool_calls == [] and r.usage == {"input": 120, "output": 4}


def test_the_stop_reason_reaches_the_reply(fake_model, api):
    for name, stop in (("text", "stop" if api == "openai" else "end_turn"),
                       ("one_call", "tool_calls" if api == "openai" else "tool_use")):
        serve(fake_model, api, name)
        r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
        assert r.stop == stop and not r.cut


def test_a_reply_cut_at_the_length_limit_says_so(fake_model, api):
    serve(fake_model, api, "cut")
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=1024, json_schema=SCHEMA)
    assert r.cut and r.stop == ("length" if api == "openai" else "max_tokens")
    assert r.usage["output"] == 1024
    if api == "openai":                                  # the cut-off arguments are not a JSON object
        assert [(c.name, c.invalid) for c in r.tool_calls] == [("finish", True)]
    else:
        assert r.tool_calls == [] and r.text == "The verdict is"


def test_a_missing_or_odd_stop_reason_is_empty(fake_model, api):
    body = json.loads(fixture(f"{api}_text.json"))
    if api == "openai":
        body["choices"][0].pop("finish_reason")
    else:
        body["stop_reason"] = 7
    fake_model.queue = [(200, json.dumps(body).encode())]
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
    assert r.stop == "" and not r.cut


def test_one_tool_call(fake_model, api):
    serve(fake_model, api, "one_call")
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
    assert [(c.name, c.args, c.invalid) for c in r.tool_calls] == [("status", {"detail": True}, False)]
    assert r.tool_calls[0].id in ("call_abc123", "toolu_01A")
    assert r.usage["input"] == 150


def test_two_tool_calls_in_one_reply(fake_model, api):
    serve(fake_model, api, "two_calls")
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
    assert [(c.name, c.args) for c in r.tool_calls] == [("status", {}), ("doctor", {"only": "ssh"})]
    assert len({c.id for c in r.tool_calls}) == 2


def test_the_finish_tool_carries_the_schema_and_its_call_is_the_answer(fake_model, api):
    serve(fake_model, api, "finish")
    r = model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100, json_schema=SCHEMA)
    assert [c.name for c in r.tool_calls] == ["finish"]
    assert r.tool_calls[0].args == {"summary": "One warning: updates are pending.", "first_step": "Install the updates."}
    body = fake_model.requests[0][3]
    if api == "openai":
        tools = {t["function"]["name"]: t["function"]["parameters"] for t in body["tools"]}
        assert body["tool_choice"] == "auto" and "response_format" not in body
    else:
        tools = {t["name"]: t["input_schema"] for t in body["tools"]}
        assert body["tool_choice"] == {"type": "auto"}          # forced tool use is a 400 on current Claude models
    assert tools["finish"] == SCHEMA and set(tools) == {"status", "doctor", "finish"}


def test_no_finish_tool_without_a_schema(fake_model, api):
    serve(fake_model, api, "text")
    model(fake_model, api).chat(MSGS, TOOLS, max_tokens=100)
    body = fake_model.requests[0][3]
    names = [t["function"]["name"] if api == "openai" else t["name"] for t in body["tools"]]
    assert names == ["status", "doctor"]


def test_the_request_shape(fake_model):
    serve(fake_model, "openai", "text")
    calls = [ToolCall("call_a", "status", {"detail": True})]
    msgs = MSGS + [{"role": "assistant", "text": "", "tool_calls": calls},
                   {"role": "tool", "id": "call_a", "name": "status", "text": "{\"ok\": 1}", "is_error": False}]
    model(fake_model, "openai").chat(msgs, TOOLS, max_tokens=77)
    method, path, headers, body = fake_model.requests[0]
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert body["model"] == "test-model" and body["max_tokens"] == 77 and body["stream"] is False
    assert body["messages"][0] == {"role": "system", "content": "You are the agent."}
    assert body["messages"][2] == {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_a", "type": "function", "function": {"name": "status", "arguments": "{\"detail\": true}"}}]}
    assert body["messages"][3] == {"role": "tool", "tool_call_id": "call_a", "content": "{\"ok\": 1}"}
    assert body["tools"][0] == {"type": "function", "function": {"name": "status", "description": "health",
                                                                   "parameters": TOOLS[0]["schema"]}}


def test_the_anthropic_request_shape(fake_model):
    serve(fake_model, "anthropic", "text")
    calls = [ToolCall("toolu_a", "status", {}), ToolCall("toolu_b", "doctor", {})]
    msgs = MSGS + [{"role": "assistant", "text": "Looking.", "tool_calls": calls},
                   {"role": "tool", "id": "toolu_a", "name": "status", "text": "one", "is_error": False},
                   {"role": "tool", "id": "toolu_b", "name": "doctor", "text": "refused", "is_error": True}]
    model(fake_model, "anthropic").chat(msgs, TOOLS, max_tokens=55)
    method, path, headers, body = fake_model.requests[0]
    assert (method, path) == ("POST", "/v1/messages")
    assert headers["x-api-key"] == FAKE_KEY and headers["anthropic-version"] == "2023-06-01"
    assert body["system"] == "You are the agent." and body["max_tokens"] == 55
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert body["messages"][1]["content"] == [{"type": "text", "text": "Looking."},
                                              {"type": "tool_use", "id": "toolu_a", "name": "status", "input": {}},
                                              {"type": "tool_use", "id": "toolu_b", "name": "doctor", "input": {}}]
    assert body["messages"][2]["content"] == [{"type": "tool_result", "tool_use_id": "toolu_a", "content": "one"},
                                              {"type": "tool_result", "tool_use_id": "toolu_b", "content": "refused",
                                               "is_error": True}]
    assert body["tools"][0] == {"name": "status", "description": "health", "input_schema": TOOLS[0]["schema"]}


def test_the_key_goes_in_a_header(fake_model, api):
    serve(fake_model, api, "text")
    model(fake_model, api).chat(MSGS, TOOLS, max_tokens=10)
    _m, _p, headers, body = fake_model.requests[0]
    assert FAKE_KEY in (headers.get("authorization", "") + headers.get("x-api-key", ""))
    assert FAKE_KEY not in json.dumps(body)


def test_an_openai_endpoint_without_a_key_sends_no_authorization(fake_model):
    serve(fake_model, "openai", "text")
    model(fake_model, "openai", key=None).chat(MSGS, TOOLS, max_tokens=10)
    assert "authorization" not in fake_model.requests[0][2]


def test_anthropic_without_a_key_is_refused_before_any_request(fake_model):
    with pytest.raises(ModelError):
        model(fake_model, "anthropic", key=None)
    assert fake_model.requests == []


def test_http_500(fake_model, api):
    fake_model.queue = [(500, json.dumps({"error": {"message": "boom"}}).encode())]
    with pytest.raises(ModelError) as e:
        model(fake_model, api).chat(MSGS, TOOLS, max_tokens=10)
    assert e.value.status == 500 and "500" in str(e.value) and "boom" in str(e.value)


def test_a_timeout(fake_model, api):
    serve(fake_model, api, "text")
    fake_model.delay = 3
    with pytest.raises(ModelError) as e:
        model(fake_model, api, read_timeout=0.3).chat(MSGS, TOOLS, max_tokens=10)
    assert "in time" in str(e.value) and e.value.status is None


def test_an_answer_that_is_not_json_or_has_no_message(fake_model, api):
    for body in (b"<html>", b"[]", b"{}"):
        fake_model.queue = [(200, body)]
        with pytest.raises(ModelError):
            model(fake_model, api).chat(MSGS, TOOLS, max_tokens=10)


def test_tool_arguments_that_are_not_an_object_are_flagged(fake_model):
    out = json.loads(fixture("openai_one_call.json"))
    out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = "{not json"
    fake_model.queue = [(200, json.dumps(out).encode())]
    r = model(fake_model, "openai").chat(MSGS, TOOLS, max_tokens=10)
    assert r.tool_calls[0].invalid and r.tool_calls[0].args == {}


def test_a_server_that_sends_no_call_id_gets_one(fake_model):
    out = json.loads(fixture("openai_two_calls.json"))
    for c in out["choices"][0]["message"]["tool_calls"]:
        del c["id"]
    fake_model.queue = [(200, json.dumps(out).encode())]
    r = model(fake_model, "openai").chat(MSGS, TOOLS, max_tokens=10)
    assert [c.id for c in r.tool_calls] == ["call_0", "call_1"]


def test_the_key_is_in_no_log_line_error_or_repr(fake_model, api, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fake_model.queue = [(401, json.dumps({"error": {"message": f"bad key {FAKE_KEY}"}}).encode())]
    m = model(fake_model, api)
    with pytest.raises(ModelError) as e:
        m.chat(MSGS, TOOLS, max_tokens=10)
    seen = capsys.readouterr()
    for text in (str(e.value), repr(m), repr(e.value), seen.out, seen.err):
        assert FAKE_KEY not in text
    assert "[key]" in str(e.value)
    assert list(tmp_path.iterdir()) == []              # and no file anywhere


def test_a_call_with_a_short_timeout_ends_when_it_runs_out(fake_model):
    """A hung server is left after the call's own timeout, not the model's 180 s."""
    import time
    fake_model.delay = 5
    fake_model.queue = [(200, b"{}")]
    m = model(fake_model, "openai")
    t = time.monotonic()
    with pytest.raises(ModelError) as e:
        m.chat(MSGS, TOOLS, max_tokens=10, timeout=1)
    fake_model.release.set()
    assert "did not answer in time" in str(e.value) and time.monotonic() - t < 4


def test_the_probe(fake_model):
    fake_model.queue = [(200, fixture("openai_models.json"))]
    m = model(fake_model, "openai")
    assert m.probe() is True and fake_model.requests[0][:2] == ("GET", "/v1/models")
    fake_model.queue = [(404, b"{}")]
    assert m.probe() is True                           # a server without /models is up
    fake_model.queue = [(500, b"{}")]
    assert m.probe() is False
    fake_model.queue = [(401, b"{}")]
    assert m.probe() is False


def test_the_probe_needs_a_model_behind_the_endpoint(fake_model):
    """A gateway with nothing loaded answers 200 {"data": []}."""
    m = model(fake_model, "openai")
    fake_model.queue = [(200, b'{"object":"list","data":[]}')]
    assert m.probe() is False and m.unlisted is False
    fake_model.queue = [(200, b'{"object":"list","data":[{"id":"alias-of-it"}]}')]
    assert m.probe() is True and m.unlisted is True    # it answers; the name may be an alias: a note, not false
    fake_model.queue = [(200, fixture("openai_models.json"))]
    assert m.probe() is True and m.unlisted is False
    fake_model.queue = [(200, b'[]')]
    assert m.probe() is True                           # a bare list: another shape, it answers
    fake_model.queue = [(200, b'{"models":[]}')]
    assert m.probe() is True and m.unlisted is False   # another shape: it answers, nothing more can be told


def test_the_probe_of_a_dead_endpoint_and_of_anthropic(fake_model):
    m = model(fake_model, "openai")
    fake_model.stop()
    assert m.probe() is False
    a = Model("anthropic", "https://198.51.100.1", "x", FAKE_KEY)
    assert a.probe() is None                           # no probe, no request


def test_a_redirect_is_not_followed(fake_model, api):
    fake_model.queue = [(302, b"{}")]
    with pytest.raises(ModelError) as e:
        model(fake_model, api).chat(MSGS, TOOLS, max_tokens=10)
    assert e.value.status == 302 and len(fake_model.requests) == 1


def test_the_probe_loads_no_ca_store_per_call(fake_model, monkeypatch):
    """A request must not build an HTTPSHandler each time: its own __init__ (Python 3.12 on) loads a fresh default
    context with the whole system CA store, even for a plain-HTTP endpoint, and the once-a-minute probe would grow
    the agent (OpenSSL memory, freed only by a full garbage collection). Over many probes: none for http://, one
    for the whole process over https://."""
    import ssl

    from swirlagent import model as model_mod
    loads = []
    real = ssl.SSLContext.load_default_certs
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", lambda self, *a, **k: (loads.append(1), real(self, *a, **k))[1])
    monkeypatch.setattr(model_mod, "_TLS", None, raising=False)
    m = model(fake_model, "openai")
    for _ in range(60):                                 # an hour of the daemon's model poll
        fake_model.queue = [(200, fixture("openai_models.json"))]
        assert m.probe() is True
    assert loads == []
    s = Model("openai", "https://127.0.0.1:9/v1", "x", FAKE_KEY)     # nothing listens there: each probe fails
    for _ in range(60):
        assert s.probe() is False
    assert len(loads) == 1

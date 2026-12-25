"""The agent asks the model with a temperature of its own (0.2 unless the firewall says another), in both API shapes."""
import json

import pytest
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)
from test_model import MSGS, TOOLS

from swirlagent.model import Model, ModelError


@pytest.fixture(params=["openai", "anthropic"])
def api(request):
    return request.param


def make(fake, api, **extra):
    return Model.from_config({"api": api, "url": fake.url + ("/v1" if api == "openai" else ""), "model": "m",
                              **extra}, FAKE_KEY)


def ask(fake, api, **extra):
    fake.queue = [(200, fixture(f"{api}_text.json"))]
    make(fake, api, **extra).chat(MSGS, TOOLS, max_tokens=50)
    return fake.requests[-1][3]


def test_the_request_carries_0_2_by_default(fake_model, api):
    body = ask(fake_model, api)
    assert body["temperature"] == 0.2


def test_a_firewall_that_sends_no_temperature_gets_the_default(fake_model, api):
    assert ask(fake_model, api, context_tokens=8192)["temperature"] == 0.2


def test_the_firewalls_value_is_used(fake_model):
    assert ask(fake_model, "openai", temperature=0.7)["temperature"] == 0.7
    assert ask(fake_model, "openai", temperature=1.8)["temperature"] == 1.8
    assert ask(fake_model, "openai", temperature=0)["temperature"] == 0.0         # zero is a value, not "none"


def test_the_anthropic_api_takes_at_most_one(fake_model):
    assert ask(fake_model, "anthropic", temperature=0.5)["temperature"] == 0.5
    assert ask(fake_model, "anthropic", temperature=1.8)["temperature"] == 1.0


@pytest.mark.parametrize("junk", ["hot", True, -1, 2.5, None, [0.2], float("nan")])
def test_a_value_the_agent_cannot_use_is_the_default(fake_model, api, junk):
    assert ask(fake_model, api, temperature=junk)["temperature"] == 0.2


def test_no_seed_and_no_other_sampling_setting_is_sent(fake_model, api):
    body = ask(fake_model, api)
    assert not {"seed", "top_p", "top_k", "frequency_penalty", "presence_penalty"} & set(body)


def refusal(api, text):
    err = {"message": text} if api == "openai" else {"type": "invalid_request_error", "message": text}
    return json.dumps({"error": err}).encode()


def test_a_server_that_refuses_the_temperature_is_asked_again_without_it(fake_model, api):
    fake_model.queue = [(400, refusal(api, "`temperature` is not supported for this model")),
                        (200, fixture(f"{api}_text.json"))]
    m = make(fake_model, api)
    assert m.chat(MSGS, TOOLS, max_tokens=50).text == "All quiet."
    assert ["temperature" in r[3] for r in fake_model.requests] == [True, False]
    fake_model.queue = [(200, fixture(f"{api}_text.json"))]
    m.chat(MSGS, TOOLS, max_tokens=50)
    assert "temperature" not in fake_model.requests[-1][3]               # and it stays left out


def test_any_other_refusal_is_not_retried(fake_model, api):
    fake_model.queue = [(400, refusal(api, "max_tokens is too large"))]
    with pytest.raises(ModelError):
        make(fake_model, api).chat(MSGS, TOOLS, max_tokens=50)
    assert len(fake_model.requests) == 1


# --- the refusal outlives the object -----------------------------------------------------------------------------

class Chan:
    def __init__(self, model):
        self.model = model

    def call(self, tool, args=None):
        return {"model": self.model}


@pytest.fixture
def state(tmp_path, monkeypatch):
    from swirlagent import modelcfg
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    return modelcfg.ModelState()


def cfg(fake, **over):
    return {"api": "openai", "url": fake.url + "/v1", "model": "m", **over}


def refused_once(fake, state, **over):
    fake.queue = [(400, refusal("openai", "temperature is not supported")), (200, fixture("openai_text.json"))]
    state.fetch(Chan(cfg(fake, **over)))
    state.model.chat(MSGS, TOOLS, max_tokens=50)
    fake.requests.clear()


def temperatures_sent(fake, state, **over):
    fake.queue = [(200, fixture("openai_text.json"))]
    state.fetch(Chan(cfg(fake, **over)))
    state.model.chat(MSGS, TOOLS, max_tokens=50)
    return [r[3].get("temperature", "absent") for r in fake.requests]


def test_a_replacement_model_for_the_same_endpoint_starts_without_the_temperature(fake_model, state):
    refused_once(fake_model, state)
    assert temperatures_sent(fake_model, state) == ["absent"]            # no request wasted on a second refusal
    fake_model.requests.clear()
    assert temperatures_sent(fake_model, state) == ["absent"]


def test_a_changed_url_tries_the_temperature_again(fake_model, state):
    refused_once(fake_model, state)
    fake_model.queue = [(200, fixture("openai_text.json"))]
    state.fetch(Chan(cfg(fake_model, url=fake_model.url + "/v1/")))        # the same endpoint: Model strips the slash
    assert state.model.temperature is None
    other = cfg(fake_model, url="http://198.51.100.7:8081/v1")
    state.fetch(Chan(other))
    assert state.model.temperature == 0.2


def test_a_changed_model_name_tries_the_temperature_again(fake_model, state):
    refused_once(fake_model, state)
    assert temperatures_sent(fake_model, state, model="another") == [0.2]


def test_a_changed_temperature_tries_again(fake_model, state):
    refused_once(fake_model, state)
    assert temperatures_sent(fake_model, state, temperature=0.5) == [0.5]


def test_going_back_to_a_refused_setting_after_a_change_asks_again(fake_model, state):
    refused_once(fake_model, state)
    state.fetch(Chan(cfg(fake_model, temperature=0.5)))
    state.fetch(Chan(cfg(fake_model)))
    assert state.model.temperature == 0.2

"""The owner's own request fields go into every request as they are, in both API shapes, and never over the agent's own."""
import pytest
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)
from test_model import MSGS, TOOLS

from swirlagent import model as model_mod
from swirlagent import score
from swirlagent.model import Model


@pytest.fixture(params=["openai", "anthropic"])
def api(request):
    return request.param


def ask(fake, api, **extra):
    fake.queue = [(200, fixture(f"{api}_text.json"))]
    Model.from_config({"api": api, "url": fake.url + ("/v1" if api == "openai" else ""), "model": "m", **extra},
                      FAKE_KEY).chat(MSGS, TOOLS, max_tokens=50)
    return fake.requests[-1][3]


def test_a_request_without_the_table_is_what_it_was(fake_model, api):
    plain = ask(fake_model, api)
    assert ask(fake_model, api, request={}) == plain == ask(fake_model, api, request="reasoning_budget_tokens=1")


def test_the_fields_are_added_as_they_are(fake_model, api):
    plain = ask(fake_model, api)
    fields = {"reasoning_budget_tokens": 1024, "chat_template_kwargs": {"enable_thinking": False}}
    assert ask(fake_model, api, request=fields) == {**plain, **fields}


@pytest.mark.parametrize("field", sorted(model_mod.RESERVED))
def test_a_field_of_the_agents_own_is_never_taken_from_the_table(fake_model, api, field):
    plain = ask(fake_model, api)
    assert ask(fake_model, api, request={field: "theirs", "seed": 7}) == {**plain, "seed": 7}


def test_the_reserved_names_are_the_firewalls():
    from swirlgate import config
    assert model_mod.RESERVED == frozenset(config.MODEL_REQUEST_RESERVED)


def test_the_table_is_part_of_the_settings_a_measurement_belongs_to():
    raw = {"api": "openai", "url": "http://192.0.2.20:8081/v1", "model": "m", "context_tokens": 8192, "temperature": 0.2}
    plain = score.settings_of(raw)
    assert "request" not in plain and score.settings_of({**raw, "request": {}}) == plain
    capped = score.settings_of({**raw, "request": {"reasoning_budget_tokens": 1024}})
    assert capped == {**plain, "request": {"reasoning_budget_tokens": 1024}}
    assert score.reasons_now({}, capped, False, None, 0.0)["settings"] != score.reasons_now({}, plain, False, None, 0.0)["settings"]

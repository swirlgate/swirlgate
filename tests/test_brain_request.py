"""`[brain.model] request`: the table's check, the file (an empty table stays out of it), what `brain_config` hands the
agent, the model form that must not lose it and the Brain page that shows it."""
import json

import pytest

from swirlagent import modelcfg, score
from swirlgate import config
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_brain_model import KEY, mbox, paired  # noqa: F401
from tests.test_web_brain import call, sent  # noqa: F401
from tests.web_util import env  # noqa: F401

LOCAL = '\n[brain.model]\napi = "openai"\nurl = "http://192.168.50.21:8081/v1"\nmodel = "m"\n'
CAP = "request = { reasoning_budget_tokens = 1024 }\n"


@pytest.fixture(autouse=True)
def agent_state(tmp_path, monkeypatch):
    """The agent's directory, and the model's key as systemd hands it to the unit."""
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "agent/cred"))
    (tmp_path / "agent/cred").mkdir(parents=True)
    (tmp_path / "agent/cred/model.key").write_text(KEY)


def load(extra):
    return config.loads(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + extra)


def test_the_table_is_empty_by_default_and_stays_out_of_the_file():
    cfg, errors = load("")
    assert errors == [] and cfg.brain.model.request == {}
    assert "request" not in config.dumps(cfg)
    cfg, errors = load("request = {}\n")
    assert errors == [] and "request" not in config.dumps(cfg)


@pytest.mark.parametrize("table, value", [
    ("{ reasoning_budget_tokens = 1024 }", {"reasoning_budget_tokens": 1024}),
    ('{ reasoning_effort = "low", top_p = 0.9, seed = -1 }', {"reasoning_effort": "low", "top_p": 0.9, "seed": -1}),
    ("{ chat_template_kwargs = { enable_thinking = false } }", {"chat_template_kwargs": {"enable_thinking": False}}),
    ('{ thinking = { type = "enabled", budget_tokens = 2048 } }', {"thinking": {"type": "enabled", "budget_tokens": 2048}})])
def test_fields_of_the_servers_own_are_taken_and_written_back(table, value):
    cfg, errors = load(f"request = {table}\n")
    assert errors == [] and cfg.brain.model.request == value
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.brain.model.request == value


@pytest.mark.parametrize("field", config.MODEL_REQUEST_RESERVED)
def test_a_field_the_brain_sets_itself_is_refused_by_name(field):
    _, errors = load(f"request = {{ {field} = 1 }}\n")
    assert [e.path for e in errors] == [f"brain.model.request.{field}"]
    assert "the brain sets this field of a request itself" in errors[0].message


def test_the_refusal_of_the_temperature_names_its_own_key():
    _, errors = load("request = { temperature = 0.5 }\n")
    assert errors[0].message.endswith("use [brain.model] temperature")


@pytest.mark.parametrize("table", [
    '"reasoning_budget_tokens=1024"', "[1, 2]", "1024",
    "{ a = [1, 2] }", "{ a = { b = { c = 1 } } }", "{ a = {} }", '{ "has space" = 1 }', '{ "1a" = 1 }', '{ a = { "b c" = 1 } }',
    '{ a = "' + "x" * 201 + '" }', "{ a = nan }", "{ a = inf }", "{ a = 1979-05-27 }",
    "{ " + ", ".join(f"f{n} = {n}" for n in range(17)) + " }",
    "{ " + ", ".join(f'f{n} = "{"x" * 150}"' for n in range(8)) + " }"])
def test_anything_else_is_refused_with_the_shape(table):
    _, errors = load(f"request = {table}\n")
    assert len(errors) == 1 and errors[0].path.startswith("brain.model.request")
    assert errors[0].message == config.MODEL_REQUEST_SHAPE


def test_sixteen_fields_are_the_most():
    cfg, errors = load("request = { " + ", ".join(f"f{n} = {n}" for n in range(16)) + " }\n")
    assert errors == [] and len(cfg.brain.model.request) == 16


def test_brain_config_sends_the_table_only_when_it_holds_something(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    assert "request" not in call(bc, token, "brain_config")["result"]["structuredContent"]["model"]
    running.write_text(running.read_text() + CAP)
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert out["model"]["request"] == {"reasoning_budget_tokens": 1024}


def test_the_agent_takes_the_table_and_a_changed_table_is_another_setting(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)

    class Chan:
        def __init__(self, answer):
            self.answer = answer

        def call(self, tool, args=None):
            return self.answer

    ms = modelcfg.ModelState()
    ms.fetch(Chan(call(bc, token, "brain_config")["result"]["structuredContent"]))
    plain = ms.settings
    assert ms.model.request == {} and "request" not in plain
    running.write_text(running.read_text() + CAP)
    ms.fetch(Chan(call(bc, token, "brain_config")["result"]["structuredContent"]))
    assert ms.model.request == {"reasoning_budget_tokens": 1024}
    assert ms.settings == {**plain, "request": {"reasoning_budget_tokens": 1024}}
    assert score.key_of(ms.settings) == score.key_of(plain)        # the same model: its level stays until it is measured again
    assert json.dumps(ms.settings, sort_keys=True) != json.dumps(plain, sort_keys=True)     # ... and that is a reason to


def test_staging_the_model_again_keeps_the_table(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + CAP)
    r = admin.post("/brain/model", data={"csrf": csrf, "api": "openai", "url": "http://192.168.50.21:8081/v1",
                                          "model": "other", "context_tokens": "16384"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    m = stage.load()[0].brain.model
    assert m.model == "other" and m.request == {"reasoning_budget_tokens": 1024}


def test_the_page_shows_the_table_and_no_row_without_one(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + LOCAL)
    assert "<th>Request fields</th>" not in admin.get("/brain/model").text          # the form has the field; the table has no row
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + CAP)
    page = admin.get("/brain/model").text
    assert "<th>Request fields</th>" in page and "reasoning_budget_tokens" in page and "1024" in page

"""`[brain.model] temperature`: the key's check, the file (the default stays out of it), what `brain_config` hands the
agent, and the model form that must not lose it."""
import pytest

from swirlagent import modelcfg
from swirlgate import config
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_brain_model import KEY, mbox, paired  # noqa: F401
from tests.test_web_brain import call, sent  # noqa: F401
from tests.web_util import env  # noqa: F401

LOCAL = '\n[brain.model]\napi = "openai"\nurl = "http://192.168.50.21:8081/v1"\nmodel = "m"\n'


@pytest.fixture(autouse=True)
def agent_state(tmp_path, monkeypatch):
    """The agent's directory, and the model's key as systemd hands it to the unit."""
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "agent/cred"))
    (tmp_path / "agent/cred").mkdir(parents=True)
    (tmp_path / "agent/cred/model.key").write_text(KEY)


def load(extra):
    return config.loads(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + extra)


def test_the_default_is_a_low_temperature_and_a_configuration_without_the_key_loads():
    cfg, errors = load("")
    assert errors == [] and cfg.brain.model.temperature == 0.2
    assert "temperature" not in config.dumps(cfg)


@pytest.mark.parametrize("value", ["0", "0.0", "0.7", "1", "2", "2.0"])
def test_values_from_0_to_2_are_accepted_and_written_back(value):
    cfg, errors = load(f"temperature = {value}\n")
    assert errors == []
    text = config.dumps(cfg)
    again, errors = config.loads(text)
    assert errors == [] and again.brain.model.temperature == float(value)
    assert ("temperature" in text) is (float(value) != 0.2)


def test_the_default_written_out_is_not_written_back():
    cfg, _ = load("temperature = 0.2\n")
    assert "temperature" not in config.dumps(cfg)


@pytest.mark.parametrize("value", ["-0.1", "2.1", "100", '"warm"', "true", "nan", "inf"])
def test_a_value_outside_0_to_2_is_refused(value):
    _, errors = load(f"temperature = {value}\n")
    assert [e.path for e in errors] == ["brain.model.temperature"] and "0-2" in errors[0].message


def test_brain_config_sends_the_temperature_only_when_it_is_not_the_default(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    assert "temperature" not in call(bc, token, "brain_config")["result"]["structuredContent"]["model"]
    running.write_text(running.read_text() + "temperature = 0.6\n")
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert out["model"]["temperature"] == 0.6
    running.write_text(running.read_text().replace("temperature = 0.6", "temperature = 0.2"))
    assert "temperature" not in call(bc, token, "brain_config")["result"]["structuredContent"]["model"]


def test_the_agent_takes_the_firewalls_value_and_an_older_answer_gives_the_default(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(running.read_text() + "temperature = 0.6\n")

    class Chan:
        def __init__(self, answer):
            self.answer = answer

        def call(self, tool, args=None):
            return self.answer

    ms = modelcfg.ModelState()
    ms.fetch(Chan(call(bc, token, "brain_config")["result"]["structuredContent"]))
    assert ms.model.temperature == 0.6
    ms.fetch(Chan({"model": {"api": "openai", "url": "http://127.0.0.1:1/v1", "model": "m", "context_tokens": 8192}}))
    assert ms.model.temperature == 0.2


def test_staging_the_model_again_keeps_the_temperature(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + "temperature = 0.9\n")
    r = admin.post("/brain/model", data={"csrf": csrf, "api": "openai", "url": "http://192.168.50.21:8081/v1",
                                          "model": "other", "context_tokens": "16384"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].brain.model.model == "other" and stage.load()[0].brain.model.temperature == 0.9


def test_the_page_shows_the_temperature(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + LOCAL + "temperature = 0.9\n")
    page = admin.get("/brain/model").text
    assert "Temperature" in page and "<td>0.9 " in page

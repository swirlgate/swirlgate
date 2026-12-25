"""Swirlgate doctor's brain-model: where the model is, and whether the two layers that hold the agent to it are in place."""
import subprocess
from pathlib import Path

import pytest

from swirlgate import brain_egress, config, doctor
from tests.test_doctor import put

BASE = (Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml").read_text().split("[brain.model]")[0]


def text(url: str, api: str = "openai") -> str:
    return BASE + f'[brain.model]\napi = "{api}"\nurl = "{url}"\nmodel = "m"\n'


def chain(cfg, loopback_first: bool = False) -> str:
    rules = brain_egress.output_rules(cfg)
    lines = ['oif "lo" accept', *rules] if loopback_first else [*rules, 'oif "lo" accept']
    return "table inet swirlgate {\n\tchain output {\n" + "".join(f"\t\t{line}\n" for line in lines) + "\t}\n}\n"


def box(root: Path, url: str, *, dropin: bool = True, api: str = "openai"):
    put(root, doctor.CONFIG_FILE, text(url, api))
    cfg, errors = config.loads(text(url, api))
    if dropin:
        put(root, str(brain_egress.DROPIN).lstrip("/"), brain_egress.dropin(cfg))
    return cfg


def nft(stdout: str, rc: int = 0):
    def run(argv):
        assert argv == ["nft", "list", "chain", "inet", "swirlgate", "output"], argv
        return subprocess.CompletedProcess(argv, rc, stdout, "")
    return run


def test_a_model_at_an_address_of_the_network_is_ok_and_says_what_holds_the_agent(tmp_path):
    cfg = box(tmp_path, "http://192.168.50.6:8081/v1")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "ok", c
    assert c.detail == ("the model is at 192.168.50.6 port 8081: the agent's unit and the ruleset let it connect there and "
                        "nowhere else; what the brain is shown stays on your network")


@pytest.mark.parametrize("url", ["http://127.0.0.1:8081/v1", "http://localhost:8081/v1", "http://[::1]:8081/v1"])
def test_a_model_on_this_box_fails_and_says_the_agent_has_no_way_out(tmp_path, url):
    box(tmp_path, url, dropin=False)
    c = doctor.check_brain_model(tmp_path, nft(""), True)
    assert c.level == "fail" and "The agent is allowed no connection" in c.detail, c
    assert "the machine the model runs on" in c.fix


def test_a_missing_file_for_the_unit_fails(tmp_path):
    cfg = box(tmp_path, "http://192.168.50.6:8081/v1", dropin=False)
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "fail" and "10-model.conf is missing" in c.detail and "Apply" in c.fix


def test_a_file_for_the_unit_that_names_another_address_fails(tmp_path):
    cfg = box(tmp_path, "http://192.168.50.6:8081/v1")
    put(tmp_path, str(brain_egress.DROPIN).lstrip("/"), "[Service]\nIPAddressAllow=any\n")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "fail" and "is not what the running configuration renders" in c.detail


@pytest.mark.parametrize("drop,words", [
    ('comment "brain agent"', "no rule that refuses the agent's other connections"),
    ('comment "brain agent: model"', "no rule that lets the agent reach the model")])
def test_a_ruleset_without_one_of_the_agents_rules_fails(tmp_path, drop, words):
    cfg = box(tmp_path, "http://192.168.50.6:8081/v1")
    live = "\n".join(line for line in chain(cfg).splitlines() if not line.endswith(drop)) + "\n"
    c = doctor.check_brain_model(tmp_path, nft(live), True)
    assert c.level == "fail" and words in c.detail, c


def test_the_loopback_accepted_before_the_agents_rules_fails(tmp_path):
    cfg = box(tmp_path, "http://192.168.50.6:8081/v1")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg, loopback_first=True)), True)
    assert c.level == "fail" and "accepts the loopback before the agent's rules" in c.detail


def test_nft_failing_is_said(tmp_path):
    box(tmp_path, "http://192.168.50.6:8081/v1")
    c = doctor.check_brain_model(tmp_path, nft("", rc=1), True)
    assert c.level == "fail" and "nft could not list the output chain" in c.detail


def test_without_root_the_ruleset_is_not_read_and_the_file_still_is(tmp_path):
    box(tmp_path, "http://192.168.50.6:8081/v1")

    def run(argv):
        raise AssertionError(argv)
    assert doctor.check_brain_model(tmp_path, run, False).level == "ok"


def test_a_model_outside_the_network_warns_and_says_what_the_box_does_not_hold(tmp_path):
    cfg = box(tmp_path, "https://203.0.113.9/v1")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "warn" and "the model is at 203.0.113.9 port 443" in c.detail
    assert "what the brain is shown goes there" in c.detail and "not to your account there" in c.detail


def test_a_model_by_name_that_has_no_address_yet_warns(tmp_path):
    cfg = box(tmp_path, "https://model.example.net/v1")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "warn" and "a name this box has not resolved" in c.detail and brain_egress.UNIT in c.fix


def test_a_model_by_name_says_who_decides_where_the_agent_connects(tmp_path, monkeypatch):
    cfg = box(tmp_path, "https://model.example.net/v1")
    monkeypatch.setattr(brain_egress, "addresses", lambda cfg, root: ["203.0.113.9", "203.0.113.10"])
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "warn" and "(now 203.0.113.9, 203.0.113.10)" in c.detail
    assert "whoever answers for that name decides where the agent may connect" in c.detail


def test_an_anthropic_endpoint_without_a_key_fails(tmp_path):
    cfg = box(tmp_path, "https://203.0.113.9/v1", api="anthropic")
    c = doctor.check_brain_model(tmp_path, nft(chain(cfg)), True)
    assert c.level == "fail" and "has no API key" in c.detail

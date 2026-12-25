"""`[brain.thresholds]`: the counts behind the brain's scan and failed-login signals. The key's checks, the file
(defaults stay out of it), what `brain_config` hands the agent, and the Brain page that shows the values."""
import pytest

from swirlagent import modelcfg, signals
from swirlgate import config
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_brain_model import mbox, paired  # noqa: F401
from tests.test_web_brain import call, sent  # noqa: F401
from tests.web_util import env  # noqa: F401

TABLE = "\n[brain.thresholds]\nscan_hosts = 6\nlogin_failures = 20\n"


@pytest.fixture(autouse=True)
def agent_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()


def load(extra=""):
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK + GRANTS + extra)
    return cfg, errors


def problems(extra):
    return [f"{e.path}: {e.message}" for e in load(extra)[1]]


class Chan:
    def __init__(self, answer):
        self.answer = answer

    def call(self, tool, args=None):
        assert tool == "brain_config"
        return self.answer


def test_the_firewalls_defaults_are_the_agents():
    agent = signals.Thresholds()
    assert {k: v[0] for k, v in config.BRAIN_THRESHOLDS.items()} == {
        k: getattr(agent, k) for k in config.BRAIN_THRESHOLDS}
    assert set(config.BRAIN_THRESHOLDS) == set(config.BrainThresholds.__dataclass_fields__)
    assert set(config.BRAIN_THRESHOLDS) == set(signals.Thresholds.__dataclass_fields__)
    assert config.BrainThresholds() == config.BrainThresholds(**{k: v[0] for k, v in config.BRAIN_THRESHOLDS.items()})


def test_a_configuration_without_the_table_loads_and_stays_without_it():
    cfg, errors = load()
    assert errors == [] and cfg.brain.thresholds is None and problems("") == []
    assert "thresholds" not in config.dumps(cfg)


def test_set_values_load_and_are_written_back_but_defaults_are_not():
    cfg, errors = load(TABLE)
    assert errors == [] and cfg.brain.thresholds == config.BrainThresholds(scan_hosts=6, login_failures=20)
    text = config.dumps(cfg)
    assert "[brain.thresholds]" in text and "scan_hosts = 6" in text and "login_failures = 20" in text
    assert "scan_ports" not in text and "login_window_minutes" not in text
    again, errors = config.loads(text)
    assert errors == [] and again.brain.thresholds == cfg.brain.thresholds


def test_a_table_of_default_values_is_not_written():
    every = "\n[brain.thresholds]\n" + "".join(f"{k} = {v[0]}\n" for k, v in config.BRAIN_THRESHOLDS.items())
    cfg, errors = load(every)
    assert errors == [] and problems(every) == []
    assert "thresholds" not in config.dumps(cfg)
    empty = "\n[brain.thresholds]\n"
    assert "thresholds" not in config.dumps(load(empty)[0])


@pytest.mark.parametrize("key", sorted(config.BRAIN_THRESHOLDS))
def test_each_key_takes_its_bounds_and_nothing_beyond(key):
    _, low, high, why = config.BRAIN_THRESHOLDS[key]
    for ok in (low, high):
        assert problems(f"\n[brain.thresholds]\n{key} = {ok}\n") == []
    for bad in (low - 1, high + 1, 0, -5):
        [msg] = problems(f"\n[brain.thresholds]\n{key} = {bad}\n")
        assert msg.startswith(f"brain.thresholds.{key}: {low}-{high}, ") and why in msg


@pytest.mark.parametrize("value", ['"10"', "10.5", "true", "[10]"])
def test_a_value_that_is_not_a_whole_number_is_refused(value):
    assert len(problems(f"\n[brain.thresholds]\nscan_hosts = {value}\n")) == 1


def test_an_unknown_key_and_a_table_that_is_not_a_table_are_refused():
    assert problems("\n[brain.thresholds]\nscan_hots = 6\n") == ["brain.thresholds.scan_hots: unknown key"]
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK.replace("\n[brain]", "\n[brain]\nthresholds = 4"))
    assert [e.path for e in errors] == ["brain.thresholds"]


# --- what the agent is handed ------------------------------------------------------------------------

def test_brain_config_sends_the_thresholds_only_when_one_is_not_a_default(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert "thresholds" not in out
    running.write_text(running.read_text() + TABLE)
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert out["thresholds"] == {"scan_hosts": 6, "scan_ports": 50, "scan_unanswered_percent": 70,
                                 "login_failures": 20, "login_window_minutes": 5, "login_probes": 8,
                                 "alert_rules": 5, "alert_targets": 10, "brain_refusals": 3,
                                 "dns_queries_per_round": 500}
    running.write_text(running.read_text().split("\n[brain.thresholds]")[0] +
                       "\n[brain.thresholds]\nscan_hosts = 10\n")
    assert "thresholds" not in call(bc, token, "brain_config")["result"]["structuredContent"]


def test_the_agent_takes_the_values_from_the_firewalls_answer(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(running.read_text() + TABLE)
    answer = call(bc, token, "brain_config")["result"]["structuredContent"]
    ms = modelcfg.ModelState()
    assert ms.thresholds == signals.Thresholds()
    ms.fetch(Chan(answer))
    assert ms.thresholds == signals.Thresholds(scan_hosts=6, login_failures=20)


def test_an_agent_that_is_sent_none_uses_the_defaults_and_forgets_older_values():
    ms = modelcfg.ModelState()
    ms.fetch(Chan({"model": None, "thresholds": {"scan_hosts": 6}}))
    assert ms.thresholds.scan_hosts == 6
    ms.fetch(Chan({"model": None}))                                  # a firewall that sends none, or the owner reset them
    assert ms.thresholds == signals.Thresholds()


def test_a_newer_firewalls_keys_an_older_agent_does_not_know_are_ignored():
    """The agent keeps what it knows from a table with more keys, and drops what is not a usable number."""
    ms = modelcfg.ModelState()
    ms.fetch(Chan({"model": None, "thresholds": {"scan_hosts": 7, "something_new": 900, "login_failures": "ten",
                                                 "scan_ports": True, "scan_unanswered_percent": 101,
                                                 "login_window_minutes": 0}}))
    assert ms.thresholds == signals.Thresholds(scan_hosts=7)
    ms.fetch(Chan({"model": None, "thresholds": "all of them"}))
    assert ms.thresholds == signals.Thresholds()


# --- the page ----------------------------------------------------------------------------------------

def test_the_brain_page_shows_the_values_in_force_and_their_defaults(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS + TABLE)
    page = admin.get("/brain").text
    assert "Detection thresholds" in page
    row = next(r for r in page.split("<tr>") if "scan_hosts" in r)
    assert [x.split("<")[0] for x in row.split("<td>")[3:]] == ["6", "10", "5–1000"]
    row = next(r for r in page.split("<tr>") if "login_window_minutes" in r)
    assert [x.split("<")[0] for x in row.split("<td>")[3:]] == ["5", "5", "2–10"]
    assert "holds other thresholds" not in page
    for key, shown in (("alert_rules", ["5", "5", "3–50"]), ("alert_targets", ["10", "10", "5–250"]),
                       ("brain_refusals", ["3", "3", "3–50"]), ("dns_queries_per_round", ["500", "500", "200–50000"])):
        row = next(r for r in page.split("<tr>") if key in r)
        assert [x.split("<")[0] for x in row.split("<td>")[3:]] == shown


def test_the_brain_page_says_when_the_staged_thresholds_differ(env):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    cfg = stage.load()[0]
    cfg.brain.thresholds = config.BrainThresholds(scan_ports=100)
    stage.save(cfg)
    page = admin.get("/brain").text
    assert "holds other thresholds" in page
    row = next(r for r in page.split("<tr>") if "scan_ports" in r)
    assert row.split("<td>")[3].startswith("50<")                      # still the running value
    assert "Set up the link first: the thresholds" not in page


def test_the_brain_page_without_a_section_shows_the_defaults(env):
    admin, csrf, stage, priv, running = env
    part = admin.get("/brain").text.split('id="thresholds"')[1]
    assert "<code>scan_hosts</code>" in part and "holds other thresholds" not in part


NEW_KEYS = {"alert_rules": 4, "alert_targets": 7, "brain_refusals": 5, "dns_queries_per_round": 900}


def test_the_alert_refusal_and_dns_keys_load_are_written_and_handed_to_the_agent(mbox):
    table = "\n[brain.thresholds]\n" + "".join(f"{k} = {v}\n" for k, v in NEW_KEYS.items())
    cfg, errors = load(table)
    assert errors == [] and cfg.brain.thresholds == config.BrainThresholds(**NEW_KEYS)
    text = config.dumps(cfg)
    assert all(f"{k} = {v}" in text for k, v in NEW_KEYS.items()) and "scan_hosts" not in text
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(running.read_text() + table)
    answer = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert {k: answer["thresholds"][k] for k in NEW_KEYS} == NEW_KEYS
    ms = modelcfg.ModelState()
    ms.fetch(Chan(answer))
    assert ms.thresholds == signals.Thresholds(**NEW_KEYS)


def test_a_table_written_before_these_keys_existed_behaves_as_it_did(mbox):
    """A firewall's file with only the older keys loads, and what its brain_config sends (a firewall of the
    previous release sends the six keys alone) leaves the four new counts at their defaults in the agent."""
    cfg, errors = load(TABLE)
    assert errors == [] and cfg.brain.thresholds.alert_rules == 5 and cfg.brain.thresholds.brain_refusals == 3
    ms = modelcfg.ModelState()
    ms.fetch(Chan({"model": None, "thresholds": {"scan_hosts": 6, "scan_ports": 50, "scan_unanswered_percent": 70,
                                                 "login_failures": 20, "login_window_minutes": 5,
                                                 "login_probes": 8}}))
    assert ms.thresholds == signals.Thresholds(scan_hosts=6, login_failures=20)


def test_an_agent_that_does_not_know_the_new_keys_ignores_them():
    """The agent of the previous release reads only the keys it has: from_config over a dict that carries more."""
    known = {k: v for k, v in signals.Thresholds.__dataclass_fields__.items() if k not in NEW_KEYS}
    sent_ = {**{k: 6 for k in known if k != "scan_unanswered_percent"}, **NEW_KEYS}
    got = signals.Thresholds.from_config(sent_)
    assert all(getattr(got, k) == 6 for k in known if k != "scan_unanswered_percent")

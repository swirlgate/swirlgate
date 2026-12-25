"""`[brain]` keys that described the brain's own machine. A config in effect that holds them keeps loading and renders
nothing for them; a new config is refused with each one named; a change staged on the console takes them out."""
import pytest

from swirlgate import apply, baseline, cli, config, configcheck
from swirlgate.addons import ai
from swirlgate.apply import ApplyError, Paths
from tests.conftest import EXAMPLE
from tests.golden_util import GOLDEN
from tests.test_apply import FakeModule, Runner
from tests.web_util import env  # noqa: F401

VALUES = {"link": '"direct"', "network": '"brain"', "address": '"198.51.100.2"', "updates": "false",
          "update_hosts": '["deb.debian.org"]', "update_https_hosts": '["apt.example.org"]',
          "update_inside_hosts": '["apt.example.org"]'}
OLD = (GOLDEN / "brain" / "swirlgate.toml").read_text()              # a direct link: port, /30, zone, [brain]
PLAIN = OLD[:OLD.index("[brain]\n")]


def test_the_golden_config_holds_a_direct_link():
    assert 'link = "direct"' in OLD and 'network = "brain"' in OLD


@pytest.mark.parametrize("key", config.RETIRED_BRAIN_KEYS)
def test_a_new_config_with_a_retired_key_is_refused_and_the_key_is_named(key):
    cfg, errors = config.loads(PLAIN + f"[brain]\nmay_enter = \"monitoring\"\n{key} = {VALUES[key]}\n")
    assert errors == [] and cfg.brain.may_enter == "monitoring"
    assert [str(e) for e in ai.config_errors(cfg)] == [
        f"brain.{key}: the brain now runs on this box, so this key means nothing any more: remove it"]


def test_every_retired_key_gets_its_own_message_even_when_the_running_config_has_them():
    text = PLAIN + "[brain]\n" + "".join(f"{k} = {v}\n" for k, v in VALUES.items())
    cfg, errors = config.loads(text)
    assert errors == []
    assert [e.path for e in ai.config_errors(cfg, running=cfg)] == [f"brain.{k}" for k in config.RETIRED_BRAIN_KEYS]


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(OLD)
    apply.record_confirmed(p, OLD)
    return p


def test_apply_and_validate_refuse_it(paths, tmp_path, capsys):
    with pytest.raises(ApplyError, match="brain.link: the brain now runs on this box"):
        apply.apply(OLD, paths, Runner(), modules=[FakeModule()])
    assert not paths.pending.exists()
    f = tmp_path / "new.toml"
    f.write_text(OLD)
    assert cli.main(["validate", str(f)]) == 2
    err = capsys.readouterr().err
    assert all(f"brain.{k}: " in err for k in ("link", "network", "address"))


def test_the_same_config_boots_reactivates_and_is_rolled_back_to(paths):
    assert apply.boot(paths, [FakeModule()]) == []
    assert not apply.reactivate(paths, Runner(), modules=[FakeModule()]).get("failures")
    new = OLD[:OLD.index("[brain]\n")] + "[brain]\n"
    assert apply.apply(new, paths, Runner(), modules=[FakeModule()])["state"] == "pending"
    apply.rollback(paths, Runner(), modules=[FakeModule()])
    assert paths.running.read_text() == OLD
    assert apply.boot(paths, [FakeModule()]) == []


def test_the_upgrade_leaves_the_file_alone(paths):
    out = configcheck.upgrade_check(paths, notify_fn=lambda *a, **k: True)
    assert out["state"] == "ok" and paths.running.read_text() == OLD


def test_a_file_the_upgrade_rewrites_for_another_reason_keeps_the_keys(paths):
    text = OLD.replace('hostname = "gw-test"', 'hostname = "gw-test\\n"')
    paths.running.write_text(text)
    apply.record_confirmed(paths, text)
    assert configcheck.upgrade_check(paths, notify_fn=lambda *a, **k: True)["state"] == "normalised"
    assert config.loads(paths.running.read_text())[0].retired == {
        "brain.link": "direct", "brain.network": "brain", "brain.address": "198.51.100.2"}


def test_a_model_at_the_old_address_still_loads_and_is_judged_as_any_other_once_the_key_is_gone():
    model = '[brain.model]\napi = "openai"\nurl = "http://198.51.100.2:8081/v1"\nmodel = "m"\n'
    assert config.loads(OLD + model)[1] == []
    errors = [str(e) for e in config.loads(config.without_retired_keys(OLD + model))[1]]
    assert any(e.startswith("brain.model.allow_external") for e in errors), errors


def test_without_retired_keys_leaves_every_other_text_as_it_is():
    text = PLAIN + '# mine\n[brain]\nmay_enter = "monitoring"\n'
    assert config.without_retired_keys(text) == text
    assert config.without_retired_keys("not [ toml") == "not [ toml"
    cleaned = config.without_retired_keys(OLD + 'may_enter = "monitoring"\n')
    cfg, errors = config.loads(cleaned)
    assert errors == [] and cfg.retired == {} and cfg.brain == config.Brain(may_enter="monitoring")
    assert [n.name for n in cfg.networks] == [n.name for n in config.loads(OLD)[0].networks]


def test_two_files_that_differ_in_a_retired_key_are_not_the_same():
    assert baseline.digest(OLD) != baseline.digest(config.without_retired_keys(OLD))
    assert baseline.digest(OLD) == baseline.digest(OLD + "# a comment\n")


# --- the console ---------------------------------------------------------------------------------------------------

def running_with_the_link(running):
    running.write_text(EXAMPLE.read_text() + '\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "192.168.50.9"\n')


def test_the_next_staged_change_takes_the_keys_out_and_the_diff_shows_it(env):
    client, csrf, stage, _, running = env
    running_with_the_link(running)
    assert not stage.has_changes()                               # nothing is staged by itself
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"}, follow_redirects=False)
    assert r.status_code == 303
    staged, errors = config.loads(stage.staged_path.read_text())
    assert errors == [] and staged.retired == {} and staged.brain == config.Brain()
    diff = stage.diff()
    assert all(line in diff for line in ('-link = "lan"', '-network = "srv"', '-address = "192.168.50.9"')), diff
    assert ai.config_errors(staged) == []


def test_a_copy_staged_before_the_upgrade_is_applied_without_the_keys(env):
    client, csrf, stage, priv, running = env
    running_with_the_link(running)
    stage.base_path.write_text(running.read_text())
    stage.staged_path.write_text(running.read_text().replace('hostname = "gw-test"', 'hostname = "gw-two"'))
    assert '-link = "lan"' in stage.diff()
    stage.apply()
    assert config.loads(stage.staged_path.read_text())[0].retired == {}


def test_an_old_version_staged_from_the_history_loses_the_keys(env):
    _, _, stage, _, running = env
    old = running.read_text() + '\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "192.168.50.9"\n'
    stage.write_text(old)
    assert config.loads(stage.staged_path.read_text())[0].retired == {}


def test_a_change_made_underneath_is_still_carried_over(env):
    client, csrf, stage, _, running = env
    running_with_the_link(running)
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"}, follow_redirects=False)
    running.write_text(running.read_text().replace('hostname = "gw-test"', 'hostname = "gw-two"'))
    assert stage.moved() and stage.rebase()
    cfg, errors = config.loads(stage.staged_path.read_text())
    assert errors == [] and cfg.retired == {} and cfg.system.hostname == "gw-two"

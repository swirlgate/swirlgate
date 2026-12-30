"""[[zeek.intel]]: what the configuration takes and refuses."""
import pytest

from swirlgate import config
from swirlgate.modules import zeek
from tests.conftest import EXAMPLE

ON = '\n[zeek]\nenabled = true\nnetworks = ["iot"]\n'
FEED = '\n[[zeek.intel]]\nname = "vendor"\nurl = "https://feeds.example/i.txt"\n'


def load(extra):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, [str(e) for e in errors + zeek.MODULE.validate(cfg)]


def test_a_feed_is_read_and_survives_a_round_trip():
    cfg, errors = load(ON + FEED + 'every = "1h"\nauth = "bearer"\n')
    assert errors == []
    assert config.zeek_intel(cfg) == [config.IntelFeed("vendor", "https://feeds.example/i.txt", "1h", "bearer")]
    assert config.zeek_intel(config.loads(config.dumps(cfg))[0]) == config.zeek_intel(cfg)
    assert config.zeek_intel(load(ON + FEED)[0])[0].every == "1d"


@pytest.mark.parametrize("before", ["", '\n[zeek]\nnetworks = ["iot"]\n', '\n[zeek]\nenabled = false\nnetworks = ["iot"]\n'])
def test_a_feed_without_a_zeek_that_is_on_is_refused_with_both_named(before):
    [e] = load(before + FEED)[1]
    assert e.startswith("zeek.intel: ") and "[zeek]" in e and "[[zeek.intel]]" in e and "enabled = true" in e


@pytest.mark.parametrize("line, path", [
    ('url = "http://192.168.50.9/i.txt"', "zeek.intel[0].url: https:// only"),
    ('url = "ftp://feeds.example/i.txt"', "zeek.intel[0].url"),
    ('url = 5', "zeek.intel[0].url"),
    ('url = "https://feeds.example/i"\nname = "Bad Name"', "zeek.intel[0].name"),
    ('url = "https://feeds.example/i"\nname = "-"', "zeek.intel[0].name"),
    ('url = "https://feeds.example/i"\nevery = "30s"', "zeek.intel[0].every"),
    ('url = "https://feeds.example/i"\nauth = "digest"', "zeek.intel[0].auth"),
    ('url = "https://feeds.example/i"\nkind = "ip"', "zeek.intel[0].kind: unknown key")])
def test_a_wrong_value_is_named(line, path):
    name = "" if "name =" in line else 'name = "vendor"\n'
    errors = load(ON + f"\n[[zeek.intel]]\n{name}{line}\n")[1]
    assert len(errors) == 1 and errors[0].startswith(path), errors


def test_a_user_in_the_url_is_refused_without_repeating_it():
    errors = load(ON + '\n[[zeek.intel]]\nname = "v"\nurl = "https://me:hush@feeds.example/i"\nauth = "basic"\n')[1]
    assert any("zeek-intel-secret" in e for e in errors) and "hush" not in str(errors)


def test_names_are_unique_and_there_are_sixteen_at_most():
    assert any("used twice" in e for e in load(ON + FEED + FEED)[1])
    many = "".join(FEED.replace("vendor", f"v{i}") for i in range(17))
    assert load(ON + many)[1] == ["zeek.intel: at most 16 feeds"]


def test_something_else_than_tables_is_refused():
    assert any(e.startswith("zeek.intel: must be an array") for e in load(ON + 'intel = "x"\n')[1])
    assert load(ON + 'intel = [5]\n')[1] == ["zeek.intel[0]: must be a table"]


def test_a_new_feed_may_not_name_the_box_itself_or_a_port_that_is_none():
    cfg, _ = load(ON + FEED.replace("feeds.example", "127.0.0.1"))
    assert [e.path for e in config.fetch_url_errors(cfg)] == ["zeek.intel[0].url"]
    assert config.fetch_url_errors(cfg, cfg) == []
    cfg, _ = load(ON + FEED.replace("feeds.example", "feeds.example:99999"))
    assert [e.path for e in config.unreachable_errors(cfg)] == ["zeek.intel[0].url"]

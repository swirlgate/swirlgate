"""[[actions.expected]]: parsing, the round trip, and what is refused."""
import pytest

from swirlgate import config, expected
from tests.conftest import EXAMPLE

WG = '\n[[wireguard]]\nname = "wg7"\naddress = "198.51.100.1/28"\nzone = "home"\nlisten_port = 51999\n'


def loaded(*entries: str, head: str = "", tail: str = ""):
    text = EXAMPLE.read_text() + tail + (f"\n[actions]\n{head}\n" if head else "")
    return config.loads(text + "".join(f"\n[[actions.expected]]\n{e}\n" for e in entries))


def errors(*entries, **kw) -> list[str]:
    return [str(e) for e in loaded(*entries, **kw)[1]]


def src(value: str, **more) -> str:
    return "\n".join([f'source = "{value}"'] + [f"{k} = {v!r}".replace("'", '"') for k, v in more.items()])


def test_entries_round_trip_beside_the_other_lists():
    cfg, errs = loaded(src("192.0.2.40", destination="192.0.2.10", port=443, note="photos"), src("02:00:00:00:00:07"),
                       src("home", destination="203.0.113.0/24"), src("wg7", port=8443),
                       head='protected = ["192.0.2.10"]', tail=WG)
    assert errs == []
    assert cfg.actions.expected[0] == config.ExpectedFlow("192.0.2.40", "192.0.2.10", 443, "photos")
    text = config.dumps(cfg)
    again, errs = config.loads(text)
    assert errs == [] and again.actions == cfg.actions
    assert text.count("[[actions.expected]]") == 4 and text.count("note =") == 1


def test_a_config_without_an_entry_is_written_as_before():
    cfg, errs = loaded(head='protected = ["192.0.2.10"]')
    assert errs == [] and cfg.actions.expected == [] and "expected" not in config.dumps(cfg)


@pytest.mark.parametrize("entry, field, words", [
    (src("nope"), "source", "is not an address"),
    (src("192.0.2.5/24"), "source", "is not an address"),
    (src("192.0.2.40", destination="files.example.com"), "destination", "not an address or a prefix"),
    (src("192.0.2.40", destination="02:00:00:00:00:07"), "destination", "not an address or a prefix"),
    (src("192.0.2.40", destination="2001:db8::1"), "destination", "one IP version"),
    (src("192.0.2.40", port=0), "port", "1-65535"),
    (src("192.0.2.40", port=70000), "port", "1-65535"),
    (src("192.0.2.40", note="x" * 201), "note", "at most 200"),
    ('port = 443', "source", "required"),
    (src("192.0.2.40", hosts="x"), "hosts", "unknown key"),
])
def test_a_value_that_means_nothing_is_refused(entry, field, words):
    [e] = errors(entry)
    assert e.startswith(f"actions.expected[0].{field}") and words in e


def test_an_uplink_is_no_source():
    cfg, _ = loaded()
    uplink = next(n.name for n in cfg.networks if n.proto in ("dhcp", "pppoe") or n.gateway)
    [e] = errors(src(uplink))
    assert "is an uplink" in e


def test_a_list_that_is_none_and_one_too_long_are_refused():
    assert any("array of tables" in e for e in errors(head='expected = "192.0.2.1"'))
    assert errors(*[src(f"192.0.2.{i}") for i in range(1, 65)]) == []
    assert errors(*[src(f"192.0.2.{i}") for i in range(1, 66)]) == ["actions.expected: at most 64 entries"]


@pytest.mark.parametrize("source, tester", [("192.0.2.50", "192.0.2.50"), ("192.0.2.50", "192.0.2.0/24"),
                                            ("192.0.2.48/29", "192.0.2.0/24"), ("02:00:00:00:00:AA", "02:00:00:00:00:aa")])
def test_a_source_that_is_a_tester_is_refused_with_both_named(source, tester):
    [e] = errors(src(source), head=f'testers = ["{tester}"]')
    assert source in e and f"actions.testers ('{tester}')" in e


def test_a_source_wider_than_a_tester_is_fine():
    assert errors(src("192.0.2.0/24"), head='testers = ["192.0.2.50"]') == []


@pytest.mark.parametrize("one, two", [
    (src("192.0.2.40"), src("192.0.2.40", note="again")),
    (src("192.0.2.40"), src("192.0.2.40", destination="203.0.113.9", port=443)),
    (src("192.0.2.40", destination="203.0.113.9"), src("192.0.2.0/24", destination="203.0.113.0/24")),
    (src("02:00:00:00:00:07"), src("02:00:00:00:00:07", port=443)),
])
def test_two_entries_of_which_one_covers_the_other_are_refused_in_either_order(one, two):
    for pair in ((one, two), (two, one)):
        [e] = errors(*pair)
        assert e.startswith("actions.expected[1]") and "actions.expected[0] (" in e and "cover the same flows" in e


def test_a_network_and_its_own_prefix_are_the_same_source():
    cfg, _ = loaded()
    name, nets = next((n, v) for n, v in expected.names(cfg).items() if v)
    [e] = errors(src(name), src(str(nets[0])))
    assert "cover the same flows" in e


def test_entries_that_only_overlap_stand_side_by_side():
    assert errors(src("192.0.2.40", port=443), src("192.0.2.40", port=8443), src("192.0.2.40", destination="203.0.113.9"),
                  src("192.0.2.41"), src("02:00:00:00:00:07")) == []


def test_a_multicast_mac_is_refused_in_a_new_config_only():
    cfg, errs = loaded(src("01:00:5e:00:00:01"))
    assert errs == []
    assert [e.path for e in config.new_mac_errors(cfg)] == ["actions.expected[0].source"]
    assert config.new_mac_errors(cfg, cfg) == []


def test_which_entries_are_broad():
    cfg, errs = loaded(src("192.0.2.40"), src("02:00:00:00:00:07"), src("home"), src("198.51.100.0/28"),
                       src("203.0.113.0/28", destination="192.0.2.10"), src("198.51.100.64/28", destination="0.0.0.0/0"))
    assert errs == []
    assert [f.broad for f in expected.flows(cfg)] == [False, False, True, True, False, True]

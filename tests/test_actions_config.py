"""[actions] protected — parsing, validation, the round trip."""
from swirlgate import config
from tests.conftest import EXAMPLE

SECTION = '\n[actions]\nprotected = {p}\n'


def errors_of(text: str) -> list[str]:
    return [str(e) for e in config.loads(text)[1]]


def test_actions_section_round_trips():
    p = '["192.0.2.10", "198.51.100.0/24", "2001:db8::/32", "02:00:00:aa:bb:cc"]'
    cfg, errors = config.loads(EXAMPLE.read_text() + SECTION.format(p=p))
    assert errors == [], errors
    assert cfg.actions.protected == ["192.0.2.10", "198.51.100.0/24", "2001:db8::/32", "02:00:00:aa:bb:cc"]
    assert config.loads(config.dumps(cfg))[0].actions == cfg.actions


def test_actions_absent_is_none_and_stays_out_of_the_file():
    cfg, errors = config.loads(EXAMPLE.read_text())
    assert errors == [] and cfg.actions is None
    assert "[actions]" not in config.dumps(cfg)


def test_actions_empty_section_is_fine():
    cfg, errors = config.loads(EXAMPLE.read_text() + "\n[actions]\n")
    assert errors == [] and cfg.actions.protected == []


def test_actions_bad_values():
    base = EXAMPLE.read_text()
    for bad in ('["nope"]', '["192.0.2.0/33"]', '["192.0.2.5/24"]', '["02:00:00:aa:bb"]', '[5]', '"192.0.2.1"',
                '["192.0.2.1", "192.0.2.1"]', '["02:00:00:AA:BB:CC", "02:00:00:aa:bb:cc"]'):
        assert any("actions.protected" in e for e in errors_of(base + SECTION.format(p=bad))), bad
    too_many = "[" + ", ".join(f'"198.51.100.{i}"' for i in range(65)) + "]"
    assert any("at most 64" in e for e in errors_of(base + SECTION.format(p=too_many)))
    assert any("actions.other" in e for e in errors_of(base + "\n[actions]\nother = 1\n"))


# --- [actions] testers -------------------------------------------------------------------

TESTERS = '\n[actions]\ntesters = {t}\n'


def test_testers_round_trip_beside_protected():
    text = '\n[actions]\nprotected = ["192.0.2.10"]\ntesters = ["192.0.2.50", "198.51.100.0/24", "2001:db8::/120", "02:00:00:aa:bb:dd"]\n'
    cfg, errors = config.loads(EXAMPLE.read_text() + text)
    assert errors == [], errors
    assert cfg.actions.protected == ["192.0.2.10"]
    assert cfg.actions.testers == ["192.0.2.50", "198.51.100.0/24", "2001:db8::/120", "02:00:00:aa:bb:dd"]
    assert config.loads(config.dumps(cfg))[0].actions == cfg.actions


def test_no_testers_stays_out_of_the_file():
    cfg, errors = config.loads(EXAMPLE.read_text() + SECTION.format(p='["192.0.2.10"]'))
    assert errors == [] and cfg.actions.testers == []
    assert "testers" not in config.dumps(cfg)
    cfg, errors = config.loads(EXAMPLE.read_text() + TESTERS.format(t='["192.0.2.50"]'))
    assert errors == [] and cfg.actions.protected == [] and cfg.actions.testers == ["192.0.2.50"]


def test_testers_bad_values_and_no_network_wider_than_a_24_or_a_120():
    base = EXAMPLE.read_text()
    for bad in ('["nope"]', '["192.0.2.0/33"]', '["192.0.2.5/24"]', '["02:00:00:aa:bb"]', '[5]', '"192.0.2.1"',
                '["192.0.2.1", "192.0.2.1"]', '["02:00:00:AA:BB:CC", "02:00:00:aa:bb:cc"]',
                '["198.51.100.0/23"]', '["10.0.0.0/8"]', '["2001:db8::/119"]', '["2001:db8::/64"]'):
        assert any("actions.testers" in e for e in errors_of(base + TESTERS.format(t=bad))), bad
    assert any("wider than /24" in e for e in errors_of(base + TESTERS.format(t='["198.51.100.0/23"]')))
    assert any("wider than /120" in e for e in errors_of(base + TESTERS.format(t='["2001:db8::/64"]')))
    for good in ('["198.51.100.0/24"]', '["198.51.100.128/25"]', '["2001:db8::/120"]', '["2001:db8::1"]'):
        assert errors_of(base + TESTERS.format(t=good)) == [], good
    too_many = "[" + ", ".join(f'"198.51.100.{i}"' for i in range(65)) + "]"
    assert any("at most 64" in e for e in errors_of(base + TESTERS.format(t=too_many)))

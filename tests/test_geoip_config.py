"""[geoip] — the dataclass, the 249 ISO codes, direction, the `every` minimum, the round trip."""
from swirlgate import config
from swirlgate.geoip import COUNTRIES
from tests.conftest import EXAMPLE

GEO = '\n[geoip]\ncountries = {c}\n'


def errors_of(text: str) -> list[str]:
    return [str(e) for e in config.loads(text)[1]]


def test_country_list_is_iso_3166_alpha2():
    assert len(COUNTRIES) == 249
    assert {"TR", "DE", "US", "RU", "CN", "AQ", "VA", "ZW"} <= COUNTRIES
    for never in ("XX", "ZZ", "AA", "QZ", "QM", "XK", "T1", "tr", ""):
        assert never not in COUNTRIES, never


def test_geoip_section_parses_with_defaults():
    cfg, errors = config.loads(EXAMPLE.read_text() + GEO.format(c='["TR", "DE"]'))
    assert errors == [], errors
    assert cfg.geoip.countries == ["TR", "DE"]
    assert cfg.geoip.direction == "in" and cfg.geoip.every == "7d"
    assert config.loads(config.dumps(cfg))[0].geoip == cfg.geoip


def test_geoip_absent_is_off():
    cfg, errors = config.loads(EXAMPLE.read_text())
    assert errors == [] and cfg.geoip is None
    assert "[geoip]" not in config.dumps(cfg)


def test_geoip_bad_values():
    base = EXAMPLE.read_text()
    assert errors_of(base + GEO.format(c='["XX"]'))                       # not a real code
    assert errors_of(base + GEO.format(c='["tr"]'))                       # lower case
    assert errors_of(base + GEO.format(c='["TUR"]'))                      # three letters
    assert errors_of(base + GEO.format(c='["TR", "TR"]'))                 # listed twice
    assert errors_of(base + GEO.format(c='"TR"'))                         # not a list
    assert any("geoip.countries" in e for e in errors_of(base + GEO.format(c='[]')))  # empty: drop the section
    bad = base + GEO.format(c='["TR"]') + 'direction = "out"\n'
    assert any("geoip.direction" in e for e in errors_of(bad))
    for d in ("in", "both"):
        assert errors_of(base + GEO.format(c='["TR"]') + f'direction = "{d}"\n') == []
    for e in ("1h", "12h", "30m", "8d", "0d", "nope"):
        bad = base + GEO.format(c='["TR"]') + f'every = "{e}"\n'
        assert any("geoip.every" in x for x in errors_of(bad)), e
    for e in ("1d", "2d", "7d"):
        assert errors_of(base + GEO.format(c='["TR"]') + f'every = "{e}"\n') == [], e
    assert any("geoip.bogus" in e for e in errors_of(base + GEO.format(c='["TR"]') + "bogus = 1\n"))

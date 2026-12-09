"""Firewall → Block countries and the DB-IP attribution."""
from tests.web_util import env, viewer  # noqa: F401
from swirlgate import config

GEO = '\n[geoip]\ncountries = ["RU", "CN"]\ndirection = "both"\n'


def stage_geoip(stage, text=GEO):
    stage.write_text(stage.running_text() + text)


def test_no_section_no_country_row(env):
    client, *_ = env
    page = client.get("/firewall/countries").text
    assert "No countries are blocked." in page and "<tbody>" not in page
    feeds = client.get("/firewall/feeds").text                 # the feeds page shows no countries
    assert "db-ip.com" not in feeds and "geoip" not in feeds


def test_country_row_and_attribution(env):
    client, csrf, stage, priv, _ = env
    stage_geoip(stage)
    priv.geo = {"geoip": {"tried": 1700000000, "ok": 1700000000, "entries": 41233, "error": None,
                          "source": "https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz"}}
    page = client.get("/firewall/countries").text
    assert "Blocked countries" in page and "<code>RU</code>" in page and "<code>CN</code>" in page
    assert "RU, CN" in page and "41233 ranges" in page and "and to" in page
    assert "IP geolocation by" in page and 'href="https://db-ip.com"' in page
    assert "CC BY 4.0" in page and "/docs/guides/geoip/" in page
    assert "last error" not in page.split("Blocked countries")[1]


def test_country_row_says_why_it_failed(env):
    client, csrf, stage, priv, _ = env
    stage_geoip(stage, '\n[geoip]\ncountries = ["DE"]\n')
    priv.geo = {"geoip": {"tried": 1700000000, "error": "dbip-country-lite-2026-11.csv.gz: HTTP Error 404"}}
    page = client.get("/firewall/countries").text
    assert "the database has never downloaded" in page
    assert "HTTP Error 404" in page
    assert "from these countries" in page and " and to " not in page.split("Blocked countries")[1]


def test_update_still_works_with_the_geoip_record(env):
    client, csrf, stage, priv, _ = env
    stage_geoip(stage)
    client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "drop",
                                             "url": "https://lists.example/d.txt", "kind": "ip",
                                             "every": "1d"})
    assert client.post("/firewall/feeds/update", data={"csrf": csrf},
                       follow_redirects=False).status_code == 303


def test_viewer_sees_the_row(viewer):
    client, csrf, stage = viewer
    stage_geoip(stage)
    page = client.get("/firewall/countries").text
    assert "Blocked countries" in page and "RU, CN" in page and "/firewall/countries/remove" not in page


def test_the_docs_carry_the_attribution():
    """The page and docs/ both say where the geolocation comes from."""
    from pathlib import Path
    from tests.conftest import ROOT
    text = (ROOT / "docs" / "guides" / "geoip.md").read_text()
    assert "DB-IP" in text and "CC BY 4.0" in text and "db-ip.com" in text
    assert "[geoip]" in text and "geo_v4" in text
    assert "docs/guides/geoip.md" in (ROOT / "README.md").read_text()


# --- [geoip] from the page -----------------------------------------------------------------

def test_the_form_turns_country_blocking_on(env):
    client, csrf, stage, *_ = env
    page = client.get("/firewall/countries").text
    assert 'action="/firewall/countries"' in page and "Block countries" in page
    r = client.post("/firewall/countries", data={"csrf": csrf, "countries": "ru, cn ru",
                                                    "direction": "both", "every": "3d"},
                    follow_redirects=False)
    assert r.status_code == 303
    text = config.dumps(stage.load()[0])
    assert '[geoip]' in text and '"RU"' in text and '"CN"' in text and text.count('"RU"') == 1
    assert 'direction = "both"' in text and 'every = "3d"' in text


def test_the_form_refuses_a_bad_code_inside_the_section(env):
    client, csrf, *_ = env
    r = client.post("/firewall/countries", data={"csrf": csrf, "countries": "XX", "direction": "in",
                                                    "every": "7d"})
    assert r.status_code == 400
    page = r.text
    assert "<details open>" in page and "XX" in page
    r = client.post("/firewall/countries", data={"csrf": csrf, "countries": "  ", "direction": "in",
                                                    "every": "7d"})
    assert r.status_code == 400 and "at least one country" in r.text


def test_turn_off_removes_the_section(env):
    client, csrf, stage, *_ = env
    stage_geoip(stage)
    page = client.get("/firewall/countries").text
    assert 'value="RU CN"' in page and "Turn off country blocking" in page
    client.post("/firewall/countries/off", data={"csrf": csrf})
    assert stage.load()[0].geoip is None
    assert "No countries are blocked." in client.get("/firewall/countries").text


def test_a_viewer_sees_no_form_and_cannot_post(viewer):
    client, csrf, stage = viewer
    assert 'action="/firewall/countries"' not in client.get("/firewall/countries").text
    assert client.post("/firewall/countries", data={"csrf": csrf, "countries": "RU"}).status_code == 403


def test_remove_takes_one_country_off_and_the_last_one_turns_blocking_off(env):
    client, csrf, stage, *_ = env
    stage_geoip(stage)
    r = client.post("/firewall/countries/remove", data={"csrf": csrf, "code": "RU"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/firewall/countries")
    assert stage.load()[0].geoip.countries == ["CN"]
    client.post("/firewall/countries/remove", data={"csrf": csrf, "code": "cn"})
    assert stage.load()[0].geoip is None
    r = client.post("/firewall/countries/remove", data={"csrf": csrf, "code": "DE"})
    assert r.status_code == 400 and "is not blocked" in r.text


def test_the_tab_is_under_firewall_and_its_docs_link_is_the_geoip_guide(env):
    client, *_ = env
    page = client.get("/firewall/countries").text
    assert 'href="/firewall/countries"' in page and 'href="/firewall/feeds"' in page
    assert 'href="/docs/guides/geoip/"' in page


def test_add_a_feed_is_folded_until_asked_or_an_error(env):
    client, csrf, *_ = env
    page = client.get("/firewall/feeds").text
    assert "<details>\n<summary>Add a feed</summary>" in page
    r = client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "BAD NAME", "url": "x", "kind": "ip",
                                                 "every": "1d"})
    assert r.status_code == 400 and "<details open>\n<summary>Add a feed</summary>" in r.text

"""The search in the header: a GET form without a script. A page's own name leads to it; other words list the pages they
belong to, in the language of the user, and never a page the user may not open."""
import re
import subprocess
from html import unescape
from pathlib import Path

import pytest

from swirlgate.web import app as web_app
from swirlgate.web import search
from tests.web_util import env, viewer  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PAGES = {"/audit", "/logs", "/mcp-tokens"}
# keys no page of the console shows or sets: they are changed in the file
FILE_ONLY = {"[route]", "[route] target", "[route] via", "[system]", "[system] logs", "[network]", "[brain]", "[dns] rebind_localhost_ok",
             "[brain] digest_hour", "[brain] max_action_minutes", "[brain] poll_defense", "[brain] poll_management",
             "[brain] poll_monitoring", "[wireguard] address6", "[block_feed] auth", "[zeek.intel] url", "[zeek.intel] auth",
             "[console] docs_public", "[console] allowed_hosts", "[dns]"}


@pytest.fixture
def index():
    return search.index(web_app.TEMPLATES.env)


def results(client, q):
    r = client.get("/search", params={"q": q}, follow_redirects=False)
    assert r.status_code == 200, r.headers
    return re.findall(r'<li>\s*<a href="([^"]+)"', r.text)


def goes_to(client, q):
    r = client.get("/search", params={"q": q}, follow_redirects=False)
    return r.headers["location"] if r.status_code == 303 else None


def test_every_page_of_the_menu_has_a_row_and_every_row_is_a_page(index):
    assert {e.url for e in index.entries} == set(search.PAGES)
    assert len({e.url for e in index.entries}) == len(index.entries)
    assert all(p.words for p in search.PAGES.values())


def test_every_key_of_the_configuration_is_on_a_page_or_known_to_be_in_the_file_alone():
    doc = search._keys_text()
    known = set()
    for section, table in doc.items():
        if section != "_page":
            inner = [k for k, v in table.items() if isinstance(v, dict) and "text" not in v]
            known |= {key for name in [section] + [f"{section}.{k}" for k in inner]
                      for key, _ in search.keys_of(search.Page("", keys=(name,)), doc)}
    on_pages = [key for p in search.PAGES.values() for key, _ in search.keys_of(p, doc)]
    assert set(on_pages) <= known                       # no key that does not exist
    assert known - set(on_pages) == FILE_ONLY


def test_the_field_is_in_the_header_and_needs_no_script(env):
    client, *_ = env
    head = client.get("/ports").text.split("<header>")[1].split("</header>")[0]
    form = re.search(r'<form method="get" action="/search"[^>]*>(.*?)</form>', head, re.S).group(1)
    assert 'name="q"' in form and 'aria-label="Search the console"' in form and "csrf" not in form
    client.cookies.clear()
    assert 'action="/search"' not in client.get("/login").text
    assert client.get("/search?q=dns", follow_redirects=False).headers["location"] == "/login"


@pytest.mark.parametrize("q,page", [("Updates", "/updates"), ("  block   FEEDS ", "/firewall/feeds"), ("multiwan", "/multiwan"),
                                    ("Multi WAN", "/multiwan"), ("Zones & forwarding", "/firewall"), ("dns", "/dns")])
def test_a_page_s_own_name_leads_to_it(env, q, page):
    client, *_ = env
    assert goes_to(client, q) == page


def test_a_name_that_is_a_menu_s_too_lists_the_pages(env):
    client, csrf, stage, priv, _ = env
    assert goes_to(client, "status") is None and {"/", "/brain", "/traffic"} <= set(results(client, "status"))
    assert set(results(client, "blocking")) >= {"/firewall/quarantine", "/firewall/feeds", "/firewall/countries",
                                                "/firewall/canary"}


@pytest.mark.parametrize("q,first", [("masquerade", "/firewall"), ("lease time", "/dhcp"), ("mtu", "/networks"),
                                     ("bufferbloat", "/networks/sqm"), ("rebind_domains", "/dns"), ("honeypot", "/firewall/canary"),
                                     ("telegram", "/notifications"), ("dark mode", "/users"), ("clone mac", "/ports")])
def test_a_setting_finds_its_page_first(env, q, first):
    client, *_ = env
    assert results(client, q)[0] == first


def test_every_word_has_to_belong_to_the_page(env):
    client, *_ = env
    assert "/dhcp" in results(client, "quarantine device")
    page = client.get("/search?q=bufferbloat+honeypot").text
    assert "No page matches <strong>bufferbloat honeypot</strong>" in page
    assert len(re.findall(r'<li>\s*<a href=', page)) > 30             # and the list of all the pages instead


def test_an_empty_search_lists_every_page_with_its_place(env):
    client, *_ = env
    page = client.get("/search").text
    assert "All the pages." in page and "No page matches" not in page
    assert "Firewall → Blocking" in page and "Network → Names" in page and "System → Maintenance" in page
    head = page.split("<header>")[1].split("</header>")[0]
    assert 'class="active"' not in head and '<nav class="subnav">' not in page


def test_a_viewer_never_gets_a_page_they_may_not_open(viewer):
    client, csrf, stage = viewer
    stage.priv.installed |= {"suricata", "zeek", "crowdsec", "openvpn", "ipsec", "ups", "metrics", "ai"}
    everything = set(results(client, ""))
    assert everything and not everything & ADMIN_PAGES
    for name in ("Audit", "Logs", "MCP"):
        assert goes_to(client, name) is None
        assert not set(results(client, name)) & ADMIN_PAGES
    assert {p: client.get(p, follow_redirects=False).status_code for p in everything} == dict.fromkeys(everything, 200)


def test_an_admin_gets_them(env):
    client, csrf, stage, priv, _ = env
    assert goes_to(client, "audit") == "/audit" and goes_to(client, "logs") == "/logs"


def test_the_page_of_an_add_on_is_found_once_it_is_installed(env, monkeypatch):
    client, csrf, stage, priv, _ = env
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", -1)
    assert goes_to(client, "openvpn") is None
    assert results(client, "openvpn")[0] == "/addons" and "/openvpn" not in results(client, "openvpn")
    priv.installed.add("openvpn")
    assert goes_to(client, "openvpn") == "/openvpn"


def test_a_turkish_user_searches_in_turkish(env, tmp_path, monkeypatch):
    client, csrf, *_ = env
    lc = tmp_path / "locale/tr/LC_MESSAGES"
    lc.mkdir(parents=True)
    subprocess.run(["python3", str(ROOT / "tools/msgfmt.py"), str(ROOT / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po"),
                    str(lc / "swirlgate.mo")], check=True)
    monkeypatch.setattr(web_app, "LOCALE_DIR", tmp_path / "locale")
    monkeypatch.setattr(web_app, "_catalogs", {})
    assert goes_to(client, "Güncellemeler") is None                      # an English user's page has another name
    client.post("/account/language", data={"csrf": csrf, "language": "tr"})
    for q in ("Güncellemeler", "guncellemeler", "GÜNCELLEMELER", "updates"):
        assert goes_to(client, q) == "/updates", q
    assert goes_to(client, "Karantina") == "/firewall/quarantine"
    assert results(client, "saat dilimi")[0] == "/general" and "/dhcp" in results(client, "KİRALAMA")
    assert results(client, "masquerade")[0] == "/firewall"              # a key is the same word in every language
    page = client.get("/search?q=masquerade").text
    assert "Güvenlik" not in page and "Network address" not in page and "[zone] masquerade" in page


def test_what_was_typed_comes_back_escaped_and_cut(env):
    client, *_ = env
    page = client.get("/search", params={"q": '"><script>alert(1)</script>'}).text
    assert "<script" not in page and "&lt;script&gt;" in page
    field = re.search(r'name="q"[^>]*value="([^"]*)"', client.get("/search", params={"q": "z" * 5000}).text).group(1)
    assert unescape(field) == "z" * search.QUERY_MAX


def test_a_missing_keys_file_leaves_the_names_and_the_words(monkeypatch):
    monkeypatch.setattr(search, "KEYS_FILES", ())
    index = search.Index(web_app.TEMPLATES.env)
    found = index.find("bufferbloat", index.offered(True, ()), lambda s: s)
    assert [r.entry.url for r in found] == ["/networks/sqm"]


def test_the_package_carries_the_keys_file_where_the_search_looks():
    build = (ROOT / "packaging/build-deb.sh").read_text()
    assert 'tools/config-keys.toml "$PY/swirlgate/web/config-keys.toml"' in build
    assert search.KEYS_FILES[0] == Path(search.__file__).parent / "config-keys.toml"

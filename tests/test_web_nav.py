"""The header: Traffic lives under Status (Overview / Traffic), and Docs opens the guide for the page
it is clicked on, in a tab of its own. Every Docs target must be a page the docs site builds."""
import re
import tomllib
from pathlib import Path

from swirlgate.web.app import DOCS_OF, docs_of
from tests.web_util import env  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def header(html):
    return html.split("<header>")[1].split("</header>")[0]


def subnav(html):
    return html.split('<nav class="subnav">')[1].split("</nav>")[0]


def test_status_has_overview_and_traffic_and_lights_one_group(env):
    client, *_ = env
    for path in ("/", "/traffic"):
        html = client.get(path).text
        sub = subnav(html)
        assert '<a href="/" ' in sub or '<a href="/">' in sub
        assert 'href="/traffic"' in sub
        assert f'<a href="{path}" class="active">' in sub
        head = header(html)
        assert 'href="/traffic"' not in head          # Traffic is not a top-level link
        assert head.count('class="active"') == 1 and '<a href="/" class="active">Status' in head


def test_docs_link_follows_the_page_and_opens_a_new_tab(env):
    client, *_ = env
    for path, target in (("/", "/docs/"), ("/traffic", "/docs/"), ("/firewall/rules", "/docs/guides/firewall/"),
                         ("/networks/ipv6", "/docs/guides/ipv6/"), ("/networks", "/docs/guides/networks/"),
                         ("/changes", "/docs/explanation/how-it-works/"), ("/users", "/docs/"),
                         ("/security", "/docs/explanation/hardening/"), ("/firewall/canary", "/docs/guides/canary/")):
        head = header(client.get(path).text)
        assert f'<a class="docs-link" href="{target}" target="_blank" rel="noopener">' in head, path


# --- MCP and Brain are the AI add-on's pages, under Add-ons ----------------------------------------

def test_mcp_and_brain_are_in_the_addons_group_after_the_other_addons(env):
    client, csrf, stage, priv, _ = env
    priv.installed |= {"suricata", "ipsec"}
    for path in ("/mcp-tokens", "/brain"):
        html = client.get(path).text
        sub = subnav(html)
        assert sub.index('href="/suricata"') < sub.index('href="/ipsec"') < sub.index('href="/mcp-tokens"') \
            < sub.index('href="/brain"')
        assert '>MCP</a>' in sub and '>Brain</a>' in sub
        assert 'class="active">Add-ons' in header(html)
    system = subnav(client.get("/general").text)
    assert 'href="/mcp-tokens"' not in system and 'href="/brain"' not in system
    assert 'href="/certificate"' in system and 'href="/audit"' in system


def test_the_docs_link_of_the_mcp_brain_and_addons_pages(env):
    client, *_ = env
    for path, target in (("/mcp-tokens", "/docs/guides/mcp/"), ("/brain", "/docs/guides/brain/"),
                         ("/addons", "/docs/guides/addons/")):         # the Add-ons guide
        assert f'<a class="docs-link" href="{target}"' in header(client.get(path).text)


def test_the_addons_menu_drops_mcp_and_brain_with_the_addon_off(env, ai_addon):
    client, *_ = env
    ai_addon.on = False
    sub = subnav(client.get("/addons").text)
    assert 'href="/addons"' in sub and 'href="/mcp-tokens"' not in sub and 'href="/brain"' not in sub


AI_WORDS = re.compile(r"\bmcp\b|\bbrain\b|/mcp|/brain", re.I)


def test_nothing_mentions_ai_with_the_addon_off(env, ai_addon):
    """The menu on every group's pages, the Overview (with a brain row and a token in the database:
    the add-on was removed by hand, say) and the two pages that spoke of MCP or a paired brain."""
    from swirlgate import db, mcp_tokens
    client, csrf, stage, priv, running = env
    conn = db.connect(running.parent.parent / "console")
    mcp_tokens.create(conn, "laptop", "status", actor="admin")
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, last_seen_at) "
                 "VALUES (1, 'gpu-box', 'x', 1, 'admin', 1)")
    conn.close()
    assert "<h2>Brain</h2>" in client.get("/").text                 # on: the card is there
    ai_addon.on = False
    for path in ("/", "/traffic", "/networks", "/firewall", "/addons", "/changes", "/general", "/users",
                 "/certificate", "/dns", "/backup", "/security", "/audit"):
        html = client.get(path).text
        assert not AI_WORDS.search(header(html)), path
        if '<nav class="subnav">' in html:
            assert not AI_WORDS.search(subnav(html)), path
        if path in ("/", "/certificate", "/dns"):
            body = html.split("<main>")[1].split("</main>")[0]
            assert not AI_WORDS.search(body), (path, AI_WORDS.search(body))


def test_the_ai_sentences_come_back_with_the_addon(env):
    client, *_ = env
    assert "The MCP endpoint is on the same port" in client.get("/certificate").text
    assert "An MCP client with the <em>traffic</em> scope" in client.get("/dns").text


def test_docs_prefixes_match_whole_segments():
    assert docs_of("/dnsx") == "/docs/"
    assert docs_of("/dns") == "/docs/guides/dns/"
    assert docs_of("/firewall/feeds") == "/docs/guides/firewall/"


def test_every_docs_target_is_a_page_in_the_docs_nav():
    nav = tomllib.loads((ROOT / "zensical.toml").read_text())["project"]["nav"]
    pages = set(re.findall(r"'([\w/-]+)\.md'", repr(nav)))
    for _, page in DOCS_OF:
        assert page.rstrip("/") in pages, page
        assert (ROOT / "docs" / (page.rstrip("/") + ".md")).is_file(), page


def test_the_sparklines_stretch_to_their_card():
    css = (ROOT / "swirlgate/web/static/style.css").read_text()
    assert re.search(r"\.spark \{[^}]*width: 100%", css)
    assert "vector-effect: non-scaling-stroke" in css
    status = (ROOT / "swirlgate/web/templates/status.html").read_text()
    assert status.count('class="spark"') == status.count('preserveAspectRatio="none"') == 2


# --- the Status page refreshes itself unless stopped ---------------------------------------------

def test_status_refreshes_by_default_and_stop_holds(env):
    client, *_ = env
    page = client.get("/").text
    assert '<meta http-equiv="refresh" content="10; url=/?auto=1">' in page
    assert '<a href="/?refresh=0">Stop auto-refresh</a>' in page
    stopped = client.get("/?refresh=0").text
    assert 'http-equiv="refresh"' not in stopped
    assert '<a href="/">Auto-refresh 10 s</a>' in stopped
    assert 'http-equiv="refresh"' in client.get("/?auto=1").text   # a reload keeps reloading


def test_an_auto_reload_does_not_keep_the_session_alive(env, monkeypatch):
    from swirlgate import users
    client, *_ = env
    now = [users._now()]
    monkeypatch.setattr(users, "_now", lambda: now[0])
    # the fixture signed in on the real clock, a second or more before `now` on a slow box: one real
    # request on the frozen clock makes the session's last use exactly `now`
    now[0] += users.SESSION_TOUCH + 1
    assert client.get("/", follow_redirects=False).status_code == 200
    # a tab left open: auto reloads every 10 minutes and nothing else
    assert users.SESSION_IDLE == 4 * 3600
    for _ in range(users.SESSION_IDLE // 600):
        now[0] += 600
        assert client.get("/?auto=1", follow_redirects=False).status_code == 200
    now[0] += 600            # 4 h 10 min since the last real request
    assert client.get("/?auto=1", follow_redirects=False).headers["location"] == "/login"


def test_a_real_request_still_counts(env, monkeypatch):
    from swirlgate import users
    client, *_ = env
    now = [users._now()]
    monkeypatch.setattr(users, "_now", lambda: now[0])
    for _ in range(4):              # 12 h of use, a click every 3 h: never signed out
        now[0] += 3 * 3600
        assert client.get("/", follow_redirects=False).status_code == 200
    now[0] += users.SESSION_IDLE + 1
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"

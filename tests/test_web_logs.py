"""Status → Logs: GET /logs and /logs/download, admin only, from the read-only `journal` verb."""
from tests.web_util import env, viewer  # noqa: F401


def test_the_page_shows_the_entries_escaped(env):
    client, _, _, priv, _ = env
    r = client.get("/logs")
    assert r.status_code == 200
    page = r.text
    assert "<h1>Logs</h1>" in page and "2 entries" in page and "entries, cut at" not in page
    assert "LCP terminated by peer" in page and "swirlgate-pppoe.service" in page and "311" in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; host" in page and "<script>alert" not in page
    assert ("journal", "this", "warning", "swirlgate") in priv.calls          # the defaults


def test_the_filters_become_the_verbs_arguments(env):
    client, _, _, priv, _ = env
    r = client.get("/logs?boot=-1&priority=info&source=kernel")
    assert r.status_code == 200 and ("journal", "previous", "info", "kernel") in priv.calls
    assert '<option value="-1" selected>' in r.text and '<option value="kernel" selected>' in r.text
    assert 'href="/logs/download?boot=-1&amp;priority=info&amp;source=kernel"' in r.text


def test_anything_off_the_lists_is_refused(env):
    client, _, _, priv, _ = env
    n = len(priv.calls)         # a refused selection shows the defaults, never the refused values
    for q in ("boot=-2", "boot=this", "priority=debug", "source=sshd", "source=all;id", "boot="):
        r = client.get("/logs?" + q)
        assert r.status_code == 400 and "not one of the offered choices" in r.text, q
        assert client.get("/logs/download?" + q).status_code == 400, q
    assert not [c for c in priv.calls[n:] if isinstance(c, tuple) and c[0] == "journal" and c[1:] != ("this", "warning", "swirlgate")]


def test_count_line_says_when_it_was_cut(env):
    client, _, _, priv, _ = env
    priv.journal_cut = True
    assert "2 entries, cut at 2000" in client.get("/logs").text


def test_previous_boot_missing_is_explained(env):
    client, _, _, priv, _ = env
    priv.journal_previous = False
    page = client.get("/logs?boot=-1").text
    assert "no previous boot" in page and "logs = ram" in page and "<table>" not in page
    assert client.get("/logs/download?boot=-1").status_code == 404


def test_uplink_says_what_it_selects(env):
    client, *_ = env
    page = client.get("/logs?source=uplink").text
    assert "swirlgate-pppoe" in page and "networkd" in page


def test_the_helper_down_is_one_line(env):
    client, _, _, priv, _ = env
    priv.journal_fail = "the helper died"
    r = client.get("/logs")
    assert r.status_code == 200 and "The journal could not be read: the helper died" in r.text
    assert client.get("/logs/download").status_code == 502


def test_download_is_the_same_selection_as_plain_text(env):
    client, _, _, priv, _ = env
    r = client.get("/logs/download?boot=0&priority=all&source=swirlgate")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert r.headers["content-disposition"] == 'attachment; filename="swirlgate-journal-swirlgate-this-boot.txt"'
    assert r.headers["x-content-type-options"] == "nosniff"
    lines = r.text.splitlines()
    assert lines[0].startswith("# swirlgate journal: boot=this priority=all source=swirlgate entries=2")
    assert lines[1].endswith("swirlgate-pppoe.service[311]: LCP terminated by peer")
    assert ("journal", "this", "all", "swirlgate") in priv.calls


def test_a_viewer_gets_403_everywhere(viewer):
    client, *_ = viewer
    assert client.get("/logs").status_code == 403
    assert client.get("/logs/download").status_code == 403


def subnav(html):
    return html.split('<nav class="subnav">')[1].split("</nav>")[0]


def test_nav_entry_group_docs_and_links_for_an_admin(env):
    client, *_ = env
    page = client.get("/logs").text
    assert '<a href="/logs" class="active">' in subnav(page)
    head = page.split("<header>")[1].split("</header>")[0]
    assert '<a href="/" class="active">Status' in head and head.count('class="active"') == 1
    assert '<a class="docs-link" href="/docs/guides/logs/"' in head
    assert 'href="/logs"' in subnav(client.get("/").text)
    assert 'href="/logs?source=swirlgate"' in client.get("/").text         # the Status page's Logs link
    assert 'href="/logs?source=swirlgate"' in client.get("/health").text  # beside the doctor checks


def test_a_viewer_has_no_nav_entry_and_no_link(viewer):
    client, *_ = viewer
    for path in ("/", "/traffic", "/security", "/health"):
        page = client.get(path).text
        assert 'href="/logs' not in page, path


def test_every_string_the_page_asks_for_is_in_the_catalog():
    import re
    from pathlib import Path

    from tools.msgfmt import parse_po
    root = Path(__file__).resolve().parent.parent
    text = (root / "swirlgate/web/templates/logs.html").read_text(encoding="utf-8")
    asked = set()
    for body in re.findall(r"{% trans %}(.*?){% endtrans %}|{% trans [^%]*%}(.*?){% endtrans %}", text, re.S):
        s = " ".join((body[0] or body[1]).split())
        if "{{" in s:
            s = s.replace("%", "%%")
        asked.add(re.sub(r"\{\{\s*(\w+)\s*\}\}", r"%(\1)s", s))
    asked.add("Logs")                        # the menu label and the Status/Health links
    catalog = set(parse_po((root / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po")
                           .read_text(encoding="utf-8"))) - {""}
    assert asked - catalog == set()

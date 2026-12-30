"""The "?" beside a heading or a field and the box it opens (`templates/_help.html`): the markup a keyboard and a
screen reader need, no script, and a guide link that leads to a heading that exists."""
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from tests.test_web_i18n import real_tr, set_language  # noqa: F401  (a fixture)
from tests.web_util import env, viewer  # noqa: F401  (the fixtures)

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "swirlgate" / "web" / "templates"
CALL = re.compile(r'{% call help\((.*?)\) %}(.*?){% endcall %}', re.S)
GUIDE = re.compile(r'"((?:guides|explanation)/[^"]*|first-setup/[^"]*)"\s*$')
PAGES = ["/", "/addons", "/adblock", "/audit", "/backup", "/brain", "/brain/model", "/brain/permissions",
         "/brain/reports", "/brain/schedule", "/certificate", "/changes", "/crowdsec", "/ddns", "/devices", "/dhcp",
         "/dns", "/export", "/firewall",
         "/firewall/actions", "/firewall/canary", "/firewall/countries", "/firewall/feeds", "/firewall/quarantine",
         "/firewall/redirects", "/firewall/rules", "/general", "/health", "/history", "/ipsec", "/logs", "/mcp-tokens", "/mdns",
         "/metrics", "/multiwan", "/networks", "/networks/ipv6", "/networks/sqm", "/notifications", "/ntp", "/openvpn", "/ports",
         "/security", "/snapshots", "/suricata", "/traffic", "/updates", "/upnp", "/ups", "/users", "/wireguard",
         "/zeek", *(f"/welcome/{n}" for n in range(1, 7))]
# Where the words of a box's title stand nowhere on the page: the button is about the sentence beside it.
BESIDE_A_SENTENCE = {"help-dropping": "suricata.html"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class Help(HTMLParser):
    """The buttons and boxes of one page, and the elements each stands in."""

    def __init__(self, page: str):
        super().__init__()
        self.open: list[str] = []
        self.buttons: list[tuple[dict, list[str]]] = []
        self.boxes: list[tuple[dict, list[str]]] = []
        self.ids: list[str] = []
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "button" and "popovertarget" in a:
            self.buttons.append((a, list(self.open)))
        if "popover" in a:
            self.boxes.append((a, list(self.open)))
        if tag not in VOID:
            self.open.append(tag)

    def handle_endtag(self, tag):
        if tag in self.open:
            while self.open.pop() != tag:
                pass


class Words(HTMLParser):
    """For each "?" that opens a box: the words it stands after. In a <legend>, a <summary> or a <th> those are the
    element's own text up to the button; elsewhere the text of the element before it, without a field's own."""
    HOLDERS = ("legend", "summary", "th")

    def __init__(self, page: str):
        super().__init__()
        self.open: list[list] = [["", [], []]]        # tag, its text, the text of each element closed in it
        self.after: dict[str, set[str]] = {}
        self.titles: dict[str, str] = {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "button" and "popovertarget" in a and "popovertargetaction" not in a:
            holder = next((e for e in self.open if e[0] in self.HOLDERS), None)
            before = holder[1] if holder else (self.open[-1][2] or [""])[-1:]
            self.after.setdefault(a["popovertarget"], set()).add(" ".join("".join(before).split()))
        if tag not in VOID:
            self.open.append([tag if a.get("id") is None or not a["id"].endswith("-title") else a["id"], [], []])

    def handle_data(self, data):
        if not {"select", "textarea"} & {e[0] for e in self.open}:
            for e in self.open:
                e[1].append(data)

    def handle_endtag(self, tag):
        while len(self.open) > 1:
            name, text, _ = self.open.pop()
            self.open[-1][2].append("".join(text))
            if name.endswith("-title"):
                self.titles[name.removesuffix("-title")] = " ".join("".join(text).split())
            if name == tag or name.endswith("-title"):
                break


def pages(client, priv):
    priv.installed.update({"suricata", "zeek", "crowdsec", "openvpn", "ipsec", "ups", "metrics", "ai", "brain"})
    for path in PAGES:
        r = client.get(path)
        if r.status_code == 200:
            yield path, r.text


def test_every_button_opens_the_box_that_is_labelled_by_its_title(env):
    client, csrf, stage, priv, running = env
    seen = 0
    for path, text in pages(client, priv):
        page = Help(text)
        assert len(page.ids) == len(set(page.ids)), path
        boxes = {a["id"]: a for a, _ in page.boxes}
        for a, _ in page.buttons:
            assert a["type"] == "button", path                  # a "?" in a form never sends the form
            assert a["popovertarget"] in boxes and a["aria-label"].strip(), path
        openers = [a["popovertarget"] for a, _ in page.buttons if "popovertargetaction" not in a]
        assert set(openers) == set(boxes), path             # several fields of one kind may share a box
        for a in boxes.values():
            assert a["role"] == "dialog" and a["aria-labelledby"] in page.ids, path
            assert "autofocus" in a and a["tabindex"] == "-1", path      # opening moves the reader into the box
        seen += len(boxes)
    assert seen > 0


@pytest.mark.parametrize("lang", ["en", "tr"])
def test_every_button_stands_right_after_the_words_its_box_is_titled_with(env, real_tr, lang):
    client, csrf, stage, priv, running = env
    set_language(client, csrf, lang)
    seen = 0
    for path, text in pages(client, priv):
        page = Words(text)
        for box, words in page.after.items():
            if box not in BESIDE_A_SENTENCE:
                assert all(page.titles[box] in w for w in words), (path, box, page.titles[box], words)
                seen += 1
    assert seen > 50


def test_no_button_stands_beside_a_paragraph():
    """In every state of every page, the ones no test renders included."""
    beside = [path.name for path in sorted(TEMPLATES.glob("*.html"))
              for _ in re.findall(r'class="with-help">\s*(?:\{%[^%]*%\}\s*)*<p\b', path.read_text(encoding="utf-8"))]
    assert beside == sorted(BESIDE_A_SENTENCE.values())


def test_a_section_s_button_is_no_part_of_the_section_s_name():
    """A <summary> is named by all it holds, the button's label too, unless it says which words are its name; and a box
    inside a closed <details> is not painted, so it stands outside."""
    seen = 0
    for path in sorted(TEMPLATES.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        for tag, body in re.findall(r"<summary([^>]*)>(.*?)</summary>", text, re.S):
            if "help_button(" not in body:
                continue
            fold = re.search(r'aria-labelledby="(fold-(?:\{\{[^}]*\}\}|[^" {])*)', tag)
            assert fold and f'<span id="{fold.group(1)}">' in body, (path.name, tag)
            box = re.search(r"help_button\(([^,]+),", body).group(1)
            before = text[:text.index(body)]
            assert f"{{% call help({box}," in before[:before.rindex("<details")], (path.name, box)
            seen += 1
    assert seen > 0


def test_a_box_stands_where_a_browser_leaves_it(env):
    """A browser closes an open <p> at a <div>, a <label> sends a click on its text to its field, and a <summary>
    makes what it holds a part of its name."""
    client, csrf, stage, priv, running = env
    for path, text in pages(client, priv):
        for attrs, around in Help(text).boxes:
            assert not {"p", "label", "summary", "button", "a", "ul", "tr"} & set(around[-3:]), (path, attrs["id"])


EMPTY = re.compile(r'popovertargetaction="hide"[^>]*>×</button></div>\s*(?:</div>|<p><a href="/docs/)')


def test_no_button_opens_an_empty_box(env):
    client, csrf, stage, priv, running = env
    assert [path for path, text in pages(client, priv) if EMPTY.search(text)] == []


def test_what_a_page_leaves_out_for_a_viewer_takes_its_button_with_it(env, viewer):
    client, csrf, stage, priv, running = env             # `viewer` signed this client in again, as a viewer
    assert [path for path, text in pages(client, priv) if EMPTY.search(text)] == []


def test_the_help_needs_no_script(env):
    client, _, _, priv, _ = env
    priv.installed.add("suricata")
    page = client.get("/suricata").text
    assert "popovertarget=" in page
    assert "<script" not in page and not re.search(r"\son[a-z]+=", page) and " style=" not in page


def test_the_component_speaks_the_language_of_the_page(env, real_tr):
    client, csrf, _, priv, _ = env
    priv.installed.add("suricata")
    assert 'aria-label="Help: Mode"' in client.get("/suricata").text
    set_language(client, csrf, "tr")
    page = client.get("/suricata").text
    assert 'aria-label="Yardım: ' in page and "Kılavuzda oku" in page and "Read in the guide" not in page
    set_language(client, csrf, "en")
    page = client.get("/suricata").text
    assert "Read in the guide" in page and "Kılavuzda oku" not in page


def slugs(guide: Path) -> set[str]:
    """The anchors of a guide's headings, as the site and GitHub make them, and the ones written out. A heading with
    a character outside ASCII is left out: the two make different anchors of it."""
    text = re.sub(r"^```.*?^```", "", guide.read_text(encoding="utf-8"), flags=re.S | re.M)
    found = set(re.findall(r'<a id="([^"]+)">', text))
    for heading in re.findall(r"^#+ (.+)$", text, re.M):
        if not heading.isascii():
            continue
        plain = re.sub(r"<[^>]*>|\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "")
        found.add(re.sub(r"[^\w\- ]", "", plain.strip().lower()).replace(" ", "-"))
    return found


def test_each_guide_link_leads_to_a_heading_that_exists():
    linked = 0
    for path in sorted(set(TEMPLATES.glob("*.html")) - {TEMPLATES / "_help.html"}):
        for args, body in CALL.findall(path.read_text(encoding="utf-8")):
            assert "<p" in body or "<ul" in body, (path.name, args)
            guide = GUIDE.search(args)
            if not guide:
                continue
            page, _, anchor = guide.group(1).partition("#")
            source = ROOT / "docs" / (page.strip("/") + ".md")
            assert source.is_file(), (path.name, page)
            assert not anchor or anchor in slugs(source), (path.name, guide.group(1))
            linked += 1
    assert linked > 0


def test_no_warning_class_goes_into_a_box():
    """What warns stays on the page: a box holds explanations only."""
    for path in TEMPLATES.glob("*.html"):
        if path.name != "_help.html":
            for args, body in CALL.findall(path.read_text(encoding="utf-8")):
                assert not re.search(r'class="[^"]*\b(warn|error)\b', body), (path.name, args)

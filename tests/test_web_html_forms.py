"""No console page nests a <form> inside another.

A browser's parser drops a <form> start tag that sits inside an open form, and that form's </form>
then closes the OUTER one early: every field and button after it falls out of the form. The test
client posts fields directly and would never notice, but a real browser's Next button would do nothing.
This walks the rendered HTML the way a parser sees it.
"""
from html.parser import HTMLParser

from tests.test_web_welcome import fresh  # noqa: F401  (the fixture: a box as the installer left it)
from tests.web_util import PASSWORD, env  # noqa: F401,E402


class FormDepth(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.nested = 0

    def handle_starttag(self, tag, attrs):
        if tag == "form":
            if self.depth:
                self.nested += 1
            self.depth += 1

    def handle_endtag(self, tag):
        if tag == "form" and self.depth:
            self.depth -= 1


def nested_forms(html: str) -> int:
    p = FormDepth()
    p.feed(html)
    return p.nested


PAGES = ["/", "/welcome", *(f"/welcome/{n}" for n in range(1, 7)), "/general", "/account", "/networks",
         "/firewall", "/dhcp", "/dns", "/crowdsec", "/suricata", "/changes", "/users", "/security", "/search", "/health"]
# "/account" stays in the list on purpose: it redirects to "/users", and a viewer's /users is a
# different page — test_a_viewer_users_page_nests_no_form below.


def test_no_page_nests_a_form(fresh):
    client, *_ = fresh
    bad = {}
    for path in PAGES:
        r = client.get(path)
        if r.status_code == 200 and nested_forms(r.text):
            bad[path] = nested_forms(r.text)
    assert bad == {}


def test_the_parser_check_itself_catches_a_nested_form():
    assert nested_forms('<form><input><form id="x"></form><button>Next</button></form>') == 1
    assert nested_forms('<form></form><form></form>') == 0


def test_a_viewer_users_page_nests_no_form(env):
    """A viewer's /users is its own page — the three own-account forms, no admin table."""
    client, csrf, *_ = env
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    r = client.get("/users")
    assert r.status_code == 200 and nested_forms(r.text) == 0

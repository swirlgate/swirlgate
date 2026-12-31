"""Firewall → Actions: the page of timed actions. Routes:
  GET  /firewall/actions                running / add / ended
  POST /firewall/actions/add            kind, target (of a pair: inside, outside), minutes, reason, back
  POST /firewall/actions/{id}/extend    minutes, from now: an action of one's own
  POST /firewall/actions/{id}/release
  POST /firewall/actions/protected      protected: one address, prefix or MAC per line (staged)
  POST /firewall/actions/testers        testers: the same, no prefix wider than /24 (staged)
  POST /firewall/actions/expected       source, destination, port, note: one more expected flow (staged)
  POST /firewall/actions/expected/remove

An action is not config: for it the page calls the root helper's verbs through the fake `priv` (the real verbs are
tests/test_priv_actions.py's), stages nothing and writes no audit row itself — the helper does."""
import json
from pathlib import Path

from tests.web_util import env, viewer  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent


def add(client, csrf, **kw):
    data = {"csrf": csrf, "kind": "block_ip", "target": "203.0.113.9", "minutes": "30",
            "reason": "scanning me"} | kw
    return client.post("/firewall/actions/add", data=data, follow_redirects=False)


def test_an_admin_adds_and_the_page_shows_it(env):
    client, csrf, stage, priv, _ = env
    r = add(client, csrf)
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    verb, req = priv.inputs[-1]
    assert verb == "action-add"
    # the actor is the signed-in user, never a form field; `force` is never sent
    assert json.loads(req) == {"kind": "block_ip", "target": "203.0.113.9", "minutes": 30,
                               "reason": "scanning me", "actor": "admin"}
    assert not stage.staged_path.exists()                 # not config: nothing staged
    page = client.get("/firewall/actions").text
    assert "203.0.113.9" in page and "scanning me" in page and "30 min" in page
    assert 'action="/firewall/actions/1/release"' in page


def test_an_admin_isolates_a_device(env):
    client, csrf, _, priv, _ = env
    assert add(client, csrf, kind="isolate_device", target="02:00:00:00:00:01", minutes="1440",
               reason="").status_code == 303
    assert json.loads(priv.inputs[-1][1])["kind"] == "isolate_device"
    page = client.get("/firewall/actions").text
    assert "02:00:00:00:00:01" in page and "Isolate device" in page and "24 h 0 min" in page


def test_release_sends_the_actor_and_moves_the_row_to_ended(env):
    client, csrf, _, priv, _ = env
    add(client, csrf)
    r = client.post("/firewall/actions/1/release", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    assert ("action-release", "1") in priv.calls
    assert priv.inputs[-1] == ("action-release", "admin\n")
    page = client.get("/firewall/actions").text
    assert "released by admin" in page and "Nothing is running." in page


def test_a_person_lengthens_an_action_of_their_own_and_the_page_shows_the_new_end_and_who(env):
    client, csrf, _, priv, _ = env
    add(client, csrf, minutes="10")
    page = client.get("/firewall/actions").text
    assert 'action="/firewall/actions/1/extend"' in page and "lengthened by" not in page and "until " not in page
    r = client.post("/firewall/actions/1/extend", data={"csrf": csrf, "minutes": "60"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    verb, req = priv.inputs[-1]
    assert verb == "action-extend" and json.loads(req) == {"id": 1, "minutes": 60, "actor": "admin"}
    page = client.get("/firewall/actions").text
    assert "1 h 0 min" in page and "until " in page and "lengthened by admin" in page
    client.post("/firewall/actions/1/release", data={"csrf": csrf})
    assert "lengthened by admin" in client.get("/firewall/actions").text       # among the ended ones too


def test_an_action_of_another_actor_has_no_lengthen_button_and_a_refusal_is_the_pages_error(env):
    client, csrf, _, priv, _ = env
    add(client, csrf)
    priv.act["live"][0] |= {"actor": "brain:b", "extended_by": "brain:b"}
    page = client.get("/firewall/actions").text
    assert "/extend" not in page and "/firewall/actions/1/release" in page and "lengthened by brain:b" in page
    priv.act_refuse = "action 1 was not started by admin: only its own actions can be lengthened"
    r = client.post("/firewall/actions/1/extend", data={"csrf": csrf, "minutes": "60"})
    assert r.status_code == 400 and "was not started by admin" in r.text
    n = len(priv.inputs)
    assert client.post("/firewall/actions/1/extend", data={"csrf": csrf, "minutes": "7"}).status_code == 400
    assert client.post("/firewall/actions/1/extend", data={"csrf": "wrong", "minutes": "60"}).status_code in (400, 403)
    assert len(priv.inputs) == n


def test_a_refusal_from_the_helper_is_the_pages_error(env):
    client, csrf, _, priv, _ = env
    priv.act_refuse = "203.0.113.9 is, or overlaps, 203.0.113.9 from [actions] protected"
    r = add(client, csrf)
    assert r.status_code == 400
    assert 'class="error"' in r.text and "from [actions] protected" in r.text
    r = client.post("/firewall/actions/7/release", data={"csrf": csrf})
    assert r.status_code == 400 and "from [actions] protected" in r.text
    assert priv.act["live"] == []


def test_there_is_no_also_if_protected_field_and_force_is_never_sent(env):
    client, csrf, _, priv, _ = env
    page = client.get("/firewall/actions").text
    assert "force" not in page.split("<form")[1] and 'name="force"' not in page
    add(client, csrf, force="1")
    assert "force" not in json.loads(priv.inputs[-1][1])


def test_the_form_is_checked_before_the_helper_is_asked(env):
    client, csrf, _, priv, _ = env
    for bad in ({"kind": "reboot"}, {"minutes": "7"}, {"minutes": "99999"}):
        assert add(client, csrf, **bad).status_code == 400
    assert not any(v == "action-add" for v, *_ in priv.inputs)


def test_csrf_and_origin(env):
    client, csrf, _, priv, _ = env
    assert add(client, "wrong").status_code in (400, 403)
    r = client.post("/firewall/actions/add", data={"csrf": csrf, "kind": "block_ip", "target": "203.0.113.9"},
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    assert priv.act["live"] == []


def test_a_device_name_is_shown_marked_and_escaped(env, tmp_path):
    client, csrf, _, priv, _ = env
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 <script>alert(1)</script> *\n")
    add(client, csrf, target="192.168.30.120")
    add(client, csrf, kind="isolate_device", target="02:00:00:00:00:aa")
    page = client.get("/firewall/actions").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert page.count("named by the device") == 2


def test_a_static_host_is_named_without_the_device_mark(env):
    client, csrf, stage, *_ = env
    host = stage.load()[0].hosts[0]
    add(client, csrf, target=host.ip)
    page = client.get("/firewall/actions").text
    assert host.name in page and "named by the device" not in page


def test_a_shortcut_comes_back_to_its_own_page_and_only_to_a_known_one(env):
    client, csrf, *_ = env
    assert add(client, csrf, back="/dhcp", target="203.0.113.1").headers["location"] == "/dhcp"
    assert add(client, csrf, back="/suricata", target="203.0.113.2").headers["location"] == "/suricata"
    assert add(client, csrf, back="https://evil.example/", target="203.0.113.3").headers["location"] \
        == "/firewall/actions"


def test_the_page_says_when_the_helper_did_not_answer(env):
    client, _, _, priv, _ = env
    priv.act_fail = "the helper died"
    r = client.get("/firewall/actions")
    assert r.status_code == 200 and "did not answer" in r.text


def test_a_viewer_sees_the_tables_and_cannot_post(viewer):
    client, csrf, stage = viewer
    page = client.get("/firewall/actions").text
    assert "Running" in page and "Ended" in page
    assert 'action="/firewall/actions/add"' not in page and "Release" not in page
    assert client.post("/firewall/actions/add", data={"csrf": csrf, "kind": "block_ip",
                                                      "target": "203.0.113.9", "minutes": "30"}).status_code == 403
    assert client.post("/firewall/actions/1/release", data={"csrf": csrf}).status_code == 403
    assert stage.priv.act["live"] == []


def test_the_nav_and_the_group(env):
    from swirlgate.web import app as webapp
    assert webapp.group_of("/firewall/actions") == "firewall"
    assert webapp.docs_of("/firewall/actions") == "/docs/guides/firewall/"
    base = (Path(webapp.__file__).parent / "templates" / "base.html").read_text()
    assert '("/firewall/actions", "Actions")' in base
    pages = (Path(webapp.__file__).parent / "pages.py").read_text()
    assert "pages_actions.register(app)" in pages
    client, *_ = env
    assert 'href="/firewall/actions"' in client.get("/firewall").text


def test_every_string_the_page_asks_for_is_in_the_catalog():
    import re
    from tools.msgfmt import parse_po
    text = (ROOT / "swirlgate/web/templates/actions.html").read_text(encoding="utf-8")
    asked = set()
    for body in re.findall(r"{% trans %}(.*?){% endtrans %}|{% trans [^%]*%}(.*?){% endtrans %}", text, re.S):
        s = " ".join((body[0] or body[1]).split())
        if "{{" in s:
            s = s.replace("%", "%%")
        asked.add(re.sub(r"\{\{\s*(\w+)\s*\}\}", r"%(\1)s", s))
    catalog = set(parse_po((ROOT / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po")
                           .read_text(encoding="utf-8"))) - {""}
    assert asked - catalog == set()


# --- the protected list (staged) and the Overview's line ------------------------------------

def test_the_protected_list_is_staged_one_value_per_line(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/actions/protected", follow_redirects=False,
                    data={"csrf": csrf, "protected": "192.0.2.10\n\n  198.51.100.0/24 \r\n02:00:00:00:00:AA\n"})
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    assert stage.load()[0].actions.protected == ["192.0.2.10", "198.51.100.0/24", "02:00:00:00:00:aa"]
    page = client.get("/firewall/actions").text
    assert "192.0.2.10" in page and "198.51.100.0/24" in page and "02:00:00:00:00:aa" in page
    assert "[actions]" in stage.staged_path.read_text()


def test_an_empty_box_removes_the_section(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": "192.0.2.10"})
    client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": " \n"})
    assert stage.load()[0].actions is None


def test_a_bad_line_is_refused_with_the_configs_words_and_stages_nothing(env):
    client, csrf, stage, *_ = env
    for bad in ("not-an-address", "192.0.2.10\n192.0.2.10", "192.0.2.10\n0a:00:00:00:00"):
        r = client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": bad})
        assert r.status_code == 400 and 'class="error"' in r.text, bad
    assert not stage.staged_path.exists()


def test_only_an_admin_edits_the_protected_list(viewer):
    client, csrf, stage = viewer
    assert client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": "192.0.2.10"}).status_code == 403
    assert 'name="protected"' not in client.get("/firewall/actions").text


# --- the testers list, beside the protected one (staged) --------------------------------------------

def test_the_testers_list_is_staged_one_value_per_line_and_keeps_the_protected_list(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": "192.0.2.10"})
    r = client.post("/firewall/actions/testers", follow_redirects=False,
                    data={"csrf": csrf, "testers": "192.0.2.50\n\n 198.51.100.0/24 \r\n02:00:00:00:00:BB\n"})
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    a = stage.load()[0].actions
    assert a.testers == ["192.0.2.50", "198.51.100.0/24", "02:00:00:00:00:bb"] and a.protected == ["192.0.2.10"]
    client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": "192.0.2.11"})
    a = stage.load()[0].actions
    assert a.protected == ["192.0.2.11"] and a.testers == ["192.0.2.50", "198.51.100.0/24", "02:00:00:00:00:bb"]
    page = client.get("/firewall/actions").text
    assert 'action="/firewall/actions/testers"' in page and "02:00:00:00:00:bb" in page
    assert "testers = [" in stage.staged_path.read_text()


def test_the_section_goes_only_when_both_lists_are_empty(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": "192.0.2.50"})
    client.post("/firewall/actions/protected", data={"csrf": csrf, "protected": " \n"})
    assert stage.load()[0].actions.testers == ["192.0.2.50"]
    client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": ""})
    assert stage.load()[0].actions is None


def test_a_tester_network_wider_than_a_24_is_refused_and_stages_nothing(env):
    client, csrf, stage, *_ = env
    for bad in ("198.51.100.0/23", "not-an-address", "192.0.2.50\n192.0.2.50"):
        r = client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": bad})
        assert r.status_code == 400 and 'class="error"' in r.text, bad
    assert "wider than /24" in client.post("/firewall/actions/testers",
                                           data={"csrf": csrf, "testers": "198.51.100.0/23"}).text
    assert not stage.staged_path.exists()


def test_only_an_admin_edits_the_testers_list(viewer):
    client, csrf, stage = viewer
    assert client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": "192.0.2.50"}).status_code == 403
    assert 'name="testers"' not in client.get("/firewall/actions").text


def _running_row(tmp_path, n=1, expired=False):
    from swirlgate import db
    import time
    conn = db.connect(tmp_path / "console")
    for i in range(n):
        conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                     "VALUES ('block_ip', ?, ?, ?, 'admin', '')",
                     (f"203.0.113.{i + 1}", int(time.time()) - 100, int(time.time()) + (-10 if expired else 600)))
    from tests.conftest import name_rows
    name_rows(conn)
    conn.close()


def test_the_overview_says_how_many_timed_actions_run_and_links_to_the_page(env, tmp_path):
    client, *_ = env
    assert "timed action" not in client.get("/").text                 # none: no line at all
    _running_row(tmp_path, 1)
    page = client.get("/").text
    assert '<a href="/firewall/actions">1 timed action running</a>' in page
    _running_row(tmp_path, 1)
    # a second row with the same target is fine for the ledger; the page counts rows that are running
    assert "2 timed actions running" in client.get("/").text


def test_an_expired_action_is_not_counted_on_the_overview(env, tmp_path):
    client, *_ = env
    _running_row(tmp_path, 2, expired=True)
    assert "timed action" not in client.get("/").text


def test_a_viewer_sees_the_overview_line_too(viewer, tmp_path):
    client, csrf, stage = viewer
    _running_row(tmp_path, 1)
    assert "1 timed action running" in client.get("/").text


def test_an_admin_closes_one_path_sees_it_and_releases_it(env, tmp_path):
    client, csrf, stage, priv, _ = env
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 laptop *\n")
    page = client.get("/firewall/actions").text
    assert 'name="inside"' in page and 'name="outside"' in page and 'value="block_pair"' in page
    r = add(client, csrf, kind="block_pair", target="", inside=" 192.168.30.120", outside="203.0.113.9 ")
    assert r.status_code == 303
    assert json.loads(priv.inputs[-1][1]) == {"kind": "block_pair", "target": "192.168.30.120,203.0.113.9", "minutes": 30,
                                              "reason": "scanning me", "actor": "admin"}
    assert not stage.staged_path.exists()
    page = client.get("/firewall/actions").text
    row = "<code>192.168.30.120</code></a> ↔ <code>203.0.113.9</code>"
    assert row in page and "laptop" in page
    assert page.count("<h3>Block one path</h3>") == 1 and page.count("<td>Block one path") == 1      # the form, the row
    assert client.post("/firewall/actions/1/release", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    page = client.get("/firewall/actions").text
    assert row in page and "released by admin" in page and "Nothing is running." in page


def test_a_path_needs_both_ends_and_the_helpers_refusal_names_both(env):
    client, csrf, _, priv, _ = env
    for ends in ({"inside": "192.168.30.120"}, {"outside": "203.0.113.9"}, {"inside": " ", "outside": "203.0.113.9"}):
        r = add(client, csrf, kind="block_pair", target="", **ends)
        assert r.status_code == 400 and "give both ends" in r.text
    assert not any(v == "action-add" for v, *_ in priv.inputs)
    priv.act_refuse = ("the two ends are the wrong way round: 203.0.113.9, given as the inside address, is outside, and "
                       "192.168.30.120, given as the outside address, is inside")
    r = add(client, csrf, kind="block_pair", target="", inside="203.0.113.9", outside="192.168.30.120")
    assert r.status_code == 400 and priv.act_refuse in r.text


def test_a_viewer_has_no_form_for_a_path(viewer):
    client, *_ = viewer
    assert 'name="inside"' not in client.get("/firewall/actions").text


# --- the expected flows (staged) ------------------------------------------------------------------------

def expect(client, csrf, **kw):
    data = {"csrf": csrf, "source": "192.0.2.40", "destination": "", "port": "", "note": ""} | kw
    return client.post("/firewall/actions/expected", data=data, follow_redirects=False)


def test_an_expected_flow_is_staged_shown_and_taken_out_again(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": "192.0.2.50"})
    r = expect(client, csrf, source=" 02:00:00:00:00:AA ", destination="198.51.100.10", port="443", note="backup <b>")
    assert r.status_code == 303 and r.headers["location"] == "/firewall/actions"
    assert expect(client, csrf).status_code == 303
    one, two = stage.load()[0].actions.expected
    assert (one.source, one.destination, one.port, one.note) == ("02:00:00:00:00:aa", "198.51.100.10", 443, "backup <b>")
    assert (two.source, two.destination, two.port, two.note) == ("192.0.2.40", None, None, "")
    page = client.get("/firewall/actions").text
    assert "02:00:00:00:00:aa" in page and "backup &lt;b&gt;" in page and "every destination" in page
    assert "hides the most" not in page
    # the other lists' forms leave the flows alone
    client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": ""})
    assert len(stage.load()[0].actions.expected) == 2
    gone = {"csrf": csrf, "source": one.source, "destination": one.destination, "port": "443"}
    assert client.post("/firewall/actions/expected/remove", data=gone, follow_redirects=False).status_code == 303
    assert stage.load()[0].actions.expected == [two]
    r = client.post("/firewall/actions/expected/remove", data=gone)
    assert r.status_code == 400 and "no such entry" in r.text
    client.post("/firewall/actions/expected/remove", data={"csrf": csrf, "source": "192.0.2.40"})
    assert stage.load()[0].actions is None


def test_a_whole_network_to_everywhere_is_shown_with_a_warning(env):
    client, csrf, stage, *_ = env
    assert expect(client, csrf, source="192.0.2.0/24", destination="198.51.100.10").status_code == 303
    assert "hides the most" not in client.get("/firewall/actions").text
    assert expect(client, csrf, source="203.0.113.0/24").status_code == 303
    assert client.get("/firewall/actions").text.count("hides the most") == 1


def test_an_expected_flow_that_is_refused_stages_nothing_and_says_why(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/actions/testers", data={"csrf": csrf, "testers": "192.0.2.50"})
    for bad, words in (({"source": ""}, "give a source"), ({"source": "192.0.2.50"}, "actions.testers"),
                       ({"destination": "files.example.com"}, "not an address or a prefix"), ({"port": "https"}, "port: a number"),
                       ({"port": "70000"}, "1-65535"), ({"source": "192.0.2.40\n192.0.2.41"}, "one source for each entry")):
        r = expect(client, csrf, **bad)
        assert r.status_code == 400 and words in r.text, bad
        assert stage.load()[0].actions.expected == []
    assert expect(client, csrf).status_code == 303
    r = expect(client, csrf, port="443")
    assert r.status_code == 400 and "cover the same flows" in r.text


def test_only_an_admin_edits_the_expected_flows(viewer):
    client, csrf, stage = viewer
    assert expect(client, csrf).status_code == 403
    assert client.post("/firewall/actions/expected/remove", data={"csrf": csrf, "source": "x"}).status_code == 403
    assert 'action="/firewall/actions/expected"' not in client.get("/firewall/actions").text

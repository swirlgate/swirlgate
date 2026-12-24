"""Editing a record in place: the name in a table opens the page's own form filled in, saving replaces
the record where it stands.

  GET  <page>?edit=<name>        the form of that record (admin only; a name that is not there says so)
  POST <page>/<name>/edit        every field of the form, plus `was`, the digest the form was opened with

What these tests pin down for every record kind: each field can be changed; a bad value says what the add
form says; the record keeps its position and the fields the form does not show; a form opened before
someone else changed or removed the record is refused; one audit row per edit, with no secret in it.
"""
import re

import pytest

from swirlgate.modules import ipsec
from tests.web_util import env, viewer  # noqa: F401

RULES = "/firewall/rules"
REDIRECTS = "/firewall/redirects"


def was_of(client, url):
    """The digest an open edit form carries."""
    page = client.get(url)
    assert page.status_code == 200, page.text[:300]
    return re.search(r'name="was" value="([0-9a-f]+)"', page.text).group(1)


def audit_rows(client, action):
    return client.get("/audit").text.count(action)


def stage_redirect(client, csrf, name="web-tls", **over):
    data = {"csrf": csrf, "name": name, "src": "wan", "proto": "tcp", "src_dport": "8443",
            "dest_ip": "192.168.50.6", "dest_port": "443", **over}
    assert client.post("/firewall/redirects/add", data=data, follow_redirects=False).status_code == 303


# --- firewall rules

RULE = {"name": "home-to-web", "src": "home", "dest": "srv", "proto": "tcp", "src_ip": "",
        "dest_ip": "192.168.50.6", "dest_port": "80,443", "target": "accept", "start_time": "",
        "stop_time": ""}


def rule_edit(client, csrf, old="home-to-web", was=None, **over):
    """Save the rule `old` with the form's values, `over` changing some of them."""
    was = was if was is not None else was_of(client, f"{RULES}?edit={old}")
    return client.post(f"{RULES}/{old}/edit", data={"csrf": csrf, "was": was, **RULE, "name": old, **over},
                       follow_redirects=False)


def rules_of(stage):
    return stage.load()[0].rules


def test_the_rule_name_is_a_link_to_its_form(env):
    client, *_ = env
    assert f'href="{RULES}?edit=home-to-web"' in client.get(RULES).text
    form = client.get(f"{RULES}?edit=home-to-web").text
    assert f'action="{RULES}/home-to-web/edit"' in form
    assert 'name="dest_port" placeholder="80,443 or 8000-8100" value="80,443"' in form
    assert 'value="192.168.50.6"' in form and '<option value="srv" selected>' in form


def test_a_viewer_gets_no_link_and_no_form(viewer):
    client, csrf, *_ = viewer
    page = client.get(f"{RULES}?edit=home-to-web").text
    assert "?edit=" not in page and "/edit" not in page
    assert client.post(f"{RULES}/home-to-web/edit",
                       data={"csrf": csrf, "was": "x", **RULE}).status_code == 403


@pytest.mark.parametrize("field,value,attr,expected", [
    ("name", "home-to-web2", "name", "home-to-web2"),
    ("src", "iot", "src", "iot"),
    ("dest", "", "dest", None),
    ("proto", "udp", "proto", "udp"),
    ("src_ip", "10.9.0.0/24", "src_ip", "10.9.0.0/24"),
    ("dest_ip", "192.168.50.7", "dest_ip", "192.168.50.7"),
    ("dest_port", "8080", "dest_port", "8080"),
    ("target", "drop", "target", "drop"),
    ("start_time", "08:00", "start_time", "08:00"),
])
def test_each_rule_field_can_be_changed(env, field, value, attr, expected):
    client, csrf, stage, *_ = env
    extra = {"stop_time": "18:00"} if field == "start_time" else {}
    r = rule_edit(client, csrf, **{field: value}, **extra)
    assert r.status_code == 303 and r.headers["location"] == RULES
    rule = next(x for x in rules_of(stage) if x.name == ("home-to-web2" if field == "name" else "home-to-web"))
    assert getattr(rule, attr) == expected


def test_a_rule_keeps_its_place_and_the_others_stay(env):
    client, csrf, stage, *_ = env
    before = [r for r in rules_of(stage)]
    rule_edit(client, csrf, **{"name": "renamed", "dest_port": "443"})
    after = rules_of(stage)
    assert [r.name for r in after] == [r.name if r.name != "home-to-web" else "renamed" for r in before]
    assert [r for r in after if r.name != "renamed"] == [r for r in before if r.name != "home-to-web"]


def test_the_days_and_the_window_of_a_rule_are_edited(env):
    client, csrf, stage, *_ = env
    r = client.post(f"{RULES}/home-to-web/edit", data={
        "csrf": csrf, "was": was_of(client, f"{RULES}?edit=home-to-web"), **RULE,
        "start_time": "22:00", "stop_time": "07:00", "weekdays": ["mon", "fri"]}, follow_redirects=False)
    assert r.status_code == 303
    rule = next(x for x in rules_of(stage) if x.name == "home-to-web")
    assert (rule.start_time, rule.stop_time, rule.weekdays) == ("22:00", "07:00", ["mon", "fri"])
    form = client.get(f"{RULES}?edit=home-to-web").text
    assert 'name="start_time" value="22:00"' in form
    assert 'value="mon" checked' in form and 'value="tue" checked' not in form
    # clearing them again
    client.post(f"{RULES}/home-to-web/edit", data={
        "csrf": csrf, "was": was_of(client, f"{RULES}?edit=home-to-web"), **RULE}, follow_redirects=False)
    rule = next(x for x in rules_of(stage) if x.name == "home-to-web")
    assert (rule.start_time, rule.stop_time, rule.weekdays) == (None, None, None)


def test_a_bad_value_says_what_the_add_form_says(env):
    client, csrf, stage, *_ = env
    add = client.post("/firewall/rules/add", data={"csrf": csrf, **RULE, "name": "new-one",
                                                  "dest_port": "22 } accept"})
    edit = rule_edit(client, csrf, dest_port="22 } accept")
    assert add.status_code == edit.status_code == 400
    msg = re.search(r'<p class="error">(.*?)</p>', add.text).group(1)
    shown = re.search(r'<p class="error">(.*?)</p>', edit.text).group(1)
    assert re.sub(r"rule\[\d+\]", "rule[]", msg) == re.sub(r"rule\[\d+\]", "rule[]", shown)
    assert not stage.staged_path.exists()
    # the form comes back with what was typed, still bound to the same record
    assert 'value="22 } accept"' in edit.text and 'action="/firewall/rules/home-to-web/edit"' in edit.text


def test_a_rule_cannot_take_another_rules_name(env):
    client, csrf, stage, *_ = env
    r = rule_edit(client, csrf, **{"name": "vpn-to-srv"})
    assert r.status_code == 400 and "twice" in r.text
    assert not stage.staged_path.exists()


def test_a_rule_edit_made_from_a_stale_form_is_refused(env):
    client, csrf, stage, *_ = env
    was = was_of(client, f"{RULES}?edit=home-to-web")      # tab one opens the form
    assert rule_edit(client, csrf, **{"dest_port": "9000"}).status_code == 303       # tab two saves
    r = rule_edit(client, csrf, was=was, **{"target": "drop"})                       # tab one saves
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    rule = next(x for x in rules_of(stage) if x.name == "home-to-web")
    assert (rule.dest_port, rule.target) == ("9000", "accept")
    assert 'action="/firewall/rules/home-to-web/edit"' not in r.text      # no form to resubmit blindly


def test_a_rule_edit_of_a_removed_or_renamed_rule_is_refused(env):
    client, csrf, stage, *_ = env
    was = was_of(client, f"{RULES}?edit=home-to-web")
    client.post(f"{RULES}/home-to-web/delete", data={"csrf": csrf})
    r = rule_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert all(x.name != "home-to-web" for x in rules_of(stage))
    assert client.get(f"{RULES}?edit=home-to-web").status_code == 404


def test_an_edit_without_its_digest_is_refused(env):
    client, csrf, stage, *_ = env
    r = rule_edit(client, csrf, was="")
    assert r.status_code == 400 and not stage.staged_path.exists()


def test_a_rule_edit_without_csrf_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post(f"{RULES}/home-to-web/edit", data={"was": was_of(client, f"{RULES}?edit=home-to-web"), **RULE})
    assert r.status_code in (400, 403) and not stage.staged_path.exists()


def test_a_rule_edit_writes_one_audit_row(env):
    client, csrf, *_ = env
    rule_edit(client, csrf, **{"dest_port": "8080"})
    assert audit_rows(client, "staged.firewall.rule.edit") == 1
    rule_edit(client, csrf, **{"dest_port": "x y"})                 # refused: no row
    assert audit_rows(client, "staged.firewall.rule.edit") == 1


def test_a_rule_edit_is_staged_like_an_add(env):
    client, csrf, stage, *_ = env
    assert not stage.has_changes()
    rule_edit(client, csrf, **{"dest_port": "8080"})
    assert stage.has_changes()
    diff = "\n".join(stage.diff())
    assert '-dest_port = "80,443"' in diff and '+dest_port = "8080"' in diff


# --- port forwardings

def redirect_edit(client, csrf, old="web-tls", was=None, **over):
    was = was if was is not None else was_of(client, f"{REDIRECTS}?edit={old}")
    data = {"csrf": csrf, "was": was, "name": old, "src": "wan", "proto": "tcp", "src_dport": "8443",
            "dest_ip": "192.168.50.6", "dest_port": "443", **over}
    return client.post(f"{REDIRECTS}/{old}/edit", data=data, follow_redirects=False)


def redirects_of(stage):
    return stage.load()[0].redirects


@pytest.mark.parametrize("field,value,attr,expected", [
    ("name", "web-tls2", "name", "web-tls2"),
    ("src", "home", "src", "home"),
    ("proto", "udp", "proto", "udp"),
    ("src_dport", "9443", "src_dport", "9443"),
    ("dest_ip", "192.168.50.7", "dest_ip", "192.168.50.7"),
    ("dest_port", "", "dest_port", None),
])
def test_each_port_forwarding_field_can_be_changed(env, field, value, attr, expected):
    client, csrf, stage, *_ = env
    stage_redirect(client, csrf)
    r = redirect_edit(client, csrf, **{field: value})
    assert r.status_code == 303 and r.headers["location"] == REDIRECTS
    name = "web-tls2" if field == "name" else "web-tls"
    assert getattr(next(x for x in redirects_of(stage) if x.name == name), attr) == expected


def test_port_forwardings_keep_their_order(env):
    client, csrf, stage, *_ = env
    stage_redirect(client, csrf, "first", src_dport="8001")
    stage_redirect(client, csrf, "second", src_dport="8002")
    stage_redirect(client, csrf, "third", src_dport="8003")
    redirect_edit(client, csrf, "second", **{"name": "middle", "dest_port": "444"})
    assert [r.name for r in redirects_of(stage)] == ["first", "middle", "third"]


def test_the_port_forwarding_name_is_a_link_and_the_form_is_filled(env):
    client, csrf, *_ = env
    stage_redirect(client, csrf)
    assert f'href="{REDIRECTS}?edit=web-tls"' in client.get(REDIRECTS).text
    form = client.get(f"{REDIRECTS}?edit=web-tls").text
    assert 'value="8443"' in form and 'value="192.168.50.6"' in form and 'value="443"' in form
    assert '<option value="wan" selected>' in form


def test_a_bad_port_forwarding_value_says_what_the_add_form_says(env):
    client, csrf, stage, *_ = env
    stage_redirect(client, csrf)
    before = stage.text()
    bad = {"dest_ip": "not-an-address"}
    add = client.post("/firewall/redirects/add", data={
        "csrf": csrf, "name": "other", "src": "wan", "proto": "tcp", "src_dport": "9000",
        "dest_port": "", **bad})
    edit = redirect_edit(client, csrf, **bad)
    assert add.status_code == edit.status_code == 400
    norm = lambda t: re.sub(r"redirect\[\d+\]", "redirect[]", re.search(r'<p class="error">(.*?)</p>', t).group(1))
    assert norm(add.text) == norm(edit.text)
    assert stage.text() == before


def test_a_port_forwarding_cannot_take_another_ones_name(env):
    client, csrf, stage, *_ = env
    stage_redirect(client, csrf, "one", src_dport="8001")
    stage_redirect(client, csrf, "two", src_dport="8002")
    r = redirect_edit(client, csrf, "two", **{"name": "one"})
    assert r.status_code == 400 and "twice" in r.text


def test_a_stale_port_forwarding_edit_is_refused(env):
    client, csrf, stage, *_ = env
    stage_redirect(client, csrf)
    was = was_of(client, f"{REDIRECTS}?edit=web-tls")
    redirect_edit(client, csrf, **{"dest_port": "444"})
    r = redirect_edit(client, csrf, was=was, **{"dest_port": "445"})
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert redirects_of(stage)[0].dest_port == "444"
    client.post(f"{REDIRECTS}/web-tls/delete", data={"csrf": csrf})
    r = redirect_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text


def test_a_port_forwarding_edit_writes_one_audit_row(env):
    client, csrf, *_ = env
    stage_redirect(client, csrf)
    redirect_edit(client, csrf, **{"dest_port": "444"})
    assert audit_rows(client, "staged.firewall.redirect.edit") == 1


# --- WireGuard interfaces and peers

WG = "/wireguard"
KEY_A = "A" * 42 + "E="
KEY_B = "B" * 42 + "E="
KEY_C = "C" * 42 + "E="


def post(client, csrf, url, **data):
    return client.post(url, data={"csrf": csrf, **data}, follow_redirects=False)


@pytest.fixture
def wg(env):
    """The reference box plus two interfaces and three peers (one with a preshared key)."""
    client, csrf, stage, *rest = env
    post(client, csrf, "/wireguard/add", name="wg0", address="10.13.14.1/24", zone="lab", listen_port="51820")
    post(client, csrf, "/wireguard/add", name="wg1", address="10.13.15.1/24", zone="srv", listen_port="")
    post(client, csrf, "/wireguard/wg0/peers/add", peer="phone", public_key=KEY_A,
         allowed_ips="10.13.14.2/32", endpoint="vpn.example.net:51820", keepalive="25")
    post(client, csrf, "/wireguard/wg0/peers/add", peer="laptop", public_key=KEY_B,
         allowed_ips="10.13.14.3/32", preshared_key="on")
    post(client, csrf, "/wireguard/wg0/peers/add", peer="tablet", public_key=KEY_C,
         allowed_ips="10.13.14.4/32")
    return env


def wg_edit(client, csrf, old="wg0", was=None, **over):
    was = was if was is not None else was_of(client, f"{WG}?edit={old}")
    data = {"address": "10.13.14.1/24", "zone": "lab", "listen_port": "51820", **over}
    return post(client, csrf, f"{WG}/{old}/edit", was=was, **data)


def peer_edit(client, csrf, old="phone", iface="wg0", was=None, **over):
    was = was if was is not None else was_of(client, f"{WG}?edit={iface}&peer={old}")
    data = {"peer": old, "public_key": {"phone": KEY_A, "laptop": KEY_B, "tablet": KEY_C}[old],
            "allowed_ips": {"phone": "10.13.14.2/32", "laptop": "10.13.14.3/32", "tablet": "10.13.14.4/32"}[old],
            "endpoint": "vpn.example.net:51820" if old == "phone" else "",
            "keepalive": "25" if old == "phone" else "", **over}
    return post(client, csrf, f"{WG}/{iface}/peers/{old}/edit", was=was, **data)


def wg_of(stage, name):
    return next(w for w in stage.load()[0].wireguard if w.name == name)


def peer_of(stage, name):
    return next(p for p in stage.load()[0].wireguard_peers if p.name == name)


def test_the_interface_and_peer_names_are_links_to_their_forms(wg):
    client, *_ = wg
    page = client.get(WG).text
    assert f'href="{WG}?edit=wg0"' in page and f'href="{WG}?edit=wg0&amp;peer=phone"' in page
    form = client.get(f"{WG}?edit=wg0").text
    assert f'action="{WG}/wg0/edit"' in form and 'value="10.13.14.1/24"' in form and 'value="51820"' in form
    peer = client.get(f"{WG}?edit=wg0&peer=phone").text
    assert f'action="{WG}/wg0/peers/phone/edit"' in peer
    assert f'value="{KEY_A}"' in peer and 'value="vpn.example.net:51820"' in peer and 'value="25"' in peer


@pytest.mark.parametrize("field,value,attr,expected", [
    ("address", "10.13.16.1/24", "address", "10.13.16.1/24"),
    ("zone", "srv", "zone", "srv"),
    ("listen_port", "51821", "listen_port", 51821),
    ("listen_port", "", "listen_port", None),
])
def test_each_interface_field_can_be_changed(wg, field, value, attr, expected):
    client, csrf, stage, *_ = wg
    r = wg_edit(client, csrf, **{field: value})
    assert r.status_code == 303 and r.headers["location"] == WG
    assert getattr(wg_of(stage, "wg0"), attr) == expected


def test_an_interface_edit_keeps_its_name_its_place_and_what_the_form_does_not_show(wg):
    client, csrf, stage, *_ = wg
    cfg, _ = stage.load()
    next(w for w in cfg.wireguard if w.name == "wg0").address6 = "fd00:8::1/64"
    stage.save(cfg)
    r = wg_edit(client, csrf, listen_port="51822", name="wg9")      # a posted name is not a field
    assert r.status_code == 303
    cfg, _ = stage.load()
    assert [w.name for w in cfg.wireguard] == ["wg0", "wg1"]
    assert (cfg.wireguard[0].address6, cfg.wireguard[0].listen_port) == ("fd00:8::1/64", 51822)
    assert [(p.interface, p.name) for p in cfg.wireguard_peers] == [("wg0", "phone"), ("wg0", "laptop"),
                                                                    ("wg0", "tablet")]


def test_a_bad_interface_value_says_what_the_add_form_says(wg):
    client, csrf, stage, *_ = wg
    before = stage.text()
    add = post(client, csrf, "/wireguard/add", name="wg5", address="nonsense", zone="lab", listen_port="")
    edit = wg_edit(client, csrf, address="nonsense")
    assert add.status_code == edit.status_code == 400
    norm = lambda t: re.sub(r"\[\d+\]", "[]", re.search(r'<p class="error">(.*?)</p>', t).group(1))
    assert norm(add.text) == norm(edit.text)
    assert stage.text() == before
    assert "must be a whole number" in wg_edit(client, csrf, listen_port="x").text


def test_a_stale_or_vanished_interface_edit_is_refused(wg):
    client, csrf, stage, *_ = wg
    was = was_of(client, f"{WG}?edit=wg1")
    wg_edit(client, csrf, "wg1", was=was, address="10.13.15.1/24", zone="srv", listen_port="51900")
    r = wg_edit(client, csrf, "wg1", was=was, address="10.13.15.1/24", zone="srv", listen_port="51901")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert wg_of(stage, "wg1").listen_port == 51900
    post(client, csrf, "/wireguard/wg1/delete")
    r = wg_edit(client, csrf, "wg1", was=was, address="10.13.15.1/24", zone="srv", listen_port="51902")
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert client.get(f"{WG}?edit=wg1").status_code == 404


def test_an_interface_edit_writes_one_audit_row(wg):
    client, csrf, *_ = wg
    wg_edit(client, csrf, listen_port="51822")
    assert audit_rows(client, "staged.wireguard.edit") == 1


@pytest.mark.parametrize("field,value,attr,expected", [
    ("public_key", "D" * 42 + "E=", "public_key", "D" * 42 + "E="),
    ("allowed_ips", "10.13.14.2/32, 192.0.2.0/24", "allowed_ips", ["10.13.14.2/32", "192.0.2.0/24"]),
    ("endpoint", "", "endpoint", None),
    ("endpoint", "203.0.113.5:51820", "endpoint", "203.0.113.5:51820"),
    ("keepalive", "", "keepalive", None),
    ("keepalive", "30", "keepalive", 30),
    ("peer", "handset", "name", "handset"),
])
def test_each_peer_field_can_be_changed(wg, field, value, attr, expected):
    client, csrf, stage, *_ = wg
    r = peer_edit(client, csrf, **{field: value})
    assert r.status_code == 303 and r.headers["location"] == WG
    name = "handset" if field == "peer" else "phone"
    assert getattr(peer_of(stage, name), attr) == expected


def test_a_peer_keeps_its_place(wg):
    client, csrf, stage, *_ = wg
    peer_edit(client, csrf, "laptop", **{"allowed_ips": "10.13.14.9/32"})
    assert [p.name for p in stage.load()[0].wireguard_peers] == ["phone", "laptop", "tablet"]


def test_a_preshared_key_is_not_shown_and_an_edit_keeps_it(wg):
    client, csrf, stage, *_ = wg
    page = client.get(f"{WG}?edit=wg0&peer=laptop").text
    form = page[page.index("/peers/laptop/edit"):].split("</form>")[0]
    assert "preshared key: on (kept)" in form and 'name="preshared_key"' not in form
    r = peer_edit(client, csrf, "laptop", **{"allowed_ips": "10.13.14.9/32"})      # no preshared_key posted
    assert r.status_code == 303
    assert peer_of(stage, "laptop").preshared_key is True
    peer_edit(client, csrf, "laptop", **{"preshared_key": ""})
    assert peer_of(stage, "laptop").preshared_key is True


def test_a_peer_without_one_can_ask_for_a_preshared_key(wg):
    client, csrf, stage, *_ = wg
    page = client.get(f"{WG}?edit=wg0&peer=tablet").text
    assert 'name="preshared_key"' in page[page.index("/peers/tablet/edit"):].split("</form>")[0]
    peer_edit(client, csrf, "tablet", **{"preshared_key": "on"})
    assert peer_of(stage, "tablet").preshared_key is True


def test_a_peer_with_a_preshared_key_cannot_be_renamed(wg):
    client, csrf, stage, *_ = wg
    r = peer_edit(client, csrf, "laptop", **{"peer": "notebook"})
    assert r.status_code == 400 and "keeps its name" in r.text
    assert [p.name for p in stage.load()[0].wireguard_peers] == ["phone", "laptop", "tablet"]


def test_a_peer_cannot_take_another_peers_name_or_key(wg):
    client, csrf, stage, *_ = wg
    r = peer_edit(client, csrf, "phone", **{"peer": "tablet"})
    assert r.status_code == 400
    r = peer_edit(client, csrf, "phone", **{"public_key": KEY_C})
    assert r.status_code == 400 and "a public key is used twice" in r.text


def test_a_peer_name_may_repeat_on_another_interface(wg):
    client, csrf, stage, *_ = wg
    post(client, csrf, "/wireguard/wg1/peers/add", peer="other", public_key="D" * 42 + "E=",
         allowed_ips="10.13.15.2/32")
    r = post(client, csrf, f"{WG}/wg1/peers/other/edit", was=was_of(client, f"{WG}?edit=wg1&peer=other"),
             peer="phone", public_key="D" * 42 + "E=", allowed_ips="10.13.15.2/32", endpoint="", keepalive="")
    assert r.status_code == 303


def test_a_bad_peer_value_says_what_the_add_form_says(wg):
    client, csrf, stage, *_ = wg
    before = stage.text()
    bad = {"allowed_ips": "not-a-network"}
    add = post(client, csrf, "/wireguard/wg0/peers/add", peer="fresh", public_key="D" * 42 + "E=",
               endpoint="", keepalive="", **bad)
    edit = peer_edit(client, csrf, **bad)
    assert add.status_code == edit.status_code == 400
    norm = lambda t: re.sub(r"\[\d+\]", "[]", re.search(r'<p class="error">(.*?)</p>', t).group(1))
    assert norm(add.text) == norm(edit.text)
    assert stage.text() == before
    assert 'value="not-a-network"' in edit.text            # the typed value is still there


def test_a_stale_or_vanished_peer_edit_is_refused(wg):
    client, csrf, stage, *_ = wg
    was = was_of(client, f"{WG}?edit=wg0&peer=phone")
    peer_edit(client, csrf, "phone", **{"keepalive": "40"})
    r = peer_edit(client, csrf, "phone", was=was, **{"keepalive": "50"})
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert peer_of(stage, "phone").keepalive == 40
    post(client, csrf, "/wireguard/wg0/peers/phone/delete")
    r = peer_edit(client, csrf, "phone", was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert client.get(f"{WG}?edit=wg0&peer=phone").status_code == 404


def test_a_peer_edit_writes_one_audit_row_without_a_key(wg):
    client, csrf, *_ = wg
    peer_edit(client, csrf, "laptop", **{"allowed_ips": "10.13.14.9/32"})
    page = client.get("/audit").text
    assert page.count("staged.wireguard.peers.edit") == 1
    assert KEY_B not in page


# --- IPsec tunnels

IPSEC = "/ipsec"
TUNNEL = {"zone": "lab", "remote": "203.0.113.9", "local_subnets": "192.168.40.0/24",
          "remote_subnets": "10.20.0.0/24", "proposals": "modern", "initiate": "on", "local_id": "",
          "remote_id": ""}


@pytest.fixture
def tunnels(env, monkeypatch):
    """The reference box with the add-on on, strongSwan's tool 'installed' and two tunnels."""
    monkeypatch.setattr(ipsec, "installed", lambda: True)
    client, csrf, stage, priv, _ = env
    priv.installed.add("ipsec")
    post(client, csrf, "/ipsec/add", name="office", **TUNNEL)
    post(client, csrf, "/ipsec/add", name="shop", **{**TUNNEL, "remote": "vpn.example.net",
                                                       "local_subnets": "192.168.41.0/24",
                                                       "remote_subnets": "172.16.9.0/24", "initiate": ""})
    return env


def tunnel_edit(client, csrf, old="office", was=None, **over):
    was = was if was is not None else was_of(client, f"{IPSEC}?edit={old}")
    return post(client, csrf, f"{IPSEC}/{old}/edit", was=was, **{**TUNNEL, **over})


def tunnel_of(stage, name="office"):
    return next(t for t in stage.load()[0].ipsec if t.name == name)


def test_the_tunnel_name_is_a_link_and_the_form_is_filled(tunnels):
    client, *_ = tunnels
    assert f'href="{IPSEC}?edit=office"' in client.get(IPSEC).text
    form = client.get(f"{IPSEC}?edit=shop").text
    assert f'action="{IPSEC}/shop/edit"' in form and 'value="vpn.example.net"' in form
    assert 'value="172.16.9.0/24"' in form
    assert 'name="initiate" checked' not in form[form.index("/ipsec/shop/edit"):].split("</form>")[0]
    assert 'name="initiate" checked' in client.get(f"{IPSEC}?edit=office").text


@pytest.mark.parametrize("field,value,attr,expected", [
    ("zone", "srv", "zone", "srv"),
    ("remote", "198.51.100.4", "remote", "198.51.100.4"),
    ("local_subnets", "192.168.40.0/24, 192.168.42.0/24", "local_subnets", ["192.168.40.0/24", "192.168.42.0/24"]),
    ("remote_subnets", "10.21.0.0/24", "remote_subnets", ["10.21.0.0/24"]),
    ("proposals", "compatible", "proposals", "compatible"),
    ("initiate", "", "initiate", False),
    ("local_id", "gw.example.org", "local_id", "gw.example.org"),
    ("remote_id", "vpn.example.net", "remote_id", "vpn.example.net"),
])
def test_each_tunnel_field_can_be_changed(tunnels, field, value, attr, expected):
    client, csrf, stage, *_ = tunnels
    r = tunnel_edit(client, csrf, **{field: value})
    assert r.status_code == 303 and r.headers["location"] == IPSEC
    assert getattr(tunnel_of(stage), attr) == expected


def test_a_tunnel_edit_keeps_its_name_its_place_and_touches_the_key_only_when_one_is_typed(tunnels):
    client, csrf, stage, priv, _ = tunnels
    before = len(priv.calls)
    r = tunnel_edit(client, csrf, remote="198.51.100.4", name="renamed")      # a posted name is not a field
    assert r.status_code == 303
    assert [t.name for t in stage.load()[0].ipsec] == ["office", "shop"]
    assert not any(c[0] == "ipsec-psk" for c in priv.calls[before:])
    assert "pre-shared" in client.get(f"{IPSEC}?edit=office").text
    form = client.get(f"{IPSEC}?edit=office").text.split("/ipsec/office/edit")[1].split("</form>")[0]
    assert re.search(r'name="key" autocomplete="new-password"', form) and 'name="key" value' not in form   # never filled in


def test_a_bad_tunnel_value_says_what_the_add_form_says(tunnels):
    client, csrf, stage, *_ = tunnels
    before = stage.text()
    bad = {"local_subnets": "10.0.0.0/8"}
    add = post(client, csrf, "/ipsec/add", name="third", **{**TUNNEL, **bad})
    edit = tunnel_edit(client, csrf, **bad)
    assert add.status_code == edit.status_code == 400 and "overlaps remote_subnets" in edit.text
    norm = lambda t: re.sub(r"\[\d+\]", "[]", re.search(r'<p class="error">(.*?)</p>', t).group(1))
    assert norm(add.text) == norm(edit.text)
    assert stage.text() == before
    assert 'value="10.0.0.0/8"' in edit.text
    assert "no zone named" in tunnel_edit(client, csrf, zone="nosuch").text


def test_a_stale_or_vanished_tunnel_edit_is_refused(tunnels):
    client, csrf, stage, *_ = tunnels
    was = was_of(client, f"{IPSEC}?edit=office")
    tunnel_edit(client, csrf, remote="198.51.100.4")
    r = tunnel_edit(client, csrf, was=was, remote="198.51.100.5")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert tunnel_of(stage).remote == "198.51.100.4"
    post(client, csrf, "/ipsec/office/delete")
    r = tunnel_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert client.get(f"{IPSEC}?edit=office").status_code == 404


def test_a_tunnel_edit_writes_one_audit_row(tunnels):
    client, csrf, *_ = tunnels
    tunnel_edit(client, csrf, remote="198.51.100.4")
    assert audit_rows(client, "staged.ipsec.edit") == 1


# --- DHCP static leases

DHCP = "/dhcp"


def host_edit(client, csrf, old="web", was=None, **over):
    was = was if was is not None else was_of(client, f"{DHCP}?edit={old}")
    return post(client, csrf, f"{DHCP}/hosts/{old}/edit",
                was=was, **{"name": old, "mac": "02:00:00:00:10:06", "ip": "192.168.50.6", **over})


def host_of(stage, name):
    return next(h for h in stage.load()[0].hosts if h.name == name)


@pytest.mark.parametrize("field,value,attr,expected", [
    ("name", "webserver", "name", "webserver"),
    ("mac", "02:00:00:00:10:AB", "mac", "02:00:00:00:10:ab"),
    ("ip", "192.168.50.9", "ip", "192.168.50.9"),
])
def test_each_static_lease_field_can_be_changed(env, field, value, attr, expected):
    client, csrf, stage, *_ = env
    r = host_edit(client, csrf, **{field: value})
    assert r.status_code == 303 and r.headers["location"] == DHCP
    assert getattr(host_of(stage, "webserver" if field == "name" else "web"), attr) == expected


def test_the_static_lease_name_is_a_link_and_the_form_is_filled(env):
    client, *_ = env
    assert f'href="{DHCP}?edit=web"' in client.get(DHCP).text
    form = client.get(f"{DHCP}?edit=web").text
    assert f'action="{DHCP}/hosts/web/edit"' in form and 'value="02:00:00:00:10:06"' in form
    assert 'value="192.168.50.6"' in form


def test_static_leases_keep_their_order(env):
    client, csrf, stage, *_ = env
    post(client, csrf, "/dhcp/hosts/add", name="printer", mac="02:00:00:00:10:aa", ip="192.168.50.7")
    post(client, csrf, "/dhcp/hosts/add", name="camera", mac="02:00:00:00:10:bb", ip="192.168.50.8")
    host_edit(client, csrf, "printer", name="laser", mac="02:00:00:00:10:aa", ip="192.168.50.17")
    assert [h.name for h in stage.load()[0].hosts] == ["web", "laser", "camera"]


def test_a_bad_static_lease_value_says_what_the_add_form_says(env):
    client, csrf, stage, *_ = env
    before = stage.text()
    add = post(client, csrf, "/dhcp/hosts/add", name="fresh", mac="not-a-mac", ip="192.168.50.8")
    edit = host_edit(client, csrf, mac="not-a-mac")
    assert add.status_code == edit.status_code == 400
    norm = lambda t: re.sub(r"\[\d+\]", "[]", re.search(r'<p class="error">(.*?)</p>', t).group(1))
    assert norm(add.text) == norm(edit.text)
    assert stage.text() == before and 'value="not-a-mac"' in edit.text


def test_a_static_lease_cannot_take_another_ones_name(env):
    client, csrf, stage, *_ = env
    post(client, csrf, "/dhcp/hosts/add", name="printer", mac="02:00:00:00:10:aa", ip="192.168.50.7")
    r = host_edit(client, csrf, "printer", name="web", mac="02:00:00:00:10:aa", ip="192.168.50.7")
    assert r.status_code == 400 and "already has this name" in r.text
    assert [h.name for h in stage.load()[0].hosts] == ["web", "printer"]


def test_a_stale_or_vanished_static_lease_edit_is_refused(env):
    client, csrf, stage, *_ = env
    was = was_of(client, f"{DHCP}?edit=web")
    host_edit(client, csrf, ip="192.168.50.9")
    r = host_edit(client, csrf, was=was, ip="192.168.50.10")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert host_of(stage, "web").ip == "192.168.50.9"
    post(client, csrf, "/dhcp/hosts/web/delete")
    r = host_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert client.get(f"{DHCP}?edit=web").status_code == 404


def test_a_static_lease_edit_writes_one_audit_row(env):
    client, csrf, *_ = env
    host_edit(client, csrf, ip="192.168.50.9")
    assert audit_rows(client, "staged.dhcp.hosts.edit") == 1


def test_a_viewer_sees_no_edit_links_on_the_other_pages_either(viewer):
    client, csrf, *_ = viewer
    for url in ("/dhcp", "/ipsec", "/wireguard", "/firewall/redirects"):
        assert "?edit=" not in client.get(url).text, url

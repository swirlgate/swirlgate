"""The Suricata page. Routes:
  GET  /suricata     not installed (per priv("addons")) → 303 /addons (no error page, the menu hides it too).
                     Installed → a form (enabled checkbox; one checkbox per network, name="networks",
                     value=<network>, ticked if listed) and the recent alerts from priv("suricata-alerts").
  POST /suricata     (admin, CSRF, check_origin) through `edit`: sets cfg.extra["suricata"] =
                     {"enabled": <bool>, "networks": [ticked networks in config order]} → 303 /suricata,
                     plus the mode radio (`ips` written; `ids` written only when the TOML already had
                     `mode`; no field at all keeps the TOML's), keeping `sources` and the
                     drop/disable/enable lists the owner set.
  POST /suricata/rules/drop   sid → appended to `drop` (refused when the rule is in `disable`).
  POST /suricata/rules/alert  matcher → removed from `drop` (refused when it is not there).
  POST /suricata/rules/off    sid → turned off; /suricata/rules/on: matcher → turned on again.
  POST /suricata/rules/stream-off   the stream-engine event rules back to off, their default.
                     Module validation runs inside edit (e.g. enabled with no network → 400).
"""
from tests.web_util import env, viewer  # noqa: F401


def install(priv):
    priv.installed.add("suricata")


def test_not_installed(env):
    client, *_ = env
    r = client.get("/suricata", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_enable_on_networks(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    r = client.get("/suricata")
    assert 'name="networks" value="iot"' in r.text and 'name="networks" value="wan"' in r.text
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["srv", "iot"]},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/suricata"
    assert stage.load()[0].extra["suricata"] == {"enabled": True, "networks": ["iot", "srv"]}
    assert 'name="networks" value="iot" checked' in client.get("/suricata").text


def test_enabled_without_networks_is_refused(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on"})
    assert r.status_code == 400 and "pick at least one network" in r.text
    assert not stage.staged_path.exists()


def test_disable_keeps_the_network_choice(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "networks": ["iot"]})
    assert stage.load()[0].extra["suricata"] == {"enabled": False, "networks": ["iot"]}


def test_alerts_are_shown_and_escaped(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = [{"timestamp": "2026-11-19T10:00:01", "in_iface": "lan2", "src_ip": "192.168.30.10",
                    "src_port": 4000, "dest_ip": "198.51.100.1", "dest_port": 80, "proto": "TCP",
                    "signature": "ET <script>x</script>", "signature_id": 2000001, "severity": 2, "category": "c"}]
    r = client.get("/suricata")
    assert "192.168.30.10" in r.text and "2000001" in r.text and "lan2" in r.text
    assert "<script>x</script>" not in r.text and "&lt;script&gt;" in r.text


def test_no_alerts(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    assert "No alerts" in client.get("/suricata").text


def test_saving_the_page_keeps_the_mode_the_owner_set(tmp_path):
    """A form post without a mode field keeps the mode the TOML set: ticking
    a network must not drop a box out of ips."""
    from fastapi.testclient import TestClient
    from swirlgate import setup_code
    from swirlgate.web.app import create_app
    from swirlgate.web.staging import Staging
    from tests.conftest import EXAMPLE
    from tests.web_util import PASSWORD, csrf_of, FakePriv
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "ips"\n')
    priv = FakePriv()
    priv.installed.add("suricata")
    stage = Staging(tmp_path / "console", running=running, priv=priv)
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(tmp_path / "console")
    client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                "password2": PASSWORD}, follow_redirects=False)
    r = client.post("/suricata", data={"csrf": csrf_of(client), "enabled": "on",
                                       "networks": ["iot", "home"]}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["suricata"] == {"enabled": True, "networks": ["iot", "home"],
                                                 "mode": "ips"}


def test_saving_the_page_keeps_the_tuning_lists_the_owner_set(tmp_path):
    """The drop / disable / enable lists are not form fields: saving the form must keep
    what the TOML set — an owner's drop list is not checkbox data."""
    from fastapi.testclient import TestClient
    from swirlgate import setup_code
    from swirlgate.web.app import create_app
    from swirlgate.web.staging import Staging
    from tests.conftest import EXAMPLE
    from tests.web_util import PASSWORD, csrf_of, FakePriv
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                       'mode = "ips"\ndrop = [2024279, "re:ET SCAN"]\ndisable = ["group:emerging-scan.rules"]\n')
    priv = FakePriv()
    priv.installed.add("suricata")
    stage = Staging(tmp_path / "console", running=running, priv=priv)
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(tmp_path / "console")
    client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                "password2": PASSWORD}, follow_redirects=False)
    r = client.post("/suricata", data={"csrf": csrf_of(client), "enabled": "on",
                                       "networks": ["iot", "home"]}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["suricata"] == {
        "enabled": True, "networks": ["iot", "home"], "mode": "ips",
        "drop": [2024279, "re:ET SCAN"], "disable": ["group:emerging-scan.rules"]}
    # and the staged config still renders the same drop.conf: the lists survived the round trip
    from swirlgate.modules import suricata
    cfg, errors = stage.load()
    assert errors == []
    assert "2024279\nre:ET SCAN\n" in suricata.MODULE.render(cfg)[suricata.CONF["drop"]]


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert client.get("/suricata").status_code == 200
    assert client.post("/suricata", data={"csrf": csrf, "networks": ["iot"]}).status_code == 403


def _summary(client, rules):
    import json
    from pathlib import Path
    s = Path(client.app.state.sys_root) / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    s.write_text(json.dumps({"suricata": {"running": True, "alerts_24h": sum(r["count"] for r in rules),
                                          "high": 0, "medium": 0, "low": 0, "rules": 10, "drop_pct": 0.0,
                                          "by_rule": rules}}))


NOISE = [{"sid": 2200036, "signature": "SURICATA TCP option invalid length", "category": "Generic Protocol Command Decode",
          "severity": 3, "count": 140, "last": 1795600000},
         {"sid": 2047866, "signature": "ET INFO Observed Google DNS over HTTPS Domain (dns .google in TLS SNI)",
          "category": "Misc activity", "severity": 3, "count": 4, "last": 1795600000},
         {"sid": 2054169, "signature": "ET INFO External IP Lookup Domain", "category": "Device Retrieving External IP",
          "severity": 2, "count": 2, "last": 1795600000}]


def test_rules_table_turns_a_rule_off_and_back_on(env):
    """A day of alerts often comes from a handful of rules that are not attacks. The page
    groups them by rule, says what kind each is, and stages `disable` with one button."""
    client, csrf, stage, priv, _ = env
    install(priv)
    _summary(client, NOISE)
    page = client.get("/suricata").text
    assert "SURICATA TCP option invalid length" in page and "usually noise" in page and "140" in page
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    r = client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2200036"}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["suricata"]["disable"] == [2200036]
    client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2200036"})       # twice: listed once
    assert stage.load()[0].extra["suricata"]["disable"] == [2200036]
    page = client.get("/suricata").text
    assert "Turned-off rules" in page and "/suricata/rules/on" in page
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": "2200036"})
    assert "disable" not in stage.load()[0].extra["suricata"]


def _rows(html):
    """(table, SID, button) for each row of the two rule tables, in page order."""
    import re
    top, _, rest = html.partition("<details>")
    bottom = rest.partition("</details>")[0]
    out = []
    for name, part in (("on", top.partition("Alerts by rule")[2]), ("off", bottom)):
        for m in re.finditer(r"<tr>\s*<td>(.*?)</td>(.*?)</tr>", part, re.S):
            button = re.search(r"rules/(?:on|off)", m.group(2))
            out.append((name, re.sub(r"<[^>]+>", "", m.group(1)), button and button.group(0)))
    return out


def test_each_rule_is_in_one_table_sorted_by_sid(env):
    """The number first, smallest first; a rule that is on is in the top table with
    Turn off, a rule that is off only in the bottom one with Turn on; the bottom one starts closed."""
    client, csrf, stage, priv, _ = env
    install(priv)
    _summary(client, NOISE)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    page = client.get("/suricata").text
    assert _rows(page) == [("on", "2047866", "rules/off"), ("on", "2054169", "rules/off"),
                           ("on", "2200036", "rules/off"),
                           ("off", "—", "rules/on")]                  # only the rules that are off by default
    assert "off by default" in page.lower()
    for sid in ("2200036", "2054169"):
        client.post("/suricata/rules/off", data={"csrf": csrf, "sid": sid})
    cfg, _ = stage.load()
    cfg.extra["suricata"]["disable"] += [2000001, "re:ET SCAN"]      # off, no alert in 24 h; a matcher
    stage.save(cfg)
    page = client.get("/suricata").text
    assert _rows(page) == [("on", "2047866", "rules/off"),
                           ("off", "—", "rules/on"),
                           ("off", "2000001", "rules/on"), ("off", "2054169", "rules/on"),
                           ("off", "2200036", "rules/on"), ("off", "—", "rules/on")]
    assert "<details>" in page and "<details open" not in page
    assert "re:ET SCAN" in page.partition("<details>")[2]
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": "2200036"})
    assert ("on", "2200036", "rules/off") in _rows(client.get("/suricata").text)


def test_a_viewer_sees_the_table_without_buttons(viewer, env):
    client, csrf, stage = viewer
    env[3].installed.add("suricata")
    _summary(client, NOISE)
    page = client.get("/suricata").text
    assert "SURICATA TCP option" in page and "/suricata/rules/off" not in page


def test_status_card_leaves_out_turned_off_rules_and_hints_at_doh(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["home"]\ndisable = [2200036]\n')
    _summary(client, NOISE)
    page = client.get("/").text
    assert "6 alerts / 24 h" in page and "0 high · 2 medium · 4 low" in page
    assert "uses its own encrypted DNS" in page
    running.write_text(running.read_text().replace('[[zone]]\nname = "home"\ninput = "reject"\n',
                                                   '[[zone]]\nname = "home"\ninput = "reject"\nblock_doh = true\n'))
    assert "uses its own encrypted DNS" not in client.get("/").text


def test_a_turned_off_rule_keeps_its_name_after_the_24_hours(env):
    """A rule that is off raises nothing, so a day later the summary no longer
    names it. The console keeps the name it saw at Turn off — in its own state, not the config,
    which names rules by SID only (the brain and MCP talk SIDs)."""
    client, csrf, stage, priv, _ = env
    install(priv)
    _summary(client, NOISE)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2200036"})
    _summary(client, [])                                       # a day later: nothing alerted
    bottom = client.get("/suricata").text.partition("<details>")[2]
    assert "SURICATA TCP option invalid length" in bottom and "usually noise" in bottom
    assert stage.load()[0].extra["suricata"]["disable"] == [2200036]
    assert "SURICATA TCP" not in stage.text()                  # the name is not in the config


def test_a_rule_turned_off_before_the_names_file_gets_its_name_on_the_next_view(env):
    """Rules turned off by an older version (or in the TOML) are named while the summary still has them."""
    client, csrf, stage, priv, _ = env
    install(priv)
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["home"], "disable": [2054169]}
    stage.save(cfg)
    _summary(client, NOISE)
    client.get("/suricata")
    _summary(client, [])
    assert "ET INFO External IP Lookup Domain" in client.get("/suricata").text.partition("<details>")[2]


def test_a_broken_names_file_only_costs_the_names(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    from swirlgate.web import pages_suricata
    (stage.state / pages_suricata.NAMES_FILE).write_text("{not json")
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["home"], "disable": [2054169]}
    stage.save(cfg)
    _summary(client, [])
    r = client.get("/suricata")
    assert r.status_code == 200 and "2054169" in r.text.partition("<details>")[2]


def _many_alerts(n):
    """n alerts, newest first, as the helper returns them; signature_id = position from the newest."""
    return [{"timestamp": f"2026-11-26T10:{n - i:04d}", "in_iface": "lan2", "src_ip": "192.0.2.10",
             "src_port": 4000, "dest_ip": "198.51.100.1", "dest_port": 80, "proto": "TCP",
             "signature_id": 9000000 + i, "severity": 3, "signature": f"TEST alert {i}", "category": "c"}
            for i in range(n)]


def _recent(html):
    return html.partition('<details id="recent"')[2]


def test_recent_alerts_are_folded_and_paged(env):
    """The recent alerts are folded by default, 20 a page, newest first; a pager
    link opens the section again on its page."""
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = _many_alerts(45)
    page = client.get("/suricata").text
    assert '<details id="recent">' in page                   # closed by default
    recent = _recent(page)
    assert "TEST alert 0<" in recent and "TEST alert 19<" in recent and "TEST alert 20<" not in recent
    assert 'href="/suricata?alerts=2#recent"' in recent and 'href="/suricata?alerts=3#recent"' in recent
    assert 'rel="prev"' not in recent and 'rel="next"' in recent
    page = client.get("/suricata?alerts=3").text
    assert '<details id="recent" open>' in page
    recent = _recent(page)
    assert "TEST alert 40<" in recent and "TEST alert 44<" in recent and "TEST alert 39<" not in recent
    assert 'rel="prev"' in recent and 'rel="next"' not in recent and 'aria-current="page">3<' in recent
    assert "TEST alert 40<" in _recent(client.get("/suricata?alerts=99").text)     # past the end: last page
    assert "TEST alert 0<" in _recent(client.get("/suricata?alerts=x").text)       # nonsense: first page


def test_one_page_of_alerts_has_no_pager(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = _many_alerts(20)
    assert 'class="pager"' not in client.get("/suricata").text


def test_the_pager_leaves_out_the_middle_of_a_long_run():
    from swirlgate.web.pages_suricata import pager
    assert pager(1, 10) == [1, 2, 3, None, 9, 10]
    assert pager(6, 10) == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    assert pager(5, 12) == [1, 2, 3, 4, 5, 6, 7, None, 11, 12]
    assert pager(1, 1) == [1]


def test_a_rule_sid_opens_the_recent_alerts_of_that_rule(env):
    """A SID in the rule tables links to the recent alerts of that rule alone; the
    pager keeps the rule, and "Show all alerts" drops it."""
    client, csrf, stage, priv, _ = env
    install(priv)
    _summary(client, NOISE)
    alerts = _many_alerts(60)
    for a in alerts[::2]:
        a["signature_id"] = 2054169                         # 30 of the 60 are this rule's
    priv.alerts = alerts
    page = client.get("/suricata").text
    assert 'href="/suricata?sid=2054169#recent"' in page
    page = client.get("/suricata?sid=2054169").text
    recent = _recent(page)
    assert '<details id="recent" open>' in page and "Only the alerts of rule 2054169." in recent
    assert "TEST alert 0<" in recent and "TEST alert 1<" not in recent and "TEST alert 40<" not in recent
    assert 'href="/suricata?sid=2054169&amp;alerts=2#recent"' in recent      # page 2 of the 30
    assert "TEST alert 40<" in _recent(client.get("/suricata?sid=2054169&alerts=2").text)
    assert 'href="/suricata?alerts=1#recent"' in recent                       # Show all alerts
    assert "No alerts." in _recent(client.get("/suricata?sid=1").text)
    assert "Only the alerts" not in client.get("/suricata?sid=x").text        # not a SID: no filter
    for odd in ("²", "٣", "9" * 5000, "-1"):                                  # "²" must not crash the page
        r = client.get("/suricata", params={"sid": odd})
        assert r.status_code == 200 and "Only the alerts" not in r.text


# --- "Block 30 min" on the address that is not one of the box's own networks ----------------

def _alert(src, dest):
    return {"timestamp": "2026-11-19T10:00:01", "in_iface": "lan2", "src_ip": src, "src_port": 4000,
            "dest_ip": dest, "dest_port": 80, "proto": "TCP", "signature": "ET x", "signature_id": 1,
            "severity": 2, "category": "c"}


def _blocks(page):
    import re
    return re.findall(r'name="kind" value="block_ip"><input type="hidden" name="target" value="([^"]+)"', page)


def test_a_block_button_on_the_outside_address_only(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = [_alert("192.168.30.10", "198.51.100.1"),       # inside -> outside: the outside one
                   _alert("203.0.113.7", "192.168.40.5"),         # outside -> inside: the outside one
                   _alert("192.168.30.10", "192.168.50.2"),       # both inside: no button
                   _alert("203.0.113.8", "198.51.100.2"),         # both outside: not for this page
                   _alert("192.168.30.10", "2001:db8::1")]        # no v6 network here: outside
    page = client.get("/suricata").text
    assert sorted(_blocks(page)) == ["198.51.100.1", "2001:db8::1", "203.0.113.7"]
    assert "Block 30 min" in page
    assert 'name="minutes" value="30"' in page and 'name="back" value="/suricata"' in page
    assert 'value="from the Suricata page"' in page


def test_the_uplinks_subnet_does_not_count_as_the_boxs_own(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = [_alert("192.168.30.10", "100.64.0.1")]          # the uplink's gateway is outside
    assert _blocks(client.get("/suricata").text) == ["100.64.0.1"]


def test_the_block_button_posts_to_the_actions_handler_and_returns(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = [_alert("192.168.30.10", "198.51.100.1")]
    r = client.post("/firewall/actions/add", data={"csrf": csrf, "kind": "block_ip", "target": "198.51.100.1",
                                                   "minutes": "30", "reason": "from the Suricata page",
                                                   "back": "/suricata"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/suricata"
    assert priv.act["live"][0]["reason"] == "from the Suricata page"


def test_a_viewer_gets_no_block_button(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("suricata")
    stage.priv.alerts = [_alert("192.168.30.10", "198.51.100.1")]
    page = client.get("/suricata").text
    assert "198.51.100.1" in page and "Block 30 min" not in page and "/firewall/actions/add" not in page


# --- the mode on the page, and the drop list ---------------------------------

SCAN = [{"sid": 2001219, "signature": "ET SCAN Potential SSH Scan", "category": "c", "severity": 2,
         "count": 4, "last": 1700000000}]


def test_the_page_offers_the_mode_and_ids_is_checked_by_default(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    r = client.get("/suricata")
    assert 'name="mode" value="ids" checked' in r.text
    assert 'name="mode" value="ips">' in r.text and "Start in IDS" in r.text


def test_choosing_ips_writes_the_mode_and_ids_back_keeps_the_key(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ids"})
    assert "mode" not in stage.load()[0].extra["suricata"]            # a box that never chose: no key
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ips"})
    assert stage.load()[0].extra["suricata"]["mode"] == "ips"
    r = client.get("/suricata")
    assert 'name="mode" value="ips" checked' in r.text
    assert "nothing is blocked yet" in r.text                         # ips with an empty drop list
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ids"})
    assert stage.load()[0].extra["suricata"]["mode"] == "ids"


def test_an_unknown_mode_is_refused(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "inline"})
    assert r.status_code == 400 and "pick ids or ips" in r.text
    assert not stage.staged_path.exists()


def test_saving_keeps_the_sources(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"], "sources": ["et/open", "oisf/trafficid"]}
    stage.save(cfg)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ids"})
    assert stage.load()[0].extra["suricata"]["sources"] == ["et/open", "oisf/trafficid"]


def test_a_rule_marked_drop_and_back_to_alert_only(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    _summary(client, SCAN)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ids"})
    r = client.get("/suricata")
    assert 'action="/suricata/rules/drop"' in r.text and 'value="2001219"' in r.text
    r = client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "2001219"}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["suricata"]["drop"] == [2001219]
    client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "2001219"})      # twice: listed once
    assert stage.load()[0].extra["suricata"]["drop"] == [2001219]
    r = client.get("/suricata")
    assert "Rules marked Drop" in r.text and "drops in IPS" in r.text and "only alert while the mode is IDS" in r.text
    r = client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2001219"})
    assert r.status_code == 400 and "set it back to alert only" in r.text
    client.post("/suricata/rules/alert", data={"csrf": csrf, "matcher": "2001219"})
    assert "drop" not in stage.load()[0].extra["suricata"]
    r = client.post("/suricata/rules/alert", data={"csrf": csrf, "matcher": "2001219"})
    assert r.status_code == 400 and "that rule does not drop" in r.text


def test_a_turned_off_rule_cannot_drop(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"], "disable": [2001219]}
    stage.save(cfg)
    r = client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "2001219"})
    assert r.status_code == 400 and "turn it back on" in r.text
    assert client.post("/suricata/rules/drop", data={"csrf": csrf, "sid": "0"}).status_code == 400


def test_a_blocked_alert_is_marked_in_ips_mode_only(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    priv.alerts = [{"timestamp": "t", "in_iface": "lan2", "src_ip": "198.51.100.9", "src_port": 1,
                    "dest_ip": "192.168.30.10", "dest_port": 22, "proto": "TCP", "signature": "ET SCAN x",
                    "signature_id": 2001219, "severity": 2, "category": "c", "action": "blocked"}]
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"]}
    stage.save(cfg)
    assert '<span class="warn">blocked</span>' not in client.get("/suricata").text
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"], "mode": "ips", "drop": [2001219]}
    stage.save(cfg)
    r = client.get("/suricata")
    assert '<span class="warn">blocked</span>' in r.text and "nothing is blocked yet" not in r.text


# --- before IPS: enough memory, and how long the box has been in IDS --------------------------------

def _meminfo(client, total_kb):
    from pathlib import Path
    p = Path(client.app.state.sys_root) / "proc/meminfo"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"MemTotal: {total_kb} kB\nMemFree: 1 kB\nMemAvailable: {total_kb // 2} kB\n")


def test_a_small_box_cannot_switch_to_ips(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    _meminfo(client, 1_900_000)                                        # a "2 GB" box
    r = client.get("/suricata")
    assert 'name="mode" value="ips" disabled' in r.text and "at least 4 GB of memory" in r.text
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ips"})
    assert r.status_code == 400 and "IPS needs at least 4 GB of memory, and this box has less" in r.text
    assert not stage.staged_path.exists()


def test_a_4_gb_box_can_and_a_box_already_in_ips_is_not_locked_out(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    _meminfo(client, 3_900_000)                                        # a "4 GB" box: MemTotal < 4.0 GB
    assert 'value="ips" disabled' not in client.get("/suricata").text
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ips"},
                    follow_redirects=False)
    assert r.status_code == 303
    _meminfo(client, 1_900_000)                                        # memory taken out later
    r = client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"], "mode": "ips"},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].extra["suricata"]["networks"] == ["home"]


def _history(client, entries):
    from pathlib import Path
    d = Path(client.app.state.sys_root) / "var/lib/swirlgate/history"
    d.mkdir(parents=True, exist_ok=True)
    for name, section in entries:
        (d / f"{name}.toml").write_text(f'[system]\nhostname = "gw"\n{section}')


IDS = '[suricata]\nenabled = true\nnetworks = ["iot"]\n'


def test_the_ids_counter_starts_at_the_first_ids_config_after_a_break(env):
    import time
    client, csrf, stage, priv, _ = env
    install(priv)
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"]}
    stage.save(cfg)
    day = 86400
    stamp = lambda t: time.strftime("%Y%m%d-%H%M%S", time.localtime(t))
    now = time.time()
    _history(client, [(stamp(now - 40 * day), IDS),
                      (stamp(now - 20 * day), ""),                                    # Suricata off: a break
                      (stamp(now - 10 * day - 60), IDS),                              # the run starts here
                      (stamp(now - 3 * day), IDS + 'mode = "ids"\n'),
                      (stamp(now - 1 * day), IDS + 'disable = [1]\n')])
    r = client.get("/suricata")
    since = time.strftime("%Y-%m-%d", time.localtime(now - 10 * day - 60))
    assert f"In IDS for 10 days, since {since}." in r.text
    assert "At least" not in r.text and "Give it a week" not in r.text


def test_the_ids_counter_says_at_least_and_a_week_and_goes_away_in_ips(env):
    import time
    client, csrf, stage, priv, _ = env
    install(priv)
    cfg, _ = stage.load()
    cfg.extra["suricata"] = {"enabled": True, "networks": ["iot"]}
    stage.save(cfg)
    _history(client, [(time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() - 3600)), IDS)])
    r = client.get("/suricata")
    assert "In IDS since today" in r.text and "At least" in r.text and "Give it a week or two" in r.text
    _history(client, [(time.strftime("%Y%m%d-%H%M%S", time.localtime(time.time() - 60)),
                       IDS + 'mode = "ips"\n')])                                       # newest is ips
    assert "In IDS" not in client.get("/suricata").text


def test_no_history_no_counter(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"], "mode": "ids"})
    assert "In IDS" not in client.get("/suricata").text


# --- Suricata's stream-engine event rules: off by default -------------------------------------------

GROUP = "group:stream-events.rules"


def test_the_stream_rules_are_listed_as_off_by_default_and_turn_on_stages_an_enable_entry(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    page = client.get("/suricata").text
    off = page.partition("<details>")[2].partition("</details>")[0]
    assert "stream-engine event rules" in off and GROUP in off and "Off by default" in off
    assert "disable" not in stage.load()[0].extra["suricata"]      # the default is not written into the config
    r = client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": GROUP}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["suricata"]["enable"] == [GROUP]
    assert "disable" not in stage.load()[0].extra["suricata"]
    assert "<summary>Turned-off rules" not in client.get("/suricata").text   # on now: no longer listed


def test_turning_the_default_on_twice_or_when_it_is_already_on_is_refused(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": GROUP})
    r = client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": GROUP})
    assert r.status_code == 400 and "not turned off" in r.text
    assert stage.load()[0].extra["suricata"]["enable"] == [GROUP]


def test_no_default_row_while_suricata_is_off(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "networks": ["home"]})
    assert "<summary>Turned-off rules" not in client.get("/suricata").text


def test_turning_off_a_stream_rule_the_owner_turned_on_removes_the_enable_entry(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    cfg, _ = stage.load()
    cfg.extra["suricata"]["enable"] = [2210020]
    stage.save(cfg)
    client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2210020"})
    section = stage.load()[0].extra["suricata"]
    assert "enable" not in section and "disable" not in section   # back to the default, which is off


def test_turning_off_a_rule_the_owner_enabled_outside_the_default_goes_to_disable(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    cfg, _ = stage.load()
    cfg.extra["suricata"]["enable"] = [2000001]
    stage.save(cfg)
    client.post("/suricata/rules/off", data={"csrf": csrf, "sid": "2000001"})
    section = stage.load()[0].extra["suricata"]
    assert "enable" not in section and section["disable"] == [2000001]     # never both lists: that is refused


def _capture_summary(client, at, pct=3.7, packets=1_000_000, missed=37_000, window=3300):
    import json
    from swirlgate import addon_summary
    path = client.app.state.sys_root / addon_summary.SUMMARY.relative_to("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    cap = {"at": int(at), "window_s": window, "packets": packets, "missed": missed, "pct": pct}
    path.write_text(json.dumps({"suricata": {"running": True, "alerts_24h": 3, "high": 0, "medium": 3, "low": 0,
                                             "by_rule": [], "capture": cap}}))


def test_the_page_says_how_many_packets_were_missed(env):
    import time
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    _capture_summary(client, time.time())
    page = client.get("/suricata").text
    assert "Suricata missed 3.7% of packets in the last 55 minutes." in page and "Alerts may be missing" in page
    _capture_summary(client, time.time(), pct=0.1, missed=1000)
    page = client.get("/suricata").text
    assert "missed 0.1% of packets" in page and "Alerts may be missing" not in page
    _capture_summary(client, time.time() - 3600)                       # an old reading says nothing
    assert "of packets" not in client.get("/suricata").text.partition("Alerts by rule")[2].partition("<table")[0]


def test_the_status_card_qualifies_the_alert_count_only_while_packets_are_missed(env):
    import time
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n')
    _capture_summary(client, time.time())
    assert "alerts may be missing: Suricata missed 3.7% of packets" in client.get("/").text
    _capture_summary(client, time.time(), pct=0.1, missed=1000)
    assert "alerts may be missing" not in client.get("/").text


def test_the_stream_rules_turned_on_as_a_group_can_be_turned_off_again(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    assert "/suricata/rules/stream-off" not in client.get("/suricata").text         # off by default: nothing to undo
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": GROUP})
    cfg, _ = stage.load()
    cfg.extra["suricata"]["enable"] += [2000001]
    stage.save(cfg)
    page = client.get("/suricata").text
    assert "stream-engine event rules are on" in page and 'action="/suricata/rules/stream-off"' in page
    r = client.post("/suricata/rules/stream-off", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    section = stage.load()[0].extra["suricata"]
    assert section["enable"] == [2000001] and "disable" not in section               # the default again, nothing written
    page = client.get("/suricata").text
    assert "/suricata/rules/stream-off" not in page and "Off by default" in page
    r = client.post("/suricata/rules/stream-off", data={"csrf": csrf})
    assert r.status_code == 400 and "not turned on" in r.text


def test_turning_the_group_off_when_it_was_the_only_entry_leaves_no_empty_list(env):
    client, csrf, stage, priv, _ = env
    install(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["home"]})
    client.post("/suricata/rules/on", data={"csrf": csrf, "matcher": GROUP})
    client.post("/suricata/rules/stream-off", data={"csrf": csrf})
    assert "enable" not in stage.load()[0].extra["suricata"]

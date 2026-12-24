"""The /crowdsec page. Routes:
  GET  /crowdsec      not installed (per priv("addons")) → 303 /addons (no error page, the menu hides
                      it too). Installed → a form for every [crowdsec] key: on (the section
                      exists or not), community (three radios, one sentence each), ban, sources
                      (checkboxes; "suricata" only offered when [suricata] is enabled), portscan (zone
                      checkboxes), allow (textarea, one entry per line), outbound, remote (network
                      checkboxes). The Community blocklist fieldset also holds a "Console blocklists"
                      checkbox, saved as blocklists; with community "off" the box is not shown and the
                      key is left out of the table, so the module's default applies. While the section is on, the live state from priv("crowdsec-status"):
                      the box's own bans (address, scenario, origin, expires) with an Unban button each,
                      the community lists as one row each (Name, Addresses, and a Last update column
                      only when some row has a value — the counts come from cscli metrics, which
                      has no time) over
                      status["lists"] — "community" read as "Community blocklist" — or, when that is
                      empty, the single count line, alerts per scenario, per-source lines read/parsed,
                      the bouncers' last pull, the CAPI state, and one line per entry of status["errors"].
  POST /crowdsec      (admin, CSRF, check_origin) through `edit`: cfg.extra["crowdsec"] = the section in
                      swirlgate's key order, lists in config order, or the section removed when `on` is
                      absent → 303 /crowdsec. swirlgate/modules/crowdsec.py's validation refuses a bad
                      section: 400, nothing staged, and each message next to the field it names
                      (crowdsec.ban → the ban field), not as one general line.
  POST /crowdsec/capi-check (admin, CSRF, check_origin) "Check now" beside the Central API's state:
                      priv("crowdsec-capi-check"); not offered while community is "off".
  POST /crowdsec/unban (admin, CSRF, check_origin) priv("crowdsec-unban", ip), audited as crowdsec.unban
                      with the address as detail; a refused call re-renders with 400 and its message.
While community is not "off", "Right now" also has an <h3>Console</h3>: the enrollment state from
status.capi.enrolled (true → "enrolled", false → "not enrolled", null → "unknown — `cscli console status`
did not say"), and for an admin two more forms:
  POST /crowdsec/enroll (admin, CSRF, check_origin) one password field `key`; an empty key → 400 "type
                      the enrollment key"; otherwise priv("crowdsec-enroll", input=key + "\n") — the key
                      never appears in a response, a redirect, an audit row or a log line — non-zero →
                      400 with out["error"], success → audited as crowdsec.enroll (no value), 303.
  POST /crowdsec/reload (admin, CSRF, check_origin) priv("crowdsec-reload"), audited as crowdsec.reload;
                      a refused call re-renders with 400 and its message.
A viewer reads: GET 200, every POST 403, no form and no Unban buttons on the page.
Addresses are documentation ranges only: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32.
"""
from tests.web_util import env, viewer  # noqa: F401

GOOD = {"on": "on", "community": "share", "ban": "4h", "blocklists": "on", "sources": ["sshd", "console"],
        "portscan": ["wan"], "allow": "198.51.100.7\n203.0.113.0/28", "outbound": "on",
        "remote": ["srv"]}
SECTION = {"community": "share", "ban": "4h", "sources": ["sshd", "console"], "portscan": ["wan"],
           "allow": ["198.51.100.7", "203.0.113.0/28"], "outbound": True, "remote": ["srv"],
           "blocklists": True}
STATE = {"errors": [], "bans": [{"value": "192.0.2.9", "scope": "Ip", "origin": "crowdsec",
                                 "scenario": "crowdsecurity/ssh-bf", "type": "ban", "duration": "4h",
                                 "until": "2026-11-23T10:00:00Z"},
                                {"value": "2001:db8::7", "scope": "Ip", "origin": "cscli",
                                 "scenario": None, "type": None, "duration": None, "until": None}],
         "local_count": 2, "community_count": 41237,
         "alerts": [{"scenario": "crowdsecurity/ssh-bf", "count": 10},
                    {"scenario": "swirlgate/console-bf", "count": 6}],
         "sources": [{"source": "file:/run/swirlgate/crowdsec/acquis.d/sshd.yaml", "read": 1200, "parsed": 1190},
                     {"source": "journal:[]", "read": None, "parsed": None}],
         "bouncers": [{"name": "nftables", "version": "0.0.38", "last_pull": "2026-11-22T20:40:11Z"}],
         "capi": {"state": "ok", "detail": "ok"}}


def console(stage, priv, enroll=(0, {"enrolled": True}), reload=(0, {"reloaded": True})):
    """The two Console verbs on the fake root helper (the shared fake does not know them): they
    answer like swirlgate/crowdsec_console.py and record what arrived on stdin, so what is under test
    here is the page — who may post, what reaches stdin, what lands in the audit."""
    def call(verb, *args, input=None):
        if verb in ("crowdsec-enroll", "crowdsec-reload"):
            priv.calls.append(verb)
            if input is not None:
                priv.inputs.append((verb, input))
            return enroll if verb == "crowdsec-enroll" else reload
        return priv(verb, *args, input=input)
    stage.priv = call


def save(client, csrf, **over):
    """The form as the page posts it, with one or more fields replaced (a key mapped to None is left out)."""
    data = dict(GOOD, csrf=csrf)
    for key, value in over.items():
        data.pop(key) if value is None else data.update({key: value})
    return client.post("/crowdsec", data=data, follow_redirects=False)


def turn_on(priv):
    priv.installed.add("crowdsec")


def test_not_installed(env):
    client, *_ = env
    r = client.get("/crowdsec", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_form_offers_every_key(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    page = client.get("/crowdsec").text
    assert 'name="on"' in page and 'name="ban"' in page and 'name="allow"' in page
    assert 'name="outbound" value="on"' in page
    for value in ("share", "receive", "off"):
        assert f'name="community" value="{value}"' in page
    # one plain sentence each, saying what leaves the box and what comes back
    assert "attack signals — address, scenario, time — to CrowdSec" in page
    assert "Sends nothing to CrowdSec, and gets a smaller community list." in page
    assert "No Central API at all" in page
    assert 'name="sources" value="sshd"' in page and 'name="sources" value="console"' in page
    # suricata is not offered: [suricata] is not enabled here
    assert 'name="sources" value="suricata" disabled' in page
    for zone in ("wan", "iot", "home", "srv", "lab"):
        assert f'name="portscan" value="{zone}"' in page
    for net in ("wan", "iot", "home", "srv"):
        assert f'name="remote" value="{net}"' in page
    # an off add-on asks the root helper about nothing but what is installed
    verbs = [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert "crowdsec-status" not in verbs


def test_save_stages_the_section(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf)
    assert r.status_code == 303 and r.headers["location"] == "/crowdsec"
    assert stage.load()[0].extra["crowdsec"] == SECTION
    page = client.get("/crowdsec").text
    assert 'name="community" value="share" checked' in page
    assert 'name="portscan" value="wan" checked' in page
    assert 'name="outbound" value="on" checked' in page
    assert 'name="remote" value="srv" checked' in page
    assert "203.0.113.0/28" in page
    verbs = [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert "crowdsec-status" in verbs


def test_save_without_on_removes_the_section(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf)
    assert save(client, csrf, on=None).status_code == 303
    assert "crowdsec" not in stage.load()[0].extra
    assert "switched off" in client.get("/crowdsec").text


def test_suricata_source_is_offered_when_suricata_is_on(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    client.post("/suricata", data={"csrf": csrf, "enabled": "on", "networks": ["iot"]})
    page = client.get("/crowdsec").text
    assert 'name="sources" value="suricata" disabled' not in page
    assert 'name="sources" value="suricata"' in page
    assert save(client, csrf, sources=["sshd", "suricata"]).status_code == 303
    assert stage.load()[0].extra["crowdsec"]["sources"] == ["sshd", "suricata"]


def test_blocklists_checkbox_is_offered(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    page = client.get("/crowdsec").text
    assert 'name="blocklists" value="on"' in page
    assert "Pull the blocklists this box is subscribed to in the CrowdSec Console." in page


def test_blocklists_ticked_and_unticked(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    assert save(client, csrf).status_code == 303
    assert stage.load()[0].extra["crowdsec"]["blocklists"] is True
    assert 'name="blocklists" value="on" checked' in client.get("/crowdsec").text
    assert save(client, csrf, blocklists=None).status_code == 303
    assert stage.load()[0].extra["crowdsec"]["blocklists"] is False
    assert 'name="blocklists" value="on" checked' not in client.get("/crowdsec").text


def test_no_blocklists_key_when_community_is_off(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    # The checkbox is not shown with the Central API off, and the key is left out of the table: the
    # module's default applies, so its "Console blocklists come through the Central API" complaint
    # never fires on a form that never asked for them.
    r = save(client, csrf, community="off", blocklists=None)
    assert r.status_code == 303
    assert "blocklists" not in stage.load()[0].extra["crowdsec"]
    page = client.get("/crowdsec").text
    assert 'name="blocklists"' not in page                # no box to tick while the CAPI is off
    assert save(client, csrf, community="receive", blocklists=None).status_code == 303
    assert stage.load()[0].extra["crowdsec"]["blocklists"] is False


def test_bad_ban_shows_next_to_the_ban_field(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, ban="10s")
    assert r.status_code == 400 and "at least 1m" in r.text
    assert "crowdsec.ban:" not in r.text          # the field's own slot, not one general line
    assert not stage.staged_path.exists()
    page = r.text
    assert page.index('name="ban"') < page.index("at least 1m") < page.index('name="sources"')


def test_a_refused_save_shows_what_was_typed(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    page = save(client, csrf, ban="10s", community="everything", allow="198.51.100.7\nnot-an-ip").text
    assert 'name="ban" value="10s"' in page                   # what was typed, not what was saved
    assert "not an address or a network" in page and "at least 1m" in page
    # a community value that is none of the three: its complaint is in the fieldset's slot
    assert page.index("Community blocklist") < page.index("off uses no Central API")
    assert page.index("off uses no Central API") < page.index('name="ban"')
    assert not stage.staged_path.exists()


def test_bad_allow_shows_next_to_the_allow_field(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, allow="198.51.100.7\nnot-an-ip")
    assert r.status_code == 400 and "not an address or a network" in r.text
    assert "&#39;not-an-ip&#39;" in r.text
    assert "crowdsec.allow:" not in r.text and not stage.staged_path.exists()
    r = save(client, csrf, allow="0.0.0.0/0")
    assert r.status_code == 400 and "may not cover the whole world" in r.text


def test_outbound_next_to_decoy_ports_towards_the_internet_is_refused_and_both_are_named(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    text = stage.text()
    stage.write_text(text + '\n[canary]\nwan_tcp_ports = "2323"\n')
    r = save(client, csrf)
    assert r.status_code == 400 and "canary.wan_tcp_ports" in r.text and "crowdsec.outbound is true" in r.text
    assert "crowdsec" not in stage.load()[0].extra
    assert save(client, csrf, outbound="").status_code == 303


def test_no_source_at_all_is_refused(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, sources=None)
    assert r.status_code == 400 and "at least one source" in r.text
    assert not stage.staged_path.exists()


def test_suricata_source_without_the_addon_is_refused(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, sources=["sshd", "suricata"])
    assert r.status_code == 400 and "turn on [suricata]" in r.text
    assert not stage.staged_path.exists()


def test_names_that_are_not_in_the_config_are_dropped(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    # A checkbox for a zone/network that is not in the config is stale, not an error: it never
    # reaches the staged section (the way the Suricata and Zeek pages treat a stale checkbox).
    r = save(client, csrf, portscan=["wan", "gone"], remote=["srv", "nope"],
             sources=["sshd", "console", "bogus"])
    assert r.status_code == 303
    s = stage.load()[0].extra["crowdsec"]
    assert s["portscan"] == ["wan"] and s["remote"] == ["srv"] and s["sources"] == ["sshd", "console"]


def test_remote_on_the_uplink_is_refused(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, remote=["wan"])
    assert r.status_code == 400 and "never offered to the uplink" in r.text
    assert "crowdsec.remote:" not in r.text and not stage.staged_path.exists()


def test_status_is_shown(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = STATE
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "192.0.2.9" in page and "crowdsecurity/ssh-bf" in page and "2026-11-23T10:00:00Z" in page
    assert "2001:db8::7" in page                                   # a missing field is an em dash
    assert "41237" in page and "203.0.113.7" not in page            # a count, never the community list
    assert "1200" in page and "1190" in page                        # lines read / parsed
    assert "0.0.38" in page and "2026-11-22T20:40:11Z" in page      # the bouncer and its last pull
    assert "registered" in page                                     # the CAPI's state
    assert 'action="/crowdsec/unban"' in page and 'value="192.0.2.9"' in page


def test_a_long_ban_list_says_how_many_there_are(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, local_count=512)          # the helper lists at most LOCAL_LIMIT
    save(client, csrf)
    assert "512 in all" in client.get("/crowdsec").text


def test_status_errors_are_one_line_each(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, errors=["alerts: cscli gave no answer in time",
                                  "bouncers: unable to connect to the Local API: connection refused"])
    save(client, csrf)
    r = client.get("/crowdsec")
    assert r.status_code == 200
    assert "cscli gave no answer in time" in r.text and "connection refused" in r.text
    assert "192.0.2.9" in r.text                                   # the rest still renders


def test_a_stopped_crowdsec_is_one_clear_line(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = {"errors": ["CrowdSec is not running (crowdsec.service is inactive)"], "bans": [],
               "local_count": 0, "community_count": 0, "console_count": 0, "lists": [], "alerts": [],
               "sources": [], "bouncers": [], "capi": {}, "running": False}
    save(client, csrf)
    r = client.get("/crowdsec")
    assert r.status_code == 200
    assert "CrowdSec is not running." in r.text and "crowdsec.service is inactive" in r.text
    assert "Bans this box decided" not in r.text and "No alerts." not in r.text


def test_helper_down_is_one_error_line(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs_fail = "the helper died"
    save(client, csrf)
    r = client.get("/crowdsec")
    assert r.status_code == 200 and "the helper died" in r.text
    assert "Nothing is banned by this box." in r.text              # and the page still renders


def test_capi_error_is_shown(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "error", "detail": "unable to connect to the Central API"})
    save(client, csrf)
    assert "unable to connect to the Central API" in client.get("/crowdsec").text


def test_unban(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = STATE
    save(client, csrf)
    r = client.post("/crowdsec/unban", data={"csrf": csrf, "ip": "192.0.2.9"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/crowdsec"
    assert ("crowdsec-unban", "192.0.2.9") in priv.calls
    audit = client.get("/audit").text
    assert "crowdsec.unban" in audit and "192.0.2.9" in audit


def test_unban_refused(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = STATE
    save(client, csrf)
    priv.cs_unban_fail = "unable to connect to the Local API: connection refused"
    r = client.post("/crowdsec/unban", data={"csrf": csrf, "ip": "192.0.2.9"})
    assert r.status_code == 400 and "connection refused" in r.text
    assert ("crowdsec-unban", "192.0.2.9") in priv.calls


def test_no_unban_button_without_a_local_ban(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, bans=[], local_count=0)
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "Nothing is banned by this box." in page and 'action="/crowdsec/unban"' not in page


def test_lists_are_one_row_each(env):
    """The counts come from cscli metrics, which has no time — so the rows the helper sends
    have last=None and the Last update column is not shown at all."""
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, lists=[{"name": "community", "count": 41237, "last": None},
                                 {"name": "CrowdSec/network ranges", "count": 128, "last": None},
                                 {"name": "CrowdSec/vpn", "count": 0, "last": None}])
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "<h3>Lists</h3>" in page
    lists = page.split("<h3>Lists</h3>")[1]                    # the table's own part of the page
    assert "<th>Name</th><th>Addresses</th></tr>" in lists      # no Last update column
    assert "Last update" not in lists
    assert "Community blocklist" in page                          # community reads in plain words
    assert "41237" in lists and "128" in lists and "<td>0</td>" in lists
    for a, b in (("Community blocklist", "CrowdSec/network ranges"),
                 ("CrowdSec/network ranges", "CrowdSec/vpn")):
        assert lists.index(a) < lists.index(b)                  # the helper's order, kept
    assert "Community blocklist: 41237 addresses" not in page     # the single count line is replaced by the table
    assert "203.0.113.7" not in page                              # counts, never the addresses


def test_the_last_update_column_appears_when_a_row_has_a_value(env):
    """A row with a time brings the Last update column back."""
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, lists=[{"name": "community", "count": 41237, "last": None},
                                 {"name": "CrowdSec/vpn", "count": 12, "last": "2026-11-23T06:00:02Z"}])
    save(client, csrf)
    lists = client.get("/crowdsec").text.split("<h3>Lists</h3>")[1]
    assert "<th>Name</th><th>Addresses</th><th>Last update</th>" in lists
    assert "2026-11-23T06:00:02Z" in lists                       # the row without one is an em dash


def test_the_lists_line_says_how_often_the_engine_pulls(env):
    """With no per-list time on the page, the help line says the engine's own interval."""
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, lists=[{"name": "community", "count": 41237, "last": None}])
    save(client, csrf)
    lists = client.get("/crowdsec").text.split("<h3>Lists</h3>")[1]
    assert "The engine pulls them every 2 hours (1 hour with a paid plan)." in lists


def test_a_list_without_numbers_is_an_em_dash(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, lists=[{"name": "community", "count": None, "last": None}])
    save(client, csrf)
    lists = client.get("/crowdsec").text.split("<h3>Lists</h3>")[1]
    assert "<h3>Lists</h3>" not in lists.split("Community blocklist")[0]   # the table is there
    assert "Last update" not in lists                            # and still no time column
    assert "—" in lists


def test_no_lists_falls_back_to_the_count_line(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, lists=[])          # an older cscli, or `cscli decisions list` said nothing
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "<h3>Lists</h3>" not in page
    assert "Community blocklist: 41237 addresses on it" in page


def test_console_section_shows_the_enrollment_state(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "ok", "detail": "ok", "enrolled": True})
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "<h3>Console</h3>" in page
    assert page.index("Central API:") < page.index("<h3>Console</h3>") < page.index("Bans this box decided")
    assert "enrolled" in page
    assert 'action="/crowdsec/enroll"' in page and 'type="password" name="key" autocomplete="off"' in page
    assert 'action="/crowdsec/reload"' in page and "Reload after accepting" in page
    assert "Accept this box at app.crowdsec.net first." in page
    priv.cs = dict(STATE, capi={"state": "ok", "detail": "ok", "enrolled": False})
    assert "not enrolled" in client.get("/crowdsec").text
    priv.cs = dict(STATE, capi={"state": "ok", "detail": "ok", "enrolled": None})
    assert "unknown — <code>cscli console status</code> did not say" in client.get("/crowdsec").text
    priv.cs = dict(STATE, capi={"state": "error", "detail": "API error: Forbidden", "enrolled": None})
    page = client.get("/crowdsec").text
    assert "unknown — the Central API did not let this box log in" in page
    assert "not enrolled" not in page


def test_the_console_forms_carry_the_enrollment_hints(env):
    """The Reload help says what one reload pulls and when a later list lands; under
    the Enroll form, a box deleted in the Console enrolls again with the same key."""
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "ok", "detail": "ok", "enrolled": True})
    save(client, csrf)
    console = client.get("/crowdsec").text.split("<h3>Console</h3>")[1]
    assert "every subscribed blocklist" in console and "at once" in console
    assert "arrives with the next pull" in console
    assert "enrolls again with the same key" in console
    assert console.index('action="/crowdsec/enroll"') < console.index("enrolls again with the same key")


def test_console_is_not_shown_when_community_is_off(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf, community="off", blocklists=None)
    page = client.get("/crowdsec").text
    assert "<h3>Console</h3>" not in page and 'action="/crowdsec/enroll"' not in page


def test_enroll_passes_the_key_on_stdin(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "ok", "detail": "ok", "enrolled": False})
    save(client, csrf)
    console(stage, priv)
    r = client.post("/crowdsec/enroll", data={"csrf": csrf, "key": "Enr0llmentKey2026"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/crowdsec"
    assert ("crowdsec-enroll", "Enr0llmentKey2026\n") in priv.inputs
    audit = client.get("/audit").text
    assert "crowdsec.enroll" in audit
    assert "Enr0llmentKey2026" not in audit               # the fact, never the value
    assert "Enr0llmentKey2026" not in client.get("/crowdsec").text


def test_enroll_without_a_key_is_refused(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf)
    console(stage, priv)
    r = client.post("/crowdsec/enroll", data={"csrf": csrf, "key": "  "})
    assert r.status_code == 400 and "type the enrollment key" in r.text
    assert "crowdsec-enroll" not in [c[0] if isinstance(c, tuple) else c for c in priv.calls]


def test_a_refused_enroll_shows_the_error_and_never_the_key(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf)
    console(stage, priv, enroll=(2, {"error": "10-64 letters and digits, as the Console shows it"}))
    r = client.post("/crowdsec/enroll", data={"csrf": csrf, "key": "short"})
    assert r.status_code == 400 and "10-64 letters and digits" in r.text
    assert "crowdsec.enroll" not in client.get("/audit").text
    console(stage, priv, enroll=(2, {"error": "cscli console enroll failed"}))
    r = client.post("/crowdsec/enroll", data={"csrf": csrf, "key": "Enr0llmentKey2026"})
    assert r.status_code == 400 and "cscli console enroll failed" in r.text
    assert "Enr0llmentKey2026" not in r.text              # not in the page that came back
    assert "Enr0llmentKey2026" not in client.get("/audit").text


def test_reload_calls_the_verb(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf)
    console(stage, priv)
    r = client.post("/crowdsec/reload", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/crowdsec"
    assert "crowdsec-reload" in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert "crowdsec.reload" in client.get("/audit").text
    console(stage, priv, reload=(2, {"error": "reload crowdsec.service failed"}))
    r = client.post("/crowdsec/reload", data={"csrf": csrf})
    assert r.status_code == 400 and "reload crowdsec.service failed" in r.text


def test_nav(env):
    client, csrf, stage, priv, _ = env
    assert 'href="/crowdsec"' not in client.get("/addons").text     # hidden until installed
    turn_on(priv)
    assert 'href="/crowdsec"' in client.get("/addons").text         # the Add-ons group's sub-nav
    assert 'href="/crowdsec"' in client.get("/crowdsec").text


def test_viewer_reads_but_does_not_write(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("crowdsec")
    stage.priv.cs = STATE
    cfg, _ = stage.load()
    cfg.extra["crowdsec"] = SECTION
    stage.save(cfg)
    r = client.get("/crowdsec")
    assert r.status_code == 200
    assert "community list share" in r.text and "a ban lasts 4h" in r.text
    assert "it reads" in r.text and "sshd, console" in r.text
    assert "192.0.2.9" in r.text                                  # the bans, for a viewer too
    assert 'action="/crowdsec"' not in r.text and 'action="/crowdsec/unban"' not in r.text
    assert 'action="/crowdsec/enroll"' not in r.text and 'action="/crowdsec/reload"' not in r.text
    assert "<h3>Console</h3>" in r.text                       # the state line, for a viewer too
    assert client.post("/crowdsec", data=GOOD).status_code == 403
    assert client.post("/crowdsec/unban", data={"csrf": csrf, "ip": "192.0.2.9"}).status_code == 403
    assert client.post("/crowdsec/enroll", data={"csrf": csrf, "key": "Enr0llmentKey2026"}).status_code == 403
    assert client.post("/crowdsec/reload", data={"csrf": csrf}).status_code == 403
    assert "crowdsec-enroll" not in [c[0] if isinstance(c, tuple) else c for c in stage.priv.calls]


# --- the Console's write path — its count on the page, its checkbox -------------------------

def test_the_console_management_checkbox_is_off_by_default(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    page = client.get("/crowdsec").text
    assert 'name="console_management" value="on"' in page
    assert 'name="console_management" value="on" checked' not in page      # off by default
    assert "Apply the bans the CrowdSec Console sends" in page
    assert "The Console sends bans only on a paid CrowdSec plan (SecOps or Enterprise). When on, they take " \
           "effect here at once" in page


def test_ticking_console_management_stages_the_key(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    assert save(client, csrf, console_management="on").status_code == 303
    assert stage.load()[0].extra["crowdsec"]["console_management"] is True
    assert 'name="console_management" value="on" checked' in client.get("/crowdsec").text
    # unticked (the browser sends nothing for an unchecked box): the key is left out, which is off
    r = client.post("/crowdsec", data=dict(GOOD, csrf=csrf), follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["crowdsec"].get("console_management", False) is False
    assert 'name="console_management" value="on" checked' not in client.get("/crowdsec").text


def test_console_management_with_community_off_shows_the_field_error(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    r = save(client, csrf, community="off", blocklists=None, console_management="on")
    assert r.status_code == 400
    assert "the Console reaches this box through the Central API" in r.text
    assert "crowdsec.console_management:" not in r.text              # the field's own slot
    assert not stage.staged_path.exists()
    page = r.text
    assert page.index('name="console_management"') < page.index("the Console reaches this box")
    assert 'name="console_management" value="on" checked' in page     # what was ticked, still on screen


def test_the_console_origin_is_named_and_counted_on_the_page(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE,
                   bans=STATE["bans"] + [{"value": "203.0.113.9", "scope": "Ip", "origin": "console",
                                          "scenario": None, "type": "ban", "duration": None,
                                          "until": None}],
                   local_count=3, console_count=1)
    save(client, csrf, console_management="on")
    page = client.get("/crowdsec").text
    bans = page.split("Bans this box decided")[1].split("<h3>")[0]
    assert "203.0.113.9" in bans and "CrowdSec Console (remote)" in bans
    assert ">console<" not in bans and "console<" not in bans   # the raw cscli word is not shown
    assert "1 of them came from the CrowdSec Console." in bans
    assert "The Console writes them itself: they are not in the config, and an Apply does not undo them." in bans


def test_no_console_line_when_nothing_came_from_the_console(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, console_count=0)
    save(client, csrf)
    bans = client.get("/crowdsec").text.split("Bans this box decided")[1]
    assert "came from the CrowdSec Console" not in bans
    assert "CrowdSec Console (remote)" not in bans


def test_the_console_count_says_how_many_of_the_listed_bans(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, console_count=7)      # more than the table lists: the number is the real one
    save(client, csrf)
    assert "7 of them came from the CrowdSec Console." in client.get("/crowdsec").text


# --- the Central API answer's time, and "check now" ------------------------------------------

CHECKED = 1764300000.0


def test_the_central_api_line_says_when_it_was_checked(env):
    import time
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "error", "detail": "403 Forbidden"}, capi_checked=CHECKED)
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert f"checked {time.strftime('%H:%M', time.localtime(CHECKED))}" in page
    assert 'action="/crowdsec/capi-check"' in page and "Check now" in page


def test_check_now_calls_the_verb(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = STATE
    save(client, csrf)
    r = client.post("/crowdsec/capi-check", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/crowdsec"
    assert "crowdsec-capi-check" in [c[0] if isinstance(c, tuple) else c for c in priv.calls]


def test_check_now_needs_the_csrf_token(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    save(client, csrf)
    assert client.post("/crowdsec/capi-check", data={"csrf": "wrong"}).status_code in (400, 403)
    assert "crowdsec-capi-check" not in [c[0] if isinstance(c, tuple) else c for c in priv.calls]


def test_no_check_now_with_community_off(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi_checked=CHECKED)
    save(client, csrf, community="off", blocklists=None)
    page = client.get("/crowdsec").text
    assert 'action="/crowdsec/capi-check"' not in page and "checked " not in page


def test_a_viewer_cannot_press_check_now(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("crowdsec")
    stage.priv.cs = dict(STATE, capi_checked=CHECKED)
    cfg, _ = stage.load()
    cfg.extra["crowdsec"] = SECTION
    stage.save(cfg)
    page = client.get("/crowdsec").text
    assert "checked " in page                                 # the time, for a viewer too
    assert 'action="/crowdsec/capi-check"' not in page
    assert client.post("/crowdsec/capi-check", data={"csrf": csrf}).status_code == 403
    assert "crowdsec-capi-check" not in [c[0] if isinstance(c, tuple) else c for c in stage.priv.calls]


HINT = ("The Central API refused this box. This is usually temporary: it happens when too many logins come "
        "from one public address (another CrowdSec box behind the same address counts). The community list "
        "already pulled stays in force.")


def test_a_403_adds_the_refusal_hint(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "error", "detail": "Error: 403 Forbidden"}, capi_checked=CHECKED)
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "Error: 403 Forbidden" in page and HINT in page


def test_another_capi_error_has_no_refusal_hint(env):
    client, csrf, stage, priv, _ = env
    turn_on(priv)
    priv.cs = dict(STATE, capi={"state": "error", "detail": "unable to connect to the Central API"})
    save(client, csrf)
    page = client.get("/crowdsec").text
    assert "unable to connect to the Central API" in page and HINT not in page
    priv.cs = STATE
    assert HINT not in client.get("/crowdsec").text

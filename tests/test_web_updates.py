"""The System → Maintenance → Updates page.

The fake helper answers with the same fixed fields swirlgate/updates.py produces (tests/test_updates.py
owns their parsing); here the page's job is to render them, to gate the three actions on admin, to
audit each POST, and to refuse nothing itself — a refusal comes from the helper and is shown as one
error line. Package names and records are generic, in the shapes Debian itself uses.
"""
import sqlite3

from tests.web_util import env, viewer  # noqa: F401

PENDING = [
    {"name": "example-tool", "from": "1.0", "to": "1.1", "security": False},
    {"name": "openssh-client", "from": "9.6p1-1", "to": "9.9p1-1", "security": True},
]


def audit_rows(stage) -> list[tuple[str, str]]:
    conn = sqlite3.connect(stage.state / "swirlgate.db")
    try:
        return [(r[0], r[1]) for r in conn.execute("SELECT actor, action FROM audit ORDER BY id")]
    finally:
        conn.close()


def test_top_line_pending_counts_age_and_actions(env):
    client, csrf, stage, priv, running = env
    priv.up.update(pending=PENDING, security_count=1, lists_age=3 * 86400,
                   kept_back=["linux-image-amd64"], new=["libnew-dep"], held=["firmware-bnx2"])
    t = client.get("/updates").text
    assert "2 updates pending (1 security)" in t
    assert "package lists 3.0 days old" in t
    assert "example-tool" in t and "1.0" in t and "1.1" in t
    assert ">security</span>" in t                     # the security mark on its row
    assert "Kept back" in t and "linux-image-amd64" in t
    assert "New packages" in t and "libnew-dep" in t
    assert "Held back by you" in t and "firmware-bnx2" in t
    assert 'action="/updates/refresh"' in t and "Check now" in t
    assert 'action="/updates/run"' in t and "Install now" in t


def test_nothing_pending_says_so(env):
    client, csrf, stage, priv, running = env
    assert "Nothing is pending." in client.get("/updates").text


def test_refresh_posts_to_the_helper_and_is_audited(env):
    client, csrf, stage, priv, running = env
    r = client.post("/updates/refresh", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/updates"
    assert "updates-refresh" in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert ("admin", "updates.refresh") in audit_rows(stage)


def test_refresh_refused_shows_the_helper_s_reason(env):
    client, csrf, stage, priv, running = env
    priv.up_refresh = {"ok": False, "refused": "apt is busy: another process holds dpkg's lock"}
    r = client.post("/updates/refresh", data={"csrf": csrf})
    assert r.status_code == 400
    assert "another process holds dpkg&#39;s lock" in r.text
    assert ("admin", "updates.refresh") in audit_rows(stage)     # tried, audited, refused


def test_refresh_with_one_failing_source_shows_which(env):
    """Refreshed, but a third-party source failed: the page says so instead of a silent redirect."""
    client, csrf, stage, priv, running = env
    priv.up_refresh = {"ok": True, "warning": "the package lists were refreshed, but a source failed: E: Release "
                                              "file for http://repo.example.org is expired"}
    r = client.post("/updates/refresh", data={"csrf": csrf})
    assert r.status_code == 200 and "repo.example.org is expired" in r.text


def test_run_starts_the_unit_and_returns_to_a_self_refreshing_page(env):
    client, csrf, stage, priv, running = env
    r = client.post("/updates/run", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/updates?refresh=5"
    assert ("admin", "updates.run") in audit_rows(stage)


def test_run_refused_while_busy_shows_one_line(env):
    client, csrf, stage, priv, running = env
    priv.up_run = {"started": False, "refused": "apt is busy: swirlgate-upgrade.service is running"}
    r = client.post("/updates/run", data={"csrf": csrf})
    assert r.status_code == 400
    assert "swirlgate-upgrade.service is running" in r.text


def test_busy_disables_both_buttons_with_the_reason(env):
    client, csrf, stage, priv, running = env
    priv.up.update(busy={"busy": True, "reasons": ["another process holds dpkg's lock"],
                         "active_units": []})
    t = client.get("/updates").text
    assert "apt is busy: another process holds dpkg&#39;s lock" in t
    assert t.count("disabled") >= 2


RUNNING = {"running": True, "started": 1763810000, "interrupted": None}


def test_running_upgrade_shows_its_start_and_is_followed_by_the_script(env):
    from swirlgate.web.app import fmt_ts
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade=RUNNING)
    for url in ("/updates", "/updates?refresh=5"):
        t = client.get(url).text
        assert "An upgrade is running right now" in t and fmt_ts(1763810000) in t and "1763810000" not in t
        assert '<meta name="swirlgate-upgrade" content="running">' in t
        assert '<script src="/static/updates-watch.js" defer></script>' in t
        assert '<noscript><meta http-equiv="refresh" content="5"></noscript>' in t     # without script: a plain meta refresh
        assert 'id="upgrade-watch"' in t and 'data-down="The console is restarting' in t
        assert '<a href="/updates?refresh=0">stop following</a>' in t


def test_stop_following_leaves_no_script_and_no_refresh(env):
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade=RUNNING)
    t = client.get("/updates?refresh=0").text
    assert "An upgrade is running right now" in t and 'name="swirlgate-upgrade" content="running"' in t
    assert "updates-watch.js" not in t and "http-equiv" not in t and "stop following" not in t


def test_an_idle_page_says_idle_and_carries_no_script(env):
    """The script reloads on `idle`; a page that is not following must not start one."""
    client, csrf, stage, priv, running = env
    t = client.get("/updates").text
    assert '<meta name="swirlgate-upgrade" content="idle">' in t
    assert "updates-watch.js" not in t and "http-equiv" not in t and 'id="upgrade-watch"' not in t


def test_a_helper_that_does_not_answer_is_unknown_not_idle(env):
    """While the console comes back the root helper may not be up yet: that is not the end of the run."""
    client, csrf, stage, priv, running = env
    priv.up_fail = "the root helper is not reachable"
    assert 'name="swirlgate-upgrade" content="unknown"' in client.get("/updates").text


def test_the_install_button_lands_on_a_page_that_follows_the_run(env):
    client, csrf, stage, priv, running = env
    r = client.post("/updates/run", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/updates?refresh=5"
    priv.up.update(upgrade=RUNNING)
    assert "updates-watch.js" in client.get(r.headers["location"]).text


def test_the_script_is_a_static_file_the_csp_allows_and_the_page_has_no_inline_script(env):
    """CSP: default-src 'self' and no script-src: a same-origin file may run, an inline script or handler may not."""
    import re
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade=RUNNING)
    page = client.get("/updates")
    csp = page.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "script-src" not in csp and "unsafe-inline" not in csp
    assert not re.search(r"<script(?![^>]*\bsrc=)", page.text) and not re.search(r"\son[a-z]+=", page.text)
    js = client.get("/static/updates-watch.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    assert "/updates/state" in js.text and "location.reload" in js.text and "eval(" not in js.text


def test_interrupted_run_is_named_with_its_start(env):
    from swirlgate.web.app import fmt_ts
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade={"running": False, "started": 1763810000, "interrupted": 1763810000})
    t = client.get("/updates").text
    assert "ended without writing a record" in t and fmt_ts(1763810000) in t


def test_last_auto_and_last_manual_with_the_who(env):
    client, csrf, stage, priv, running = env
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": ["openssh-client"],
                              "outcome": "ok", "error": None},
                   last_manual={"started": 1, "finished": 2, "outcome": "failed: 00-snapshot",
                                "packages": [], "reboot_required": False, "apt_exit": 1})
    client.post("/updates/run", data={"csrf": csrf})          # the audit's "who"
    t = client.get("/updates").text
    assert "2026-11-22 06:20:11+0300" in t and "openssh-client" in t
    assert "failed: 00-snapshot" in t
    assert "started by admin" in t


def _page_for(env, record):
    """The page for a last.json as the helper would hand it over: read_record's answer."""
    from swirlgate import updates
    client, csrf, stage, priv, running = env
    priv.up.update(last_manual=updates.read_record(record))
    return client.get("/updates").text


NEW = {"started": 1795000000, "finished": 1795000042, "packages": [], "reboot_required": False, "apt_exit": 0,
       "outcome": "ok", "result": "nothing", "upgraded": [], "held": [], "kept_back": [], "refresh_ok": True,
       "refresh_error": "", "error": ""}


def test_the_outcome_names_what_was_upgraded_from_and_to_and_when(env):
    from swirlgate.web.app import fmt_ts
    t = _page_for(env, dict(NEW, result="upgraded", packages=["swirlgate"],
                            upgraded=[{"name": "swirlgate", "from": "0.1.0~rc1", "to": "0.1.0~rc2"}]))
    assert f"{fmt_ts(1795000042)} — 1 package upgraded" in t
    assert "<code>swirlgate</code>" in t and "0.1.0~rc1" in t and "0.1.0~rc2" in t
    assert "Last manual run ok" not in t and "could not be refreshed" not in t


def test_nothing_to_do_is_said_as_that(env):
    assert "nothing to do: everything was up to date" in _page_for(env, NEW)


def test_a_held_package_is_named_with_the_reason(env):
    t = _page_for(env, dict(NEW, outcome="held back", result="held", held=["swirlgate"], kept_back=["libnew-dep"]))
    assert "held back: nothing was upgraded" in t
    assert "Held back by you (<code>apt-mark hold</code>): swirlgate" in t
    assert "Kept back (apt would have to remove something to touch them): libnew-dep" in t
    assert "nothing to do" not in t


def test_a_repository_that_failed_to_refresh_is_never_called_ok(env):
    why = "W: Failed to fetch http://repo.example.org/InRelease  Connection failed [IP: 192.0.2.1 80]"
    t = _page_for(env, dict(NEW, outcome="lists not refreshed", result="refresh_failed", refresh_ok=False,
                            refresh_error=why))
    assert "nothing was upgraded: the package lists could not be refreshed" in t
    assert "The package lists could not be refreshed: W: Failed to fetch http://repo.example.org/InRelease" in t
    assert "nothing to do" not in t


def test_an_upgrade_from_old_lists_still_shows_the_refresh_failure(env):
    t = _page_for(env, dict(NEW, outcome="lists not refreshed", result="upgraded", refresh_ok=False,
                            refresh_error="E: no route", upgraded=[{"name": "x", "from": "1", "to": "2"}]))
    assert "1 package upgraded" in t and "The package lists could not be refreshed: E: no route" in t


def test_a_failed_run_shows_apt_s_last_error(env):
    t = _page_for(env, dict(NEW, outcome="failed: apt-get upgrade", result="failed", apt_exit=100,
                            error="E: Unable to fetch some archives"))
    assert "failed: apt-get upgrade" in t and "E: Unable to fetch some archives" in t


def test_a_record_from_the_older_script_is_read_not_guessed(env):
    """A box that has just been upgraded still holds the record the previous script wrote."""
    old = {"started": 1795000000, "finished": 1795000042, "outcome": "ok", "packages": ["openssh-client"],
           "reboot_required": False, "apt_exit": 0}
    t = _page_for(env, old)
    assert "1 package upgraded" in t and "<code>openssh-client</code>" in t and "written by an older version" in t
    t = _page_for(env, dict(old, packages=[]))
    assert "no package was set up" in t and "nothing to do" not in t and "written by an older version" in t


def test_auto_run_error_is_its_own_line(env):
    client, csrf, stage, priv, running = env
    priv.up.update(last_auto={"started": "2026-11-22 06:20:11+0300", "packages": [],
                              "outcome": "error", "error": "E: Could not get lock"})
    assert "E: Could not get lock" in client.get("/updates").text


def test_reboot_needs_two_posts_and_only_the_second_asks_the_helper(env):
    client, csrf, stage, priv, running = env
    priv.up.update(reboot={"required": True, "packages": ["linux-image-amd64"]})
    t = client.get("/updates").text
    assert "A reboot is needed" in t and "linux-image-amd64" in t
    assert 'action="/updates/reboot"' in t and "/updates/reboot/confirm" not in t
    r = client.post("/updates/reboot", data={"csrf": csrf})
    assert "Reboot this box now?" in r.text and "about a minute" in r.text
    assert "/updates/reboot/confirm" in r.text
    assert "reboot" not in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    r2 = client.post("/updates/reboot/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r2.status_code == 303
    assert "reboot" in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert ("admin", "system.reboot") in audit_rows(stage)


def test_reboot_refused_while_busy(env):
    client, csrf, stage, priv, running = env
    priv.up.update(reboot={"required": True, "packages": []})
    priv.up_reboot = {"ok": False, "refused": "apt is busy: swirlgate-upgrade.service is running"}
    client.post("/updates/reboot", data={"csrf": csrf})
    r = client.post("/updates/reboot/confirm", data={"csrf": csrf})
    assert r.status_code == 400 and "swirlgate-upgrade.service is running" in r.text


def test_poweroff_needs_two_posts_and_only_the_second_asks_the_helper(env):
    client, csrf, stage, priv, running = env
    t = client.get("/updates").text
    assert 'action="/updates/poweroff"' in t and "/updates/poweroff/confirm" not in t
    r = client.post("/updates/poweroff", data={"csrf": csrf})
    assert "Shut this box down now?" in r.text and "power button" in r.text
    assert "/updates/poweroff/confirm" in r.text
    assert "poweroff" not in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    r2 = client.post("/updates/poweroff/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r2.status_code == 303
    assert "poweroff" in [c[0] if isinstance(c, tuple) else c for c in priv.calls]
    assert ("admin", "system.poweroff") in audit_rows(stage)


def test_poweroff_refused_shows_the_helper_s_reason(env):
    client, csrf, stage, priv, running = env
    priv.up_poweroff = {"ok": False, "refused": "apt is busy: swirlgate-upgrade.service is running"}
    client.post("/updates/poweroff", data={"csrf": csrf})
    r = client.post("/updates/poweroff/confirm", data={"csrf": csrf})
    assert r.status_code == 400 and "swirlgate-upgrade.service is running" in r.text
    assert ("admin", "system.poweroff") in audit_rows(stage)


def test_no_reboot_pending_is_said_plainly(env):
    client, csrf, stage, priv, running = env
    assert "No reboot pending." in client.get("/updates").text


def test_helper_down_is_one_line_and_the_page_still_renders(env):
    client, csrf, stage, priv, running = env
    priv.up_fail = "the root helper is not reachable"
    r = client.get("/updates")
    assert r.status_code == 200 and "the root helper is not reachable" in r.text
    assert "<h1>Updates</h1>" in r.text


def test_status_part_errors_render_as_lines(env):
    client, csrf, stage, priv, running = env
    priv.up.update(errors=["last_auto: the log could not be read"])
    assert "last_auto: the log could not be read" in client.get("/updates").text


def test_viewer_reads_but_gets_no_buttons(viewer):
    client, csrf, stage = viewer
    stage.priv.up.update(pending=PENDING, security_count=1, reboot={"required": True, "packages": []})
    t = client.get("/updates").text
    assert "2 updates pending (1 security)" in t          # the read part is there
    assert "A reboot is needed" in t
    assert 'action="/updates/refresh"' not in t
    assert 'action="/updates/run"' not in t
    assert 'action="/updates/reboot"' not in t


def test_viewer_posts_are_403(viewer):
    client, csrf, stage = viewer
    for path in ("/updates/refresh", "/updates/run", "/updates/reboot", "/updates/reboot/confirm"):
        assert client.post(path, data={"csrf": csrf}).status_code == 403, path


def test_missing_csrf_is_refused(env):
    client, csrf, stage, priv, running = env
    assert client.post("/updates/refresh", data={}).status_code == 403


def test_updates_is_the_first_tab_of_maintenance_in_the_system_group(env):
    client, csrf, stage, priv, running = env
    t = client.get("/updates").text
    assert '<a href="/updates" class="active">Maintenance</a>' in t
    assert '<a href="/updates" class="active" aria-current="page">Updates</a>' in t


def test_reboot_is_offered_with_no_reboot_pending(env):
    """System → Reboot… lands on Updates, so its reboot form must show even when no
    package asked for a reboot."""
    client, csrf, stage, priv, *_ = env
    page = client.get("/updates").text
    assert "No reboot pending." in page and 'action="/updates/reboot"' in page
    page = client.post("/updates/reboot", data={"csrf": csrf}).text
    assert 'action="/updates/reboot/confirm"' in page


def test_an_unfinished_package_is_named_above_everything_else(env):
    client, csrf, stage, priv, running = env
    priv.up.update(unfinished=[{"name": "crowdsec", "version": "1.8.3", "state": "half-configured"}])
    t = client.get("/updates").text
    assert 'class="error"><b>dpkg has not finished this package: crowdsec 1.8.3.' in t
    assert "Every update run fails until it is finished." in t and "<code>sudo dpkg --configure -a</code>" in t
    assert t.index("dpkg has not finished") < t.index("Nothing is pending.") < t.index("Last automatic run")
    priv.up.update(unfinished=[{"name": "crowdsec", "version": "1.8.3", "state": "half-configured"},
                               {"name": "odd<b>", "version": "", "state": "unpacked"}])
    t = client.get("/updates").text
    assert "dpkg has not finished these packages: crowdsec 1.8.3, odd&lt;b&gt;." in t and "odd<b>" not in t
    priv.up.update(unfinished=[])
    assert "dpkg has not finished" not in client.get("/updates").text


def test_a_failed_run_names_the_packages_and_keeps_what_was_upgraded(env):
    t = _page_for(env, dict(NEW, outcome="failed: apt-get upgrade", result="failed", apt_exit=100,
                            upgraded=[{"name": "libnew-dep", "from": None, "to": "2.0"}],
                            failed_packages=["crowdsec"], not_fetched=["vendor-x"], restarted=["crowdsec.service"],
                            error="E: Sub-process /usr/bin/dpkg returned an error code (1)"))
    assert "failed: apt-get upgrade" in t
    assert "dpkg could not finish: crowdsec." in t and "sudo dpkg --configure -a</code>" in t
    assert "Not downloaded: vendor-x." in t
    assert "started again or restarted by the run: crowdsec.service" in t
    assert "but these packages were upgraded" in t and "<code>libnew-dep</code>" in t


def test_a_clean_run_has_none_of_those_lines(env):
    t = _page_for(env, NEW)
    assert "dpkg could not finish" not in t and "Not downloaded" not in t and "restarted by the run" not in t


def test_the_state_answer_is_one_small_helper_call_and_no_page(env):
    client, csrf, stage, priv, running = env
    priv.up["upgrade"] = RUNNING
    r = client.get("/updates/state")
    assert r.status_code == 200 and r.json() == {"state": "running"}
    assert r.headers["cache-control"] == "no-store"
    assert [c for c in priv.calls if "updates" in (c if isinstance(c, str) else c[0])] == ["updates-running"]


def test_two_tabs_within_one_interval_share_one_helper_call(env):
    client, csrf, stage, priv, running = env
    client.get("/updates/state")
    client.get("/updates/state")
    assert priv.calls.count("updates-running") == 1


def test_the_state_is_read_again_after_the_interval(env, monkeypatch):
    from swirlgate.web import pages_updates
    client, csrf, stage, priv, running = env
    clock = [1000.0]
    monkeypatch.setattr(pages_updates.time, "monotonic", lambda: clock[0])
    assert client.get("/updates/state").json() == {"state": "idle"}
    priv.up["upgrade"] = RUNNING
    clock[0] += pages_updates.STATE_TTL - 0.5
    assert client.get("/updates/state").json() == {"state": "idle"}
    clock[0] += 1
    assert client.get("/updates/state").json() == {"state": "running"}


def test_the_state_answer_is_unknown_when_the_helper_does_not_answer(env):
    client, csrf, stage, priv, running = env
    priv.up_fail = "the root helper did not answer"
    assert client.get("/updates/state").json() == {"state": "unknown"}


def test_the_state_answer_needs_a_session(env):
    client, csrf, stage, priv, running = env
    client.cookies.clear()
    r = client.get("/updates/state", follow_redirects=False)
    assert r.status_code in (303, 401) and "state" not in (r.text if r.status_code == 401 else "")


def test_the_page_says_the_configuration_was_rewritten_and_where_the_old_file_is(env):
    t = _page_for(env, dict(NEW, config_rewritten={"notes": ["a tab inside the text became a space"],
                                                   "history": "20251101-100000.toml"}))
    assert "The configuration was rewritten in its plain form: a tab inside the text became a space" in t
    assert "<code>20251101-100000.toml</code>" in t
    assert "rewritten in its plain form" not in _page_for(env, NEW)

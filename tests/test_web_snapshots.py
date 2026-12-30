"""The System → Maintenance → Snapshots page.

The fake helper answers with the shapes swirlgate/snapshots.py produces (tests/test_snapshots.py owns
them); here the page's job is to render them, gate the actions on admin, and ask the helper — with
the signed-in username on stdin, the way `swirlgate rollback` does, so the helper's audit line names
who clicked. The page itself writes no audit row for the three verbs: the root helper does (a second
line would double-count one click).
"""
import json

from tests.web_util import env, viewer  # noqa: F401

OLD = "@rootfs.before-3-20251121-123111"


def verbs(priv) -> list:
    return [c[0] if isinstance(c, tuple) else c for c in priv.calls]


def inputs_of(priv, verb: str) -> list[str]:
    return [text for v, text in priv.inputs if v == verb]


# --- the read --------------------------------------------------------------------------------------

def test_the_layout_is_the_first_thing_the_page_says(env):
    client, csrf, stage, priv, running = env
    t = client.get("/snapshots").text
    assert "<h1>Snapshots" in t
    assert "No OS rollback" not in t
    assert "2026-11-20 07:15:02" in t and "apt" in t


def test_a_box_without_the_layout_shows_only_the_reason_and_the_doctor_link(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"].update(layout_ok=False, reason="root is ext4")
    r = client.get("/snapshots")
    assert r.status_code == 200
    assert "No OS rollback on this box: root is ext4." in r.text
    assert 'href="/security"' in r.text
    assert "Roll back to here" not in r.text            # nothing to offer, not even a dead button
    assert "Snapshot list" not in r.text


def test_the_post_of_a_pair_is_folded_into_its_pre(env):
    client, csrf, stage, priv, running = env
    t = client.get("/snapshots").text
    assert "Roll back to here" in t
    assert t.count("Roll back to here") == 2            # #3 (pre) and #5 (single), not the post
    assert "post #4" in t                               # the pair shown as a mark on the pre


def test_helper_down_is_one_line_and_the_page_renders(env):
    client, csrf, stage, priv, running = env
    priv.snap_fail = "the root helper is not reachable"
    r = client.get("/snapshots")
    assert r.status_code == 200 and "the root helper is not reachable" in r.text
    assert "<h1>Snapshots" in r.text


def test_a_part_that_failed_shows_as_its_own_line(env):
    client, csrf, stage, priv, running = env
    priv.snap["errors"] = ["snapshots: snapper answer is not JSON"]
    assert "snapshots: snapper answer is not JSON" in client.get("/snapshots").text


# --- staging a rollback ----------------------------------------------------------------------------

def test_rollback_needs_two_posts_and_only_the_second_asks_the_helper(env):
    client, csrf, stage, priv, running = env
    t = client.get("/snapshots").text
    assert 'action="/snapshots/rollback/3"' in t and "/rollback/3/confirm" not in t
    r = client.post("/snapshots/rollback/3", data={"csrf": csrf})
    assert r.status_code == 200
    assert "Roll the system back to snapshot 3?" in r.text
    assert "/etc" in r.text and "does not" in r.text and "reboot" in r.text.lower()
    assert "/snapshots/rollback/3/confirm" in r.text
    assert "snapshots-rollback" not in verbs(priv)
    r2 = client.post("/snapshots/rollback/3/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r2.status_code == 303 and r2.headers["location"] == "/snapshots"
    assert ("snapshots-rollback", "3") in priv.calls


def test_the_helper_is_told_who_clicked(env):
    client, csrf, stage, priv, running = env
    client.post("/snapshots/rollback/3/confirm", data={"csrf": csrf})
    client.post("/snapshots/cancel", data={"csrf": csrf})
    client.post("/snapshots/drop-old-root/" + OLD + "/confirm", data={"csrf": csrf})
    for verb in ("snapshots-rollback", "snapshots-rollback-cancel", "snapshots-drop-old-root"):
        assert inputs_of(priv, verb) == ["admin\n"], verb


def test_a_post_snapshot_has_no_button_and_a_forced_one_is_refused(env):
    client, csrf, stage, priv, running = env
    assert "/snapshots/rollback/4" not in client.get("/snapshots").text      # #4 is a post
    r = client.post("/snapshots/rollback/4", data={"csrf": csrf})
    assert r.status_code == 404 and "roll back to its pre" in r.text
    assert "snapshots-rollback" not in verbs(priv)


def test_snapshot_zero_and_a_non_number_are_404_before_the_helper(env):
    client, csrf, stage, priv, running = env
    for path in ("/snapshots/rollback/0", "/snapshots/rollback/99999999999"):
        r = client.post(path, data={"csrf": csrf})
        assert r.status_code == 404, path
    assert "snapshots-rollback" not in verbs(priv)


def test_a_refusal_from_the_helper_is_one_line_on_the_page(env):
    client, csrf, stage, priv, running = env
    priv.rb_fail = "apt is busy: apt-daily-upgrade.service is running"
    client.post("/snapshots/rollback/3", data={"csrf": csrf})
    r = client.post("/snapshots/rollback/3/confirm", data={"csrf": csrf})
    assert r.status_code == 400
    assert "apt is busy: apt-daily-upgrade.service is running" in r.text


def test_rollback_is_refused_on_a_box_without_the_layout(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"].update(layout_ok=False, reason="root is ext4")
    r = client.post("/snapshots/rollback/3", data={"csrf": csrf})
    assert r.status_code == 400 and "root is ext4" in r.text
    assert "snapshots-rollback" not in verbs(priv)      # not even a confirmation to click through


# --- the staged state ------------------------------------------------------------------------------

def test_staged_shows_a_banner_the_reboot_link_and_cancel(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"]["staged"] = {"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                       "description": "apt", "old_root": OLD, "staged_at": 1}
    t = client.get("/snapshots").text
    assert "rollback to snapshot 3 is staged" in t
    assert t.count("rollback to snapshot 3 is staged") == 1   # the page's own banner, not base.html's too
    assert 'action="/updates/reboot"' in t              # the reboot, not a second reboot route
    assert "/snapshots/reboot" not in t
    assert 'action="/snapshots/cancel"' in t
    assert "Roll back to here" not in t                 # while staged, no second stage


def test_the_staged_banner_reaches_the_other_pages(env, tmp_path):
    """The banner is base.html's, decided without asking root: a record written after this boot
    started is one nobody has rebooted into yet."""
    client, csrf, stage, priv, running = env
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "proc/uptime").write_text("60.00 120.00\n")
    marker = tmp_path / "var/lib/swirlgate/rollback.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    import time
    marker.write_text(json.dumps({"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                  "description": "apt", "old_root": OLD,
                                  "staged_at": int(time.time()) - 10}))
    for path in ("/", "/updates"):
        assert "rollback to snapshot 3 is staged" in client.get(path).text, path
    # a record from before this boot is the finished story, not a warning
    marker.write_text(json.dumps({"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                  "description": "apt", "old_root": OLD,
                                  "staged_at": int(time.time()) - 86400}))
    assert "is staged" not in client.get("/").text


def test_cancel_asks_the_helper_at_once_and_leaves_no_record_behind(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"]["staged"] = {"number": 3, "old_root": OLD}
    r = client.post("/snapshots/cancel", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert "snapshots-rollback-cancel" in verbs(priv)


def test_cancel_refused_says_why(env):
    client, csrf, stage, priv, running = env
    priv.rb_fail = "nothing is staged to cancel: @rootfs is the subvolume this box is running on"
    r = client.post("/snapshots/cancel", data={"csrf": csrf})
    assert r.status_code == 400 and "nothing is staged to cancel" in r.text


# --- after the reboot: the old root ----------------------------------------------------------------

def test_done_says_so_and_lists_the_old_root_with_its_size(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"].update(done={"number": 3, "snapshot_date": "2026-11-20 07:15:02",
                                       "description": "apt", "old_root": OLD, "staged_at": 1},
                                 old_roots=[{"name": OLD, "size": 4000000000}])
    t = client.get("/snapshots").text
    assert "rolled back to snapshot 3" in t
    assert OLD in t and "3.7 GiB" in t
    assert 'action="/snapshots/drop-old-root/' + OLD + '"' in t


def test_an_old_root_without_quotas_shows_its_name_only(env):
    client, csrf, stage, priv, running = env
    priv.snap["rollback"].update(done={"number": 3}, old_roots=[{"name": OLD, "size": None}])
    t = client.get("/snapshots").text
    assert OLD in t and "quotas are off" in t


def test_drop_old_root_needs_two_posts(env):
    client, csrf, stage, priv, running = env
    r = client.post("/snapshots/drop-old-root/" + OLD, data={"csrf": csrf})
    assert "Delete the old root" in r.text and "/confirm" in r.text
    assert "snapshots-drop-old-root" not in verbs(priv)
    r2 = client.post("/snapshots/drop-old-root/" + OLD + "/confirm", data={"csrf": csrf},
                     follow_redirects=False)
    assert r2.status_code == 303
    assert ("snapshots-drop-old-root", OLD) in priv.calls


def test_a_name_of_the_wrong_shape_never_reaches_the_helper(env):
    client, csrf, stage, priv, running = env
    # (a name with a slash in it never reaches the route at all: the URL's path would be a
    # different route. These are the ones that do arrive and must still be refused.)
    for name in ("@rootfs", "not-a-root", "@rootfs.before-3-x", "@rootfs.before-x-20251121-123111"):
        r = client.post("/snapshots/drop-old-root/" + name, data={"csrf": csrf})
        assert r.status_code == 404, name
    assert "snapshots-drop-old-root" not in verbs(priv)


def test_a_drop_the_helper_refuses_shows_its_line(env):
    client, csrf, stage, priv, running = env
    priv.rb_fail = f"{OLD} is not one of this box old roots (none)"
    r = client.post("/snapshots/drop-old-root/" + OLD + "/confirm", data={"csrf": csrf})
    assert r.status_code == 400 and "is not one of this box old roots" in r.text


# --- who may act -----------------------------------------------------------------------------------

def test_a_viewer_reads_and_gets_no_buttons(viewer):
    client, csrf, stage = viewer
    t = client.get("/snapshots").text
    assert "2026-11-20 07:15:02" in t                   # the read half is there
    assert "Roll back to here" not in t
    assert "Delete old root" not in t


def test_a_viewer_posting_is_403_and_the_helper_is_never_asked(viewer):
    client, csrf, stage = viewer
    for path in ("/snapshots/rollback/3", "/snapshots/rollback/3/confirm", "/snapshots/cancel",
                 "/snapshots/drop-old-root/" + OLD + "/confirm"):
        r = client.post(path, data={"csrf": csrf})
        assert r.status_code == 403, path
    asked = [c[0] if isinstance(c, tuple) else c for c in stage.priv.calls]
    assert not [v for v in asked if v.startswith("snapshots-")]


def test_a_post_without_the_csrf_token_is_403(env):
    client, csrf, stage, priv, running = env
    assert client.post("/snapshots/cancel", data={"csrf": "no"}).status_code == 403
    assert "snapshots-rollback-cancel" not in verbs(priv)


def test_the_nav_links_to_it_under_system(env):
    client, csrf, stage, priv, running = env
    t = client.get("/snapshots").text
    assert 'href="/snapshots"' in t and 'class="active"' in t


def test_the_page_counts_the_pairs_kept_and_not_snappers_number_of_snapshots(env):
    client, *_ = env
    assert "The newest 10 pairs are kept" in client.get("/snapshots").text      # the fake box has NUMBER_LIMIT=20

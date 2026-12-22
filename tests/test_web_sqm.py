"""SQM sub-page. POST /networks/sqm: enabled, network, download, upload, overhead (optional)."""
from tests.web_util import env, viewer  # noqa: F401


def test_on_and_off(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan", "download": "940",
                                           "upload": "74", "overhead": "44"}, follow_redirects=False)
    assert r.status_code == 303
    q = stage.load()[0].sqm
    assert (q.network, q.download, q.upload, q.overhead) == ("wan", 940, 74, 44)
    assert 'value="940"' in client.get("/networks/sqm").text
    client.post("/networks/sqm", data={"csrf": csrf, "network": "wan", "download": "940", "upload": "74"})
    assert stage.load()[0].sqm is None


def test_empty_overhead_means_conservative(env):
    client, csrf, stage, *_ = env
    assert 'name="overhead" value=""' in client.get("/networks/sqm").text   # starts empty, not 44
    r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan", "download": "940",
                                           "upload": "74", "overhead": ""}, follow_redirects=False)
    assert r.status_code == 303
    q = stage.load()[0].sqm
    assert q.overhead is None
    assert "overhead" not in stage.staged_path.read_text()
    page = client.get("/networks/sqm").text
    assert 'name="overhead" value=""' in page              # still empty after saving without one
    assert "cake's conservative" in page


def test_refused(env):
    client, csrf, stage, *_ = env
    for data in ({"download": "fast", "upload": "1"}, {"download": "0", "upload": "1"},
                 {"download": "10", "upload": "10", "network": "mars"},
                 {"download": "10", "upload": "10", "overhead": "wide"}):
        r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan"} | data)
        assert r.status_code == 400
    assert not stage.staged_path.exists()


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/networks/sqm"' not in client.get("/networks").text
    assert 'action="/networks/sqm"' not in client.get("/networks/sqm").text
    assert client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on"}).status_code == 403


# ---- several uplinks -------------------------------------------------------------------------------------------------

import pytest  # noqa: E402

from tests.test_web_multiwan import SECOND  # noqa: E402


@pytest.fixture
def two(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + SECOND)
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})
    return client, csrf, stage


def test_with_several_uplinks_the_page_has_a_block_for_each(two):
    client, csrf, stage = two
    page = client.get("/networks/sqm").text
    assert 'action="/networks/sqm/uplinks"' in page and 'action="/networks/sqm"' not in page
    for n in ("wan", "wan2"):
        assert f'name="download_{n}"' in page and f'name="upload_{n}"' in page and f'name="overhead_{n}"' in page
    assert page.count("Not shaped.") == 2 and "Changes are staged" in page


def test_both_uplinks_are_saved_the_first_as_sqm_and_the_other_as_also(two):
    client, csrf, stage = two
    r = client.post("/networks/sqm/uplinks", data={
        "csrf": csrf, "enabled_wan": "on", "download_wan": "870", "upload_wan": "118",
        "enabled_wan2": "on", "download_wan2": "850", "upload_wan2": "800", "overhead_wan2": "44"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    q = stage.load()[0].sqm
    assert (q.network, q.download, q.upload, q.overhead) == ("wan", 870, 118, None)
    assert [(x.network, x.download, x.upload, x.overhead) for x in q.also] == [("wan2", 850, 800, 44)]
    page = client.get("/networks/sqm").text
    assert "Shaped: 870/118 Mbit/s." in page and "Shaped: 850/800 Mbit/s." in page and "Not shaped:" not in page
    assert 'value="800"' in page and 'name="overhead_wan2" value="44"' in page


def test_a_line_left_out_is_said_not_to_be_shaped(two):
    client, csrf, stage = two
    client.post("/networks/sqm/uplinks", data={"csrf": csrf, "enabled_wan2": "on", "download_wan2": "850", "upload_wan2": "800"})
    q = stage.load()[0].sqm
    assert q.network == "wan2" and q.also == []               # the only shaped line is [sqm], whichever it is
    assert "Not shaped: wan." in client.get("/networks/sqm").text


def test_unticking_every_uplink_removes_the_section(two):
    client, csrf, stage = two
    client.post("/networks/sqm/uplinks", data={"csrf": csrf, "enabled_wan": "on", "download_wan": "9", "upload_wan": "9"})
    assert stage.load()[0].sqm is not None
    client.post("/networks/sqm/uplinks", data={"csrf": csrf})
    assert stage.load()[0].sqm is None


def test_the_same_refusals_as_the_single_form(two):
    client, csrf, stage = two
    for data in ({"download_wan": "fast", "upload_wan": "1"}, {"download_wan": "0", "upload_wan": "1"},
                 {"download_wan": "10", "upload_wan": "10", "overhead_wan": "wide"},
                 {"download_wan": "10", "upload_wan": "10", "overhead_wan": "999"}):
        r = client.post("/networks/sqm/uplinks", data={"csrf": csrf, "enabled_wan": "on"} | data)
        assert r.status_code == 400
    assert not stage.staged_path.exists() or stage.load()[0].sqm is None


def test_the_single_form_keeps_the_further_uplinks_when_it_is_saved(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + SECOND + '[sqm]\nnetwork = "wan"\ndownload = 9\nupload = 9\n'
                       '[[sqm.also]]\nnetwork = "wan2"\ndownload = 8\nupload = 8\n[multiwan]\n')
    # the section is on: the page shows the blocks, and the old form's route does not drop the second line
    client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan", "download": "10", "upload": "10"})
    assert [x.network for x in stage.load()[0].sqm.also] == ["wan2"]


def test_a_viewer_reads_what_is_shaped_and_cannot_change_it(viewer):
    client, csrf, stage = viewer
    assert client.post("/networks/sqm/uplinks", data={"csrf": csrf, "enabled_wan": "on"}).status_code == 403

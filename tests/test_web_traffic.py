"""The Traffic page: GET /traffic, read-only, viewer allowed. Helper down → one error line,
the page still renders."""
from tests.web_util import env, viewer  # noqa: F401


def test_the_page_shows_networks_both_directions(env):
    client, *_ = env
    r = client.get("/traffic")
    assert r.status_code == 200
    page = r.text
    assert "<h1>Traffic</h1>" in page
    assert "1.4 GiB" in page and "48.8 MiB" in page          # home in/out, human units
    assert "1.9 GiB" in page                                 # wan in
    assert "since the last apply" in page
    assert "iot" in page and "home" in page and "wan" in page and "srv" in page


def test_devices_sorted_by_bytes_named_from_static_hosts(env):
    client, *_ = env
    page = client.get("/traffic").text
    # the reference config's static host "web" has exactly this MAC
    assert page.index("02:00:00:00:10:06") < page.index("02:00:00:00:00:2a")   # bytes, big first
    assert ">web<" in page
    assert "860.5 MiB" in page                                # the big device's bytes
    assert "771122" in page                                   # its packets, raw
    assert "Uploads only" in page                             # the honest limit, said on the page


def test_the_helper_down_is_one_line_and_the_page_still_renders(env):
    client, csrf, stage, priv, _ = env
    priv.counters_fail = True
    r = client.get("/traffic")
    assert r.status_code == 200
    assert "The counters could not be read: the helper died" in r.text
    assert "<h1>Traffic</h1>" in r.text and "No networks." not in r.text   # the config's rows stay


def test_viewer_may_see_it(viewer):
    client, csrf, stage = viewer
    r = client.get("/traffic")
    assert r.status_code == 200 and "02:00:00:00:10:06" in r.text
    assert not stage.staged_path.exists()                     # read-only: nothing staged


def test_the_verb_and_the_nav(env):
    client, csrf, stage, priv, _ = env
    client.get("/traffic")
    assert "counters" in priv.calls
    page = client.get("/traffic").text
    # Status → Traffic: the header lights Status, the sub-menu lights Traffic and not Overview
    header, sub = page.split("</header>")[0], page.split('<nav class="subnav">')[1].split("</nav>")[0]
    assert '<a href="/" class="active">Status</a>' in header and 'href="/traffic"' not in header
    assert '<a href="/traffic" class="active">' in sub and '<a href="/" class="active">' not in sub
    overview = client.get("/").text.split('<nav class="subnav">')[1].split("</nav>")[0]
    assert '<a href="/" class="active">' in overview and '<a href="/traffic">' in overview

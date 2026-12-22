"""The console's stylesheet and scripts keep their address across a package upgrade, so a browser must ask whether
its copy is still the file: without a header it keeps the old one and draws the new pages with it."""
from tests.web_util import env  # noqa: F401


def test_a_static_file_is_kept_and_asked_about_each_time(env):
    client, *_ = env
    r = client.get("/static/style.css")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-cache"
    assert r.headers.get("etag")                                    # what the browser asks with
    again = client.get("/static/style.css", headers={"If-None-Match": r.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"


def test_a_page_is_still_never_stored(env):
    client, *_ = env
    assert client.get("/").headers["cache-control"] == "no-store"


def test_two_forms_stacked_in_a_table_cell_keep_their_gap():
    """`td form.row { margin: 0 }` has a class in it and so outweighs a bare `td > form + form`: the rule that gives
    the second form its gap has to name the class too, or the two buttons touch."""
    from tests.conftest import ROOT
    css = (ROOT / "swirlgate/web/static/style.css").read_text()
    assert "td form.row { margin: 0; }" in css
    gap = next(line for line in css.splitlines() if "form + form" in line and "margin-top" in line)
    assert "td > form.row + form.row" in gap
    assert css.index("td form.row { margin: 0; }") < css.index(gap)

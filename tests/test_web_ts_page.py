"""A rendered console time carries the box's zone offset.

The env fixture signs in once, so the audit log already holds a login.ok row with a real
timestamp. TZ is set before the page is asked, exactly as an Apply to [system] timezone changes
the zone under the running swirlgate-web.service: the next GET must show the new one.
"""
import re

from tests.web_util import env  # noqa: F401

STAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{2}(:?\d{2})?\b")


def test_audit_rows_show_the_offset(env, monkeypatch):
    client, *_ = env
    monkeypatch.setenv("TZ", "Etc/GMT-3")
    t = client.get("/audit").text
    m = STAMP.search(t)
    assert m, "no timestamp with an offset on the audit page"
    assert m.group(0).endswith("+03")


def test_a_zone_change_shows_on_the_next_page_load_without_a_restart(env, monkeypatch):
    """The same client, no new app: only TZ moved, as an Apply moves /etc/localtime."""
    client, *_ = env
    monkeypatch.setenv("TZ", "UTC")
    utc = client.get("/audit").text
    monkeypatch.setenv("TZ", "America/New_York")
    ny = client.get("/audit").text
    assert "+00" in utc and "-05" in ny

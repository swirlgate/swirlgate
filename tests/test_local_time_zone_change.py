"""`events[].local_time` and `actions[].*_local` follow `[system] timezone` after it changes, without a restart of
swirlgate-web: the zone is read again per request, and by the MCP tools' own formatter. TZ stands in for
/etc/localtime here: tzset() reads both."""
import time

from swirlgate import mcp
from tests.web_util import env  # noqa: F401  (fixture)

T = 1_795_000_000          # 2026-11-17, no DST


def test_the_tools_local_time_follows_a_zone_changed_after_the_start(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    assert mcp._local_text(T).endswith("+0000")
    monkeypatch.setenv("TZ", "Etc/GMT-3")                # the apply changed the zone; nobody called tzset
    assert mcp._local_text(T).endswith("+0300")
    monkeypatch.delenv("TZ")
    time.tzset()


def test_every_console_request_reads_the_zone_again(env, monkeypatch):  # noqa: F811
    client = env[0]
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setenv("TZ", "Etc/GMT-3")
    assert time.strftime("%z", time.localtime(T)) == "+0000"       # the process still has the old zone
    client.get("/")
    assert time.strftime("%z", time.localtime(T)) == "+0300"       # read again by the request
    monkeypatch.delenv("TZ")
    time.tzset()

"""Past ~50,000 alerts in the window, a backward read alone loses an older severe alert from `alerts`
(`high 0`): the 64 MiB read budget is spent on the newest cheap alerts before the read reaches it. The helper's
index of severity-1 alerts (swirlgate/addons/suricata_alerts.py) keeps it, at the cost of reading the bytes eve.json
gained since the last call, and holds across a rotation of eve.json."""
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from swirlgate import mcp
from swirlgate.addons import suricata_alerts as sa
from tests.conftest import EXAMPLE

ZONE = timezone(timedelta(hours=3))          # eve.json writes local time with its offset
ATTACKER, VICTIM = "192.168.40.155", "192.168.40.131"     # test values in the example's `home` network
FLOODER = "192.168.40.170"
SEVERE, CHEAP = 2019232, 2034635
PAD = "x" * 1300                             # an alert with app-layer fields is ~1.5 kB


def ts(at):
    return datetime.fromtimestamp(at, ZONE).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def line(at, src, dst, sid, sev, pad=""):
    return ('{"timestamp":"%s","flow_id":1,"event_type":"alert","src_ip":"%s","dest_ip":"%s","proto":"TCP",'
            '"alert":{"action":"allowed","signature_id":%d,"signature":"t","category":"c","severity":%d},'
            '"http":{"pad":"%s"}}\n') % (ts(at), src, dst, sid, sev, pad)


def flood(f, start, n, step=0.0003, src=FLOODER, dst=VICTIM):
    """n cheap alerts from `start` on, written in blocks (fast)."""
    with open(f, "a") as out:
        block = []
        for i in range(n):
            block.append(line(start + i * step, src, dst, CHEAP, 3, PAD))
            if len(block) == 5000:
                out.write("".join(block))
                block = []
        out.write("".join(block))


def alerts(eve: Path, index, now, minutes=10, host=None):
    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = sa.window_args(list(args))
        return 0, sa.window(m, h, eve=eve, now=now, index=index)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    args = {"minutes": minutes} | ({"host": host} if host else {})
    return next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, args)["suricata"]


def sids(suri):
    return {r["sid"] for r in suri["by_sid"]}


@pytest.fixture
def before_flood(tmp_path):
    """A severe alert, then more than 50,000 cheap ones and more than 64 MiB after it."""
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text(line(now - 200, FLOODER, VICTIM, CHEAP, 3))        # what was there before
    return now, eve, tmp_path / "run" / "suricata-severe.json"


def test_the_cause_without_the_index_the_severe_alert_is_lost_behind_64_mib_of_cheap_ones(before_flood):
    now, eve, _ = before_flood
    with open(eve, "a") as f:
        f.write(line(now - 60, ATTACKER, VICTIM, SEVERE, 1))
    flood(eve, now - 59, 55_000)
    assert eve.stat().st_size > sa.READ_BUDGET
    suri = alerts(eve, None, now)
    assert suri["severity"]["high"] == 0 and SEVERE not in sids(suri)          # a read without the index
    assert suri["read"]["complete"] is False and suri["read"]["severe_complete"] is False


def test_with_a_warm_index_the_severe_alert_survives_the_flood_and_the_answer_says_so(before_flood):
    now, eve, index = before_flood
    assert alerts(eve, index, now - 100)["read"]["complete"] is True          # an earlier poll: the index is warm
    with open(eve, "a") as f:
        f.write(line(now - 60, ATTACKER, VICTIM, SEVERE, 1))
    flood(eve, now - 59, 55_000)
    began = time.monotonic()
    suri = alerts(eve, index, now)
    took = time.monotonic() - began
    assert suri["severity"]["high"] == 1 and suri["by_sid"][0]["sid"] == SEVERE
    assert suri["by_sid"][0]["top_src"][0]["address"] == ATTACKER
    assert suri["truncated"] is True and suri["read"]["complete"] is False      # still honest about the cut
    assert suri["read"]["severe_complete"] is True
    assert alerts(eve, index, now, host=ATTACKER)["severity"]["high"] == 1
    assert took < 15
    # the next poll reads only what eve.json gained: nothing; the severe one stays, counted once
    again = alerts(eve, index, now + 1)
    assert again["severity"]["high"] == 1 and again["read"]["severe_complete"] is True


def test_a_cold_index_looks_back_far_enough_to_find_it(before_flood):
    now, eve, index = before_flood
    with open(eve, "a") as f:
        f.write(line(now - 60, ATTACKER, VICTIM, SEVERE, 1))
    flood(eve, now - 59, 55_000)
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1 and suri["read"]["severe_complete"] is True


def test_a_rotation_between_two_polls_keeps_the_severe_alert_of_the_old_file(tmp_path):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text(line(now - 300, FLOODER, VICTIM, CHEAP, 3))
    alerts(eve, index, now - 290)
    with open(eve, "a") as f:
        f.write(line(now - 280, ATTACKER, VICTIM, SEVERE, 1))
    os.rename(eve, tmp_path / "eve.json.1")                                   # logrotate (delaycompress) + HUP
    eve.write_text("")
    flood(eve, now - 270, 2_000)
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1 and suri["read"]["severe_complete"] is True
    # the read goes on into eve.json.1 and reaches the window's start there
    assert suri["read"]["complete"] is True


def test_a_missed_rotation_is_a_gap_the_answer_admits(tmp_path):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text(line(now - 500, ATTACKER, VICTIM, SEVERE, 1))
    alerts(eve, index, now - 490)
    os.rename(eve, tmp_path / "eve.json.1")
    (tmp_path / "eve.json.1").rename(tmp_path / "eve.json.2.gz")               # rotated twice, the old one compressed
    eve.write_text(line(now - 100, FLOODER, VICTIM, CHEAP, 3))
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1                                       # what it had indexed stays
    assert suri["read"]["severe_complete"] is False and suri["read"]["complete"] is False   # the time in between
    assert alerts(eve, index, now, minutes=1)["read"]["severe_complete"] is True    # after the gap it is


def test_more_new_bytes_than_one_call_reads_is_a_gap_and_the_newest_are_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "INDEX_SCAN_MAX", 200_000)
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text(line(now - 300, FLOODER, VICTIM, CHEAP, 3))
    alerts(eve, index, now - 290)
    with open(eve, "a") as f:
        f.write(line(now - 280, "192.168.40.9", VICTIM, SEVERE, 1))
    flood(eve, now - 279, 500)                                                 # ~700 kB: past the scan cap
    with open(eve, "a") as f:
        f.write(line(now - 5, ATTACKER, VICTIM, SEVERE, 1))
    suri = alerts(eve, index, now)
    assert suri["read"]["severe_complete"] is False                            # honest: a gap
    assert ATTACKER in {s["address"] for r in suri["by_sid"] for s in r["top_src"]}   # the newest severe one is read


def test_a_line_half_written_at_a_poll_is_counted_once_when_it_is_whole(tmp_path):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    whole = line(now - 30, ATTACKER, VICTIM, SEVERE, 1)
    eve.write_text(line(now - 60, FLOODER, VICTIM, CHEAP, 3) + whole[:40])
    sa.window(10, None, eve=eve, now=now - 20, index=index)
    with open(eve, "a") as f:
        f.write(whole[40:])
    flood(eve, now - 29, 50)
    st = json.loads(index.read_text())
    assert st["rows"] == {}
    monkey_budget = 2000                                                       # force the read to be cut
    out = sa.window(10, None, eve=eve, now=now, index=index, budget=monkey_budget)
    severe = [r for r in out["rows"] if r["severity"] == 1]
    assert [r["count"] for r in severe] == [1] and out["severe_complete"] is True


def test_the_row_cap_drops_the_oldest_minutes_and_says_the_index_is_incomplete_before_them(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "INDEX_ROWS", 3)
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text("".join(line(now - 600 + k * 60, f"192.168.40.{10 + k}", VICTIM, SEVERE, 1) for k in range(6)))
    out = sa.window(10, None, eve=eve, now=now, index=index, budget=100)
    assert out["severe_complete"] is False
    assert sa.window(2, None, eve=eve, now=now, index=index, budget=100)["severe_complete"] is True


def test_an_index_that_cannot_be_written_falls_back_to_the_plain_read(tmp_path):
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text(line(now - 30, ATTACKER, VICTIM, SEVERE, 1))
    blocked = tmp_path / "file"
    blocked.write_text("")
    out = sa.window(10, None, eve=eve, now=now, index=blocked / "idx.json")
    assert out["severe_indexed"] is False and out["rows"][0]["severity"] == 1 and out["complete"] is True


def test_the_cached_time_parse_agrees_with_strptime():
    for value in ("2026-11-29T14:05:08.812345+0300", "2026-11-29T11:05:08.000001+0000", "2026-03-29T03:00:00.5-0130"):
        want = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        assert sa._ts(value) == pytest.approx(want)
    for bad in ("", "2026-11-29 14:05:08.1+0300", "2026-11-29T14:05:08.+0300", "2026-11-29T14:05:08.1+03", None, 7):
        assert sa._ts(bad) is None


def test_a_damaged_index_is_rebuilt_not_a_failed_read(tmp_path):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text(line(now - 30, ATTACKER, VICTIM, SEVERE, 1))
    index.parent.mkdir()
    index.write_text(json.dumps({"version": 1, "dev": 0, "ino": 0, "offset": 0, "rows": {"x": {"no": "key"}}}))
    out = sa.window(10, None, eve=eve, now=now, index=index, budget=10)
    assert out["severe_indexed"] is True and out["rows"][0]["severity"] == 1

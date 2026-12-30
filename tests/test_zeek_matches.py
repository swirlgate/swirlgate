"""The matches per intel feed from Zeek's intel.log (swirlgate/addons/zeek_matches.py), from log files the tests write."""
import gzip
import json
import time

import pytest

from swirlgate import config, priv, verbs
from swirlgate.addons import zeek_matches
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

NOW = 1_795_600_000.0
HOUR = 3600


@pytest.fixture
def logs(tmp_path):
    """Zeek's directories as zeekctl leaves them: `logs/current` is a link to the logger's directory in the spool."""
    root = tmp_path / "opt/zeek"
    (root / "spool/logger-1").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "logs/current").symlink_to(root / "spool/logger-1")
    return root / "logs"


def hit(ago, *sources, **over):
    return json.dumps({"ts": NOW - ago, "uid": "C1", "seen.indicator": "bad.example", "seen.where": "DNS::IN_REQUEST",
                       "matched": ["Intel::DOMAIN"], "sources": list(sources)} | over) + "\n"


def archive(logs, begun_ago, data, name="intel"):
    begun = time.localtime(NOW - begun_ago)
    day = logs / time.strftime("%Y-%m-%d", begun)
    day.mkdir(exist_ok=True)
    (day / time.strftime(f"{name}.%H:%M:%S-23:59:59.log.gz", begun)).write_bytes(
        data if isinstance(data, bytes) else gzip.compress(data.encode()))


def count(logs, *names, **over):
    return zeek_matches.matches(list(names), logs, NOW, **over)


def test_the_last_days_files_are_counted_by_feed(logs):
    (logs / "current/intel.log").write_text(hit(10, "a") + hit(20, "a", "b") + hit(30, "gone"))
    beside = time.strftime("intel.%Y-%m-%d-%H-%M-%S.log", time.localtime(NOW - 2 * HOUR))
    (logs / "current" / beside).write_text(hit(1.5 * HOUR, "b"))
    archive(logs, 2 * HOUR, hit(1.5 * HOUR, "b"))                # the same hour, its archive half made
    archive(logs, 5 * HOUR, hit(4.5 * HOUR, "a"))
    archive(logs, 5 * HOUR, hit(4.5 * HOUR, "a"), name="conn")
    archive(logs, 24.5 * HOUR, hit(24.2 * HOUR, "a") + hit(23.8 * HOUR, "a"))
    assert count(logs, "a", "b", "quiet") == {"available": True, "complete": True, "matches": {"a": 4, "b": 2, "quiet": 0}}


def test_no_log_is_no_match_and_no_zeek_is_no_answer(logs, tmp_path):
    assert count(logs, "a") == {"available": True, "complete": True, "matches": {"a": 0}}
    assert zeek_matches.matches(["a"], tmp_path / "nowhere", NOW) == {"available": False}


def test_hostile_lines_count_for_nothing_and_leave_nothing_behind(logs):
    bad = ["not json\n", "[1]\n", "{}\n", hit(1, "a", ts="x"), hit(1, "a", ts=True), hit(-9999, "a"), hit(1, sources="a"),
           hit(1, sources={"a": 1}), hit(1, sources=[["a"], None, "<script>"]), "\x00\n", "x" * 200_000 + "\n"]
    (logs / "current/intel.log").write_text("".join(bad) + hit(1, "a", "a"))
    out = count(logs, "a")
    assert out["matches"] == {"a": 1} and "script" not in json.dumps(out)


def test_what_is_not_read_is_said(logs):
    (logs / "current/intel.log").write_text(hit(1, "a") * 50)
    archive(logs, 3 * HOUR, hit(2 * HOUR, "a") * 50)
    size = len(hit(1, "a"))
    assert count(logs, "a", budget=size * 60 + 10)["complete"] is False
    assert count(logs, "a", clock=iter([0] + [9] * 99).__next__) == {"available": True, "complete": False, "matches": {"a": 0}}
    archive(logs, 3 * HOUR, gzip.compress(hit(2 * HOUR, "a").encode() * 50)[:-20])
    out = count(logs, "a")
    assert out["complete"] is False and out["matches"]["a"] >= 50


def test_a_link_in_the_log_directory_is_not_followed(logs, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text(hit(1, "a"))
    (logs / "current/intel.log").symlink_to(secret)
    assert count(logs, "a")["matches"] == {"a": 0}


def test_the_verb_answers_counts_for_the_applied_feeds(logs, tmp_path, capsys, monkeypatch):
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    url = "https://feeds.example/i?key=hush"
    paths.running.write_text(EXAMPLE.read_text() + '\n[zeek]\nenabled = true\nnetworks = ["iot"]\n'
                             + "".join(f'[[zeek.intel]]\nname = "{n}"\nurl = "{url}"\n' for n in ("a", "b")))
    state = tmp_path / "var/lib/swirlgate/zeek-intel/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"a": {"url": url, "dropped": 3}, "b": {"url": "https://feeds.example/old", "dropped": 9}}))
    (logs / "current/intel.log").write_text(hit(1, "a"))
    monkeypatch.setattr(zeek_matches.time, "time", lambda: NOW)
    assert priv.main(["zeek-intel"], paths, None) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {"hours": 24, "available": True, "complete": True, "matches": {"a": 1, "b": 0}, "skipped": {"a": 3}}
    verb = verbs.VERBS["zeek-intel"]
    assert verb.read_only and verb.console and verb.args == 0
    assert zeek_matches.status(config.loads(EXAMPLE.read_text())[0], tmp_path) == {"hours": 24, "skipped": {}, "available": False}

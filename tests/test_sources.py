"""One row per source the box downloads (swirlgate/sources.py): what each kind's state says, what a row never holds,
when a source is late, the verb, and the doctor's check."""
import hashlib
import json
import os
import subprocess

import pytest

from swirlgate import config, doctor, priv, source_secret, sources
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

NOW = 1_700_000_000
DAY = 86400
ROW_KEYS = {"kind", "name", "url", "on", "interval", "updated", "entries", "error", "error_at", "secret"}


def silent(argv):
    return subprocess.CompletedProcess(argv, 1, "", "")


def load(extra):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    assert errors == [], errors
    return cfg


def put(root, rel, text, at=None):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text if isinstance(text, str) else json.dumps(text))
    if at is not None:
        os.utime(p, (at, at))
    return p


def only(cfg, root, kind, run=silent):
    return {r["name"]: r for r in sources.rows(cfg, root, run) if r["kind"] == kind}


FEEDS = """
[[block_feed]]
name = "good"
url = "https://lists.example/a/drop.txt?token=hush"
every = "1h"

[[block_feed]]
name = "off"
url = "https://lists.example/b.txt"
enabled = false

[[block_feed]]
name = "signed"
url = "https://lists.example/c.txt"
auth = "bearer"
"""


def test_a_block_feeds_row(tmp_path):
    put(tmp_path, "var/lib/swirlgate/block-feed/state.json", {
        "good": {"url": "https://lists.example/a/drop.txt?token=hush", "ok": NOW - 60, "tried": NOW, "entries": 12,
                 "error": "HTTP Error 503: Service Unavailable"}})
    rows = only(load(FEEDS), tmp_path, "block_feed")
    assert rows["good"] == {"kind": "block_feed", "name": "good", "url": "https://lists.example/a/drop.txt", "on": True,
                            "interval": 3600, "updated": NOW - 60, "entries": 12,
                            "error": "HTTP Error 503: Service Unavailable", "error_at": NOW, "secret": None}
    assert rows["off"]["on"] is False and rows["off"]["updated"] is None
    assert rows["signed"]["secret"] is False
    source_secret.write(tmp_path, "block_feed", "signed", "bearer", "t0ken")
    rows = only(load(FEEDS), tmp_path, "block_feed")
    assert rows["signed"]["secret"] is True
    assert "t0ken" not in json.dumps(rows) and "hush" not in json.dumps(rows)


def test_what_an_address_before_an_edit_gave_is_not_the_new_ones(tmp_path):
    put(tmp_path, "var/lib/swirlgate/block-feed/state.json", {
        "off": {"url": "https://lists.example/older.txt", "ok": NOW, "entries": 3}})
    assert only(load(FEEDS), tmp_path, "block_feed")["off"]["updated"] is None


@pytest.mark.parametrize("url, want", [
    ("https://user:pw@lists.example:8443/a/b?token=x#y", "https://lists.example:8443/a/b"),
    ("https://user:p/w@lists.example/a", sources.urltext.HIDDEN),
    ("https://[broken/a", sources.urltext.HIDDEN), ("builtin:ai-services", "builtin:ai-services"), (None, None)])
def test_a_rows_url_has_no_credential_and_no_query(url, want):
    assert sources.shown(url) == want


DNS = """
[[dns.feed]]
name = "main"
url = "https://lists.example/main.txt"

[[dns.feed]]
name = "fresh"
url = "https://lists.example/fresh.txt"

[[dns.feed]]
name = "strict"
url = "https://lists.example/strict.txt"
enabled = false

[[dns.feed]]
name = "unused"
url = "https://lists.example/unused.txt"
enabled = false

[[dns.feed]]
name = "ai"
url = "builtin:ai-services"

[[dns.policy]]
name = "kids"
networks = ["iot"]
feeds = ["strict"]
"""


def test_the_dns_feeds_rows(tmp_path):
    put(tmp_path, "var/lib/swirlgate/dns-block/state.json", {"built_at": NOW, "feeds": {
        "main": {"url": "https://lists.example/main.txt", "fetched_at": NOW - DAY, "entries": 5, "error": "timed out",
                 "from_cache": True},
        "fresh": {"url": "https://lists.example/fresh.txt", "fetched_at": None, "entries": 0, "error": "not fetched yet"},
        "ai": {"url": "builtin:ai-services", "fetched_at": 5, "entries": 30, "error": None, "builtin": True}}}, at=NOW)
    put(tmp_path, "var/lib/swirlgate/dns-block/cache/strict.names", "a.example\n", at=NOW - 7)
    rows = only(load(DNS), tmp_path, "dns_feed")
    assert (rows["main"]["updated"], rows["main"]["entries"]) == (NOW - DAY, 5)
    assert (rows["main"]["error"], rows["main"]["error_at"]) == ("timed out", NOW)
    assert rows["fresh"]["error"] is None and rows["fresh"]["updated"] is None      # waits for the job: no failure
    assert rows["strict"]["on"] is True and rows["strict"]["updated"] == NOW - 7     # off, and fetched for a policy
    assert rows["unused"]["on"] is False
    assert rows["ai"]["interval"] is None and rows["ai"]["entries"] == 30


def test_the_country_database_row(tmp_path):
    cfg = load('\n[geoip]\ncountries = ["DE"]\nevery = "2d"\n')
    [r] = only(cfg, tmp_path, "geoip").values()
    assert r["updated"] is None and r["interval"] == 2 * DAY
    put(tmp_path, "var/lib/swirlgate/geoip/state.json", {"geoip": {
        "ok": NOW, "tried": NOW, "entries": 9, "error": None, "source": "https://download.db-ip.com/free/x.csv.gz"}})
    [r] = only(cfg, tmp_path, "geoip").values()
    assert (r["updated"], r["entries"], r["url"]) == (NOW, 9, "https://download.db-ip.com/free/x.csv.gz")


INDEX = """# This is a version 1 formatted index.
version: 1

sources:

  et/pro:
    summary: Emerging Threats Pro Ruleset
    url: https://rules.example/%(secret-code)s/suricata-%(__version__)s/etpro.rules.tar.gz
    subscribe-url: https://vendor.example/buy
    parameters:
      secret-code:
        prompt: access code

  oisf/trafficid:
    summary: Suricata Traffic ID ruleset
    url: https://ids.example/trafficid.rules
"""
UPDATE = "var/lib/suricata/update"


def suricata(listed):
    return load("\n[suricata]\nenabled = true\ninterfaces = [\"iot\"]\n" + (f"sources = {json.dumps(listed)}\n" if listed is not None else ""))


def cached(root, url, base, at):
    put(root, f"{UPDATE}/cache/{hashlib.md5(url.encode()).hexdigest()}-{base}", "x", at=at)


def job(result="success", at=NOW, lines=()):
    def run(argv):
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, f"Result={result}\nExecMainExitTimestamp=@{at}\n", "")
        out = "".join(json.dumps({"__REALTIME_TIMESTAMP": str(t * 1_000_000), "MESSAGE": m}) + "\n" for t, m in lines)
        return subprocess.CompletedProcess(argv, 0 if lines else 1, out, "")
    return run


def test_each_rule_source_has_its_own_time_and_its_own_error(tmp_path):
    """The update job succeeds with the cached copy of a source that is down: only the cache files' times and the
    job's lines say which one."""
    put(tmp_path, f"{UPDATE}/cache/index.yaml", INDEX)
    cached(tmp_path, "https://rules.example/C0DE/suricata-7.0.10/etpro.rules.tar.gz", "etpro.rules.tar.gz", NOW - 9 * DAY)
    cached(tmp_path, "https://ids.example/trafficid.rules", "trafficid.rules", NOW - 60)
    put(tmp_path, "etc/swirlgate/sources/suricata/et_pro.secret", "C0DE\n")
    line = ("1/1/2026 -- 04:40:00 - <Error> -- Failed to fetch https://rules.example/C0DE/suricata-7.0.10/etpro.rules.tar.gz, "
            "will use latest cached version: HTTP Error 403: Forbidden")
    rows = only(suricata(["et/pro", "oisf/trafficid"]), tmp_path, "suricata", job(lines=[(NOW, line)]))
    pro, tid = rows["et/pro"], rows["oisf/trafficid"]
    assert (pro["updated"], pro["error"], pro["error_at"]) == (NOW - 9 * DAY, "HTTP Error 403: Forbidden", NOW)
    assert (tid["updated"], tid["error"]) == (NOW - 60, None)
    assert pro["secret"] is True and tid["secret"] is None
    assert "C0DE" not in json.dumps(rows)


def test_an_older_failure_is_no_error_once_the_source_arrived(tmp_path):
    put(tmp_path, f"{UPDATE}/cache/index.yaml", INDEX)
    cached(tmp_path, "https://ids.example/trafficid.rules", "trafficid.rules", NOW)
    line = "Failed to fetch https://ids.example/trafficid.rules: <urlopen error timed out>"
    rows = only(suricata(["oisf/trafficid"]), tmp_path, "suricata", job(lines=[(NOW - DAY, line)]))
    assert rows["oisf/trafficid"]["error"] is None


def test_a_failed_job_is_every_rule_sources_error(tmp_path):
    rows = only(suricata(["et/open"]), tmp_path, "suricata", job(result="exit-code"))
    assert rows["et/open"]["error"] == "the update job failed (exit-code)" and rows["et/open"]["error_at"] == NOW


def test_without_listed_sources_the_row_is_what_the_tool_fetches(tmp_path):
    cached(tmp_path, "https://rules.emergingthreats.net/open/suricata-7.0.10/emerging.rules.tar.gz",
           "emerging.rules.tar.gz", NOW)
    rows = only(suricata(None), tmp_path, "suricata", job())
    assert list(rows) == ["et/open"] and rows["et/open"]["updated"] == NOW        # no index on the box
    put(tmp_path, f"{UPDATE}/sources/my-own.yaml", "source: my/own\nurl: https://me.example/x.rules\n")
    cached(tmp_path, "https://me.example/x.rules", "x.rules", NOW - 5)
    rows = only(suricata(None), tmp_path, "suricata", job())
    assert list(rows) == ["my/own"] and rows["my/own"]["updated"] == NOW - 5


def test_a_source_the_index_does_not_know_goes_by_the_newest_download(tmp_path):
    cached(tmp_path, "https://ids.example/any.rules", "any.rules", NOW)
    assert only(suricata(["who/knows"]), tmp_path, "suricata", job())["who/knows"]["updated"] == NOW


def test_when_a_source_is_late():
    r = sources.row("block_feed", "x", interval=DAY, updated=NOW)
    assert not sources.late(r, NOW + 2 * DAY) and sources.late(r, NOW + 2 * DAY + 1)
    assert not sources.late({**r, "on": False}, NOW + 9 * DAY)
    assert not sources.late({**r, "interval": None}, NOW + 9 * DAY)
    minute = sources.row("block_feed", "x", interval=60, updated=NOW)      # a run may take minutes itself
    assert not sources.late(minute, NOW + 300) and sources.late(minute, NOW + 901)
    never = sources.row("block_feed", "x", interval=DAY)
    assert not sources.late(never, NOW) and not sources.late(never, NOW, since=NOW - DAY)
    assert sources.late(never, NOW, since=NOW - 3 * DAY)
    assert sources.late({**never, "error": "HTTP Error 404: Not Found"}, NOW)


def test_the_verb_prints_every_row(tmp_path, capsys):
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + FEEDS + DNS + '\n[geoip]\ncountries = ["DE"]\n'
                             '[suricata]\nenabled = true\ninterfaces = ["iot"]\n'
                             '[[zeek.intel]]\nname = "vendor"\nurl = "https://feeds.example/i"\n')
    assert priv.main(["sources-status"], paths, silent) == 0
    out = capsys.readouterr().out
    rows = json.loads(out)["sources"]
    assert {r["kind"] for r in rows} == set(sources.READERS) == set(sources.PLACES)
    assert all(set(r) == ROW_KEYS for r in rows) and "hush" not in out


def test_the_verb_without_a_configuration(tmp_path, capsys):
    assert priv.main(["sources-status"], Paths(tmp_path), silent) == 2
    assert "error" in json.loads(capsys.readouterr().out)


def test_a_page_tells_a_staged_source_from_a_silent_helper():
    rows = [sources.row("block_feed", "a", updated=NOW)]
    a, b = sources.listed(rows, "block_feed", ["a", "b"], NOW + 9 * DAY)
    assert a["late"] is True and (b["on"], b["staged"]) == (None, True)
    assert sources.listed(None, "block_feed", ["a"], NOW)[0]["staged"] is False


# --- the doctor's check ----------------------------------------------------------------------------

def check(root, extra, run=silent, now=NOW, **kw):
    put(root, "etc/swirlgate/swirlgate.toml", EXAMPLE.read_text() + extra, at=now)
    return doctor.check_sources(root, run, kw.get("is_root", True), now=now)


ONE = '\n[[block_feed]]\nname = "drop"\nurl = "https://lists.example/d.txt?token=hush"\n'


def state(root, **rec):
    put(root, "var/lib/swirlgate/block-feed/state.json", {"drop": rec})


def test_the_doctor_names_a_late_source_its_error_and_its_page(tmp_path):
    state(tmp_path, ok=NOW - 3 * DAY, tried=NOW - 60, entries=4, error="HTTP Error 404: Not Found")
    c = check(tmp_path, ONE)
    assert c.level == "warn" and "block feed 'drop' has not updated since" in c.detail
    assert "HTTP Error 404: Not Found" in c.detail and "Firewall → Blocking → Block feeds" in c.fix
    assert "hush" not in c.detail + c.fix
    state(tmp_path, ok=NOW - DAY, tried=NOW, entries=4, error="HTTP Error 404: Not Found")
    c = check(tmp_path, ONE)
    assert c.level == "ok" and "1 sources, none late" in c.detail


def test_the_finding_is_the_same_while_the_time_and_the_error_change(tmp_path):
    state(tmp_path, ok=NOW - 3 * DAY, error="a")
    first = check(tmp_path, ONE)
    state(tmp_path, ok=NOW - 4 * DAY, error="b")
    assert doctor.finding(check(tmp_path, ONE)) == doctor.finding(first)


def test_the_doctor_waits_after_a_boot(tmp_path):
    state(tmp_path, ok=NOW - 30 * DAY)
    put(tmp_path, "proc/uptime", "120.0 100.0\n")
    assert check(tmp_path, ONE).level == "ok"
    put(tmp_path, "proc/uptime", "3600.0 100.0\n")
    assert check(tmp_path, ONE).level == "warn"


def test_a_missing_credential_is_a_warning_with_its_command(tmp_path):
    c = check(tmp_path, ONE + 'auth = "basic"\n')
    assert c.level == "warn" and "no stored credential" in c.detail and "block-feed-secret drop" in c.fix
    source_secret.write(tmp_path, "block_feed", "drop", "basic", "me:pw")
    assert check(tmp_path, ONE + 'auth = "basic"\n').level == "ok"
    assert check(tmp_path / "off", ONE + 'auth = "basic"\nenabled = false\n').level == "ok"


def test_a_country_file_that_never_came_is_the_geoip_checks(tmp_path):
    put(tmp_path, "var/lib/swirlgate/geoip/state.json", {"geoip": {"tried": NOW, "error": "404"}})
    assert check(tmp_path, '\n[geoip]\ncountries = ["DE"]\n').level == "ok"
    assert doctor.check_geoip(tmp_path).level == "warn"
    put(tmp_path, "var/lib/swirlgate/geoip/state.json", {"geoip": {"tried": NOW, "ok": NOW - 20 * DAY, "error": "404"}})
    c = check(tmp_path, '\n[geoip]\ncountries = ["DE"]\n')
    assert c.level == "warn" and "country database" in c.detail


def test_the_doctor_without_root_and_without_a_config(tmp_path):
    assert doctor.check_sources(tmp_path, silent, False).level == "skip"
    assert doctor.check_sources(tmp_path, silent, True).level == "ok"
    assert check(tmp_path, "").detail == "nothing is downloaded on a schedule"

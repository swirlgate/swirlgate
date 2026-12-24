import json
import os
from pathlib import Path

from swirlgate import blocklist, config
from swirlgate.modules import dhcp
from tests.conftest import EXAMPLE

FIX = Path(__file__).resolve().parent / "fixtures"

LIST = """# a comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.net   # trailing comment
0.0.0.0 localhost
ads2.example.com
||metrics.example.org^
||x.example.org^$third-party
||example.org/path^
! adblock comment
[Adblock Plus 2.0]
not a name!
0.0.0.0 bad_.-name.
evil.example.com.
sub.ads.example.com
1.2.3.4
"""


def test_parse_keeps_only_hostnames():
    assert blocklist.parse(LIST) == {"ads.example.com", "tracker.example.net", "ads2.example.com",
                                     "metrics.example.org", "evil.example.com", "sub.ads.example.com"}


def test_build_dedupes_children_and_honours_allow():
    text = blocklist.build([{"ads.example.com", "sub.ads.example.com", "cdn.example.net", "x.cdn.example.net"},
                            {"tracker.example.net"}], allow=["cdn.example.net"])
    assert text.splitlines()[1:] == ["local=/ads.example.com/", "local=/tracker.example.net/"]


def cfg_with(lists, allow=()):
    cfg, errors = config.loads(EXAMPLE.read_text())
    assert errors == []
    cfg.dns.feed = [config.Feed(name=f"f{i}", url=u) for i, u in enumerate(lists)]
    cfg.dns.allow = list(allow)
    return cfg


def test_update_writes_and_reports_change(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert "local=/metrics.example.org/" in out.read_text()
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False


def test_failed_download_keeps_the_old_file(tmp_path):
    out = tmp_path / "blocklist.conf"
    out.write_text("old\n")

    def boom(url):
        raise OSError("timeout")
    cfg = cfg_with(["https://lists.example/a"])
    assert blocklist.update(cfg, out, get=boom, log=lambda m: None, cache=tmp_path / "cache", state=tmp_path / "state.json") is False
    assert out.read_text() == "old\n"


def test_no_lists_removes_the_file(tmp_path):
    out = tmp_path / "blocklist.conf"
    out.write_text("old\n")
    assert blocklist.update(cfg_with([]), out, get=lambda u: "", log=lambda m: None,
                            cache=tmp_path / "cache") is True
    assert not out.exists()


def test_disabled_feed_is_not_fetched(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    cfg.dns.feed[0].enabled = False

    def boom(url):
        raise AssertionError("disabled feed must not be fetched")
    assert blocklist.update(cfg, out, get=boom, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False
    assert not out.exists()


def test_feed_down_builds_from_its_cache(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a", "https://lists.example/b"])

    def _boom(url):
        raise OSError("timeout")
    get_ok = lambda u: "ads.example.com\n" if u.endswith("/a") else "tracker.example.net\n"
    get_a_down = lambda u: _boom(u) if u.endswith("/a") else "tracker.example.net\n"
    assert blocklist.update(cfg, out, get=get_ok, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert blocklist.update(cfg, out, get=get_a_down, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False  # same output
    text = out.read_text()
    assert "local=/ads.example.com/" in text and "local=/tracker.example.net/" in text
    get_a_down_grew = lambda u: _boom(u) if u.endswith("/a") else "tracker.example.net\nsub.example.net\n"
    assert blocklist.update(cfg, out, get=get_a_down_grew, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert "local=/sub.example.net/" in out.read_text()      # a still joined from its cache


def test_empty_or_tiny_response_fails_and_keeps_the_cache(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    cached = (cache / "f0.names").read_text()
    assert cached.splitlines()[0] == "# https://lists.example/a" and len(cached.splitlines()) == 7
    for body in ("<html>error</html>", "ads.example.com\nads2.example.com\n"):   # empty / under half
        assert blocklist.update(cfg, out, get=lambda u: body, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False
        assert (cache / "f0.names").read_text() == cached
    assert "local=/metrics.example.org/" in out.read_text()          # the file was never rewritten


BIG = "".join(f"n{i}.example.com\n" for i in range(100))
SMALL = "".join(f"small{i}.example.com\n" for i in range(10))


def edited(tmp_path, before=lambda cache: None):
    """A feed built from a long list, then given a short list's address under the same name; what follows is as on a
    box: the apply builds from the cache, a later run fetches."""
    out, cache, state = tmp_path / "blocklist.conf", tmp_path / "cache", tmp_path / "state.json"
    kw = {"log": lambda m: None, "cache": cache, "state": state}
    cfg = cfg_with(["https://lists.example/big"])
    blocklist.update(cfg, out, get=lambda u: BIG, **kw)
    before(cache)
    cfg.dns.feed[0].url = "https://lists.example/small"
    blocklist.update(cfg, out, fetch=False, **kw)
    assert "n1.example.com" in out.read_text()              # the old list holds until the new one is there
    return cfg, out, state, kw


def test_a_feed_edited_to_a_shorter_list_adopts_it(tmp_path):
    cfg, out, state, kw = edited(tmp_path)
    blocklist.update(cfg, out, get=lambda u: SMALL, **kw)
    assert "small1.example.com" in out.read_text() and "n1.example.com" not in out.read_text()
    assert json.loads(state.read_text())["feeds"]["f0"]["error"] is None
    blocklist.update(cfg, out, get=lambda u: "small1.example.com\n", **kw)        # the same address again: measured
    assert "implausible" in json.loads(state.read_text())["feeds"]["f0"]["error"]


def test_an_edited_feed_that_answers_nothing_keeps_the_old_list(tmp_path):
    cfg, out, state, kw = edited(tmp_path)
    blocklist.update(cfg, out, get=lambda u: "<html>error</html>", **kw)
    assert "n1.example.com" in out.read_text()


def test_a_cache_that_does_not_name_its_address_takes_it_from_the_last_builds_record(tmp_path):
    def unnamed(cache):
        f = cache / "f0.names"
        f.write_text("".join(f.read_text().splitlines(True)[1:]))
        os.utime(f, (1000, 1000))
    cfg, out, state, kw = edited(tmp_path, unnamed)
    assert (tmp_path / "cache" / "f0.names").stat().st_mtime == 1000        # the page's "last update" is the fetch's
    blocklist.update(cfg, out, get=lambda u: SMALL, **kw)
    assert "small1.example.com" in out.read_text()


def test_a_policys_own_feed_edited_to_a_shorter_list_adopts_it(tmp_path):
    cfg = cfg_with(["https://lists.example/big"])
    cfg.dns.feed[0].enabled = False
    cfg.dns.policy = [config.DnsPolicy(name="kids", networks=["home"], feeds=["f0"])]
    kw = {"out_dir": tmp_path / "p", "cache": tmp_path / "cache", "log": lambda m: None}
    blocklist.policies(cfg, get=lambda u: BIG, **kw)
    blocklist.policies(cfg, get=lambda u: SMALL, **kw)
    text = tmp_path / "p" / "kids" / "blocklist.conf"
    assert "n1.example.com" in text.read_text()             # the same address, a tenth of the names: not believed
    cfg.dns.feed[0].url = "https://lists.example/small"
    blocklist.policies(cfg, get=lambda u: SMALL, **kw)
    assert "small1.example.com" in text.read_text() and "n1.example.com" not in text.read_text()


def test_removed_feed_cache_is_deleted_disabled_keeps_it(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a", "https://lists.example/z"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert (cache / "f0.names").exists() and (cache / "f1.names").exists()
    cfg.dns.feed[1].enabled = False
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False
    assert (cache / "f0.names").exists() and (cache / "f1.names").exists()   # disabled: kept
    assert set(json.loads((tmp_path / "state.json").read_text())["feeds"]) == {"f0", "f1"}   # record too
    cfg.dns.feed = [f for f in cfg.dns.feed if not f.enabled]   # f0 gone, f1 stays (disabled)
    assert blocklist.update(cfg, out, get=lambda u: "", log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert not out.exists()
    assert not (cache / "f0.names").exists() and (cache / "f1.names").exists()


def test_fetch_false_rebuilds_from_caches_only(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True

    def boom(url):
        raise AssertionError("no network with fetch=False")
    cfg.dns.allow = ["metrics.example.org"]
    assert blocklist.update(cfg, out, get=boom, log=lambda m: None, cache=cache, fetch=False, state=tmp_path / "state.json") is True
    text = out.read_text()
    assert "local=/ads.example.com/" in text and "metrics.example.org" not in text
    cfg.dns.feed.append(config.Feed(name="new", url="https://lists.example/n"))   # added but never fetched
    cfg.dns.allow = ["metrics.example.org", "ads.example.com"]
    assert blocklist.update(cfg, out, get=boom, log=lambda m: None, cache=cache, fetch=False, state=tmp_path / "state.json") is True
    text = out.read_text()      # the new feed is skipped, the cached one still builds, the allow list lands
    assert "ads.example.com" not in text and "metrics.example.org" not in text and "local=/tracker.example.net/" in text
    assert json.loads((tmp_path / "state.json").read_text())["feeds"]["new"]["error"] == "not fetched yet"


def test_cache_lost_after_success_keeps_the_file(tmp_path):
    # the "skip unblocks nothing" reasoning needs the feed to have never been in the file: a feed
    # that worked before and lost its cache must abort instead of dropping its names
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    st = tmp_path / "state.json"
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=st) is True
    (cache / "f0.names").unlink()

    def dead(u):
        raise OSError("down")
    assert blocklist.update(cfg, out, get=dead, log=lambda m: None, cache=cache, state=st) is False
    assert "local=/ads.example.com/" in out.read_text()


def test_renamed_feed_that_is_down_keeps_the_file(tmp_path):
    # a rename drops the old cache file; if the feed is also down its names must not vanish
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])
    st = tmp_path / "state.json"
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=st) is True
    cfg.dns.feed[0] = config.Feed(name="renamed", url="https://lists.example/a")

    def dead(u):
        raise OSError("down")
    assert blocklist.update(cfg, out, get=dead, log=lambda m: None, cache=cache, state=st) is False
    assert "local=/ads.example.com/" in out.read_text()


def test_deleted_feed_record_is_pruned_so_its_url_can_return(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    st = tmp_path / "state.json"
    cfg = cfg_with(["https://lists.example/a", "https://lists.example/b"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=st) is True
    cfg.dns.feed = [config.Feed(name="keep", url="https://lists.example/b")]   # f0 deleted

    def list_b(u):
        return "b1.example.net\nb2.example.net\n"
    assert blocklist.update(cfg, out, get=list_b, log=lambda m: None, cache=cache, state=st) is True
    assert set(json.loads(st.read_text())["feeds"]) == {"keep"}                # the dead record is pruned

    cfg.dns.feed.append(config.Feed(name="again", url="https://lists.example/a"))   # old url, down
    cfg.dns.allow = ["b2.example.net"]

    def half(u):
        if u.endswith("/a"):
            raise OSError("down")
        return list_b(u)
    assert blocklist.update(cfg, out, get=half, log=lambda m: None, cache=cache, state=st) is True
    text = out.read_text()      # the pruned record no longer trips the abort rule: the build ran
    assert "local=/b1.example.net/" in text and "local=/b2.example.net/" not in text
    d = json.loads(st.read_text())
    assert d["feeds"]["again"]["error"] == "down" and not d["feeds"]["again"]["from_cache"]
    assert set(d["feeds"]) == {"keep", "again"}
    assert d["feeds"]["keep"]["error"] is None and not d["feeds"]["keep"]["from_cache"]   # keep really fetched


def test_uncached_dead_feed_is_skipped_except_on_upgrade(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    cfg = cfg_with(["https://lists.example/a"])

    def dead(u):
        raise OSError("down")
    # a file written before state.json existed may hold this feed's names: abort
    out.write_text("local=/old.example/\n")
    assert blocklist.update(cfg, out, get=dead, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is False
    assert out.read_text() == "local=/old.example/\n"
    # once state.json exists the same feed only skips; the build runs and records why
    assert blocklist.update(cfg, out, get=dead, log=lambda m: None, cache=cache, state=tmp_path / "state.json") is True
    assert out.read_text().startswith("# Generated") and "old.example" not in out.read_text()
    d = json.loads((tmp_path / "state.json").read_text())
    assert d["feeds"]["f0"]["error"] == "down" and d["feeds"]["f0"]["from_cache"] is False


def test_presets_have_fixtures_that_parse():
    for key, (title, url) in blocklist.PRESETS.items():
        if blocklist.is_builtin(url):
            continue                                       # ships in the package: tested below
        assert title and url.startswith("https://")
        assert blocklist.parse((FIX / f"{key}.txt").read_text()), key


def test_state_file_success_cache_and_failure(tmp_path):
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    st = tmp_path / "var/lib/swirlgate/dns-block/state.json"      # the path read_state() looks for
    cfg = cfg_with(["https://lists.example/a", "https://lists.example/b"])
    assert blocklist.update(cfg, out, get=lambda u: LIST, log=lambda m: None, cache=cache, state=st) is True
    d = json.loads(st.read_text())
    assert d["entries"] == 5 and d["built_at"]           # 6 names, one covered child deduped
    assert d["feeds"]["f0"] == {"url": "https://lists.example/a", "fetched_at": d["feeds"]["f0"]["fetched_at"],
                                "entries": 6, "error": None, "from_cache": False}

    def half(u):                                        # under half of the cached size -> cache used
        return "ads.example.com\nads2.example.com\n" if u.endswith("/a") else LIST
    assert blocklist.update(cfg, out, get=half, log=lambda m: None, cache=cache, state=st) is False
    d = json.loads(st.read_text())
    assert d["feeds"]["f0"]["from_cache"] is True and "implausible" in d["feeds"]["f0"]["error"]
    assert d["feeds"]["f0"]["entries"] == 6 and d["feeds"]["f0"]["fetched_at"]

    prev = json.loads(st.read_text())
    cfg.dns.feed.insert(0, config.Feed(name="dead", url="https://lists.example/dead"))

    def dead(u):
        raise OSError("down")
    assert blocklist.update(cfg, out, get=dead, log=lambda m: None, cache=cache, state=st) is False
    d = json.loads(st.read_text())
    assert d["feeds"]["dead"]["error"] == "down" and d["feeds"]["dead"]["fetched_at"] is None
    assert d["feeds"]["f0"]["from_cache"] is True and d["entries"] == prev["entries"]   # the others still work
    assert out.read_text().count("\n") - 1 == 5
    assert blocklist.read_state(tmp_path) == d                 # the console reads it through the root
    assert blocklist.read_state(tmp_path / "nope") == {}


def test_dnsmasq_includes_the_directory_only_with_lists():
    path = dhcp.PATH
    assert "conf-dir=" not in dhcp.MODULE.render(cfg_with([]))[path]
    assert "conf-dir=/var/lib/swirlgate/dns-block.d,*.conf\n" in dhcp.MODULE.render(cfg_with(["https://l.example/x"]))[path]


def test_presets_are_plain_formats_parse_reads():
    """Preset URLs cannot be fetched in the tests (no network); here only that none is a `*.`
    wildcard export, which parse() would read as nothing."""
    from swirlgate import blocklist
    for key, (_, url) in blocklist.PRESETS.items():
        assert url.startswith("https://") and "domainswild2" in url or "domainswild" not in url, key
    assert blocklist.parse("0-02.net\n*.0-02.net\n") == {"0-02.net"}


def test_moved_known_urls():
    assert blocklist.moved("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/multi.txt") \
        == blocklist.PRESETS["hagezi-multi"]
    assert blocklist.moved("https://adblock.oisd.nl/basic") == blocklist.PRESETS["oisd-small"]


def test_moved_trailing_slash():
    assert blocklist.moved("https://adblock.oisd.nl/basic/") == blocklist.PRESETS["oisd-small"]
    assert blocklist.moved("  https://adblock.oisd.nl/basic  ") == blocklist.PRESETS["oisd-small"]


def test_moved_unknown_is_none():
    assert blocklist.moved("https://lists.example/a") is None
    assert blocklist.moved("") is None


def test_moved_targets_are_presets():
    for old, preset in blocklist.MOVED.items():
        assert preset in blocklist.PRESETS, old


def test_failed_moved_feed_error_names_new_address(tmp_path):
    """A box set up before the move keeps the old url; its 404 must say what to use."""
    out, cache = tmp_path / "blocklist.conf", tmp_path / "cache"
    st = tmp_path / "state.json"
    old = "https://adblock.oisd.nl/basic"
    cfg = cfg_with([old, "https://lists.example/plain"])

    def get(url):
        if url == old:
            raise OSError("HTTP Error 404: Not Found")
        return LIST

    blocklist.update(cfg, out, get=get, log=lambda m: None, cache=cache, state=st)
    d = json.loads(st.read_text())
    label, new = blocklist.PRESETS["oisd-small"]
    assert d["feeds"]["f0"]["error"] == (f"HTTP Error 404: Not Found; this address moved upstream — "
                                         f"use {label}: {new}")
    assert d["feeds"]["f1"]["error"] is None              # a working feed is left alone


# ---- the list that ships with the package ----

AI = Path(blocklist.__file__).resolve().parent / "data" / "ai-services.txt"
SHARED = {"google.com", "googleapis.com", "microsoft.com", "bing.com", "x.com", "twitter.com", "apple.com",
          "cloudflare.com", "amazonaws.com", "github.com", "meta.com", "facebook.com", "huggingface.co",
          "azure.com", "live.com", "office.com", "gstatic.com", "akamai.net", "fastly.net"}


def ai_lines():
    return [ln.strip() for ln in AI.read_text().splitlines() if ln.strip() and not ln.strip().startswith("#")]


def test_the_ai_preset_is_a_builtin_source_that_needs_no_network():
    label, url = blocklist.PRESETS["ai-services"]
    assert label and url == "builtin:ai-services" and blocklist.is_builtin(url)
    names, stamp = blocklist.read_builtin(url)
    assert {"openai.com", "claude.ai", "gemini.google.com"} <= names and stamp > 0


def test_every_line_of_the_ai_list_is_a_name_the_parser_keeps_and_none_is_shared():
    lines = ai_lines()
    assert len(lines) == len(set(lines)) > 10
    assert blocklist.parse(AI.read_text()) == set(lines)          # each line passes the parser's name check
    for name in lines:
        assert name == name.lower() and blocklist.NAME_RE.match(name), name
        assert name not in SHARED, name
    assert not any(c in name for name in lines for c in ("*", "/", " "))
    head = AI.read_text().splitlines()[:20]
    assert any("best effort" in ln.lower() for ln in head) and any("pull request" in ln for ln in head)


def test_the_ai_list_is_in_the_package_the_build_copies():
    build = (Path(__file__).resolve().parent.parent / "packaging" / "build-deb.sh").read_text()
    rsync = next(ln for ln in build.splitlines() if ln.startswith("rsync") and " swirlgate " in ln)
    assert "--exclude '*.txt'" not in rsync and "--exclude data" not in rsync
    assert AI.parent.parent.name == "swirlgate"                    # under the tree the rsync copies


def test_a_builtin_feed_renders_globally_without_fetching(tmp_path):
    out = tmp_path / "blocklist.conf"
    cfg = cfg_with([])
    cfg.dns.feed = [config.Feed(name="ai-services", url="builtin:ai-services")]

    def no_network(url):
        raise AssertionError("the built-in list must not be fetched")
    st = tmp_path / "state.json"
    assert blocklist.update(cfg, out, get=no_network, log=lambda m: None, cache=tmp_path / "c", state=st) is True
    text = out.read_text()
    assert "local=/openai.com/" in text and "local=/gemini.google.com/" in text
    assert "local=/google.com/" not in text
    rec = json.loads(st.read_text())["feeds"]["ai-services"]
    assert rec["entries"] == len(ai_lines()) and rec["error"] is None and rec["builtin"] is True
    assert rec["fetched_at"] == int(AI.stat().st_mtime) and rec["from_cache"] is False
    assert blocklist.update(cfg, out, get=no_network, log=lambda m: None, cache=tmp_path / "c",
                            state=st, fetch=False) is False


def test_a_builtin_feed_renders_into_a_policy_even_when_it_is_off(tmp_path):
    cfg = cfg_with([])
    cfg.dns.feed = [config.Feed(name="ai-services", url="builtin:ai-services", enabled=False),
                    config.Feed(name="other", url="https://lists.example/a")]
    net = cfg.networks[0].name
    cfg.dns.policy = [config.DnsPolicy(name="kids", networks=[net], feeds=["ai-services"])]

    def no_network(url):
        raise AssertionError("nothing is fetched")
    changed = blocklist.policies(cfg, out_dir=tmp_path / "pol", cache=tmp_path / "c", get=no_network,
                                 log=lambda m: None)
    assert changed == ["kids"]
    text = (tmp_path / "pol" / "kids" / "blocklist.conf").read_text()
    assert "local=/claude.ai/" in text and "lists.example" not in text


def test_a_missing_builtin_file_is_one_error_line_and_the_other_feeds_still_build(tmp_path, monkeypatch):
    monkeypatch.setattr(blocklist, "DATA_DIR", tmp_path / "nope")
    cfg = cfg_with(["https://lists.example/a"])
    cfg.dns.feed.append(config.Feed(name="ai-services", url="builtin:ai-services"))
    st = tmp_path / "state.json"
    blocklist.update(cfg, tmp_path / "o.conf", get=lambda u: LIST, log=lambda m: None, cache=tmp_path / "c", state=st)
    d = json.loads(st.read_text())["feeds"]
    assert d["ai-services"]["error"] and d["ai-services"]["entries"] == 0 and d["f0"]["entries"] == 6


def test_config_accepts_a_known_builtin_and_refuses_an_unknown_one():
    cfg = cfg_with([])
    cfg.dns.feed = [config.Feed(name="ai-services", url="builtin:ai-services")]
    assert not [e for e in config.validate(cfg) if "dns.feed" in str(e)]
    again, errors = config.loads(config.dumps(cfg))                # a saved and restored config keeps it
    assert errors == [] and [(f.name, f.url) for f in again.dns.feed] == [("ai-services", "builtin:ai-services")]
    cfg.dns.feed = [config.Feed(name="x", url="builtin:nothing-of-the-kind")]
    errs = [str(e) for e in config.validate(cfg)]
    assert any(e.startswith("dns.feed[0].url:") and "builtin:ai-services" in e for e in errs)
    cfg.dns.feed = [config.Feed(name="x", url="builtin:")]
    assert any(e.startswith("dns.feed[0].url:") for e in map(str, config.validate(cfg)))

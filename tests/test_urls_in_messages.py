"""An address may carry a token in its user info, its path or its query. What reaches the journal, apt's log or a
notification names the feed, or the scheme and host, and nothing more of it."""
import http.client
import json
import sys
import urllib.error

import pytest
import tomli_w

from swirlgate import blockfeed, blocklist, config, configcheck, urltext
from tests.test_blocklist import cfg_with
from tests.test_notify import Box, hook
from tests.test_upgrade_keeps_the_network import box, doc

SECRET = "FAKE-token"


@pytest.mark.parametrize("url,shown", [
    ("https://lists.example/list.txt", "https://lists.example"),
    (f"https://lists.example/list?token={SECRET}", "https://lists.example"),
    (f"https://hooks.example/T000/B000/{SECRET}", "https://hooks.example"),
    (f"https://user:{SECRET}@lists.example:8443/list", "https://lists.example"),
    (f"https://{SECRET}@lists.example", "https://lists.example"),
    (f"http://[2001:db8::7]:8080/{SECRET}", "http://[2001:db8::7]"),
    (f"https://lists.example#{SECRET}", "https://lists.example"),
    (f"https://user:pa/{SECRET}@lists.example/list", urltext.HIDDEN),           # the host part ends at the first slash
    (f"https://{SECRET}/x@lists.example/list", urltext.HIDDEN),
    (f"https//lists.example/list?token={SECRET}", urltext.HIDDEN),
    (f"https:/lists.example/{SECRET}", urltext.HIDDEN),
    (f"https://lists.example:{SECRET}/list", urltext.HIDDEN),
    (f"https://[{SECRET}/list", urltext.HIDDEN),
    (SECRET, urltext.HIDDEN), ("", urltext.HIDDEN), (None, urltext.HIDDEN), (5, urltext.HIDDEN),
])
def test_a_url_is_named_by_scheme_and_host(url, shown):
    assert urltext.bare(url) == shown


URL = f"https://lists.example/p/{SECRET}?token={SECRET}2"


@pytest.mark.parametrize("error", [
    urllib.error.HTTPError(URL, 404, f"no such thing: /p/{SECRET}", {}, None),
    urllib.error.HTTPError(URL, 302, f"Found - Redirection to url 'file:///{SECRET}' is not allowed", {}, None),
    urllib.error.HTTPError(URL, 799, SECRET, {}, None),
    http.client.InvalidURL(f"URL can't contain control characters. '/p/{SECRET}?token={SECRET}2\\x01' (found at least '\\x01')"),
    ValueError(f"unknown url type: '{URL}'"),
    RuntimeError(f"GET /p/{SECRET}?token={SECRET}2 failed"),
    RuntimeError(f"sent to https://other.example/{SECRET}"),
])
def test_an_errors_text_repeats_no_part_of_the_address(error):
    assert SECRET not in urltext.reason(error, URL)


def test_an_error_still_says_what_went_wrong():
    assert urltext.reason(urllib.error.HTTPError(URL, 404, "x", {}, None), URL) == "HTTP Error 404: Not Found"
    assert urltext.reason(TimeoutError("timed out"), URL) == "timed out"
    assert urltext.reason(ValueError("larger than 5 bytes"), URL) == "larger than 5 bytes"


def failing(url):
    raise RuntimeError(f"cannot read {url}")


@pytest.mark.parametrize("get", [failing, lambda url: "", lambda url: "ads.example.com\n"])
@pytest.mark.parametrize("before", [False, True])
def test_the_block_lists_lines_name_the_feed(tmp_path, get, before):
    cfg = cfg_with([URL])
    cfg.dns.policy = [config.DnsPolicy(name="kids", networks=[], feeds=["other"])]
    cfg.dns.feed.append(config.Feed(name="other", url=URL + "3", enabled=False))
    paths = dict(cache=tmp_path / "cache", state=tmp_path / "state.json")
    if before:
        blocklist.update(cfg, tmp_path / "out", get=lambda u: "a.example\nb.example\nc.example\n", log=lambda m: None, **paths)
    said = []
    blocklist.update(cfg, tmp_path / "out", get=get, log=said.append, **paths)
    blocklist.policies(cfg, tmp_path / "policies", tmp_path / "cache", get=get, log=said.append)
    assert said and SECRET not in "\n".join(said)
    if get is failing:
        assert any("feed 'f0': cannot read https://lists.example" in m for m in said)
        assert any("feed 'other': cannot read https://lists.example" in m for m in said)
    records = json.loads((tmp_path / "state.json").read_text())["feeds"]
    assert SECRET not in str([r["error"] for r in records.values()])


def test_a_block_feeds_error_does_not_repeat_the_address(tmp_path):
    cfg = config.Config(block_feeds=[config.BlockFeed(name="f", url=URL)])
    st = blockfeed.update(cfg, get=failing, cache=tmp_path / "c", state=tmp_path / "s.json")
    assert st["f"]["error"] == "cannot read https://lists.example"


@pytest.mark.parametrize("error", [urllib.error.URLError(f"no route to {URL}"), RuntimeError(f"/p/{SECRET}?token={SECRET}2")])
def test_a_webhooks_error_does_not_repeat_the_address(tmp_path, error):
    b = Box(tmp_path, hook(url=URL))
    b.emit("system", "warn", "t")
    b.net.fail = error
    b.send()
    assert b.rec("hook")["last_error"] and SECRET not in b.rec("hook")["last_error"]


@pytest.mark.parametrize("bad,shown", [
    ({"dns": {"feed": [{"name": "ads", "url": f"http://lists.example/list?token={SECRET}"}]}}, "'http://lists.example'"),
    ({"dns": {"feed": [{"name": "ads", "url": f"lists.example/{SECRET}"}]}}, urltext.HIDDEN),
    ({"notify": [{"name": "hook", "kind": "webhook", "url": f"http://hooks.example/{SECRET}"}]}, "'http://hooks.example'"),
    ({"block_feed": [{"name": "drop", "url": "https://lists.example/x", "adress": f"https://lists.example/{SECRET} x"}]},
     "'https://lists.example'"),
    ({"block_feed": [{"name": "Not A Name", "url": f"https://user:{SECRET}@lists.example/x"}]}, "block_feed[0]"),
])
def test_a_refused_config_names_the_key_and_not_the_address(tmp_path, capsys, bad, shown):
    p = box(tmp_path, tomli_w.dumps({**doc(), **bad}), (tomli_w.dumps(doc()),))
    sent = []
    out = configcheck.upgrade_check(p, notify_fn=lambda *a, **k: sent.append(a))
    assert out["state"] == "refused"
    configcheck.print_report(out, sys.stderr)
    printed = capsys.readouterr().err
    assert shown in printed and shown in str(sent)
    assert SECRET not in printed + str(sent) + p.state_file.read_text()


def test_a_configurations_text_keeps_everything_but_the_rest_of_its_urls():
    text = (f'# from https://wiki.example/{SECRET}\n[system]\nhostname = "fw"   # kept\n\n[brain.model]\n'
            f'url = "http://192.0.2.7:8081/v1"\n[[dns.feed]]\nname = "ai"\nurl = "builtin:ai-services"\n')
    assert urltext.toml(text) == text.replace(f"wiki.example/{SECRET}", "wiki.example").replace(":8081/v1", ":8081")
    escaped = f'[[dns.feed]]\nname = "a"\nurl = "https:\\u002F\\u002Flists.example/{SECRET}"\n'       # no plain text to find
    assert SECRET not in urltext.toml(escaped) and 'url = "https://lists.example"' in urltext.toml(escaped)
    odd = f'[[dns.feed]]\nurl = "lists.example/{SECRET}"\n[[notify]]\nurl = ["https://h.example/{SECRET}", 5]\n'
    assert SECRET not in urltext.toml(odd)

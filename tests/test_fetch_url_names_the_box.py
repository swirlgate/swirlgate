"""A URL the box fetches as root must not name the box itself: its loopback-only services (an add-on's local
API, its metrics) are not for whoever can set a URL in the console."""
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import ai
from tests.conftest import EXAMPLE


def _cfg(extra: str):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, [str(e) for e in errors]


def _webhook(url: str) -> str:
    return f'\n[[notify]]\nname = "ops"\nkind = "webhook"\nurl = "{url}"\n'


@pytest.mark.parametrize("url", [
    "http://0.0.0.0:8080/",                # private and not loopback to the library; the loopback to the kernel
    "https://0.0.0.0:8080/",
    "https://127.0.0.1:8443/healthz",
    "https://127.9.9.9/",
    "https://[::1]:8080/",
    "https://[::]:8080/",
    "https://[::ffff:0.0.0.0]:8080/",
    "https://[::ffff:7f00:1]/",
    "https://localhost:6060/",
    "https://LOCALHOST./x",
    "https://box.localhost/x",
    "https://0/x",                         # the resolver reads these as addresses
    "https://127.1/x",
    "https://0x7f.1/x",
    "https://2130706433/x",
])
def test_a_url_that_names_the_box_itself(url):
    assert config.names_this_box(url)


@pytest.mark.parametrize("url", [
    "https://192.0.2.9/hook", "http://192.0.2.9:8080/hook", "https://hooks.example.net/x",
    "https://localhost.example.net/x", "https://[2001:db8::1]/x", "builtin:ads", None, 7,
])
def test_a_url_of_another_machine(url):
    assert not config.names_this_box(url)


def test_a_new_webhook_to_the_unspecified_address_is_refused_and_a_running_one_still_boots():
    cfg, errors = _cfg(_webhook("http://0.0.0.0:8080/v1/watchers/login"))
    assert not [e for e in errors if "notify" in e]                          # validate (boot) lets it through
    [err] = config.fetch_url_errors(cfg)
    assert str(err).startswith("notify[") and "this box itself" in str(err)
    assert config.fetch_url_errors(cfg, running=cfg) == []                   # already running: let through
    assert any("this box itself" in str(e) for e in ai.config_errors(cfg, Path("/nonexistent"), None))


def test_every_kind_of_fetched_url_is_checked():
    cfg, errors = _cfg('\n[[block_feed]]\nname = "bf"\nurl = "http://0.0.0.0:6092/debug/pprof/"\nkind = "ip"\n'
                       '\n[[dns.feed]]\nname = "df"\nurl = "https://localhost:8080/"\n'
                       + _webhook("https://127.0.0.1:8443/healthz"))
    assert not [e for e in errors if "url" in e]
    assert sorted(str(e).split(":")[0] for e in config.fetch_url_errors(cfg)) == \
        ["block_feed[0].url", "dns.feed[0].url", "notify[0].url"]


def test_a_url_of_another_machine_is_accepted():
    cfg, errors = _cfg(_webhook("http://192.0.2.9:8080/hook")
                       + '\n[[block_feed]]\nname = "bf"\nurl = "https://feeds.example.net/list.txt"\nkind = "ip"\n')
    assert not [e for e in errors if "url" in e] and config.fetch_url_errors(cfg) == []

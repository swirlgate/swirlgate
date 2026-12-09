"""The CrowdSec Console enrollment key (a secret file) and the enroll/reload calls.

Nothing here touches a machine: every command goes through a fake `run`. The key is a fake string;
no real Console, no network.
"""
import json
import subprocess

import pytest

from swirlgate import crowdsec_console as cc
from swirlgate.addons import crowdsec_status

KEY = "AbCdEfGhIj1234567890"


class Runner:
    """Records argv, answers with returncode (0 unless `fail` says otherwise) and echoes the key in
    stderr when asked to, the way cscli repeats the arguments it disliked."""

    def __init__(self, fail=False, echo=False):
        self.calls = []
        self.fail, self.echo = fail, echo

    def __call__(self, argv):
        self.calls.append(list(argv))
        err = ""
        if self.echo:
            err = "while parsing flags: " + " ".join(argv)
        return subprocess.CompletedProcess(argv, 1 if self.fail else 0, "ok\n", err)


def on(tmp_path, community="share"):
    """A box with [crowdsec] applied: the marker and the state the last apply left behind."""
    marker = tmp_path / "run/swirlgate/crowdsec/on"
    state = tmp_path / "run/swirlgate/crowdsec/state.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("")
    state.write_text(json.dumps({"community": community, "allow": [], "blocklists": True}))
    return marker, state


# --- the key itself -------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "short1", "x" * 65, "has space", "has-dash", "has.dash",
                                 "kısaltma12345", "a" * 9, "\nabcdefghij"])
def test_a_key_that_is_not_the_Console_shape_is_refused(tmp_path, bad):
    with pytest.raises(cc.SecretError):
        cc.check(bad)
    with pytest.raises(cc.SecretError):
        cc.write(tmp_path, bad)
    assert not cc.is_set(tmp_path)
    r = cc.enroll(tmp_path, bad, Runner(), *on(tmp_path))
    assert r == {"error": cc.KEY_MESSAGE}


def test_a_key_of_ten_letters_and_digits_is_enough(tmp_path):
    cc.check("abcdefghij")
    cc.check("0" * 64)


def test_write_is_root_only_and_holds_only_the_key(tmp_path):
    p = cc.write(tmp_path, KEY)
    assert p == tmp_path / "etc/swirlgate/sources/crowdsec/console.secret"
    assert p.read_text() == KEY + "\n"
    assert p.stat().st_mode & 0o777 == 0o600
    assert cc.is_set(tmp_path)
    assert not list(p.parent.glob(".*tmp*"))


# --- what is refused before cscli is reached ------------------------------------------------------

def test_no_marker_means_crowdsec_is_off(tmp_path):
    marker = tmp_path / "run/swirlgate/crowdsec/on"
    state = tmp_path / "run/swirlgate/crowdsec/state.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"community": "share"}))     # left over from an earlier apply
    run = Runner()
    assert cc.enroll(tmp_path, KEY, run, marker, state) == {"error": "turn on [crowdsec] and apply first"}
    assert run.calls == [] and not cc.is_set(tmp_path)


def test_community_off_is_refused(tmp_path):
    marker, state = on(tmp_path, "off")
    run = Runner()
    got = cc.enroll(tmp_path, KEY, run, marker, state)
    assert got == {"error": "enrollment goes through the Central API: set community to share or receive"}
    assert run.calls == [] and not cc.is_set(tmp_path)


# --- the cscli call -------------------------------------------------------------------------------

def test_share_enrolls_with_console_management_left_off(tmp_path):
    marker, state = on(tmp_path, "share")
    run = Runner()
    assert cc.enroll(tmp_path, KEY, run, marker, state) == {"enrolled": True}
    assert run.calls == [["cscli", "--error", "console", "enroll", "--overwrite",
                          "--disable", "console_management", KEY]]
    assert (tmp_path / cc.SECRET).read_text() == KEY + "\n"


def test_receive_only_shares_nothing_with_the_Console_either(tmp_path):
    marker, state = on(tmp_path, "receive")
    run = Runner()
    assert cc.enroll(tmp_path, KEY, run, marker, state) == {"enrolled": True}
    assert run.calls == [["cscli", "--error", "console", "enroll", "--overwrite",
                          "--disable", "console_management",
                          "--disable", "custom", "--disable", "manual",
                          "--disable", "tainted", "--disable", "context", KEY]]


def test_a_failed_cscli_says_why_without_the_key(tmp_path):
    marker, state = on(tmp_path, "share")
    run = Runner(fail=True, echo=True)
    got = cc.enroll(tmp_path, KEY, run, marker, state)
    assert "error" in got and KEY not in got["error"]
    assert "…" in got["error"] and "\n" not in got["error"]
    assert KEY in run.calls[0][-1]                          # cscli needed it; the answer does not repeat it


def test_cscli_that_cannot_start_is_an_error_not_a_crash(tmp_path):
    marker, state = on(tmp_path, "share")

    def run(argv):
        raise FileNotFoundError("cscli")
    got = cc.enroll(tmp_path, KEY, run, marker, state)
    assert "error" in got and KEY not in got["error"]


# --- the reload after the owner accepts in the Console --------------------------------------------

def test_reload_uses_the_vendor_unit():
    run = Runner()
    assert cc.reload(run) == {"reloaded": True}
    assert run.calls == [["systemctl", "reload", "crowdsec.service"]]


def test_reload_failure_is_one_line():
    def run(argv):
        return subprocess.CompletedProcess(argv, 1, "", "Job canceled\n")
    assert cc.reload(run) == {"error": "Job canceled"}


# --- enroll and reload drop the kept capi/console answer --------------------------

def kept(tmp_path):
    """A cache file as crowdsec_status.write_cache leaves it, and its default place under this root."""
    cache = tmp_path / "run/swirlgate/crowdsec-capi.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text('{"at": 1, "capi": {"state": "ok", "detail": "ok"}, "enrolled": false}')
    return cache


def test_the_default_cache_is_the_one_the_status_verb_reads():
    """enroll/reload clear the same file the status verb writes, when the caller gives no path."""
    assert crowdsec_status.CAPI_CACHE == "/run/swirlgate/crowdsec-capi.json"


def test_enroll_forgets_the_kept_capi_answer(tmp_path):
    """Otherwise the page would say "not enrolled" for up to 5 minutes after a successful enroll."""
    marker, state = on(tmp_path, "share")
    cache = kept(tmp_path)
    assert cc.enroll(tmp_path, KEY, Runner(), marker, state, capi_cache=cache) == {"enrolled": True}
    assert not cache.exists()


def test_a_failed_enroll_keeps_the_answer(tmp_path):
    marker, state = on(tmp_path, "share")
    cache = kept(tmp_path)
    assert "error" in cc.enroll(tmp_path, KEY, Runner(fail=True), marker, state, capi_cache=cache)
    assert cache.exists()


def test_reload_forgets_the_kept_capi_answer(tmp_path):
    cache = kept(tmp_path)
    assert cc.reload(Runner(), capi_cache=cache) == {"reloaded": True}
    assert not cache.exists()


def test_a_failed_reload_keeps_the_answer(tmp_path):
    cache = kept(tmp_path)

    def run(argv):
        return subprocess.CompletedProcess(argv, 1, "", "Job canceled\n")
    assert "error" in cc.reload(run, capi_cache=cache)
    assert cache.exists()


def test_clearing_a_cache_that_was_never_written_is_not_an_error(tmp_path):
    """A box whose page was never opened has no cache file; enroll/reload still succeed."""
    cache = tmp_path / "run/swirlgate/crowdsec-capi.json"
    assert cc.reload(Runner(), capi_cache=cache) == {"reloaded": True}

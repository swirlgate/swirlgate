"""The model's address in the unit's egress allow-list (a root helper, not the sandbox), and
`model_ok` in the heartbeat."""
import json
import os
import stat

import pytest
from agent_fakes import FakeSystemctl, FakeTerminal
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)

from swirlagent import allow, cli, daemon, modelcfg, paths
from swirlagent.channel import ChannelDown, ToolRefused

FW = "https://192.0.2.1:8443"


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    paths.pairing_file().write_text(json.dumps({"url": FW, "fingerprint": "ab" * 32, "name": "brain"}))
    paths.dropin_file().write_text("[Service]\nIPAddressAllow=192.0.2.1\n")
    return tmp_path


class Chan:
    def __init__(self, result):
        self.result, self.calls = result, 0

    def call(self, tool, args=None):
        assert tool == "brain_config"
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def cfg(url, api="openai", key=FAKE_KEY):
    return {"model": {"api": api, "url": url, "model": "m", "context_tokens": 8192, "key": key}, "fallback": "notify",
            "poll": {}}


# --- the entry ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("url,entry", [
    ("http://127.0.0.1:8081/v1", "127.0.0.1"), ("http://localhost:8081/v1", "localhost"),
    ("http://198.51.100.7:11434/v1", "198.51.100.7"), ("http://[2001:db8::7]:8080/v1", "2001:db8::7"),
    ("https://models.example.org/v1", "any"), ("https://api.example.com", "any"), ("http://", None)])
def test_the_entry_of_a_model_url(url, entry):
    assert allow.model_entry(url) == entry


def test_render_composes_the_firewall_and_the_entry():
    assert allow.render("192.0.2.1", "198.51.100.7").count("IPAddressAllow=") == 2
    assert "IPAddressAllow=192.0.2.1\nIPAddressAllow=localhost\n" in allow.render("192.0.2.1", "localhost")
    any_ = allow.render("192.0.2.1", "any")
    assert any_.count("IPAddressAllow=") == 1 and "IPAddressAllow=any\n" in any_


def test_the_agent_writes_one_word_and_only_a_change_returns_true(box):
    assert allow.write_request("198.51.100.7") is True
    assert allow.write_request("198.51.100.7") is False
    assert allow.request_file().read_text() == "198.51.100.7\n"
    assert allow.write_request("localhost") is True
    with pytest.raises(ValueError):
        allow.write_request("User=root")


# --- the root helper ---------------------------------------------------------------------------------------

def apply(box, ctl=None):
    ctl = ctl or FakeSystemctl()
    term = FakeTerminal()
    return cli.main(["apply-allow"], term=term, ctl=ctl, euid=0), term, ctl


def test_apply_allow_rewrites_the_dropin_and_restarts_the_agent(box):
    allow.write_request("198.51.100.7")
    rc, term, ctl = apply(box)
    assert rc == 0
    assert paths.dropin_file().read_text() == allow.render("192.0.2.1", "198.51.100.7")
    assert ctl.calls == [("daemon-reload",), ("try-restart", "swirlagent.service")]
    assert stat.S_IMODE(paths.dropin_file().stat().st_mode) == 0o644


def test_apply_allow_with_nothing_new_changes_nothing(box):
    allow.write_request("198.51.100.7")
    apply(box)
    rc, term, ctl = apply(box)
    assert rc == 0 and ctl.calls == []


def test_apply_allow_needs_root(box):
    rc = cli.main(["apply-allow"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=1000)
    assert rc == 1


@pytest.mark.parametrize("content", ["User=root\n", "198.51.100.7\nUser=root\n", "198.51.100.7 203.0.113.9\n",
                                     "[Service]\nExecStart=/bin/sh\n", "x" * 200, "", "\xe9\n"])
def test_apply_allow_refuses_anything_but_one_valid_entry(box, content):
    before = paths.dropin_file().read_text()
    allow.request_file().write_bytes(content.encode("utf-8"))
    rc, term, ctl = apply(box)
    assert rc == 1 and ctl.calls == [] and paths.dropin_file().read_text() == before


def test_apply_allow_does_not_follow_a_link_or_read_a_directory(box):
    before = paths.dropin_file().read_text()
    target = box / "elsewhere"
    target.write_text("any\n")
    os.symlink(target, allow.request_file())
    assert apply(box)[0] == 1
    allow.request_file().unlink()
    allow.request_file().mkdir()
    assert apply(box)[0] == 1 and paths.dropin_file().read_text() == before


def test_the_firewall_address_comes_from_the_pairing_not_from_the_request(box):
    paths.pairing_file().write_text(json.dumps({"url": "https://[2001:db8::1]:8443", "fingerprint": "ab" * 32, "name": "b"}))
    allow.write_request("localhost")
    apply(box)
    assert paths.dropin_file().read_text() == allow.render("2001:db8::1", "localhost")


# --- the agent's side: fetch, probe, model_ok ---------------------------------------------------------------

class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def test_poll_fetches_probes_and_asks_for_the_address(box, fake_model):
    fake_model.queue = [(200, fixture("openai_models.json"))]
    st = modelcfg.ModelState()
    assert st.heartbeat_args() == {"model_ok": None, "model_unlisted": None, "model_host": None}
    st.poll(Chan(cfg(fake_model.url + "/v1")))
    assert st.heartbeat_args() == {"model_ok": True, "model_unlisted": "m", "model_host": "127.0.0.1"} and st.fallback == "notify"   # the fixture lists test-model
    assert allow.read_request() == "127.0.0.1"
    assert fake_model.requests[0][2]["authorization"] == "Bearer " + FAKE_KEY


def test_a_dropin_that_lost_the_entry_is_asked_for_again_once_per_start(box, fake_model, capsys):
    """The allow-request still says 127.0.0.1 from before a re-pair and the new drop-in holds only the firewall:
    nothing changes in the agent's eyes, so it asks again, once per start."""
    allow.request_file().write_text("127.0.0.1\n")
    before = allow.request_file().stat().st_ino
    fake_model.queue = [(200, fixture("openai_models.json"))] * 3
    st = modelcfg.ModelState()
    st.poll(Chan(cfg(fake_model.url + "/v1")))
    assert allow.request_file().stat().st_ino != before                  # written again: the path unit fires
    assert "model_allow_reasserted entry=127.0.0.1" in capsys.readouterr().err
    again = allow.request_file().stat().st_ino
    st.poll(Chan(cfg(fake_model.url + "/v1")))                            # once per start, not per poll
    assert allow.request_file().stat().st_ino == again


def test_a_dropin_that_holds_the_entry_is_left_alone(box, fake_model, capsys):
    allow.request_file().write_text("127.0.0.1\n")
    paths.dropin_file().write_text("[Service]\nIPAddressAllow=192.0.2.1\nIPAddressAllow=127.0.0.1\n")
    before = allow.request_file().stat().st_ino
    fake_model.queue = [(200, fixture("openai_models.json"))]
    modelcfg.ModelState().poll(Chan(cfg(fake_model.url + "/v1")))
    assert allow.request_file().stat().st_ino == before and "reasserted" not in capsys.readouterr().err
    paths.dropin_file().unlink()                                        # unreadable: no guess
    assert allow.dropin_allows("127.0.0.1") is None


def test_model_ok_goes_false_when_the_endpoint_stops_answering(box, fake_model):
    st = modelcfg.ModelState()
    fake_model.queue = [(200, fixture("openai_models.json"))]
    ch = Chan(cfg(fake_model.url + "/v1"))
    st.poll(ch)
    assert st.model_ok is True
    fake_model.queue = [(500, b"{}")]
    st.poll(ch)
    assert st.model_ok is False and ch.calls == 1       # no second fetch inside 10 minutes


def test_a_gateway_with_nothing_loaded_is_false_and_an_unlisted_name_is_kept(box, fake_model):
    """`{"data": []}` is no model; a list without the configured name answers, with a note."""
    st = modelcfg.ModelState()
    ch = Chan(cfg(fake_model.url + "/v1"))
    fake_model.queue = [(200, b'{"object":"list","data":[]}')]
    st.poll(ch)
    assert st.model_ok is False and st.heartbeat_args()["model_unlisted"] is None
    fake_model.queue = [(200, b'{"object":"list","data":[{"id":"another"}]}')]
    st.poll(ch)
    assert st.model_ok is True and st.heartbeat_args()["model_unlisted"] == st.model.model


def test_anthropic_has_no_probe_so_model_ok_is_null(box):
    st = modelcfg.ModelState()
    st.poll(Chan(cfg("https://api.example.com", api="anthropic")))
    assert st.model_ok is None and st.model is not None
    assert allow.read_request() == "any"


def test_anthropic_without_a_key_is_no_model(box):
    st = modelcfg.ModelState()
    st.poll(Chan(cfg("https://api.example.com", api="anthropic", key=None)))
    assert st.model is None and st.model_ok is None


def test_no_model_configured_is_null_and_asks_for_nothing(box):
    st = modelcfg.ModelState()
    st.poll(Chan({"model": None, "fallback": "act", "poll": {}}))
    assert st.model is None and st.model_ok is None and allow.read_request() is None


def test_the_config_is_fetched_again_every_10_minutes_and_the_old_one_survives_a_failed_fetch(box, fake_model):
    clock = Clock()
    st = modelcfg.ModelState(clock=clock)
    fake_model.queue = [(200, b"{}")]
    ch = Chan(cfg(fake_model.url + "/v1"))
    st.poll(ch)
    clock.now = 599
    st.poll(ch)
    assert ch.calls == 1
    clock.now = 601
    ch.result = ChannelDown("firewall away")
    st.poll(ch)
    assert ch.calls == 2 and st.model is not None and st.model_ok is True
    clock.now = 1300
    ch.result = ToolRefused("no brain")
    st.poll(ch)
    assert st.model is not None
    ch.result = cfg(fake_model.url + "/v1", key="another-FAKE-key")
    clock.now = 2000
    st.poll(ch)
    assert st.model._key == "another-FAKE-key"


def test_a_model_reached_by_name_logs_one_warning_and_asks_for_any(box, capsys):
    st = modelcfg.ModelState()
    ch = Chan(cfg("https://models.example.org/v1"))
    st.poll(ch)
    err = capsys.readouterr().err
    assert err.count("model_allow_any") == 1 and "egress rule" in err
    assert allow.read_request() == "any"


def test_the_key_is_in_no_file_log_line_or_state(box, fake_model, capsys):
    fake_model.queue = [(200, b"{}")]
    st = modelcfg.ModelState()
    st.poll(Chan(cfg(fake_model.url + "/v1")))
    shown = capsys.readouterr()
    assert FAKE_KEY not in shown.out + shown.err + repr(st)
    for f in box.rglob("*"):
        if f.is_file():
            assert FAKE_KEY not in f.read_text(errors="replace"), f


def test_the_heartbeat_carries_model_ok(tmp_path):
    seen = []

    class Ch:
        def call(self, tool, args=None):
            seen.append(args)
            return {"mode": "management"}

    d = daemon.Daemon(Ch(), state_path=tmp_path / "s.json", signals=False, beat_args=lambda: {"model_ok": True})
    assert d.beat()
    assert seen == [{"model_ok": True, "agent_version": daemon.__version__}]


# --- the packaging -----------------------------------------------------------------------------------------

def test_the_unit_files_of_the_helper():
    from pathlib import Path
    pkg = Path(__file__).resolve().parent.parent.parent / "packaging" / "agent"
    path_unit = (pkg / "swirlagent-allow.path").read_text()
    service = (pkg / "swirlagent-allow.service").read_text()
    assert "PathChanged=/var/lib/swirlagent/allow-request" in path_unit and "Unit=swirlagent-allow.service" in path_unit
    assert "ExecStart=/usr/bin/swirlagent apply-allow" in service and "Type=oneshot" in service
    assert not [l for l in service.splitlines() if l.startswith("User=")]                                     # root, on purpose
    assert "Wants=swirlagent-allow.path" in (pkg / "swirlagent.service").read_text()
    assert allow.REQUEST in path_unit

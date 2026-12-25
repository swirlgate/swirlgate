"""The model as the agent holds it (modelcfg.ModelState): its key from the unit's credentials, its addresses from the
firewall, and `model_ok` in the heartbeat."""
import socket

import pytest
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)

from swirlagent import daemon, modelcfg
from swirlagent import model as model_mod
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.model import ModelError


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("CREDENTIALS_DIRECTORY", "cred")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    give_key(tmp_path, FAKE_KEY)
    return tmp_path


def give_key(box, key):
    """What systemd hands the unit: an empty file when the firewall has no key."""
    (box / "cred/model.key").write_text(key)


class Chan:
    def __init__(self, result):
        self.result, self.calls = result, 0

    def call(self, tool, args=None):
        assert tool == "brain_config"
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def cfg(url, api="openai", **over):
    return {"model": {"api": api, "url": url, "model": "m", "context_tokens": 8192, **over}, "fallback": "notify",
            "poll": {}}


# --- the agent's side: fetch, probe, model_ok ---------------------------------------------------------------

class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def test_poll_fetches_and_probes_with_the_units_key(box, fake_model):
    fake_model.queue = [(200, fixture("openai_models.json"))]
    st = modelcfg.ModelState()
    assert st.heartbeat_args() == {"model_ok": None, "model_unlisted": None, "model_host": None}
    st.poll(Chan(cfg(fake_model.url + "/v1")))
    assert st.heartbeat_args() == {"model_ok": True, "model_unlisted": "m", "model_host": "127.0.0.1"} and st.fallback == "notify"   # the fixture lists test-model
    assert fake_model.requests[0][2]["authorization"] == "Bearer " + FAKE_KEY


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


def test_anthropic_without_a_key_is_no_model(box):
    give_key(box, "")
    st = modelcfg.ModelState()
    st.poll(Chan(cfg("https://api.example.com", api="anthropic", key="sent-FAKE-key")))
    assert st.model is None and st.model_ok is None             # a key in the firewall's answer is not looked at


def test_no_model_configured_is_null(box):
    st = modelcfg.ModelState()
    st.poll(Chan({"model": None, "fallback": "act", "poll": {}}))
    assert st.model is None and st.model_ok is None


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
    ch.result = cfg(fake_model.url + "/v1")
    give_key(box, "another-FAKE-key")
    clock.now = 2000
    st.poll(ch)
    assert st.model._key == "another-FAKE-key"


# --- a model by name: the firewall resolves ---------------------------------------------------------------------

NAME = "model.example"


@pytest.fixture
def no_dns(monkeypatch):
    """A lookup of anything but an address fails the test: the agent has no DNS."""
    real, asked = socket.getaddrinfo, []

    def lookup(host, *a, **k):
        if host not in ("127.0.0.1", "127.0.0.2"):
            asked.append(host)
            raise socket.gaierror("no DNS here")
        return real(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    yield
    assert asked == []


def by_name(fake, *addresses):
    port = fake.url.rsplit(":", 1)[1]
    return cfg(f"http://{NAME}:{port}/v1", **({"addresses": list(addresses)} if addresses else {})), f"{NAME}:{port}"


def test_a_model_by_name_is_dialled_at_its_address_and_asked_by_its_name(box, fake_model, no_dns):
    fake_model.queue = [(200, fixture("openai_models.json"))]
    config, host = by_name(fake_model, "127.0.0.1")
    st = modelcfg.ModelState()
    st.poll(Chan(config))
    assert st.model_ok is True and fake_model.requests[0][2]["host"] == host
    assert st.heartbeat_args()["model_host"] == NAME


def test_the_addresses_are_tried_in_order(box, fake_model, no_dns):
    fake_model.queue = [(200, fixture("openai_models.json"))]
    st, ch = modelcfg.ModelState(), Chan(by_name(fake_model, "127.0.0.2", "127.0.0.1")[0])     # nothing listens at .2
    st.poll(ch)
    assert st.model_ok is True and len(fake_model.requests) == 1
    st.poll(ch)
    assert ch.calls == 1                                         # it answers: nothing to ask the firewall for


def test_a_name_that_is_not_resolved_yet_is_an_error_and_the_next_poll_asks_again(box, fake_model, no_dns):
    st, ch = modelcfg.ModelState(), Chan(by_name(fake_model)[0])
    st.poll(ch)
    assert st.model_ok is False and fake_model.requests == []
    with pytest.raises(ModelError, match="the firewall has not resolved the model's name yet"):
        st.model.chat([{"role": "user", "text": "x"}], [], max_tokens=5)
    fake_model.queue = [(200, fixture("openai_models.json"))]
    ch.result = by_name(fake_model, "127.0.0.1")[0]
    st.poll(ch)
    assert ch.calls == 2 and st.model_ok is True


def test_a_name_that_answers_at_no_address_is_asked_for_again(box, fake_model, no_dns):
    st, ch = modelcfg.ModelState(), Chan(by_name(fake_model, "127.0.0.2")[0])
    st.poll(ch)
    assert st.model_ok is False
    st.poll(ch)
    assert ch.calls == 2


def test_an_address_that_is_a_name_is_not_looked_up(box, fake_model, no_dns):
    st = modelcfg.ModelState()
    st.poll(Chan(by_name(fake_model, "elsewhere.example", "localhost")[0]))
    assert st.model.addresses == [] and st.model_ok is False


def test_the_addresses_share_one_time_limit(monkeypatch):
    now, tried = [0.0], []

    def dead(address, timeout, source):
        tried.append((address[0], timeout))
        now[0] += timeout
        raise TimeoutError
    monkeypatch.setattr(model_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(model_mod.socket, "create_connection", dead)
    failed = []
    with pytest.raises(TimeoutError):
        model_mod._dial([f"192.0.2.{i}" for i in range(1, 9)], lambda: failed.append(1))(("m", 80), 12)
    assert [t for _, t in tried] == [12, 12, 6] and failed == [1]


def test_tls_checks_the_name_and_not_the_address(monkeypatch):
    """The certificate is checked for the URL's host, whatever address was dialled."""
    seen = {}

    class Tls:
        def wrap_socket(self, sock, server_hostname=None):
            seen["name"] = server_hostname
            raise OSError("enough")

    class Sock:
        def setsockopt(self, *a):
            pass
        close = settimeout = setsockopt
    monkeypatch.setattr(model_mod, "_tls", lambda: Tls())
    monkeypatch.setattr(model_mod.socket, "create_connection", lambda address, *r: seen.update(address=address) or Sock())
    m = model_mod.Model("openai", f"https://{NAME}/v1", "m", addresses=["192.0.2.7"])
    assert m.probe() is False and seen == {"address": ("192.0.2.7", 443), "name": NAME}


def test_the_key_is_in_no_file_log_line_or_state(box, fake_model, capsys):
    fake_model.queue = [(200, b"{}")]
    st = modelcfg.ModelState()
    st.poll(Chan(cfg(fake_model.url + "/v1")))
    shown = capsys.readouterr()
    assert FAKE_KEY not in shown.out + shown.err + repr(st)
    for f in box.rglob("*"):
        if f.is_file() and f.parent.name != "cred":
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

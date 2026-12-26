"""Wake-on-LAN — the request file a switch online writes, the .path + service units, and
`python3 -m swirlgate.brain wake` with a fake socket (nothing is sent anywhere)."""
import socket
from pathlib import Path

import pytest

from swirlgate import brain, config, db
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK, NOW, Sent, paired

REPO = Path(__file__).resolve().parent.parent
MAC = "02:00:00:00:00:42"


def model_at(host):
    return f'\n[brain]\n[brain.model]\napi = "openai"\nurl = "http://{host}:8081/v1"\nmodel = "m"\n'


MODEL_AT = '\n[brain.model]\napi = "openai"\nurl = "http://{}:8081/v1"\nmodel = "m"\n'      # for a [brain] already open
MODEL = model_at("192.168.50.20")                # on the example's `srv` network, a /24


class FakeSocket:
    """Records what a socket.socket would have done; sends nothing."""
    made = []

    def __init__(self, family, kind, fail=0):
        self.family, self.kind, self.opts, self.sent, self.fail = family, kind, [], [], fail
        FakeSocket.made.append(self)

    def setsockopt(self, level, name, value):
        self.opts.append((level, name, value))

    def sendto(self, data, dest):
        if self.fail:
            self.fail -= 1
            raise OSError("network is unreachable")
        self.sent.append((data, dest))
        return len(data)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def fake():
    FakeSocket.made = []
    return FakeSocket


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


def cfg_of(text):
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def test_the_magic_packet_is_six_ff_and_sixteen_macs():
    p = brain.magic_packet("02:00:00:00:00:42")
    assert len(p) == 102 and p[:6] == b"\xff" * 6 and p[6:] == bytes.fromhex("020000000042") * 16
    with pytest.raises(ValueError):
        brain.magic_packet("02:00:00")


def test_the_destination_is_the_directed_broadcast_of_the_models_network():
    assert brain.wake_destination(cfg_of(EXAMPLE.read_text() + MODEL)) == "192.168.50.255"
    cfg = cfg_of(EXAMPLE.read_text() + model_at("192.168.50.7"))
    cfg.network("srv").address = "192.168.50.6/31"
    assert brain.wake_destination(cfg) == "192.168.50.7"                                         # a /31 has no broadcast


def test_there_is_no_destination_for_a_model_on_no_network_of_the_box():
    for text in (EXAMPLE.read_text(), EXAMPLE.read_text() + LINK,                               # no [brain], no model
                 EXAMPLE.read_text() + model_at("10.20.30.40"), EXAMPLE.read_text() + model_at("127.0.0.1"),
                 EXAMPLE.read_text() + model_at("192.168.50.1"),                                # the box itself
                 EXAMPLE.read_text() + model_at("[fd12:3456::5]")):
        assert brain.wake_destination(cfg_of(text)) is None
    name = model_at("x").replace("http://x:8081/v1", "https://api.example.net/v1") + "allow_external = true\n"
    assert brain.wake_destination(cfg_of(EXAMPLE.read_text() + name)) is None


@pytest.mark.parametrize("model, says", [
    ("", "no [brain.model]"),
    (MODEL_AT.format("127.0.0.1"), "brain.model.url ('127.0.0.1')"),
    (MODEL_AT.format("10.200.0.9"), "brain.model.url ('10.200.0.9')"),
    (MODEL_AT.format("192.168.50.1"), "another machine"),
    (MODEL_AT.format("gpu.example.org").replace("http:", "https:") + "allow_external = true\n", "brain.model.url ('gpu.example.org')"),
])
def test_a_new_config_whose_model_no_packet_can_reach_is_refused_and_a_running_one_goes_on(model, says):
    wake = f'wake_mac = "{MAC}"\n'
    cfg = cfg_of(EXAMPLE.read_text() + LINK + wake + model)               # what boot, rollback and reactivate ask
    found, = config.new_mac_errors(cfg)
    assert found.path == "brain.wake_mac" and says in found.message
    assert config.new_mac_errors(cfg, running=cfg) == []                    # the box runs it already
    good = cfg_of(EXAMPLE.read_text() + LINK + wake + MODEL_AT.format("192.168.50.20"))
    assert config.new_mac_errors(good) == []
    assert [e.path for e in config.new_mac_errors(cfg, running=good)] == ["brain.wake_mac"]      # the model moved away
    assert config.new_mac_errors(cfg_of(EXAMPLE.read_text() + LINK + model)) == []


def test_three_sends_one_second_apart_with_so_broadcast(fake):
    slept = []
    assert brain.send_wake(MAC, "192.168.50.255", sock_factory=fake, sleep=slept.append) == 3
    s, = fake.made
    assert (s.family, s.kind) == (socket.AF_INET, socket.SOCK_DGRAM)
    assert (socket.SOL_SOCKET, socket.SO_BROADCAST, 1) in s.opts
    assert s.sent == [(brain.magic_packet(MAC), ("192.168.50.255", 9))] * 3 and slept == [1, 1]


def test_a_failed_send_does_not_stop_the_others(fake):
    made = lambda family, kind: fake(family, kind, fail=1)
    assert brain.send_wake(MAC, "192.168.50.255", sock_factory=made, sleep=lambda s: None) == 2


def test_a_switch_online_with_wake_mac_writes_the_request_and_without_it_does_not(conn, tmp_path):
    state = tmp_path / "state"
    cfg = cfg_of(EXAMPLE.read_text() + LINK + GRANTS)
    sent = Sent()
    paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 1, emit=sent, state_dir=state)
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 2, emit=sent, state_dir=state)
    assert not (state / brain.WAKE_FILE).exists()                 # no wake_mac: no request
    cfg.brain.wake_mac = MAC.upper()
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 3, emit=sent, state_dir=state)
    assert not (state / brain.WAKE_FILE).exists()                 # going offline never wakes
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 4, emit=sent, state_dir=state)
    assert (state / brain.WAKE_FILE).read_text() == MAC + "\n"
    assert not (state / (brain.WAKE_FILE + ".tmp")).exists()


def test_wake_reads_and_removes_the_file_sends_and_audits(conn, tmp_path, fake):
    state = tmp_path / "state"
    brain.request_wake(MAC, state)
    cfg = cfg_of(EXAMPLE.read_text() + MODEL)
    assert brain.wake(conn, cfg, state_dir=state, sock_factory=fake, sleep=lambda s: None) == 0
    assert not (state / brain.WAKE_FILE).exists()
    assert [dest for _, dest in fake.made[0].sent] == [("192.168.50.255", 9)] * 3
    row = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.wake'").fetchone()
    assert (row["actor"], row["detail"]) == ("swirlgate", f"{MAC} to 192.168.50.255:9, 3 of 3 sent")
    assert brain.wake(conn, cfg, state_dir=state, sock_factory=fake, sleep=lambda s: None) == 1   # nothing asked
    assert len(fake.made) == 1


@pytest.mark.parametrize("content", ["01:00:5e:00:00:01\n", "not a mac\n", ""])
def test_wake_refuses_a_request_that_is_no_unicast_mac(conn, tmp_path, fake, content):
    state = tmp_path / "state"
    (state / brain.WAKE_FILE).write_text(content)
    assert brain.wake(conn, cfg_of(EXAMPLE.read_text() + MODEL), state_dir=state, sock_factory=fake) == 1
    assert fake.made == [] and not (state / brain.WAKE_FILE).exists()


def test_a_model_in_none_of_the_networks_is_not_woken_and_the_audit_says_why(conn, tmp_path, fake):
    state = tmp_path / "state"
    brain.request_wake(MAC, state)
    cfg = cfg_of(EXAMPLE.read_text() + model_at("127.0.0.1"))
    assert brain.wake(conn, cfg, state_dir=state, sock_factory=fake) == 1 and fake.made == []
    detail = conn.execute("SELECT detail FROM audit WHERE action = 'brain.wake'").fetchone()["detail"]
    assert detail == f"{MAC}: not sent, brain.model.url names no machine in one of this box's networks"


def test_wake_without_a_network_to_send_on_sends_nothing(conn, tmp_path, fake):
    state = tmp_path / "state"
    brain.request_wake(MAC, state)
    assert brain.wake(conn, cfg_of(EXAMPLE.read_text()), state_dir=state, sock_factory=fake) == 1
    assert brain.wake(conn, None, state_dir=state, sock_factory=fake) == 1
    assert fake.made == []


def test_every_send_failing_is_an_error_but_still_audited(conn, tmp_path, fake):
    state = tmp_path / "state"
    brain.request_wake(MAC, state)
    made = lambda family, kind: fake(family, kind, fail=3)
    assert brain.wake(conn, cfg_of(EXAMPLE.read_text() + MODEL), state_dir=state, sock_factory=made,
                      sleep=lambda s: None) == 2
    assert "0 of 3 sent" in conn.execute("SELECT detail FROM audit WHERE action = 'brain.wake'").fetchone()["detail"]


def test_the_command_exits_at_once_with_no_request(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "none"))
    assert brain.main(["wake"]) == 0 and not (tmp_path / "none").exists()


def test_the_command_sends_from_the_running_config(tmp_path, monkeypatch, fake):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + MODEL)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(brain.socket, "socket", fake)
    monkeypatch.setattr(brain.time, "sleep", lambda s: None)
    db.connect().close()
    brain.request_wake(MAC)
    assert brain.main(["wake"]) == 0
    assert [dest for _, dest in fake.made[0].sent] == [("192.168.50.255", 9)] * 3


def test_the_units_ship_and_postinst_and_prerm_handle_the_path_unit():
    path = (REPO / "packaging/systemd/swirlgate-brain-wake.path").read_text()
    assert "PathChanged=/var/lib/swirlgate/console/brain-wake" in path and "Unit=swirlgate-brain-wake.service" in path
    assert "WantedBy=multi-user.target" in path
    svc = (REPO / "packaging/systemd/swirlgate-brain-wake.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.brain wake" in svc
    assert "User=swirlgate" in svc and "Type=oneshot" in svc and "PrivateNetwork" not in svc
    assert "RestrictAddressFamilies=AF_UNIX AF_INET\n" in svc and "IPAddressDeny=any" in svc
    allow = next(x for x in svc.splitlines() if x.startswith("IPAddressAllow="))
    assert set(allow.split("=", 1)[1].split()) == {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15"}
    watch = (REPO / "packaging/systemd/swirlgate-brain-watch.service").read_text()
    for line in watch.splitlines():                  # the watch's hardening, but the network it needs
        if "=" in line and not line.startswith(("#", "Description", "ExecStart", "PrivateNetwork", "RestrictAddressFamilies",
                                                "ReadWritePaths", "TimeoutStartSec", "Nice", "After", "Before")):
            assert line in svc, line
    assert "PrivateNetwork=yes" in watch                # the watch itself keeps no network
    postinst = (REPO / "packaging/debian/postinst").read_text()
    assert "systemctl enable swirlgate-brain-wake.path" in postinst
    assert "systemctl start swirlgate-brain-wake.path" in postinst
    prerm = (REPO / "packaging/debian/prerm").read_text()
    assert "swirlgate-brain-wake.path" in prerm.split("disable --now", 1)[1].splitlines()[0]

"""Two records one name or one key cannot tell apart are refused in every path that takes a new config; a
running config that already has such a pair keeps booting and takes unrelated changes."""
import pytest

from swirlgate import apply, config
from swirlgate.addons import ai
from swirlgate.apply import ApplyError, Paths
from tests.conftest import EXAMPLE
from tests.web_util import env  # noqa: F401
from tests.test_apply import GOOD, FakeModule, Runner

K1, K2, K3, K4 = ("A" * 42 + "E=", "B" * 42 + "E=", "C" * 42 + "E=", "D" * 42 + "E=")
WG = '''
[[wireguard]]
name = "wg0"
zone = "lan"
address = "10.8.0.1/24"
listen_port = 51820
'''
PEER = '\n[[wireguard_peer]]\ninterface = "wg0"\nname = "{n}"\npublic_key = "{k}"\nallowed_ips = ["{ip}"]\n'
HOST = '\n[[host]]\nname = "{n}"\nmac = "{m}"\nip = "{ip}"\n'


def base():
    return EXAMPLE.read_text()


def wg(*peers):
    """GOOD (a zone and a network named lan) with a WireGuard interface and the peers."""
    return GOOD + WG + "".join(PEER.format(n=n, k=k, ip=ip) for n, k, ip in peers)


TWO_SAME_NAME = (("phone", K1, "10.8.0.2/32"), ("phone", K2, "10.8.0.3/32"))
TWO_OK = (("phone", K1, "10.8.0.2/32"), ("laptop", K2, "10.8.0.3/32"))


def test_the_fixture_text_is_valid():
    cfg, errors = config.loads(wg(*TWO_OK))
    assert errors == [] and len(cfg.wireguard_peers) == 2


def test_a_peer_name_used_twice_on_one_interface_is_refused_as_a_new_config():
    cfg, errors = config.loads(wg(*TWO_SAME_NAME))
    assert errors == []                                    # validate is the boot path's: it lets it through
    [err] = config.duplicate_errors(cfg)
    assert str(err) == "wireguard_peer: name 'phone' used twice on wg0"
    assert [str(e) for e in ai.config_errors(cfg, "/nonexistent", None) if "used twice" in str(e)] == [str(err)]


def test_the_same_name_on_two_interfaces_is_fine():
    text = wg(("phone", K1, "10.8.0.2/32")) + WG.replace("wg0", "wg1").replace("10.8.0.1", "10.9.0.1").replace("51820", "51821") + \
        PEER.format(n="phone", k=K2, ip="10.9.0.2/32").replace('"wg0"', '"wg1"')
    cfg, errors = config.loads(text)
    assert errors == [] and config.duplicate_errors(cfg) == []


def test_a_pair_the_running_config_already_has_is_let_through_but_not_a_third():
    running, _ = config.loads(wg(*TWO_SAME_NAME))
    same, _ = config.loads(wg(*TWO_SAME_NAME))
    assert config.duplicate_errors(same, running) == []
    third, _ = config.loads(wg(*TWO_SAME_NAME, ("phone", K3, "10.8.0.4/32")))
    assert len(config.duplicate_errors(third, running)) == 1
    other, _ = config.loads(wg(*TWO_SAME_NAME, ("tablet", K3, "10.8.0.4/32"), ("tablet", K4, "10.8.0.5/32")))
    assert [e.message for e in config.duplicate_errors(other, running)] == ["name 'tablet' used twice on wg0"]


@pytest.fixture
def duplicated(tmp_path):
    """A box a 0.0.60 install left with two peers of one name in its running config."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(wg(*TWO_SAME_NAME))
    return p


def test_a_running_config_with_a_duplicate_peer_name_still_boots(duplicated):
    assert apply.boot(duplicated, [FakeModule()]) == []
    assert not duplicated.boot_failed.exists()
    assert len(apply._running_config(duplicated).wireguard_peers) == 2


def test_an_unrelated_change_applies_on_such_a_box_and_a_new_duplicate_does_not(duplicated, monkeypatch):
    monkeypatch.setattr("swirlgate.addons.ai.installed", lambda root=None: True)
    apply.boot(duplicated, [FakeModule()])
    unrelated = wg(*TWO_SAME_NAME) + '\n[system]\nhostname = "edge"\n'
    out = apply.apply(unrelated, duplicated, Runner(), modules=[FakeModule()])
    assert out["state"] == "pending"
    apply.rollback(duplicated, Runner(), modules=[FakeModule()])
    worse = wg(*TWO_SAME_NAME, ("phone", K3, "10.8.0.4/32"))
    with pytest.raises(ApplyError) as e:
        apply.apply(worse, duplicated, Runner(), modules=[FakeModule()])
    assert "name 'phone' used twice on wg0" in str(e.value)


def test_a_fresh_box_refuses_a_new_duplicate_in_apply(tmp_path, monkeypatch):
    monkeypatch.setattr("swirlgate.addons.ai.installed", lambda root=None: True)
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.boot(p, [FakeModule()])
    with pytest.raises(ApplyError) as e:
        apply.apply(wg(*TWO_SAME_NAME), p, Runner(), modules=[FakeModule()])
    assert "used twice on wg0" in str(e.value)


def test_swirlgate_validate_refuses_it_with_the_same_message(tmp_path, monkeypatch, capsys):
    from swirlgate import cli
    f = tmp_path / "new.toml"
    f.write_text(wg(*TWO_SAME_NAME))
    monkeypatch.setattr("swirlgate.addons.ai.installed", lambda root=None: True)
    assert cli._main(["validate", str(f)]) == 2
    assert "wireguard_peer: name 'phone' used twice on wg0" in capsys.readouterr().err


# --- static leases: validate's own, so boot, apply, the console and a file all agree ---------------

@pytest.mark.parametrize("second, what", [
    (("printer", "02:00:00:00:10:bb", "192.168.50.9"), "name 'printer' used twice"),
    (("scanner", "02:00:00:00:10:AA", "192.168.50.9"), "MAC 02:00:00:00:10:aa used twice"),
    (("scanner", "02:00:00:00:10:bb", "192.168.50.7"), "IP 192.168.50.7 used twice"),
])
def test_two_static_leases_sharing_a_name_mac_or_address_are_refused(second, what):
    n, m, ip = second
    text = base() + HOST.format(n="printer", m="02:00:00:00:10:aa", ip="192.168.50.7") + HOST.format(n=n, m=m, ip=ip)
    _, errors = config.loads(text)
    assert [str(e) for e in errors if "used twice" in str(e)] == [f"host: {what}"]


def test_the_add_form_gives_that_message(env):
    client, csrf, stage, *_ = env
    add = lambda **d: client.post("/dhcp/hosts/add", data={"csrf": csrf, **d}, follow_redirects=False)
    assert add(name="printer", mac="02:00:00:00:10:aa", ip="192.168.50.7").status_code == 303
    for d, what in (({"name": "printer", "mac": "02:00:00:00:10:bb", "ip": "192.168.50.8"}, "name 'printer' used twice"),
                    ({"name": "scan", "mac": "02:00:00:00:10:AA", "ip": "192.168.50.8"}, "MAC 02:00:00:00:10:aa used twice"),
                    ({"name": "scan", "mac": "02:00:00:00:10:bb", "ip": "192.168.50.7"}, "IP 192.168.50.7 used twice")):
        r = add(**d)
        assert r.status_code == 400 and what.replace("'", "&#39;") in r.text
    assert [h.name for h in stage.load()[0].hosts] == ["web", "printer"]

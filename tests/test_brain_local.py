"""Switching the brain on and off through the root helper: the package, the pairing with the console, the service."""
import json
import os
import pwd
import stat
import subprocess
from types import SimpleNamespace

import pytest

from swirlgate import brain, config, db
from swirlgate.addons import install
from swirlgate.addons.install import AddonError
from tests.test_brain_addon import OTHER, SITE, Box, root  # noqa: F401 (root is a fixture)

CONFIG = '[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.0.2.20"\n'


@pytest.fixture
def box_root(root, monkeypatch):                         # noqa: F811
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", "/var/lib/swirlgate/console")
    monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()))
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(CONFIG)
    state = root / "var/lib/swirlgate/console"
    state.mkdir(parents=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj",
                    "/CN=box", "-days", "2", "-keyout", str(state / "tls.key"), "-out", str(state / "tls.crt")],
                   check=True, capture_output=True)
    return root


def conn_of(root):                                       # noqa: F811
    return db.connect(root / "var/lib/swirlgate/console")


def token_of(root):                                      # noqa: F811
    return (root / "etc/swirlagent/token").read_text().strip()


def ask(root, token, peer="127.0.0.1"):                  # noqa: F811
    cfg = SimpleNamespace(brain=config.Brain(link="lan", network="lan", address="192.0.2.20"))
    return brain.client_for(conn_of(root), "Bearer " + token, peer, cfg)


def test_switching_on_installs_pairs_and_starts_in_this_order(box_root):
    box = Box()
    out = install.install("brain", box, box_root)
    assert out == {"name": "brain", "installed": True, "versions": {"swirlagent": "1.2.0"}}
    steps = [" ".join(c) for c in box.calls]
    package = next(i for i, c in enumerate(steps) if c.endswith("swirlagent=1.2.0"))
    assert package < steps.index("systemctl daemon-reload") < steps.index("systemctl enable swirlagent.service") \
        < steps.index("systemctl restart swirlagent.service")
    client, why = ask(box_root, token_of(box_root))
    assert why is None and client.name == "brain" and client.kind == "brain"


def test_the_token_is_in_no_command_and_no_answer(box_root):
    box = Box()
    out = install.install("brain", box, box_root)
    token = token_of(box_root)
    assert token not in json.dumps(out) and token not in str(box.calls)
    assert token.encode() not in (box_root / "var/lib/swirlgate/console/swirlgate.db").read_bytes()


def test_the_token_works_from_loopback_and_from_nowhere_else(box_root):
    install.install("brain", Box(), box_root)
    token = token_of(box_root)
    assert ask(box_root, token, "::ffff:127.0.0.1")[0] is not None
    for peer in ("192.0.2.77", "198.51.100.1", None, "localhost"):
        client, why = ask(box_root, token, peer)
        assert client is None and "a brain token from" in why


def test_the_files_the_agent_reads(box_root):
    install.install("brain", Box(), box_root)
    etc = box_root / "etc/swirlagent"
    assert stat.S_IMODE((etc / "token").stat().st_mode) == 0o400
    assert stat.S_IMODE((etc / "pairing.json").stat().st_mode) == 0o640
    pairing = json.loads((etc / "pairing.json").read_text())
    assert pairing["url"] == "https://127.0.0.1:8443" and token_of(box_root) not in str(pairing)
    shown = brain.console_fingerprint(box_root / "var/lib/swirlgate/console")
    assert pairing["key_pin"] == shown.replace(":", "").lower()
    dropin = (box_root / "etc/systemd/system/swirlagent.service.d/10-addresses.conf").read_text()
    assert [x for x in dropin.splitlines() if x.startswith("IPAddress")] == ["IPAddressAllow=127.0.0.1"]


def test_the_agent_itself_accepts_the_pairing(box_root, monkeypatch):
    from swirlagent import paths
    monkeypatch.setenv("SWIRLAGENT_ETC", str(box_root / "etc/swirlagent"))
    monkeypatch.setenv("SWIRLAGENT_STATE", str(box_root / "var/lib/swirlagent"))
    install.install("brain", Box(), box_root)
    p = paths.load_pairing()
    assert paths.pins(p) == (p["key_pin"], None) and paths.load_token() == token_of(box_root)


def test_without_the_section_nothing_is_installed(box_root):
    (box_root / "etc/swirlgate/swirlgate.toml").write_text("[system]\n")
    box = Box()
    with pytest.raises(AddonError, match=r"no \[brain\] section"):
        install.install("brain", box, box_root)
    assert not box.changed()


def nothing_left(root, box):                             # noqa: F811
    assert box.installed["swirlagent"] is None
    assert not (root / "etc/swirlagent/token").exists() and not (root / "etc/swirlagent/pairing.json").exists()
    assert not (root / "etc/systemd/system/swirlagent.service.d/10-addresses.conf").exists()
    assert brain.get(conn_of(root)) is None


def test_a_refused_package_changes_nothing(box_root):
    box = Box(offers={"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", OTHER)]})
    with pytest.raises(AddonError, match="installing the package failed"):
        install.install("brain", box, box_root)
    assert not box.changed()
    nothing_left(box_root, box)


def test_a_failed_pairing_takes_the_package_off_again(box_root):
    (box_root / "var/lib/swirlgate/console/tls.crt").unlink()
    box = Box()
    with pytest.raises(AddonError, match="pairing the agent with the console failed.*certificate"):
        install.install("brain", box, box_root)
    nothing_left(box_root, box)


def test_a_service_that_does_not_start_undoes_the_pairing_and_the_package(box_root):
    box = Box()
    box.fail["systemctl restart swirlagent.service"] = "Job failed"
    with pytest.raises(AddonError, match="starting the agent failed.*Job failed"):
        install.install("brain", box, box_root)
    assert ["systemctl", "disable", "--now", "swirlagent.service"] in box.calls
    nothing_left(box_root, box)


def test_an_undo_that_fails_is_said(box_root):
    box = Box()
    box.fail["systemctl restart swirlagent.service"] = "Job failed"
    box.fail["apt-get -q -y -o DPkg::Lock::Timeout=120 remove"] = "E: dpkg is broken"
    with pytest.raises(AddonError, match="removing the package failed too.*dpkg is broken"):
        install.install("brain", box, box_root)


def test_a_working_brain_survives_a_second_switch_on_that_finds_no_source(box_root):
    install.install("brain", Box(), box_root)
    token = token_of(box_root)
    box = Box(agent="1.2.0", offers={})
    with pytest.raises(AddonError, match="installing the package failed"):
        install.install("brain", box, box_root)
    assert box.installed["swirlagent"] == "1.2.0" and ask(box_root, token)[0] is not None


def test_switching_on_again_makes_a_new_token_and_ends_the_old_one(box_root):
    install.install("brain", Box(), box_root)
    old = token_of(box_root)
    pin = box_root / "var/lib/swirlagent/pin.json"
    pin.parent.mkdir(parents=True)
    pin.write_text('{"key_pin": "00"}')
    install.install("brain", Box(agent="1.2.0"), box_root)
    assert ask(box_root, old)[0] is None and ask(box_root, token_of(box_root))[0] is not None
    assert not pin.exists()


def test_switching_off_leaves_no_token_that_works_and_keeps_the_data(box_root):
    box = Box()
    install.install("brain", box, box_root)
    token = token_of(box_root)
    book = box_root / "var/lib/swirlagent/incidents.json"
    book.parent.mkdir(parents=True)
    book.write_text("{}")
    out = install.remove("brain", box, box_root)
    assert out["installed"] is False and out["kept"] == ["/var/lib/swirlagent"] and book.exists()
    assert ["systemctl", "disable", "--now", "swirlagent.service"] in box.calls
    nothing_left(box_root, box)
    assert ask(box_root, token)[0] is None


def test_the_data_goes_when_that_is_asked_for(box_root):
    box = Box()
    install.install("brain", box, box_root)
    book = box_root / "var/lib/swirlagent/incidents.json"
    book.parent.mkdir(parents=True)
    book.write_text("{}")
    out = install.remove("brain", box, box_root, delete=True)
    assert out["deleted"] == ["/var/lib/swirlagent"] and not book.parent.exists()


def test_the_token_is_dead_also_when_apt_cannot_remove_the_package(box_root):
    box = Box()
    install.install("brain", box, box_root)
    token = token_of(box_root)
    box.fail["apt-get -q -y -o DPkg::Lock::Timeout=120 remove"] = "E: dpkg is broken"
    with pytest.raises(AddonError, match="dpkg is broken"):
        install.remove("brain", box, box_root)
    assert ask(box_root, token)[0] is None

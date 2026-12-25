"""A configuration that needs add-ons the box lacks is told so once, for all of them, with the command that
installs each: `swirlgate validate`, apply's own check and the console's staging share ai.config_errors."""
import pytest

from swirlgate import apply, cli, config
from swirlgate.addons import ai, needs
from swirlgate.apply import ApplyError
from tests.ai_switch import SQUID
from tests.conftest import EXAMPLE
from tests.test_apply import FakeModule, Runner
from tests.test_brain import LINK
from tests.test_brain_proxy_install import DIRECT

SURICATA = '\n[suricata]\nenabled = true\nnetworks = ["lab"]\n'
ZEEK = '\n[zeek]\nenabled = true\nnetworks = ["lab"]\n'
CROWDSEC = '\n[crowdsec]\n'
OPENVPN = '\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\n'
NFS = '\n[backup]\ntarget = "nfs"\nnfs_server = "nas.example.org"\nnfs_export = "/export/backup"\n'
UPS = '\n[ups]\nenabled = true\ndriver = "usbhid-ups"\n'
UNBOUND = "\n[unbound]\nenabled = true\n"
METRICS = '\n[metrics]\nenabled = true\nnetworks = ["lab"]\n'
ALL = SURICATA + ZEEK + CROWDSEC + OPENVPN + METRICS


def cfg_of(extra: str = "", base: str | None = None):
    return config.loads((base if base is not None else EXAMPLE.read_text()) + extra)[0]


def msgs(cfg, **kw):
    return [str(e) for e in ai.config_errors(cfg, **kw)]


def test_every_missing_addon_is_named_with_its_command(addon_files, ai_addon):
    addon_files.missing = {"suricata", "zeek", "crowdsec", "openvpn", "metrics"}
    ai_addon.on = False
    SQUID.on = False
    got = msgs(cfg_of(ALL, DIRECT))
    keys = [m.split(":", 1)[0] for m in got]
    assert keys == ["brain", "suricata", "zeek", "crowdsec", "openvpn", "metrics", "brain.updates"]
    for name in ("suricata", "zeek", "crowdsec", "openvpn", "metrics"):
        assert any(m.startswith(f"{name}: ") and f"sudo swirlgate priv addon-install {name}" in m for m in got)
    assert "sudo swirlgate priv addon-install ai" in got[0]
    assert "sudo swirlgate brain proxy-install" in got[-1]


def test_nothing_is_said_when_the_addons_are_there():
    assert msgs(cfg_of(ALL, DIRECT)) == []


def test_only_the_missing_ones_are_named(addon_files):
    addon_files.missing = {"zeek"}
    got = msgs(cfg_of(ALL))
    assert len(got) == 1 and got[0].startswith("zeek: ") and "addon-install zeek" in got[0]


def test_a_switched_off_section_does_not_need_its_addon(addon_files):
    """A disabled [suricata] or [zeek] renders nothing and apply never touches the add-on: kept as it was."""
    addon_files.missing = {"suricata", "zeek", "unbound"}
    off = '\n[suricata]\nenabled = false\nnetworks = ["lab"]\n\n[zeek]\nnetworks = ["lab"]\n\n[unbound]\nenabled = false\n'
    assert msgs(cfg_of(off)) == []


def test_a_config_without_the_sections_needs_nothing(addon_files, ai_addon):
    addon_files.missing = {"suricata", "zeek", "crowdsec", "openvpn", "metrics"}
    ai_addon.on = False
    assert msgs(cfg_of()) == []


def changed(cfg):
    """The same configuration with one unrelated thing different: a change staged on top of it."""
    import copy
    other = copy.deepcopy(cfg)
    other.extra["unrelated"] = {"x": 1}
    return other


def test_a_running_config_that_already_lacks_zeek_or_crowdsec_does_not_hold_other_changes(addon_files):
    addon_files.missing = {"zeek", "crowdsec", "suricata"}
    running = cfg_of(ZEEK + CROWDSEC + SURICATA)
    got = msgs(changed(running), running=running)
    assert [m.split(":", 1)[0] for m in got] == ["suricata"]        # apply's own check refuses it on every run


def test_the_running_config_itself_is_judged_in_full(addon_files):
    """What a restore puts on a new box: the file in effect is the one being validated, so nothing is exempt."""
    addon_files.missing = {"zeek", "crowdsec", "suricata"}
    running = cfg_of(ZEEK + CROWDSEC + SURICATA)
    got = msgs(cfg_of(ZEEK + CROWDSEC + SURICATA), running=running)
    assert [m.split(":", 1)[0] for m in got] == ["suricata", "zeek", "crowdsec"]


SECTIONS = {"suricata": SURICATA, "zeek": ZEEK, "crowdsec": CROWDSEC, "openvpn": OPENVPN, "ups": UPS,
            "unbound": UNBOUND, "metrics": METRICS, "nfs-client": NFS}
# add-ons whose refusal is not this table's: the AI add-on's marker (ai.config_errors) and strongSwan (its module)
OWN_CHECK = {"ai", "brain", "ipsec"}


def test_every_registered_addon_is_asked_for_or_has_its_own_check():
    from swirlgate.addons import REGISTRY
    assert set(REGISTRY) == set(needs.PROBES) | OWN_CHECK, "a new add-on needs a probe here, or its own check"
    assert set(needs.PROBES) == set(needs.TITLES) == set(SECTIONS)


@pytest.mark.parametrize("name", sorted(SECTIONS))
def test_a_missing_addon_is_named_when_the_config_is_the_running_one(addon_files, name):
    addon_files.missing = {name}
    cfg = cfg_of(SECTIONS[name])
    got = msgs(cfg, running=cfg)
    key = "backup.target" if name == "nfs-client" else name
    assert len(got) == 1 and got[0].startswith(f"{key}: ") and f"addon-install {name}" in got[0]


def test_the_real_probe_is_a_file_under_the_root(tmp_path):
    real = needs.PROBES
    assert set(real) == {"suricata", "zeek", "crowdsec", "openvpn", "ups", "unbound", "metrics", "nfs-client"}
    # the fixture replaces needs.installed: read the file check itself through the module's own source
    import importlib
    fresh = importlib.reload(needs)
    try:
        assert fresh.installed("zeek", tmp_path) is False
        f = tmp_path / "opt/zeek/bin/zeekctl"
        f.parent.mkdir(parents=True)
        f.write_text("")
        assert fresh.installed("zeek", tmp_path) is True
    finally:
        importlib.reload(needs)


def test_validate_prints_them_all(tmp_path, addon_files, ai_addon, capsys):
    addon_files.missing = {"suricata", "zeek", "crowdsec", "openvpn", "metrics"}
    ai_addon.on = False
    f = tmp_path / "swirlgate.toml"
    f.write_text(EXAMPLE.read_text() + ALL + LINK)
    assert cli.main(["validate", str(f)]) == 2
    err = capsys.readouterr().err
    for name in ("suricata", "zeek", "crowdsec", "openvpn", "metrics", "ai"):
        assert f"addon-install {name}" in err


def test_apply_refuses_with_the_whole_list(tmp_path, addon_files):
    addon_files.missing = {"zeek", "crowdsec"}
    paths = apply.Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text())
    with pytest.raises(ApplyError) as e:
        apply.apply(EXAMPLE.read_text() + ZEEK + CROWDSEC, paths, Runner(), modules=[FakeModule()])
    assert "addon-install zeek" in str(e.value) and "addon-install crowdsec" in str(e.value)
    assert not paths.pending.exists()


def test_the_ipsec_refusal_carries_its_command(monkeypatch):
    from swirlgate.modules import ipsec
    monkeypatch.setattr(ipsec, "installed", lambda: False)
    cfg = cfg_of('\n[[ipsec]]\nname = "s2s"\n')
    cfg.ipsec = cfg.ipsec or [object()]
    got = [str(e) for e in ipsec.MODULE.validate(cfg)]
    assert len(got) == 1 and "sudo swirlgate priv addon-install ipsec" in got[0]


def _dpkg_status(root, *entries):
    f = root / "var/lib/dpkg/status"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("\n".join(f"Package: {n}\nStatus: {st}\nVersion: 1\n" for n, st in entries))


def test_a_half_configured_package_is_not_installed_although_its_files_are_there(tmp_path):
    import importlib
    fresh = importlib.reload(needs)
    try:
        probe = tmp_path / "opt/zeek/bin/zeekctl"
        probe.parent.mkdir(parents=True)
        probe.write_text("")
        _dpkg_status(tmp_path, ("zeek-lts-core", "install ok half-configured"), ("zeekctl-lts", "install ok installed"))
        assert fresh.unfinished("zeek", tmp_path) == ["zeek-lts-core"]
        assert fresh.installed("zeek", tmp_path) is False
        _dpkg_status(tmp_path, ("zeek-lts-core", "install ok installed"), ("zeekctl-lts", "install ok unpacked"))
        assert fresh.installed("zeek", tmp_path) is False
        _dpkg_status(tmp_path, ("zeek-lts-core", "install ok installed"), ("zeekctl-lts", "install ok installed"))
        assert fresh.installed("zeek", tmp_path) is True
    finally:
        importlib.reload(needs)


def test_a_missing_or_unreadable_status_file_and_unlisted_packages_leave_the_file_probe_alone(tmp_path):
    import importlib
    fresh = importlib.reload(needs)
    try:
        probe = tmp_path / "usr/bin/cscli"
        probe.parent.mkdir(parents=True)
        probe.write_text("")
        assert fresh.installed("crowdsec", tmp_path) is True            # no status file at all
        _dpkg_status(tmp_path, ("something-else", "install ok half-configured"))
        assert fresh.installed("crowdsec", tmp_path) is True            # its own packages are not listed
        _dpkg_status(tmp_path, ("crowdsec", "deinstall ok config-files"))
        assert fresh.unfinished("crowdsec", tmp_path) == []             # removed, not unfinished
    finally:
        importlib.reload(needs)


def test_the_message_for_a_half_configured_add_on_names_the_package_and_the_way_out(tmp_path, monkeypatch):
    import importlib
    fresh = importlib.reload(needs)
    try:
        probe = tmp_path / "usr/bin/cscli"
        probe.parent.mkdir(parents=True)
        probe.write_text("")
        _dpkg_status(tmp_path, ("crowdsec", "install ok half-configured"))
        got = [str(e) for e in fresh.errors(cfg_of(CROWDSEC), root=tmp_path)
               if str(e).startswith("crowdsec")]
        assert len(got) == 1
        assert "crowdsec is not fully installed" in got[0] or "package crowdsec is not fully installed" in got[0]
        assert "sudo dpkg --configure -a" in got[0] and "addon-install" not in got[0]
        # a running config that already had it is not held back by it, as for a missing package
        assert not [e for e in fresh.errors(changed(cfg_of(CROWDSEC)), root=tmp_path, running=cfg_of(CROWDSEC))
                    if str(e).startswith("crowdsec")]
    finally:
        importlib.reload(needs)

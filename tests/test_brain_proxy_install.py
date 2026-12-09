"""Squid for the direct-link brain's update proxy — the manifest, the root verb (mask before apt), the CLI,
and the refusal of a NEW direct-link config while squid is missing (console edit, validate, apply; not boot)."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, cli, config, priv, verbs
from swirlgate.addons import BRAIN_PROXY, REGISTRY, ai, install
from swirlgate.apply import ApplyError, Paths
from tests.conftest import EXAMPLE
from tests.test_addons import Runner
from tests.test_apply import FakeModule, Runner as ApplyRunner

DIRECT = (Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml").read_text()


def test_the_manifest_is_squid_with_debians_unit_masked_and_not_on_the_install_page():
    assert BRAIN_PROXY.packages == ("squid",) and BRAIN_PROXY.mask == ("squid.service",)
    assert BRAIN_PROXY.units == ("swirlgate-brain-proxy.service",) and BRAIN_PROXY.source is None
    assert "brain-proxy" not in REGISTRY and all(a is not BRAIN_PROXY for a in REGISTRY.values())
    with pytest.raises(install.AddonError):
        install.install("brain-proxy", Runner())          # not through addon-install NAME


def test_the_verb_masks_squid_before_apt_installs_it_then_enables_and_starts_ours(tmp_path):
    run = Runner()
    out = install.install_brain_proxy(run, tmp_path)
    mask, update, inst = (run.index("systemctl mask squid.service"), run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 update"),
                          run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 install"))
    assert mask < update < inst
    assert run.calls[inst][-2:] == ["--no-install-recommends", "squid"]
    enable = run.calls.index(["systemctl", "enable", "swirlgate-brain-proxy.service"])
    assert enable > inst
    assert run.calls.index(["systemctl", "restart", "swirlgate-brain-proxy.service"]) > enable
    assert out["installed"] is True and "warning" not in out


def test_the_install_writes_nothing_for_apparmor_and_removes_a_line_an_older_version_wrote(tmp_path):
    """Debian's squid profile is disabled and names another path, so a line added there would have no effect."""
    run = Runner()
    install.install_brain_proxy(run, tmp_path)
    local = tmp_path / "etc/apparmor.d/local/usr.sbin.squid"
    assert not local.exists() and not any(c[0] == "apparmor_parser" for c in run.calls)
    local.parent.mkdir(parents=True)
    local.write_text("# Site-specific additions\n# swirlgate: the brain's update proxy reads its rendered config\n"
                     "/run/swirlgate/brain-proxy.conf r,\n/srv/owners/own r,\n")
    install.install_brain_proxy(run, tmp_path)
    assert local.read_text() == "# Site-specific additions\n/srv/owners/own r,\n"


def test_a_failed_mask_installs_nothing(tmp_path):
    run = Runner(fail={"systemctl mask": "Failed"})
    with pytest.raises(install.AddonError, match="masking squid.service failed"):
        install.install_brain_proxy(run, tmp_path)
    assert not any("apt-get" in " ".join(c) for c in run.calls)


def test_a_proxy_that_does_not_start_is_a_warning_not_a_failure(tmp_path):
    out = install.install_brain_proxy(Runner(fail={"systemctl restart": "Cannot assign requested address"}), tmp_path)
    assert out["installed"] is True and "did not start" in out["warning"]


def test_the_root_verb_takes_no_argument_and_is_a_console_verb(tmp_path, capsys):
    v = verbs.VERBS["brain-proxy-install"]
    assert v.args == 0 and v.console and not v.read_only and v.timeout >= 600
    assert verbs.check_args(["brain-proxy-install", "netcat"]) is None
    assert priv.main(["brain-proxy-install"], Paths(tmp_path), Runner()) == 0
    assert json.loads(capsys.readouterr().out)["installed"] is True
    assert priv.main(["brain-proxy-install"], Paths(tmp_path), Runner(fail={"apt-get -q -y -o DPkg::Lock::Timeout=120 install": "E: no"})) == 2
    assert "apt-get install failed" in json.loads(capsys.readouterr().out)["error"]
    assert "brain-proxy-install" in priv.__doc__


def test_the_cli_installs_as_root_and_refuses_a_normal_user(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(install, "install_brain_proxy",
                        lambda run: calls.append(run) or {"installed": True, "versions": {"squid": "6.13-2"}})
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert cli.main(["brain", "proxy-install"]) == 2
    assert "sudo swirlgate brain proxy-install" in capsys.readouterr().err and calls == []
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["brain", "proxy-install"]) == 0
    assert "squid 6.13-2 installed" in capsys.readouterr().out and calls == [apply.system_run]


# --- the refusal ---------------------------------------------------------------------------------------

def test_a_direct_link_with_updates_needs_squid(squid):
    cfg, errors = config.loads(DIRECT)
    assert errors == [] and ai.config_errors(cfg) == []
    squid.on = False
    msgs = [str(e) for e in ai.config_errors(cfg)]
    assert len(msgs) == 1 and msgs[0].startswith("brain.updates: ")
    assert "Add-ons → Brain → Install the update proxy" in msgs[0] and "sudo swirlgate brain proxy-install" in msgs[0]
    off, _ = config.loads(DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdates = false\n'))
    assert ai.config_errors(off) == []
    lan, _ = config.loads(EXAMPLE.read_text() + '\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "192.168.50.7"\n')
    assert ai.config_errors(lan) == []
    # config.validate stays out of it: boot, rollback and reactivate bring back what was accepted
    assert config.validate(cfg) == []


def _running_at(monkeypatch, root, text):
    p = Paths(root)
    if text is not None:
        p.running.parent.mkdir(parents=True, exist_ok=True)
        p.running.write_text(text)
    monkeypatch.setattr(apply, "Paths", lambda: p)


def test_validate_refuses_it(tmp_path, capsys, squid, monkeypatch):
    _running_at(monkeypatch, tmp_path / "box", None)            # a box with no running config yet
    f = tmp_path / "s.toml"
    f.write_text(DIRECT)
    assert cli.main(["validate", str(f)]) == 0
    squid.on = False
    assert cli.main(["validate", str(f)]) == 2
    assert "needs the update proxy" in capsys.readouterr().err


def test_validate_passes_the_running_config_like_apply(tmp_path, capsys, squid, monkeypatch):
    """`validate` of the unchanged running config passes, as apply of the same file does; a changed config that
    newly turns the proxy on is refused."""
    _running_at(monkeypatch, tmp_path / "box", DIRECT)
    squid.on = False
    running = tmp_path / "box/etc/swirlgate/swirlgate.toml"
    assert cli.main(["validate", str(running)]) == 0, capsys.readouterr().err
    other = tmp_path / "s.toml"
    other.write_text(DIRECT + "\n# an unrelated change\n")
    assert cli.main(["validate", str(other)]) == 0
    # a running config that is not a direct link: a new one is refused, as apply refuses it
    _running_at(monkeypatch, tmp_path / "box2", EXAMPLE.read_text())
    assert cli.main(["validate", str(other)]) == 2


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(EXAMPLE.read_text())
    return p


def test_apply_refuses_it_and_boot_does_not(paths, squid):
    squid.on = False
    with pytest.raises(ApplyError, match=r"brain.updates: a direct link with updates = true needs the update proxy"):
        apply.apply(DIRECT, paths, ApplyRunner(), modules=[FakeModule()])
    assert not paths.pending.exists()
    paths.running.write_text(DIRECT)
    assert apply.boot(paths, [FakeModule()]) == []


def test_a_running_direct_link_still_applies_other_changes_without_squid(paths, squid):
    """Only a config that turns the proxy on newly is refused; one that already had it applied still applies other changes."""
    paths.running.write_text(DIRECT)
    squid.on = False
    out = apply.apply(DIRECT + "\n# an unrelated change\n", paths, ApplyRunner(), modules=[FakeModule()])
    assert out["state"] == "pending"
    cfg, _ = config.loads(DIRECT)
    assert ai.config_errors(cfg, running=cfg) == [] and ai.config_errors(cfg) != []


def test_an_owners_own_running_squid_is_not_masked(tmp_path):
    (tmp_path / "usr/sbin").mkdir(parents=True)
    (tmp_path / "usr/sbin/squid").write_text("")

    class Enabled(Runner):
        def __call__(self, argv):
            if argv[:2] == ["systemctl", "is-enabled"]:
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, "enabled\n", "")
            return super().__call__(argv)
    run = Enabled()
    with pytest.raises(install.AddonError, match="already installed"):
        install.install_brain_proxy(run, tmp_path)
    assert not any(c[:2] == ["systemctl", "mask"] for c in run.calls)


def test_boot_renders_the_file_without_squid_and_the_unit_condition_keeps_it_down(paths, squid):
    """A direct link already applied on a box without squid: the file is rendered, squid is not there."""
    from swirlgate.modules import brain_proxy
    squid.on = False
    cfg, _ = config.loads(DIRECT)
    files, _ = apply.render(cfg, [brain_proxy.MODULE], paths.root)
    assert list(files) == [brain_proxy.PATH]


# --- the package upgrade prints a notice ---------------------------------------------------------------

def _box_running(root, text):
    f = root / "etc/swirlgate/swirlgate.toml"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)
    return root


def test_the_upgrade_names_the_missing_squid_and_both_ways_out(tmp_path, squid):
    from swirlgate.modules import brain_proxy
    root = _box_running(tmp_path, DIRECT)
    assert brain_proxy.upgrade_notices(root) == []
    squid.on = False
    [line] = brain_proxy.upgrade_notices(root)
    assert line.startswith("swirlgate: the direct-link brain's update proxy needs squid")
    assert "sudo swirlgate brain proxy-install" in line and "[brain] updates = false" in line


def test_the_upgrade_says_nothing_without_a_proxy_to_run(tmp_path, squid):
    from swirlgate.modules import brain_proxy
    squid.on = False
    assert brain_proxy.upgrade_notices(tmp_path) == []                         # no config at all
    off = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdates = false\n')
    assert brain_proxy.upgrade_notices(_box_running(tmp_path, off)) == []
    assert brain_proxy.upgrade_notices(_box_running(tmp_path, "not = [toml")) == []


def test_postinst_prints_it_and_never_fails_on_it():
    postinst = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    assert "timeout 30 python3 -m swirlgate.modules.brain_proxy --notices 2>/dev/null || true" in postinst


def test_the_upgrade_names_a_registry_that_now_resolves_inside(tmp_path, monkeypatch):
    """A LAN registry in update_https_hosts is refused while it resolves inside, until opted in; the notice names it."""
    from swirlgate.modules import brain_proxy
    asked = []
    monkeypatch.setattr(brain_proxy, "resolve_v4", lambda h: asked.append(h) or (["192.168.40.20"] if h == "reg.example.org"
                                                                               else ["1.1.1.1"]))
    text = DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\nupdate_https_hosts = ["reg.example.org"]\n')
    [line] = brain_proxy.upgrade_notices(_box_running(tmp_path, text))
    assert "now refuses reg.example.org" in line and "192.168.40.20" in line and "update_inside_hosts" in line
    assert asked == ["reg.example.org"]                           # the distributions' own names are not asked
    opted = text.replace('update_https_hosts = ["reg.example.org"]\n',
                         'update_https_hosts = ["reg.example.org"]\nupdate_inside_hosts = ["reg.example.org"]\n')
    assert brain_proxy.upgrade_notices(_box_running(tmp_path, opted)) == []

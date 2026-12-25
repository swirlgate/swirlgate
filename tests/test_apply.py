"""The apply engine against a temp root, fake modules and a recording command runner."""
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from swirlgate import apply, config
from swirlgate.apply import ApplyError, Paths
from swirlgate.modules import journal_export

GOOD = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.168.10.1/24"
zone = "lan"
'''
OTHER = GOOD.replace("192.168.10.1/24", "192.168.20.1/24")


class FakeModule:
    """Renders one file per network under /run/swirlgate plus a netdev per network, keyed on address."""
    name = "fake"

    def validate(self, cfg):
        return []

    def render(self, cfg):
        out = {}
        for n in cfg.networks:
            out[Path(f"/run/swirlgate/{n.name}.conf")] = f"address={n.address}\n"
            out[Path(f"/run/systemd/network/20-swirlgate-br-{n.address.split('.')[2]}.netdev")] = "x\n"
        return out

    def reload(self, changed):
        return [["fake-reload", str(p)] for p in sorted(changed)]


class Runner:
    def __init__(self, fail: dict[str, str] | None = None):
        self.calls: list[list[str]] = []
        self.fail = fail or {}

    def __call__(self, argv):
        self.calls.append(argv)
        for prefix, err in self.fail.items():
            if " ".join(argv).startswith(prefix):
                return subprocess.CompletedProcess(argv, 1, "", err)
        if argv == ["systemctl", "is-active", "crowdsec.service"]:
            # crowdsec_status.status asks the unit first; the shared fake has it running
            return subprocess.CompletedProcess(argv, 0, "active\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def ran(self, prefix: str) -> bool:
        return any(" ".join(a).startswith(prefix) for a in self.calls)


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)          # the box confirmed GOOD earlier
    apply.boot(p, [FakeModule()])
    return p


def read(paths, rel):
    return (paths.root / rel.lstrip("/")).read_text()


def test_boot_renders_running_config(paths):
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"
    assert apply.read_state(paths)["state"] == "idle"


def test_apply_installs_arms_timer_and_waits(paths):
    run = Runner()
    out = apply.apply(OTHER, paths, run, window=30, modules=[FakeModule()])
    assert out["state"] == "pending" and out["failures"] == []
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.20.1/24\n"
    assert paths.running.read_text() == GOOD                  # /etc untouched until confirm
    timer = next(a for a in run.calls if a[0] == "systemd-run")
    assert "--on-active=30s" in timer and timer[-2:] == ["/usr/sbin/swirlgate-priv", "rollback-due"]
    # the timer is armed before anything is reloaded
    assert run.calls.index(timer) < next(i for i, a in enumerate(run.calls) if a[0] == "fake-reload")


def test_apply_forgets_a_failed_rollback_before_arming(paths):
    # a rollback that failed once stays loaded as "failed" and systemd-run refuses the name again
    run = Runner()
    apply.apply(OTHER, paths, run, window=30, modules=[FakeModule()])
    reset = ["systemctl", "reset-failed", "swirlgate-rollback.service", "swirlgate-rollback.timer"]
    timer = next(a for a in run.calls if a[0] == "systemd-run")
    assert reset in run.calls and run.calls.index(reset) < run.calls.index(timer)


def test_stale_netdev_is_deleted_and_reported(paths):
    run = Runner()
    apply.apply(OTHER, paths, run, modules=[FakeModule()])
    assert ["networkctl", "delete", "br-10"] in run.calls
    assert not (paths.root / "run/systemd/network/20-swirlgate-br-10.netdev").exists()


def test_confirm_promotes_and_keeps_history(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    run = Runner()
    apply.confirm(paths, run)
    assert paths.running.read_text() == OTHER
    assert not paths.pending.exists()
    assert len(list(paths.history.glob("*.toml"))) == 1
    assert ["systemctl", "stop", "swirlgate-rollback.timer"] in run.calls
    assert apply.read_state(paths)["state"] == "idle"


def test_rollback_restores_running(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    run = Runner()
    apply.rollback(paths, run, modules=[FakeModule()])
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"
    assert paths.running.read_text() == GOOD
    assert not paths.pending.exists()
    assert run.ran("fake-reload /run/swirlgate/lan.conf")


def test_reboot_before_confirm_boots_the_old_config(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    apply.boot(paths, [FakeModule()])
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"
    apply.boot_state(paths, Runner())
    assert not paths.pending.exists()
    assert apply.read_state(paths)["state"] == "idle"


# --- a reboot during the confirm window ---------------------------

def test_early_boot_leaves_var_lib_alone(paths):
    """swirlgate-render runs before /var/lib/swirlgate is mounted: what it wrote there would be hidden
    under the mount, so it must leave the pending change to boot_state, which runs after the mount."""
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    before = {p: p.read_bytes() for p in paths.state_dir.rglob("*") if p.is_file()}
    apply.boot(paths, [FakeModule()])
    assert {p: p.read_bytes() for p in paths.state_dir.rglob("*") if p.is_file()} == before
    assert apply.read_state(paths)["state"] == "pending"          # boot_state, after the mount, ends it


def test_pending_is_private(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert oct(paths.pending.stat().st_mode & 0o777) == "0o600"


LINK = "etc/systemd/network/10-swirlgate-lan1.link"


def _link(paths, text):
    f = paths.root / LINK
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)


def test_initramfs_follows_the_confirm_not_the_apply(paths):
    """The initramfs is rebuilt at confirm: one rebuilt at apply would keep the cloned MACs of a change that
    was rebooted away."""
    _link(paths, "[Link]\nName=lan1\n")
    run = Runner()
    assert apply.sync_initramfs(paths, run) is None and run.ran("update-initramfs -u")
    run = Runner()
    assert apply.sync_initramfs(paths, run) is None and not run.calls      # stamp matches: nothing
    _link(paths, "[Link]\nMACAddress=02:00:00:00:00:99\nName=lan1\n")    # an apply changed it ...
    apply.apply(OTHER, paths, (run := Runner()), modules=[FakeModule()])
    assert not run.ran("update-initramfs")
    run = Runner()
    apply.confirm(paths, run)                                               # ... the confirm builds it
    assert run.ran("update-initramfs -u")


def test_boot_state_mends_a_stale_initramfs(paths):
    _link(paths, "[Link]\nName=lan1\n")
    apply.sync_initramfs(paths, Runner())
    _link(paths, "[Link]\nMACAddress=02:00:00:00:00:99\nName=lan1\n")    # an apply that was rebooted away
    _link(paths, "[Link]\nName=lan1\n")                                    # boot rendered the confirmed one
    run = Runner()
    assert apply.boot_state(paths, run) == [] and not run.ran("update-initramfs")
    (paths.initramfs_stamp).write_text("something else\n")                 # a box with no/old stamp
    run = Runner()
    apply.boot_state(paths, run)
    assert run.ran("update-initramfs -u")


def test_failed_initramfs_is_reported_and_retried(paths):
    _link(paths, "[Link]\nName=lan1\n")
    out = apply.boot_state(paths, Runner(fail={"update-initramfs": "no space"}))
    assert out and "no space" in out[0] and not paths.initramfs_stamp.exists()
    run = Runner()
    apply.boot_state(paths, run)
    assert run.ran("update-initramfs -u") and paths.initramfs_stamp.exists()


def test_boot_puts_the_confirmed_hostname_back_live(tmp_path):
    from swirlgate.modules import hostname
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text('[system]\nhostname = "box-a"\n' + GOOD)
    (tmp_path / "etc/hostname").write_text("box-b\n")                   # an unconfirmed change wrote it
    run = Runner()
    apply.boot(p, [hostname.MODULE], run)
    assert (tmp_path / "etc/hostname").read_text() == "box-a\n" and [hostname.HELPER] in run.calls
    run = Runner()
    apply.boot(p, [hostname.MODULE], run)
    assert run.calls == []                                                 # unchanged: nothing to do


def feeds_text(allow: str = "[]") -> str:
    return (GOOD + f'[dns]\nallow = {allow}\n[[dns.feed]]\nname = "a"\n'
            'url = "https://lists.example/a"\n')


def test_apply_rebuilds_blocklist_from_caches_no_network(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(feeds_text())
    apply.boot(p, [FakeModule()])
    cache = tmp_path / "var/lib/swirlgate/dns-block/cache/a.names"
    cache.parent.mkdir(parents=True)
    cache.write_text("ads.example.com\ntracker.example.net\n")
    out = tmp_path / "var/lib/swirlgate/dns-block.d/blocklist.conf"
    assert not out.exists()

    run = Runner()
    apply.apply(feeds_text('["tracker.example.net"]'), p, run, modules=[FakeModule()])
    text = out.read_text()
    assert "local=/ads.example.com/" in text and "tracker.example.net" not in text
    assert run.ran("systemctl try-restart swirlgate-dnsmasq")     # the list changed, dnsmasq must reread
    assert not run.ran("systemctl restart swirlgate-dnsmasq")     # and only once


def test_apply_without_dns_changes_leaves_the_blocklist(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(feeds_text())
    apply.boot(p, [FakeModule()])
    cache = tmp_path / "var/lib/swirlgate/dns-block/cache/a.names"
    cache.parent.mkdir(parents=True)
    cache.write_text("ads.example.com\n")
    out = tmp_path / "var/lib/swirlgate/dns-block.d/blocklist.conf"
    apply.apply(feeds_text(), p, Runner(), modules=[FakeModule()])   # first apply: creates it
    apply.confirm(p, Runner())
    written = out.read_text()
    run = Runner()
    apply.apply(feeds_text().replace(".10.1", ".11.1"), p, run, modules=[FakeModule()])  # a non-DNS change
    assert out.read_text() == written
    assert not run.ran("systemctl try-restart")


def test_apply_survives_a_broken_blocklist_state(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(feeds_text())
    apply.boot(p, [FakeModule()])
    (tmp_path / "var/lib/swirlgate/dns-block/state.json").mkdir(parents=True)   # not a file
    run = Runner()
    out = apply.apply(feeds_text('["x.test"]'), p, run, modules=[FakeModule()])
    assert out["state"] == "pending"                       # apply itself is not broken
    assert any("blocklist rebuild" in f for f in out["failures"])
    apply.confirm(p, Runner())                             # and the box is not stuck pending


def test_invalid_config_is_refused_before_anything(paths):
    run = Runner()
    with pytest.raises(ApplyError, match="network\\[0\\].zone"):
        apply.apply(GOOD.replace('zone = "lan"\n', 'zone = "nope"\n', 1).replace(
            '[[zone]]\nname = "lan"', '[[zone]]\nname = "lan"'), paths, run, modules=[FakeModule()])
    assert run.calls == []
    assert apply.read_state(paths)["state"] == "idle"


def test_tool_refusal_is_refused_before_anything(paths):
    class WithNft(FakeModule):
        def render(self, cfg):
            return {**super().render(cfg), Path("/run/swirlgate/nftables.nft"): "broken\n"}
    run = Runner(fail={"nft -c": "syntax error"})
    with pytest.raises(ApplyError, match="nft refused"):
        apply.apply(OTHER, paths, run, modules=[WithNft()])
    assert not run.ran("systemd-run")
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"


def test_timer_failure_applies_nothing(paths):
    run = Runner(fail={"systemd-run": "no systemd"})
    with pytest.raises(ApplyError, match="rollback timer"):
        apply.apply(OTHER, paths, run, modules=[FakeModule()])
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"
    assert not paths.pending.exists()


def test_second_apply_while_pending_is_refused(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    with pytest.raises(ApplyError, match="waiting for confirmation"):
        apply.apply(GOOD, paths, Runner(), modules=[FakeModule()])


def test_confirm_without_pending_is_refused(paths):
    with pytest.raises(ApplyError, match="nothing is waiting"):
        apply.confirm(paths, Runner())


def test_reload_failures_are_reported_not_raised(paths):
    run = Runner(fail={"fake-reload": "boom"})
    out = apply.apply(OTHER, paths, run, modules=[FakeModule()])
    assert out["state"] == "pending" and out["failures"]


def test_removed_firewall_file_drops_the_table(tmp_path):
    cmds = apply.reload_commands({}, set(), {Path("/run/swirlgate/nftables.nft")}, modules=[])
    assert ["nft", "delete", "table", "inet", "swirlgate"] in cmds
    assert ["nft", "destroy", "table", "bridge", "swirlgate"] in cmds
    assert ["nft", "destroy", "table", "netdev", "swirlgate"] in cmds


def test_unchanged_files_are_not_rewritten(paths):
    run = Runner()
    apply.apply(GOOD, paths, run, modules=[FakeModule()])
    assert not run.ran("fake-reload")


def test_only_swirlgate_files_are_cleaned(paths):
    foreign = paths.root / "run/systemd/network/10-other.network"
    foreign.write_text("keep\n")
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert foreign.read_text() == "keep\n"


def test_state_file_is_json(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    s = json.loads(paths.state_file.read_text())
    assert s["state"] == "pending" and s["deadline"] > s["started"]


def test_a_changed_netdev_is_deleted_so_networkd_recreates_it(paths):
    class Netdev(FakeModule):
        def __init__(self, peer):
            self.peer = peer

        def render(self, cfg):
            return {Path("/run/systemd/network/50-swirlgate-wg0.netdev"): f"[WireGuardPeer]\nPublicKey={self.peer}\n"}
    (paths.root / "sys/class/net/wg0").mkdir(parents=True)          # the device exists
    apply.activate(apply._running_config(paths), paths, Runner(), modules=[Netdev("A")])
    run = Runner()
    apply.activate(apply._running_config(paths), paths, run, modules=[Netdev("B")])
    assert run.calls[0] == ["networkctl", "delete", "wg0"]
    run = Runner()
    apply.activate(apply._running_config(paths), paths, run, modules=[Netdev("B")])
    assert ["networkctl", "delete", "wg0"] not in run.calls        # unchanged: left alone


def test_a_new_netdev_file_for_an_existing_device_recreates_it(paths):
    (paths.root / "sys/class/net/wg0").mkdir(parents=True)
    class Netdev(FakeModule):
        def render(self, cfg):
            return {Path("/run/systemd/network/50-swirlgate-wg0.netdev"): "x\n"}
    run = Runner()
    apply.activate(apply._running_config(paths), paths, run, modules=[Netdev()])
    assert run.calls[0] == ["networkctl", "delete", "wg0"]


OUTSIDE = GOOD + '[journal_export]\nurl = "http://192.0.2.10:19532"\n'
UPLOAD = "/run/systemd/journal-upload.conf.d/swirlgate.conf"
DROP_IN = "/run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf"


def test_files_outside_run_swirlgate_are_installed_and_removed_again(tmp_path):
    """The journal uploader's drop-ins: install writes them where systemd reads them, and a later
    apply without the section takes them back off (Paths.managed names them, like the chrony ones)."""
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(GOOD)
    apply.boot(paths, [journal_export.MODULE])
    assert not (paths.root / UPLOAD.lstrip("/")).exists()     # no section: nothing rendered
    apply.apply(OUTSIDE, paths, Runner(), modules=[journal_export.MODULE])
    for rel in (UPLOAD, DROP_IN):
        target = paths.root / rel.lstrip("/")
        assert target.is_file(), rel
        assert target.stat().st_mode & 0o777 == 0o644, rel    # systemd reads it as any other config
    apply.rollback(paths, Runner(), modules=[journal_export.MODULE])
    for rel in (UPLOAD, DROP_IN):
        assert not (paths.root / rel.lstrip("/")).exists(), rel


def test_the_uploader_is_restarted_after_its_drop_ins_change(tmp_path):
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(OUTSIDE)
    run = Runner()
    apply.boot(paths, [journal_export.MODULE])
    apply.apply(OUTSIDE.replace("19532", "19533"), paths, run, modules=[journal_export.MODULE])
    assert ["systemctl", "daemon-reload"] in run.calls
    restart = ["systemctl", "restart", "systemd-journal-upload.service"]
    assert restart in run.calls
    assert run.calls.index(["systemctl", "daemon-reload"]) < run.calls.index(restart)


def test_boot_state_unit_runs_after_the_mount_and_before_the_console():
    repo = Path(__file__).resolve().parent.parent
    unit = (repo / "packaging/systemd/swirlgate-boot-state.service").read_text()
    assert "RequiresMountsFor=/var/lib/swirlgate" in unit and "swirlgate-priv boot-state" in unit
    assert "Before=swirlgate-web.service" in unit and "DefaultDependencies=no" not in unit
    render = (repo / "packaging/systemd/swirlgate-render.service").read_text()
    assert "DefaultDependencies=no" in render                     # early, so it must not touch /var/lib
    assert "swirlgate-boot-state.service" in (repo / "packaging/debian/postinst").read_text()


def test_boot_puts_unclone_ports_back_on_their_own_mac(tmp_path):
    """virtio kept a cloned MAC across a warm reboot: boot restores every port that the
    config does not clone; a cloned one is left to its .link."""
    from swirlgate.modules import network
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD.replace('mac = "02:00:00:00:00:01"', 'mac = "02:00:00:00:00:01"\n')
                         + '[[port]]\nname = "lan2"\nmac = "02:00:00:00:00:02"\nclone_mac = "02:00:00:00:00:99"\n')
    for step in (lambda r: apply.boot(p, [network.MODULE], r), lambda r: apply.boot_state(p, r)):
        run = Runner()
        step(run)
        restores = [c for c in run.calls if c[:2] == ["sh", "-c"] and "PermanentMACAddress" in c[2]]
        assert len(restores) == 1 and "10-swirlgate-lan1.link" in restores[0][2]



def test_reactivate_renders_the_confirmed_config_again(paths):
    """postinst after an upgrade: the confirmed config through the new code, reloaded."""
    run = Runner()
    out = apply.reactivate(paths, run, modules=[FakeModule()])
    assert out == {"state": "idle", "skipped": False, "failures": [], "removed": []}
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.10.1/24\n"


def test_reactivate_leaves_a_pending_change_alone(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    out = apply.reactivate(paths, Runner(), modules=[FakeModule()])
    assert out["skipped"] is True and apply.read_state(paths)["state"] == "pending"
    assert read(paths, "/run/swirlgate/lan.conf") == "address=192.168.20.1/24\n"     # the trial stays


def test_postinst_reactivates_after_an_upgrade():
    repo = Path(__file__).resolve().parent.parent
    assert "swirlgate-priv reactivate" in (repo / "packaging/debian/postinst").read_text()


def _suricata_paths(tmp_path, monkeypatch):
    from swirlgate.modules import suricata
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "suricata.rules").write_text("alert ip any any -> any any (sid:1;)\n")
    monkeypatch.setattr(apply, "SURICATA_INPUTS", (str(rules),))
    monkeypatch.setattr(apply, "SURICATA_RULES", str(rules / "suricata.rules"))
    monkeypatch.setattr(suricata, "LOCAL_RULES", str(tmp_path / "local.rules"))
    return rules, suricata


def test_suricata_is_tested_once_per_change_of_what_it_reads(tmp_path, monkeypatch):
    """`suricata -T` loads every rule and is slow: it runs again only when the rendered file, the rules or the
    binary changed."""
    rules, suricata = _suricata_paths(tmp_path, monkeypatch)
    stamp = tmp_path / "suricata-checked"
    run = Runner()
    tests = lambda: sum(1 for a in run.calls if a[:2] == ["suricata", "-T"])
    apply.check({suricata.PATH: "a"}, run, stamp=stamp)
    apply.check({suricata.PATH: "a"}, run, stamp=stamp)
    assert tests() == 1
    apply.check({suricata.PATH: "b"}, run, stamp=stamp)           # the rendered file changed
    assert tests() == 2
    (rules / "suricata.rules").write_text("alert ip any any -> any any (sid:2;)\n")   # an update
    apply.check({suricata.PATH: "b"}, run, stamp=stamp)
    assert tests() == 3
    local = Path(suricata.LOCAL_RULES)
    os.utime(local, (1, 1))                                        # the unit's touch at every start
    apply.check({suricata.PATH: "b"}, run, stamp=stamp)
    assert tests() == 3
    local.write_text("alert ip any any -> any any (sid:9;)\n")    # a local rule: test again
    apply.check({suricata.PATH: "b"}, run, stamp=stamp)
    assert tests() == 4
    apply.check({suricata.PATH: "b"}, run)                         # no stamp: always tested
    assert tests() == 5


def test_the_suricata_test_gets_the_same_overrides_as_the_unit(tmp_path, monkeypatch):
    """`suricata -T` runs with HOME_NET and the exception policies the unit will pass, and a change of the
    policies tests again."""
    _, suricata = _suricata_paths(tmp_path, monkeypatch)
    stamp = tmp_path / "suricata-checked"
    run = Runner()
    env = lambda pol: {suricata.PATH: "a", suricata.ENV: f"HOME_NET=[192.0.2.0/24]\nCAPTURE=-q 0\nEXCEPTIONS={pol}\n"}
    apply.check(env("--set stream.midstream-policy=pass-flow --set stream.memcap-policy=pass-flow"), run, stamp=stamp)
    argv = next(a for a in run.calls if a[:2] == ["suricata", "-T"])
    assert argv[-4:] == ["--set", "stream.midstream-policy=pass-flow", "--set", "stream.memcap-policy=pass-flow"]
    assert "vars.address-groups.HOME_NET=[192.0.2.0/24]" in argv
    apply.check(env("--set stream.midstream-policy=pass-flow --set stream.memcap-policy=pass-flow"), run, stamp=stamp)
    assert sum(1 for a in run.calls if a[:2] == ["suricata", "-T"]) == 1
    apply.check(env("--set stream.midstream-policy=drop-flow"), run, stamp=stamp)
    assert sum(1 for a in run.calls if a[:2] == ["suricata", "-T"]) == 2


def test_the_suricata_test_logs_into_a_directory_of_its_own(tmp_path, monkeypatch):
    """Not into the engine's log directory, which holds the live logs and whatever its user planted there."""
    _, suricata = _suricata_paths(tmp_path, monkeypatch)
    seen = {}

    def run(argv):
        if "-T" in argv:
            seen["dir"] = Path(argv[argv.index("-l") + 1])
            seen["empty"] = seen["dir"].is_dir() and not list(seen["dir"].iterdir())
            seen["include"] = Path(argv[argv.index("--include") + 1]).read_text()
        return subprocess.CompletedProcess(argv, 0, "", "")
    apply.check({suricata.PATH: "a"}, run)
    assert seen["empty"] and seen["include"] == "a"
    assert seen["dir"] != Path("/var/log/suricata") and not seen["dir"].exists()        # gone after the test


def test_the_suricata_test_runs_as_the_engines_user(tmp_path, monkeypatch):
    """The rules are the unprivileged updater's: a dataset rule has the test write a file."""
    _, suricata = _suricata_paths(tmp_path, monkeypatch)
    local = Path(suricata.LOCAL_RULES)
    local.write_text("")
    local.chmod(0o600)
    monkeypatch.setattr(apply.pwd, "getpwnam",
                        lambda name: {"suricata": SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())}[name])
    seen = {}

    def run(argv):
        if "-T" in argv:
            f, logs = (Path(argv[argv.index(x) + 1]) for x in ("--include", "-l"))
            seen.update(argv=argv, modes=[p.stat().st_mode & 0o777 for p in (f.parent, f, logs, local)],
                        beside=sorted(p.name for p in f.parent.iterdir()))
        return subprocess.CompletedProcess(argv, seen.get("code", 0), "", "")
    apply.check({suricata.PATH: "a"}, run)
    assert seen["argv"][:9] == ["setpriv", "--reuid=suricata", "--regid=suricata", "--clear-groups", "--no-new-privs",
                                "--bounding-set=-all", "--inh-caps=-all", "suricata", "-T"]
    assert seen["modes"] == [0o711, 0o644, 0o700, 0o644]
    assert seen["beside"] == ["log", "suricata.yaml"]              # no other rendered file is in its reach
    seen["code"] = 127
    with pytest.raises(ApplyError, match="not installed"):
        apply.check({suricata.PATH: "a"}, run)


def test_a_suricata_test_that_never_ends_is_a_refusal(tmp_path, monkeypatch):
    _, suricata = _suricata_paths(tmp_path, monkeypatch)

    def run(argv):
        raise subprocess.TimeoutExpired(argv, 1)
    with pytest.raises(ApplyError, match="did not finish"):
        apply.check({suricata.PATH: "a"}, run)


def test_a_pipe_in_place_of_the_ruleset_is_refused_at_once(tmp_path, monkeypatch):
    """Suricata would wait for it until the time limit, longer than the console waits for an apply."""
    rules, suricata = _suricata_paths(tmp_path, monkeypatch)
    f, run = rules / "suricata.rules", Runner()
    f.unlink()
    os.mkfifo(f)
    with pytest.raises(ApplyError, match="is not a file.*swirlgate-suricata-update.service"):
        apply.check({suricata.PATH: "a"}, run)
    assert not run.calls
    f.unlink()                                  # none at all is Suricata's to report
    apply.check({suricata.PATH: "a"}, run)
    assert run.calls


def test_a_refused_suricata_test_is_not_remembered(tmp_path, monkeypatch):
    _, suricata = _suricata_paths(tmp_path, monkeypatch)
    stamp = tmp_path / "suricata-checked"
    with pytest.raises(ApplyError):
        apply.check({suricata.PATH: "a"}, Runner({"suricata -T": "bad rule"}), stamp=stamp)
    assert not stamp.exists()


def test_apply_checks_once_and_restarts_the_countdown_after_the_install(paths, monkeypatch):
    """apply checks once (not again in activate) and the confirm window starts after the install, so the
    restarts do not eat into it."""
    clock = iter(range(1000, 2000, 7))
    monkeypatch.setattr(apply.time, "time", lambda: next(clock))
    checks = []
    real = apply.check
    monkeypatch.setattr(apply, "check", lambda *a, **k: checks.append(1) or real(*a, **k))
    seen = []
    real_progress = apply._progress_writer

    def writer(p):
        w = real_progress(p)
        def both(step, detail=""):
            w(step, detail)
            seen.append((step, json.loads(p.progress.read_text())["step"]))
        return both
    monkeypatch.setattr(apply, "_progress_writer", writer)
    run = Runner()
    out = apply.apply(OTHER, paths, run, modules=[FakeModule()])
    assert len(checks) == 1
    assert ["systemctl", "restart", "swirlgate-rollback.timer"] in run.calls
    st = apply.read_state(paths)
    assert out["deadline"] == st["deadline"] and st["deadline"] - st["started"] > apply.DEFAULT_WINDOW
    assert [s for s, _ in seen][:2] == ["check", "install"] and ("restart", "restart") in seen
    assert not paths.progress.exists()                               # gone once apply returns


def test_only_suricatas_own_file_is_given_to_suricata(tmp_path, monkeypatch):
    """CrowdSec's acquisition file is also called suricata.yaml: it must not be tested with `suricata -T`,
    which is the slowest step of an apply."""
    _, suricata = _suricata_paths(tmp_path, monkeypatch)
    run = Runner()
    apply.check({suricata.PATH: "a", Path("/run/swirlgate/crowdsec/acquis.d/suricata.yaml"): "source: file\n"},
                run, stamp=tmp_path / "stamp")
    assert sum(1 for a in run.calls if a[:2] == ["suricata", "-T"]) == 1


class FakeSuricata:
    """swirlgate's Suricata files: the rendered config stays the same, the disable list follows the
    network address (a stand-in for a changed [suricata] disable), as in modules/suricata.py."""
    name = "fake-suricata"
    TUNING = Path("/run/swirlgate/fake-disable.conf")

    def validate(self, cfg):
        return []

    def render(self, cfg):
        from swirlgate.modules import suricata
        return {suricata.PATH: "suricata: same\n", suricata.ENV: "HOME_NET=[192.168.0.0/16]\n",
                self.TUNING: f"{cfg.networks[0].address}\n"}

    def reload(self, changed):
        from swirlgate.modules import suricata
        return [["systemctl", "start", suricata.UPDATE_UNIT]] if self.TUNING in changed else []


class RebuildRunner(Runner):
    """The update unit rewrites the rules, as suricata-update does."""
    def __init__(self, rules, fail=None):
        super().__init__(fail)
        self.rules = rules

    def __call__(self, argv):
        from swirlgate.modules import suricata
        if argv == ["systemctl", "start", suricata.UPDATE_UNIT]:
            self.rules.write_text(self.rules.read_text() + f"# rebuilt {len(self.calls)}\n")
        return super().__call__(argv)


def test_a_rules_rebuild_apply_started_is_not_tested_again(paths, tmp_path, monkeypatch):
    """A disable list change costs three full rule loads: the check, the rebuild (suricata-update tests it)
    and the engine's reload. The next apply's check must not add a fourth against the ruleset the engine
    has just loaded."""
    rules, _ = _suricata_paths(tmp_path, monkeypatch)
    mods = [FakeModule(), FakeSuricata()]
    run = RebuildRunner(rules / "suricata.rules")
    tests = lambda: sum(1 for a in run.calls if a[:2] == ["suricata", "-T"])
    cfg = config.loads(OTHER)[0]
    apply.activate(cfg, paths, run, mods)
    assert tests() == 1 and run.ran("systemctl start swirlgate-suricata-update.service")
    files, _ = apply.render(cfg, mods, paths.root)
    apply.check(files, run, stamp=paths.suricata_checked)
    assert tests() == 1
    (rules / "suricata.rules").write_text("alert ip any any -> any any (sid:3;)\n")   # the timer's update
    apply.check(files, run, stamp=paths.suricata_checked)
    assert tests() == 2


def test_a_failed_rules_rebuild_leaves_the_stamp(paths, tmp_path, monkeypatch):
    rules, _ = _suricata_paths(tmp_path, monkeypatch)
    mods = [FakeModule(), FakeSuricata()]
    run = RebuildRunner(rules / "suricata.rules", {"systemctl start swirlgate-suricata-update": "no"})
    tests = lambda: sum(1 for a in run.calls if a[:2] == ["suricata", "-T"])
    cfg = config.loads(OTHER)[0]
    failures = apply.activate(cfg, paths, run, mods)
    assert any("swirlgate-suricata-update" in f for f in failures)
    files, _ = apply.render(cfg, mods, paths.root)
    apply.check(files, run, stamp=paths.suricata_checked)
    assert tests() == 2


def test_a_rules_rebuild_shows_its_own_step(paths, tmp_path, monkeypatch):
    rules, _ = _suricata_paths(tmp_path, monkeypatch)
    steps = []
    apply.activate(config.loads(OTHER)[0], paths, RebuildRunner(rules / "suricata.rules"),
                   [FakeModule(), FakeSuricata()], progress=lambda *a: steps.append(a))
    assert ("suricata-rules",) in steps
    assert not any("swirlgate-suricata-update.service" in a for s in steps for a in s)


def test_a_failed_engine_restart_leaves_the_stamp(paths, tmp_path, monkeypatch):
    """The rendered file changed too and the engine did not come back: the new rules and that file
    were never loaded together, so the next apply tests them."""
    rules, suricata = _suricata_paths(tmp_path, monkeypatch)

    class NewFile(FakeSuricata):
        def render(self, cfg):
            out = super().render(cfg)
            out[suricata.PATH] = f"suricata: {cfg.networks[0].address}\n"
            return out

        def reload(self, changed):
            return super().reload(changed) + [["systemctl", "restart", suricata.UNIT]]

    mods = [FakeModule(), NewFile()]
    run = RebuildRunner(rules / "suricata.rules", {"systemctl restart swirlgate-suricata.service": "no"})
    tests = lambda: sum(1 for a in run.calls if a[:2] == ["suricata", "-T"])
    cfg = config.loads(OTHER)[0]
    apply.activate(cfg, paths, run, mods)
    files, _ = apply.render(cfg, mods, paths.root)
    apply.check(files, run, stamp=paths.suricata_checked)
    assert tests() == 2


def _spy_emit(monkeypatch):
    from swirlgate import notify
    sent = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: sent.append(a) or True)
    return sent


def test_the_timers_rollback_after_the_deadline_emits_a_system_warning(paths, monkeypatch):
    # what `swirlgate-priv rollback-due` does when nobody confirmed and the deadline passed
    sent = _spy_emit(monkeypatch)
    apply.apply(OTHER, paths, Runner(), window=30, modules=[FakeModule()])
    deadline = apply.read_state(paths)["deadline"]
    monkeypatch.setattr(apply.time, "time", lambda: deadline + 1)
    assert apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)["state"] == "idle"
    assert len(sent) == 1
    event, severity, title, text = sent[0]
    assert (event, severity) == ("system", "warn")
    assert "rolled back" in title.lower() and "not confirmed" in text


def test_a_persons_rollback_emits_nothing(paths, monkeypatch):
    sent = _spy_emit(monkeypatch)
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    apply.rollback(paths, Runner(), modules=[FakeModule()])
    assert sent == []


def test_a_timer_rollback_that_stands_down_emits_nothing(paths, monkeypatch):
    sent = _spy_emit(monkeypatch)
    apply.apply(OTHER, paths, Runner(), window=300, modules=[FakeModule()])
    assert apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)["skipped"]
    apply.rollback(paths, Runner(), modules=[FakeModule()])                 # nothing pending now
    assert apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)["skipped"]
    assert sent == []


def test_an_apply_keeps_the_egress_record_and_its_lock(paths):
    """The egress chains' ifindex record is no rendered file: the sweep of /run/swirlgate must not delete it
    (on a no-op apply either), or doctor actions-sync would fail on a chain that is still bound."""
    from swirlgate import egress
    record, lock = paths.real(egress.BOUND), paths.real(egress.LOCK)
    record.write_text('{"lan3": 4}\n')
    lock.write_text("")
    writing = record.parent / f".{record.name}.k3j9x.tmp"     # fsio.atomic_write's temp file, mid-write
    writing.write_text("{}")
    stray = paths.real(Path("/run/swirlgate/egress-bound.json.old"))
    stray.write_text("not ours to keep\n")
    run = Runner()
    apply.apply(GOOD, paths, run, modules=[FakeModule()])          # the running config again: a no-op
    assert record.read_text() == '{"lan3": 4}\n' and lock.exists() and writing.exists()
    apply.confirm(paths, run)
    assert record.read_text() == '{"lan3": 4}\n'
    apply.apply(OTHER, paths, run, modules=[FakeModule()])         # a change, then its rollback
    apply.rollback(paths, run, modules=[FakeModule()])
    assert record.read_text() == '{"lan3": 4}\n' and lock.exists()
    assert not stray.exists()                                      # the exemption is those names only


@pytest.mark.parametrize("path", ["automatic rollback", "boot", "reactivate"])
def test_every_install_path_keeps_the_egress_record(paths, monkeypatch, path):
    """Apply, a hand rollback, the timer's rollback and boot all run install()."""
    from swirlgate import egress
    record = paths.real(egress.BOUND)
    record.write_text('{"lan3": 4}\n')
    if path == "automatic rollback":
        _spy_emit(monkeypatch)
        apply.apply(OTHER, paths, Runner(), window=30, modules=[FakeModule()])
        deadline = apply.read_state(paths)["deadline"]
        monkeypatch.setattr(apply.time, "time", lambda: deadline + 1)
        assert apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)["state"] == "idle"
    elif path == "boot":
        apply.boot(paths, [FakeModule()])
    else:
        apply.reactivate(paths, Runner(), modules=[FakeModule()])
    assert record.read_text() == '{"lan3": 4}\n'


def test_swirlgate_rollback_with_nothing_pending_says_so_and_changes_nothing(paths, monkeypatch, capsys):
    """With nothing on trial `swirlgate rollback` is refused like `confirm` (rc 2): a person undoing a
    confirmed change must not believe it undone."""
    from swirlgate import cli, priv
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)            # the console's database is not in play here

    class Here(Paths):
        def __init__(self, *a, **k):
            super().__init__(paths.root)
    monkeypatch.setattr(apply, "Paths", Here)
    called = []
    monkeypatch.setattr(apply, "rollback", lambda *a, **k: called.append(a) or {"failures": []})
    assert cli.main(["rollback"]) == 2
    err = capsys.readouterr().err
    assert "nothing is waiting for confirmation, so there is nothing to roll back" in err
    assert "/var/lib/swirlgate/history" in err and called == []
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])             # a change on trial: it rolls back
    assert cli.main(["rollback"]) == 0 and len(called) == 1
    assert "the change on trial was rolled back" in capsys.readouterr().out


def test_swirlgate_rollback_still_recovers_a_pending_state_whose_file_is_gone(paths, monkeypatch):
    from swirlgate import cli, priv
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)

    class Here(Paths):
        def __init__(self, *a, **k):
            super().__init__(paths.root)
    monkeypatch.setattr(apply, "Paths", Here)
    called = []
    monkeypatch.setattr(apply, "rollback", lambda *a, **k: called.append(a) or {"failures": []})
    monkeypatch.setattr(apply, "read_state", lambda p: {"state": "pending"})
    assert not paths.pending.exists() and cli.main(["rollback"]) == 0 and len(called) == 1


def test_a_new_quarantine_forgets_the_neighbour_entries_of_that_mac_at_once(paths):
    """An impersonator put in [[quarantine]] would keep the brain's address in the box's neighbour table
    until the entry expires. The apply that quarantines a MAC newly flushes its entries; a quarantine
    already running is left alone."""
    mac = "02:00:5e:00:53:f1"
    table = json.dumps([{"dst": "192.168.10.9", "dev": "br-lan", "lladdr": mac, "state": ["REACHABLE"]},
                        {"dst": "192.168.10.8", "dev": "br-lan", "lladdr": "02:00:5e:00:53:08", "state": ["STALE"]}])

    class Neigh(Runner):
        def __call__(self, argv):
            if argv[:3] == ["ip", "-j", "neigh"]:
                self.calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, table, "")
            return super().__call__(argv)
    text = GOOD + f'\n[[quarantine]]\nmac = "{mac}"\nname = "framer"\n'
    run = Neigh()
    apply.apply(text, paths, run, window=30, modules=[FakeModule()])
    assert ["ip", "neigh", "del", "192.168.10.9", "dev", "br-lan"] in run.calls
    assert not run.ran("ip neigh del 192.168.10.8")
    apply.confirm(paths, Runner())
    again = Neigh()
    apply.apply(text.replace("192.168.10.1/24", "192.168.30.1/24"), paths, again, window=30, modules=[FakeModule()])
    assert not again.ran("ip -j neigh") and not again.ran("ip neigh del")


@pytest.mark.parametrize("name", ["suricata-severe.json", "suricata-severe.json.lock", "crowdsec-capi.json"])
def test_an_apply_keeps_the_severe_index_its_lock_and_the_capi_answer(paths, name):
    """The brain's Suricata severity-1 index (and its lock) is no rendered file: the sweep of /run/swirlgate
    must not delete it on any apply (a no-op too). The CrowdSec Central API answer the page keeps likewise."""
    kept = paths.real(Path("/run/swirlgate") / name)
    kept.parent.mkdir(parents=True, exist_ok=True)
    kept.write_text('{"kept": true}\n')
    writing = kept.parent / f"{name}.tmp"
    writing.write_text("{}")
    run = Runner()
    apply.apply(GOOD, paths, run, modules=[FakeModule()])          # the running config again: a no-op
    assert kept.read_text() == '{"kept": true}\n' and writing.exists()
    apply.confirm(paths, run)
    apply.apply(OTHER, paths, run, modules=[FakeModule()])
    apply.rollback(paths, run, modules=[FakeModule()])
    assert kept.read_text() == '{"kept": true}\n'


# --- the MAC rules never stop the running config ------------------------------------

MAC_RULE_CASES = {
    "quarantine broadcast": ('\n[[quarantine]]\nname = "q1"\nmac = "ff:ff:ff:ff:ff:ff"\n', "quarantine[0].mac"),
    "quarantine zero": ('\n[[quarantine]]\nname = "q1"\nmac = "00:00:00:00:00:00"\n', "quarantine[0].mac"),
    "host multicast": ('\n[dhcp.lan]\nstart = 100\nlimit = 150\nlease = "12h"\n'
                       '\n[[host]]\nname = "h1"\nmac = "01:00:5e:00:00:fb"\nip = "192.168.10.50"\n', "host[0].mac"),
    "protected multicast": ('\n[actions]\nprotected = ["33:33:00:00:00:01"]\n', "actions.protected"),
    "testers multicast": ('\n[actions]\ntesters = ["03:00:00:00:00:01"]\n', "actions.testers"),
    "port multicast": (None, "port[0].mac"),
    "quarantine of wake_mac": ('\n[brain]\nlink = "lan"\nnetwork = "lan"\naddress = "192.168.10.9"\n'
                               'wake_mac = "02:00:00:00:b2:02"\n'
                               '\n[brain.model]\napi = "openai"\nurl = "http://192.168.10.9:8081/v1"\nmodel = "m"\n'
                               '\n[[quarantine]]\nname = "q1"\nmac = "02:00:00:00:b2:02"\n', "quarantine[0].mac"),
}


def _mac_rule_text(case):
    extra, _ = MAC_RULE_CASES[case]
    if extra is None:
        return GOOD.replace('mac = "02:00:00:00:00:01"', 'mac = "01:00:5e:00:00:01"')
    return GOOD + extra


@pytest.mark.parametrize("case", sorted(MAC_RULE_CASES))
def test_a_running_config_that_breaks_a_newer_mac_rule_still_boots_reactivates_and_rolls_back(paths, monkeypatch, case):
    """A confirmed config that breaks one of the MAC rules (checked only when a config is newly submitted)
    must still be the running config: boot renders it, reactivate (the postinst's) and a rollback to it work."""
    from swirlgate import config
    monkeypatch.setattr("swirlgate.addons.ai.installed", lambda root=None: True)
    text = _mac_rule_text(case)
    assert config.loads(text)[1] == []                      # validate (boot, rollback, reactivate) takes it
    paths.running.write_text(text)
    apply.record_confirmed(paths, text)
    apply.boot(paths, [FakeModule()])
    apply.reactivate(paths, Runner(), modules=[FakeModule()])
    apply.apply(text + "\n# a comment\n", paths, Runner(),
                modules=[FakeModule()])                     # a new config that keeps the same entry: let through
    apply.rollback(paths, Runner(), modules=[FakeModule()])
    assert paths.running.read_text() == text


@pytest.mark.parametrize("case", sorted(MAC_RULE_CASES))
def test_the_same_entry_in_a_new_config_is_refused_with_the_rules_message(paths, monkeypatch, case):
    from swirlgate import config
    monkeypatch.setattr("swirlgate.addons.ai.installed", lambda root=None: True)
    text, where = _mac_rule_text(case), MAC_RULE_CASES[case][1]
    cfg, errs = config.loads(text)
    new = config.new_mac_errors(cfg)
    assert errs == [] and [e.path for e in new] == [where]
    with pytest.raises(apply.ApplyError) as e:
        apply.apply(text, paths, Runner(), modules=[FakeModule()])
    assert where in str(e.value) and new[0].message in str(e.value)


# --- the sweep never walks into the btrfs top level, a mount point or a symlinked directory -------

def _tree(root: Path, rel: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("x")
    return p


def test_the_top_level_mount_point_is_outside_the_swept_tree(tmp_path):
    from swirlgate import snapshots
    assert not snapshots.TOP_MOUNT.startswith("/run/swirlgate/")
    root = tmp_path
    for rel in ("@rootfs/usr/bin/ls", "@snapshots/1/snapshot/etc/passwd"):
        _tree(root, snapshots.TOP_MOUNT.lstrip("/") + "/" + rel)
    _tree(root, "run/swirlgate/rendered.conf")
    managed = Paths(root=root).managed()
    assert not [p for p in managed if snapshots.TOP_MOUNT.lstrip("/") in str(p)]
    assert root / "run/swirlgate/rendered.conf" in managed


def test_no_file_under_a_symlinked_directory_is_listed(tmp_path):
    outside = _tree(tmp_path, "srv/precious/file")
    _tree(tmp_path, "run/swirlgate/rendered.conf")
    (tmp_path / "run/swirlgate/link").symlink_to(outside.parent)
    managed = Paths(root=tmp_path).managed()
    assert not [p for p in managed if "precious" in str(p) or str(p).endswith("/link/file")]


def test_no_file_inside_a_mount_point_is_listed_with_ismount_patched(tmp_path, monkeypatch):
    """os.path.ismount patched: a btrfs top level left mounted at /run/swirlgate/btrfs-top, and any other
    mount below /run/swirlgate."""
    import os
    for rel in ("run/swirlgate/btrfs-top/@rootfs/usr/bin/ls", "run/swirlgate/other-mount/f", "run/swirlgate/x.conf"):
        _tree(tmp_path, rel)
    mounts = {str(tmp_path / "run/swirlgate/btrfs-top"), str(tmp_path / "run/swirlgate/other-mount")}
    real = os.path.ismount
    monkeypatch.setattr(apply.os.path, "ismount", lambda p: str(p) in mounts or real(p))
    managed = Paths(root=tmp_path).managed()
    assert [p for p in managed if "/run/swirlgate/" in str(p)] == [tmp_path / "run/swirlgate/x.conf"]


def test_no_file_inside_a_real_mount_point_is_listed(tmp_path):
    """A real tmpfs mounted at run/swirlgate/btrfs-top in a private user and mount namespace (unshare -rm)."""
    import shutil
    import subprocess
    import sys
    if shutil.which("unshare") is None:
        pytest.skip("no unshare")
    _tree(tmp_path, "run/swirlgate/x.conf")
    (tmp_path / "run/swirlgate/btrfs-top").mkdir()
    code = ("import sys; from pathlib import Path; from swirlgate.apply import Paths; r = Path(sys.argv[1]); "
            "(r / 'run/swirlgate/btrfs-top/@rootfs').mkdir(); (r / 'run/swirlgate/btrfs-top/@rootfs/f').write_text('x'); "
            "print(sorted(str(p.relative_to(r)) for p in Paths(root=r).managed() if '/run/swirlgate' in '/' + str(p.relative_to(r))))")
    cp = subprocess.run(["unshare", "-rm", "sh", "-c",
                         f'mount -t tmpfs none "$1/run/swirlgate/btrfs-top" && exec {sys.executable} -c "$0" "$1"',
                         code, str(tmp_path)], capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
    if cp.returncode != 0 and "Operation not permitted" in cp.stderr:
        pytest.skip(f"unshare not permitted here: {cp.stderr.strip()[:100]}")
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.strip() == "['run/swirlgate/x.conf']"

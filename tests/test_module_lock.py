"""[system] module_lock: the rendered list, the unit that loads it and locks the kernel, and what the list has to hold."""
import re
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, module_lock
from swirlgate.config import Config
from swirlgate.modules import all_modules
from swirlgate.modules import module_lock as renderer

REPO = Path(__file__).resolve().parent.parent
RELEASE = "6.12.0-test"
LISTED = {name for _, names in renderer.MODULES for name in names}


def box(tmp_path, *, state="0", modules=True, listed="# a comment\nnf_tables\nwireguard\n") -> Path:
    (tmp_path / "proc/sys/kernel").mkdir(parents=True)
    (tmp_path / "proc/sys/kernel/modules_disabled").write_text(f"{state}\n")
    (tmp_path / "run/swirlgate").mkdir(parents=True)
    if listed is not None:
        (tmp_path / "run/swirlgate/module-lock").write_text(listed)
    if modules:
        (tmp_path / "lib/modules" / RELEASE).mkdir(parents=True)
        (tmp_path / "lib/modules" / RELEASE / "modules.dep").write_text("")
    return tmp_path


class Modprobe:
    def __init__(self, root, answers=None):
        self.root, self.answers, self.asked = root, answers or {}, []

    def __call__(self, argv):
        assert argv[:3] == ["modprobe", "-q", "--"]
        assert module_lock.locked(self.root) is False            # everything is asked for before the lock closes
        self.asked.append(argv[3])
        code, err = self.answers.get(argv[3], (0, ""))
        return subprocess.CompletedProcess(argv, code, "", err)


def test_the_setting_is_off_by_default_and_the_default_stays_out_of_the_file():
    cfg, errors = config.loads("[system]\n")
    assert not errors and cfg.system.module_lock is False
    assert "module_lock" not in config.dumps(cfg)
    off, errors = config.loads("[system]\nmodule_lock = false\n")
    assert not errors and "module_lock" not in config.dumps(off)
    on, errors = config.loads("[system]\nmodule_lock = true\n")
    assert not errors and on.system.module_lock is True
    assert config.loads(config.dumps(on))[0].system.module_lock is True


def test_only_true_or_false_is_taken():
    assert [str(e) for e in config.loads('[system]\nmodule_lock = "yes"\n')[1]] == ["system.module_lock: true or false"]
    cfg = Config()
    cfg.system.module_lock = "yes"
    assert any(e.path == "system.module_lock" for e in config.validate(cfg))


def test_the_list_is_rendered_only_while_the_setting_is_on():
    cfg = Config()
    assert renderer.MODULE.render(cfg) == {}
    cfg.system.module_lock = True
    text = renderer.MODULE.render(cfg)[module_lock.LIST]
    assert set(module_lock.names(text)) == LISTED


def test_a_change_of_the_list_restarts_the_unit_after_every_other_reload():
    assert renderer.MODULE.reload({module_lock.LIST}) == [["systemctl", "restart", "swirlgate-module-lock.service"]]
    assert renderer.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []
    assert all_modules()[-1].name == "module_lock"


def test_the_list_is_loaded_and_then_the_lock_closes(tmp_path):
    root = box(tmp_path)
    run = Modprobe(root)
    assert module_lock.lock(root, run, RELEASE) == 0
    assert run.asked == ["nf_tables", "wireguard"] and module_lock.locked(root) is True


def test_a_module_that_is_not_there_or_does_not_load_is_skipped_and_named(tmp_path, capsys):
    root = box(tmp_path, listed="gone\naes\nlast\n")
    run = Modprobe(root, {"gone": (1, ""), "aes": (1, "modprobe: ERROR: could not insert 'aes': No such device\n")})
    assert module_lock.lock(root, run, RELEASE) == 0
    assert run.asked == ["gone", "aes", "last"] and module_lock.locked(root) is True
    out = capsys.readouterr().out
    assert "not a module of this kernel, skipped: gone\n" in out and "aes (modprobe: ERROR: could not insert" in out


def test_a_module_that_gives_no_answer_does_not_keep_the_lock_open(tmp_path, capsys):
    root = box(tmp_path)

    def run(argv):
        raise subprocess.TimeoutExpired(argv, 30)
    assert module_lock.lock(root, run, RELEASE) == 0 and module_lock.locked(root) is True
    assert "nf_tables (no answer)" in capsys.readouterr().out


@pytest.mark.parametrize("kwargs, said", [({"modules": False}, f"/lib/modules/{RELEASE} is not there"),
                                          ({"listed": None}, "the list of modules cannot be read")])
def test_the_lock_stays_open_when_nothing_could_be_loaded_first(tmp_path, capsys, kwargs, said):
    root = box(tmp_path, **kwargs)
    run = Modprobe(root)
    assert module_lock.lock(root, run, RELEASE) == 1
    assert run.asked == [] and module_lock.locked(root) is False and said in capsys.readouterr().err


def test_without_modprobe_the_lock_stays_open(tmp_path):
    root = box(tmp_path)

    def run(argv):
        raise FileNotFoundError
    assert module_lock.lock(root, run, RELEASE) == 1 and module_lock.locked(root) is False


def test_a_locked_kernel_is_left_as_it_is(tmp_path):
    root = box(tmp_path, state="1")

    def run(argv):
        raise AssertionError("nothing can be loaded any more")
    assert module_lock.lock(root, run, RELEASE) == 0


def test_a_kernel_that_does_not_say_is_neither_locked_nor_open(tmp_path):
    assert module_lock.locked(tmp_path) is None


def test_the_unit_runs_late_only_with_the_setting_and_may_do_nothing_but_load():
    unit = (REPO / "packaging/systemd/swirlgate-module-lock.service").read_text()
    lines = unit.splitlines()
    after = {u for line in lines if line.startswith("After=") for u in line.removeprefix("After=").split()}
    assert f"ConditionPathExists={module_lock.LIST}" in lines and "Type=oneshot" in lines
    assert "ExecStart=/usr/bin/python3 -I -m swirlgate.module_lock" in lines
    assert "CapabilityBoundingSet=CAP_SYS_MODULE" in lines
    # either of the two would keep the unit from its work
    assert not [line for line in lines if line.startswith(("ProtectKernelModules=", "ProtectKernelTunables="))]
    from swirlgate.addons import REGISTRY
    addons = {u for a in REGISTRY.values() for u in a.units if u.endswith(".service")}
    assert {"network-online.target", "swirlgate-boot-state.service"} | addons <= after, addons - after


def test_the_unit_is_enabled_and_an_older_version_does_not_keep_it():
    assert "systemctl enable swirlgate-module-lock.service" in (REPO / "packaging/debian/postinst").read_text()
    prerm = (REPO / "packaging/debian/prerm").read_text()
    assert 'lt 0.0.69~~; then\n    systemctl disable --now swirlgate-module-lock.service' in prerm


# What an expression of the rulesets makes the kernel load. An expression that is part of nf_tables itself is not here.
NEEDS = {r"\bct (state|status|mark)\b": "nft_ct", r"\bct count\b": "nft_connlimit", r"\blimit rate\b": "nft_limit",
         r"\blog prefix\b": "nft_log", r"\breject\b": "nft_reject_inet", r"\bfib \w+": "nft_fib_inet",
         r"\bmasquerade\b": "nft_masq", r"\bredirect to\b": "nft_redir", r"\bdnat (ip )?to\b": "nft_nat",
         r"\btype nat hook\b": "nft_chain_nat", r"\bqueue flags\b": "nft_queue", r"\bnumgen\b": "nft_numgen",
         r"\bjhash\b": "nft_hash", r"\btable bridge\b": "nft_meta_bridge"}
# Words of nft that need a module and that no ruleset here uses: one that appears has to go into the list, and up there.
UNUSED = (r"\btproxy\b", r"\bsynproxy\b", r"\bflow add\b", r"\bflowtable\b", r"\bdup to\b", r"\bfwd to\b", r"\bquota \d",
          r"\bquota over\b", r"\bct helper\b", r"\bsocket (transparent|mark|cgroupv2)\b", r"\bosf name\b", r"\bsymhash\b",
          r"\bipsec (in|out)\b", r"\btunnel (id|path)\b")


def rulesets() -> str:
    """The golden rulesets, and the text of the modules that write rules."""
    golden = [p.read_text() for p in (REPO / "tests").rglob("*.nft")]
    code = [(REPO / "swirlgate" / f).read_text() for f in ("modules/firewall.py", "modules/upnp.py", "modules/metrics.py",
                                                           "multiwan.py", "canary.py", "egress.py", "brain_egress.py")]
    return "\n".join(golden + code)


@pytest.mark.parametrize("pattern", NEEDS)
def test_what_the_rulesets_use_is_listed(pattern):
    assert re.search(pattern, rulesets()), "no ruleset uses it any more: take it out here"
    assert NEEDS[pattern] in LISTED


@pytest.mark.parametrize("pattern", UNUSED)
def test_no_ruleset_uses_what_is_not_listed(pattern):
    assert not re.search(pattern, rulesets())


def test_every_kind_of_device_networkd_makes_is_listed():
    kinds = set(re.findall(r"Kind=(\w+)", (REPO / "swirlgate/modules/network.py").read_text()))
    module = {"bridge": "bridge", "vlan": "8021q", "wireguard": "wireguard", "xfrm": "xfrm_interface"}
    assert {module[k] for k in kinds} <= LISTED


def test_the_filesystems_of_a_backup_target_are_listed():
    from swirlgate import backup_target
    assert set(backup_target.FILESYSTEMS) | {"nfs", "nfsv4", "usb_storage"} <= LISTED


def test_nothing_the_package_refuses_is_listed():
    from swirlgate.doctor import refused_modules
    refused = refused_modules((REPO / "packaging/modprobe/swirlgate.conf").read_text())
    assert refused and not LISTED & set(refused)

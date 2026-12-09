"""[system] keymap → /etc/default/keyboard in Debian's format, taken up by setupcon (modules/keymap.py)."""
from pathlib import Path

from swirlgate import apply, config
from swirlgate.modules import all_modules
from swirlgate.modules.keymap import MODULE, PATH, RELOAD

BASE = '[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "lan"\n' \
       '[[network]]\nname = "lan"\nports = ["lan1"]\naddress = "192.168.10.1/24"\nzone = "lan"\n'

GOLDEN_US = 'XKBMODEL="pc105"\nXKBLAYOUT="us"\nXKBVARIANT=""\nXKBOPTIONS=""\nBACKSPACE="guess"\n'
GOLDEN_TR_F = 'XKBMODEL="pc105"\nXKBLAYOUT="tr"\nXKBVARIANT="f"\nXKBOPTIONS=""\nBACKSPACE="guess"\n'


def load(text):
    cfg, errors = config.loads(text)
    assert not errors, errors
    return cfg


def test_no_key_renders_nothing():
    assert MODULE.render(load(BASE)) == {}


def test_us_layout_golden():
    assert MODULE.render(load(BASE + '[system]\nkeymap = "us"\n')) == {PATH: GOLDEN_US}


def test_turkish_f_golden():
    assert MODULE.render(load(BASE + '[system]\nkeymap = "tr:f"\n')) == {PATH: GOLDEN_TR_F}


def test_reload_runs_setupcon_only_when_the_file_changed():
    assert MODULE.reload({PATH}) == [RELOAD]
    assert MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []


def test_module_is_registered():
    assert "keymap" in [m.name for m in all_modules()]


def test_the_file_is_never_removed(tmp_path):
    """console-setup keeps reading /etc/default/keyboard after the key goes: taking the key out
    leaves the layout the box was given (the /etc/hostname rule)."""
    apply.install({PATH: GOLDEN_TR_F}, apply.Paths(tmp_path))
    changed, removed = apply.install({}, apply.Paths(tmp_path))
    assert removed == set()
    assert (tmp_path / "etc/default/keyboard").read_text() == GOLDEN_TR_F


def test_the_apply_pipeline_renders_it(tmp_path):
    cfg = load(BASE + '[system]\nkeymap = "de"\n')
    files, owner = apply.render(cfg, root=tmp_path)
    assert files[PATH] == GOLDEN_US.replace('"us"', '"de"') and owner[PATH] is MODULE
    assert apply.reload_commands(owner, {PATH}, set()) == [RELOAD]

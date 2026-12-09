"""[system] timezone → /etc/swirlgate/timezone + the box's clock (modules/timezone.py, packaging/lib/timezone)."""
import subprocess
from pathlib import Path

from swirlgate import apply, config
from swirlgate.modules import all_modules, firewall
from swirlgate.modules.timezone import HELPER, MARKER, MODULE

HELPER_SRC = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "timezone"
BASE = '[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "lan"\n' \
       '[[network]]\nname = "lan"\nports = ["lan1"]\naddress = "192.168.10.1/24"\nzone = "lan"\n'


def zone_root(tmp_path, *names):
    for name in names:
        p = tmp_path / config.ZONE_DIR / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("TZ placeholder\n")
    return tmp_path


def load(text):
    cfg, errors = config.loads(text)
    assert not errors, errors
    return cfg


def test_no_key_renders_nothing():
    cfg = load(BASE)
    assert cfg.system.timezone is None
    assert MODULE.render(cfg) == {}


def test_key_renders_the_marker_and_nothing_else():
    cfg = load(BASE + '[system]\ntimezone = "America/New_York"\n')
    assert MODULE.render(cfg) == {MARKER: "America/New_York\n"}


def test_module_is_registered_right_after_hostname():
    names = [m.name for m in all_modules()]
    assert names[:3] == ["hostname", "timezone", "keymap"]


def test_reload_sets_the_clock_and_reloads_the_firewall():
    # nft reads `meta hour` as UTC when the table is loaded: a new zone is only a new clock for the
    # time rules once the ruleset has been loaded again.
    # and the sets the load empties are filled again: the feeds and the running timed actions
    assert MODULE.reload({MARKER}) == [[HELPER], ["python3", "-m", "swirlgate.egress", "reload"]]
    assert MODULE.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []


def test_reload_does_not_load_the_table_twice_when_the_ruleset_changed_too():
    assert MODULE.reload({MARKER, firewall.PATH}) == [[HELPER]]
    assert firewall.MODULE.reload({MARKER, firewall.PATH})  # the firewall still asks for its own load


def test_the_marker_survives_the_key_going_away(tmp_path):
    """Nothing removes /etc/swirlgate/timezone (the rule /etc/hostname follows): a box keeps the
    zone it was given until another one is set — install()'s sweep does not reach it."""
    changed, removed = apply.install({MARKER: "America/New_York\n"}, apply.Paths(tmp_path))
    assert changed == {MARKER}
    assert apply.install({}, apply.Paths(tmp_path)) == (set(), set())
    assert (tmp_path / "etc/swirlgate/timezone").read_text() == "America/New_York\n"


def test_the_apply_pipeline_renders_the_marker_for_a_zone_this_box_has(tmp_path):

    root = zone_root(tmp_path, "America/New_York")
    cfg = load(BASE + '[system]\ntimezone = "America/New_York"\n')
    files, owner = apply.render(cfg, root=root)
    assert files[MARKER] == "America/New_York\n" and owner[MARKER] is MODULE


def test_the_apply_pipeline_refuses_a_zone_this_box_does_not_have(tmp_path):
    root = zone_root(tmp_path, "America/New_York")
    cfg = load(BASE)
    cfg.system.timezone = "Mars/Olympus_Mons"        # shaped like a zone, no tzdata file here
    try:
        apply.render(cfg, root=root)
        raise AssertionError("render accepted a zone with no tzdata file")
    except apply.ApplyError as e:
        assert "system.timezone" in str(e)


def run_helper(root: Path):
    env = {"PATH": "/usr/bin:/bin", "SWIRLGATE_ROOT": str(root)}
    return subprocess.run(["sh", str(HELPER_SRC)], env=env, capture_output=True, text=True)


def make_root(tmp_path, zone):
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/timezone").write_text(zone + "\n")
    return tmp_path


def test_helper_takes_the_name_we_render(tmp_path):
    root = make_root(tmp_path, "America/New_York")
    r = run_helper(root)
    assert r.returncode == 0, r.stderr           # the timedatectl call is skipped under SWIRLGATE_ROOT


def test_helper_refuses_a_name_it_did_not_render(tmp_path):
    root = make_root(tmp_path, "Europe/Berlin; reboot")
    r = run_helper(root)
    assert r.returncode != 0 and "refusing" in r.stderr


def test_helper_refuses_an_empty_marker(tmp_path):
    root = make_root(tmp_path, "")
    r = run_helper(root)
    assert r.returncode != 0

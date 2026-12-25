"""The login screen's console line (packaging/lib/issue) names the device the console is reached on."""
import os
import stat
import subprocess
import sys
from pathlib import Path

from swirlgate import factory
from swirlgate.status import Nic

REPO = Path(__file__).resolve().parent.parent


def _snippet() -> str:
    text = (REPO / "packaging/lib/issue").read_text()
    return text.split("python3 -c '", 1)[1].split("' 2>/dev/null", 1)[0]


def _device(tmp_path, cfg_text: str) -> str:
    conf = tmp_path / "swirlgate.toml"
    conf.write_text(cfg_text)
    code = _snippet().replace("/etc/swirlgate/swirlgate.toml", str(conf))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(REPO)})
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_router_factory_shows_the_lan_port(tmp_path):
    nics = [Nic(f"e{i}", f"02:00:00:00:00:0{i}") for i in range(3)]
    assert _device(tmp_path, factory.factory_config(nics)) == "nic1"


def test_one_nic_box_shows_its_management_port(tmp_path):
    assert _device(tmp_path, factory.factory_config([Nic("e0", "02:00:00:00:00:01")])) == "nic0"


def _fallback_lines(tmp_path, boot_fallback) -> list[str]:
    import json
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"state": "idle", **({"boot_fallback": boot_fallback} if boot_fallback is not None else {})}))
    code = (REPO / "packaging/lib/issue").read_text().split("python3 -c '", 2)[2].split("' 2>/dev/null", 1)[0]
    r = subprocess.run([sys.executable, "-c", code.replace("/var/lib/swirlgate/state.json", str(state))],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def test_the_screen_says_which_source_the_management_network_came_from(tmp_path):
    out = _fallback_lines(tmp_path, {"used": None, "lifeline": {"source": "the record of the last confirmed configuration",
                                                               "where": "ens18 at 192.0.2.1/24", "device": "ens18"}})
    assert out[0] == "ens18" and "management network only" in out[1] and "the record of the last" in out[1]


def test_the_screen_says_a_boot_runs_an_earlier_configuration_and_stays_quiet_on_a_normal_boot(tmp_path):
    out = _fallback_lines(tmp_path, {"used": "20251101-100000.toml"})
    assert out[0] == "" and "20251101-100000.toml" in out[1]
    assert _fallback_lines(tmp_path, None) == [""]
    assert "no network" in _fallback_lines(tmp_path, {"used": None, "why": "x"})[1]


def _screen(tmp_path, boot_fallback) -> str:
    """The whole login-screen script on a box with no network card of the config's, its paths under tmp_path."""
    import json
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"state": "idle", **({"boot_fallback": boot_fallback} if boot_fallback is not None else {})}))
    out = tmp_path / "issue.d"
    text = (REPO / "packaging/lib/issue").read_text()
    text = (text.replace("/var/lib/swirlgate/state.json", str(state)).replace("/var/lib/swirlgate/console", str(tmp_path / "c"))
            .replace("/run/issue.d", str(out)).replace("/etc/swirlgate/swirlgate.toml", str(tmp_path / "none.toml")))
    script = tmp_path / "issue.sh"
    script.write_text(text)
    r = subprocess.run(["sh", str(script)], capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(REPO)})
    assert r.returncode == 0, r.stderr
    return (out / "50-swirlgate.issue").read_text()


def test_a_locked_box_shows_no_console_address_and_says_where_to_sign_in(tmp_path):
    screen = _screen(tmp_path, {"used": None, "why": "x", "locked": True, "refused": [{"name": "a.toml", "why": "b"}]})
    assert "https://" not in screen and ":8443" not in screen
    assert "this screen" in screen and "serial console" in screen


def test_a_box_with_a_console_keeps_its_address_line(tmp_path):
    assert "https://\\4:8443" in _screen(tmp_path, None)


def _line(text: str, start: str) -> str:
    return next(line.strip() for line in text.splitlines() if line.strip().startswith(start))


def test_only_the_owner_reads_the_screen_text_and_a_wider_file_from_before_is_replaced(tmp_path):
    """It carries the setup code until the first account exists; agetty, which shows it, is root."""
    out = tmp_path / "issue.d"
    out.mkdir(mode=0o755)
    screen = out / "50-swirlgate.issue"
    screen.write_text("from an earlier version\n")
    screen.chmod(0o644)
    with screen.open() as held:                                   # a reader that opened it while it was wide
        assert "console" in _screen(tmp_path, None)
        assert held.read() == "from an earlier version\n"         # never the new text
    assert stat.S_IMODE(screen.stat().st_mode) == 0o600
    assert stat.S_IMODE(out.stat().st_mode) == 0o755              # others may keep their own files there
    assert [p.name for p in out.iterdir()] == ["50-swirlgate.issue"]


def test_an_upgrade_closes_the_screen_text_the_last_version_wrote(tmp_path):
    screen = tmp_path / "50-swirlgate.issue"
    line = _line((REPO / "packaging/debian/postinst").read_text(), "[ ! -f /run/issue.d/50-swirlgate.issue ]")
    line = "set -e\n" + line.replace("/run/issue.d/50-swirlgate.issue", str(screen))
    assert subprocess.run(["sh", "-c", line]).returncode == 0     # none yet: nothing to do, and no failure
    screen.write_text("x")
    screen.chmod(0o644)
    assert subprocess.run(["sh", "-c", line]).returncode == 0
    assert stat.S_IMODE(screen.stat().st_mode) == 0o600

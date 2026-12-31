"""An upgrade stops the console before dpkg replaces its files and starts it again in the postinst: a console started
from the old files must not render the new ones. The scripts run for real with their commands stubbed and /run moved
into a temporary root."""
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def run_preinst(tmp_path: Path, args: list[str], active: bool = True, systemd: bool = True) -> list[str]:
    bin_dir, log = tmp_path / "bin", tmp_path / "calls"
    bin_dir.mkdir(parents=True)
    run = tmp_path / "run"
    if systemd:
        (run / "systemd/system").mkdir(parents=True)
    for name, body in (("systemctl", f'echo "systemctl $*" >> {log}\n[ "$1" = is-active ] && exit {0 if active else 3}\nexit 0\n'),
                       ("systemd-run", f'echo "systemd-run $*" >> {log}\n'),
                       ("dpkg-maintscript-helper", "exit 0\n")):
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)
    script = tmp_path / "preinst"
    script.write_text((REPO / "packaging/debian/preinst").read_text().replace("/run/systemd", f"{run}/systemd"))
    r = subprocess.run(["sh", str(script), *args], capture_output=True, text=True,
                       env={"PATH": f"{bin_dir}:/usr/bin:/bin"})
    assert r.returncode == 0, r.stderr
    return log.read_text().splitlines() if log.exists() else []


def test_an_upgrade_stops_the_console_and_leaves_a_timer_that_starts_it_again(tmp_path):
    calls = run_preinst(tmp_path, ["upgrade", "0.0.60"])
    assert "systemctl stop swirlgate-web.service" in calls
    timer = [c for c in calls if c.startswith("systemd-run")]
    assert len(timer) == 1 and "--unit=swirlgate-web-return" in timer[0] and "start swirlgate-web.service" in timer[0]
    assert calls.index("systemctl stop swirlgate-web.service") < calls.index(timer[0])


def test_a_first_install_a_stopped_console_and_a_box_without_systemd_are_left_alone(tmp_path):
    assert not [c for c in run_preinst(tmp_path / "a", ["install"]) if "stop" in c or "systemd-run" in c]
    assert not [c for c in run_preinst(tmp_path / "b", ["upgrade", "0.0.60"], active=False)
                if "stop swirlgate-web.service" in c or "systemd-run" in c]
    assert run_preinst(tmp_path / "c", ["upgrade", "0.0.60"], systemd=False) == []


def test_the_postinst_cancels_the_timer_once_it_has_restarted_the_console():
    text = (REPO / "packaging/debian/postinst").read_text()
    restart = text.index("systemctl restart swirlgate-web.service")
    cancel = text.index("systemctl stop swirlgate-web-return.timer")
    assert 0 < restart < cancel


def test_a_failed_unit_of_the_timers_name_from_an_earlier_upgrade_is_cleared_first(tmp_path):
    calls = run_preinst(tmp_path, ["upgrade", "0.0.60"])
    timer = next(c for c in calls if c.startswith("systemd-run"))
    clear = [calls.index(c) for c in calls if c.startswith(("systemctl reset-failed swirlgate-web-return",
                                                              "systemctl stop swirlgate-web-return"))]
    assert len(clear) == 2 and max(clear) < calls.index(timer)
    assert all("swirlgate-web-return.service" in calls[i] for i in clear)


def _timer_command(tmp_path: Path) -> str:
    """The script the preinst hands to systemd-run, as one string."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    (tmp_path / "run/systemd/system").mkdir(parents=True)
    out = tmp_path / "command"
    for name, body in (("systemctl", "exit 0\n"), ("dpkg-maintscript-helper", "exit 0\n"),
                       ("systemd-run", f'for a; do last="$a"; done; printf %s "$last" > {out}\n')):
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)
    script = tmp_path / "preinst"
    script.write_text((REPO / "packaging/debian/preinst").read_text().replace("/run/systemd", f"{tmp_path}/run/systemd"))
    assert subprocess.run(["sh", str(script), "upgrade", "0.0.60"], env={"PATH": f"{bin_dir}:/usr/bin:/bin"}).returncode == 0
    return out.read_text()


def _fire_timer(tmp_path: Path, command: str, dpkg_running: bool) -> list[str]:
    """Run the timer's command with systemctl and sleep stubbed; a process named dpkg runs until the second sleep.

    The command looks at every process of the machine, and a dpkg there need not be this test's: another worker may be
    running the test below, or the machine may be installing something. It gets a process list of its own instead, with
    links to the kernel's entries of the processes this test knows: this one, and the dpkg when there is one."""
    import os
    import shutil
    assert command.count("/proc/") == 1 and "in /proc/[0-9]*/comm;" in command
    processes = tmp_path / "proc"
    processes.mkdir()
    command = command.replace("/proc/", f"{processes}/")
    bin_dir, log = tmp_path / "fire-bin", tmp_path / "fire-log"
    bin_dir.mkdir()
    fake = bin_dir / "dpkg"
    shutil.copy(shutil.which("sleep"), fake)
    import threading
    proc = subprocess.Popen([str(fake), "60"]) if dpkg_running else None
    if proc:
        threading.Thread(target=proc.wait, daemon=True).start()     # reaped as soon as it dies, as dpkg's parent would
    for pid in [os.getpid(), *([proc.pid] if proc else [])]:
        (processes / str(pid)).symlink_to(f"/proc/{pid}")
    # A killed process stays in the process list, still named dpkg, until its parent has reaped it, and under load that can
    # take longer than the script's next look: the stub waits until the entry is gone, as a finished dpkg would be.
    kill = (f"kill {proc.pid}; i=0; while [ -e /proc/{proc.pid} ] && [ $i -lt 1000 ]; do /usr/bin/sleep 0.01; i=$((i + 1)); done"
            if proc else ":")
    for name, body in (("systemctl", f'echo "systemctl $*" >> {log}\n'),
                       ("sleep", f'echo "sleep $*" >> {log}\nif [ "$(grep -c "^sleep" {log})" -ge 2 ]; then {kill}; fi\nexit 0\n')):
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)
    try:
        r = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=60,
                           env={"PATH": f"{bin_dir}:/usr/bin:/bin"})
        assert r.returncode == 0, r.stderr
    finally:
        if proc and proc.poll() is None:
            proc.kill()
    return log.read_text().splitlines()


def test_the_timer_starts_the_console_at_once_when_no_dpkg_is_running(tmp_path):
    assert _fire_timer(tmp_path, _timer_command(tmp_path / "a"), dpkg_running=False) == ["systemctl start swirlgate-web.service"]


def test_the_timer_waits_for_a_running_dpkg_before_it_starts_the_console(tmp_path):
    log = _fire_timer(tmp_path, _timer_command(tmp_path / "a"), dpkg_running=True)
    assert log[-1] == "systemctl start swirlgate-web.service"
    assert [c for c in log if c.startswith("sleep")] == ["sleep 10", "sleep 10"]


def test_the_wait_for_dpkg_is_bounded(tmp_path):
    command = _timer_command(tmp_path / "a")
    assert "-lt 180" in command and "sleep 10" in command           # 30 minutes at most

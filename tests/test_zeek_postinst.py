"""postinst's step for a Zeek that an earlier release started as root: it is stopped by the unit that
started it (before the reload) and started by the new one (after it, and after the mounts got their options: a
sandbox copies the mounts as they are when it starts)."""
import subprocess
from pathlib import Path

import pytest

POSTINST = Path(__file__).resolve().parent.parent / "packaging/debian/postinst"


def step() -> str:
    text = POSTINST.read_text()
    start = text.index("    zeek_was_root=\n")
    reload = "    systemctl daemon-reload\n"
    stop = text[start:text.index(reload, start) + len(reload)]
    back = text.index('        [ -z "$zeek_was_root" ] ||')
    return stop + text[back:text.index("\n", back) + 1]


def test_zeek_starts_again_under_the_new_mount_options():
    text = POSTINST.read_text()
    assert text.index("swirlgate.mounts upgrade") < text.index('[ -z "$zeek_was_root" ] ||')


@pytest.mark.parametrize("active, as_root, booted, calls", [
    (True, True, True, ["stop", "daemon-reload", "start"]),
    (True, False, True, ["daemon-reload"]),      # already unprivileged: an upgrade leaves it alone
    (False, True, True, ["daemon-reload"]),      # not swirlgate's unit: somebody's zeek run by hand
    (True, True, False, ["daemon-reload"]),      # no systemd running (installer, image build)
])
def test_only_a_root_cluster_of_the_unit_is_restarted(tmp_path, active, as_root, booted, calls):
    log = tmp_path / "calls"
    for name, body in {"systemctl": f'[ "$1" = is-active ] && exit {0 if active else 3}\necho "$1" >> {log}',
                       "pgrep": f"exit {0 if as_root else 1}"}.items():
        stub = tmp_path / name
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    run_dir = tmp_path / "run-systemd"
    if booted:
        run_dir.mkdir()
    script = "set -e\n" + step().replace("/run/systemd/system", str(run_dir))
    subprocess.run(["sh", "-c", script], env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, check=True)
    assert log.read_text().split() == calls

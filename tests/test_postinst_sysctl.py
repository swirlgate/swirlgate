"""The postinst applies swirlgate's sysctl keys to the running kernel. It asks systemd-sysctl for each of them by name,
so an owner's file in /etc/sysctl.d decides here as it does at the boot. A key the script's pattern missed would keep
its old value until the next boot."""
import re
import subprocess
from pathlib import Path

from swirlgate import doctor

REPO = Path(__file__).resolve().parent.parent
CONF = REPO / "packaging/sysctl/90-swirlgate.conf"


def test_the_postinst_names_every_key_of_the_file():
    postinst = (REPO / "packaging/debian/postinst").read_text()
    script = re.search(r"systemd-sysctl \$\(sed -n '([^']+)'", postinst).group(1)
    out = subprocess.run(["sed", "-n", script, str(CONF)], capture_output=True, text=True, check=True).stdout.split()
    assert sorted(out) == sorted(f"--prefix={k}" for k in doctor.parse_sysctl(CONF.read_text()))


def test_the_postinst_does_not_apply_the_file_on_its_own():
    """`sysctl -p <swirlgate's file>` would undo an owner's override until the next boot."""
    assert "sysctl -q -p" not in (REPO / "packaging/debian/postinst").read_text()


def test_the_keys_are_set_before_the_postinst_restarts_a_service():
    """A program that has an io_uring keeps it when the setting comes: a service restarted before that would hold one
    until its next restart."""
    lines = [ln.strip() for ln in (REPO / "packaging/debian/postinst").read_text().splitlines()]
    applied = next(i for i, ln in enumerate(lines) if ln.startswith("/usr/lib/systemd/systemd-sysctl "))
    restarts = [i for i, ln in enumerate(lines) if not ln.startswith("#")
                and re.search(r"systemctl (--\S+ )*(start|restart|try-restart|reload-or-restart|enable --now)\b", ln)]
    assert restarts and applied < min(restarts), lines[min(restarts)]

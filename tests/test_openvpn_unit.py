"""swirlgate-openvpn.service turns forwarding on for the tunnel's device. OpenVPN reports readiness a moment before the
device exists, and a step that did not wait for it failed the start now and then, and with it the apply."""
import shlex
import subprocess
import threading
from pathlib import Path

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-openvpn.service"
SWITCH = "/proc/sys/net/ipv4/conf/ovpn0/forwarding"


def test_forwarding_is_turned_on_also_when_the_device_comes_late(tmp_path):
    line = next(x for x in UNIT.read_text().splitlines() if x.startswith("ExecStartPost="))
    argv = shlex.split(line.split("=", 1)[1].replace("$$", "$"))
    switch = tmp_path / "forwarding"
    assert SWITCH in argv[-1]
    argv[-1] = argv[-1].replace(SWITCH, str(switch))
    late = threading.Timer(0.5, switch.write_text, ["0\n"])
    late.start()
    subprocess.run(argv, check=True, timeout=20)
    late.join()
    assert switch.read_text() == "1\n"

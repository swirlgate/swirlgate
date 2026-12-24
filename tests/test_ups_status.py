"""What NUT says about the UPS, read by the root helper, and doctor's judgement of it."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, doctor, priv, ups_secret
from swirlgate.addons import ups_status
from swirlgate.modules import ups

UPSC = """battery.charge: 97
battery.runtime: 2130
device.mfr: Example
device.model: Line\x1b[31m 850
driver.name: usbhid-ups
ups.load: 12
ups.status: OL CHRG
"""
USB = '[ups]\nenabled = true\ndriver = "usbhid-ups"\nshutdown_after = 10\n'
SERVER = '[ups]\nenabled = true\nserver = "192.0.2.10"\nname = "rack"\nuser = "monitor"\n'
INVOCATION = "0123456789abcdef0123456789abcdef"


class Box:
    """systemctl, journalctl and upsc as this box answers them."""

    def __init__(self, tmp_path: Path, config: str = USB, upsc: str = UPSC, error: str = "", down=(), journal: str = ""):
        self.root, self.upsc, self.error, self.down, self.journal = tmp_path, upsc, error, down, journal
        self.asked: list[list[str]] = []
        self.running = tmp_path / "etc/swirlgate/swirlgate.toml"
        self.running.parent.mkdir(parents=True, exist_ok=True)
        self.running.write_text(config)

    def __call__(self, argv):
        self.asked.append(argv)
        code, out, err = 0, "", ""
        if argv[:2] == ["systemctl", "is-active"]:
            code, out = (3, "inactive\n") if argv[2] in self.down else (0, "active\n")
        elif argv[:2] == ["systemctl", "show"]:
            out = INVOCATION + "\n"
        elif argv[0] == "journalctl":
            code, out = (0, self.journal + "\n") if self.journal else (1, "")
        elif "timeout" in argv:
            code, out, err = (1, "", self.error) if self.error else (0, self.upsc, "Init SSL without certificate database\n")
        return subprocess.CompletedProcess(argv, code, out, err)

    def status(self):
        return ups_status.status(self.root, self.running, self)

    def check(self):
        return doctor.check_ups(self.root, self)


def test_status_on_the_box(tmp_path):
    box = Box(tmp_path)
    assert box.status() == {
        "configured": True, "on_box": True, "driver": "usbhid-ups", "target": "ups@127.0.0.1", "shutdown_after": 10,
        "units": {"driver": True, "server": True, "monitor": True}, "deaf": [], "refused": False, "secret_set": False,
        "ups": {"error": None, "state": "online", "charging": True, "told_to_stop": False, "replace_battery": False, "charge": 97.0,
                "runtime": 2130.0, "load": 12.0, "simulated": False, "model": "Example Line[31m 850"}}
    assert ups_status.command("ups@127.0.0.1") in box.asked


def test_status_of_a_client_names_its_one_service(tmp_path):
    st = Box(tmp_path, SERVER).status()
    assert st["units"] == {"monitor": True} and st["target"] == "rack@192.0.2.10" and st["driver"] is None


@pytest.mark.parametrize("config", ["", "[ups]\n", USB.replace("true", "false")])
def test_nothing_is_asked_while_it_is_off(tmp_path, config):
    box = Box(tmp_path, config)
    assert box.status() == {"configured": False, "secret_set": False} and box.asked == []
    assert box.check().level == "skip"


@pytest.mark.parametrize("flags, state", [
    ("OL", "online"), ("OL CHRG", "online"), ("OB DISCHRG", "battery"), ("OB LB", "battery-low"), ("OL FSD", "online"), ("OB FSD", "battery-low"),
    ("OFF", "off"), ("", "unknown"), ("BYPASS", "unknown"), ("OL LB", "online"),
])
def test_states(flags, state):
    assert ups_status.parse(f"ups.status: {flags}\n")["state"] == state


@pytest.mark.parametrize("value", ["", "many", "nan", "inf", "-1", "1e99"])
def test_a_figure_that_is_none_is_left_out(value):
    assert ups_status.parse(f"battery.charge: {value}\nups.status: OL\n")["charge"] is None


@pytest.mark.parametrize("said, word", [
    ("Error: Data stale", "stale"), ("Error: Driver not connected", "no-driver"), ("Error: Unknown UPS", "unknown-ups"),
    ("Error: Connection failure: Connection refused", "no-server"), ("Error: No such host", "no-server"),
    ("Error: Access denied", "denied"), ("Error: <b>something new</b>", "failed"),
])
def test_an_error_is_one_of_our_words(tmp_path, said, word):
    assert Box(tmp_path, error=said).status()["ups"] == {"error": word}


def test_a_server_that_does_not_answer(tmp_path):
    assert ups_status.read("ups@x", lambda argv: subprocess.CompletedProcess(argv, 124, "", "")) == {"error": "timeout"}

    def broken(argv):
        raise FileNotFoundError(argv[0])
    assert ups_status.read("ups@x", broken) == {"error": "failed"}


def upsc(tmp_path, monkeypatch, script: str):
    """A stand-in for NUT's client on PATH; what reading through it gives."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/upsc").write_text("#!/bin/sh\n" + script)
    (tmp_path / "bin/upsc").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:/usr/bin:/bin")
    seen = []

    def run(argv):
        seen.append(ups_status.system_run(argv))
        return seen[-1]
    return ups_status.read("rack@192.0.2.10", run), seen[0]


def test_the_command_reads_the_client_and_its_errors(tmp_path, monkeypatch):
    out, _ = upsc(tmp_path, monkeypatch, 'echo "Init SSL without certificate database" >&2\necho "ups.status: OL"\necho "ups.model: $1"\n')
    assert out["error"] is None and out["state"] == "online" and out["model"] == "rack@192.0.2.10"


def test_the_command_keeps_the_clients_failure(tmp_path, monkeypatch):
    out, _ = upsc(tmp_path, monkeypatch, 'echo "Error: Data stale" >&2\nexit 1\n')
    assert out == {"error": "stale"}


def test_a_client_that_hangs_is_a_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(ups_status, "ASK_S", 1)
    assert upsc(tmp_path, monkeypatch, "exec sleep 30\n")[0] == {"error": "timeout"}


def test_an_answer_without_end_is_cut_off_and_is_no_answer(tmp_path, monkeypatch):
    out, r = upsc(tmp_path, monkeypatch, 'echo "ups.status: OL"\nexec yes "ups.model: x"\n')
    assert out == {"error": "failed"} and len(r.stdout) == ups_status.ANSWER_MAX


def test_root_asks_as_the_user_nut_with_nothing_to_regain(tmp_path, monkeypatch):
    """The client parses what another machine sends. Both of root's ways, the status verb and doctor, go through here."""
    monkeypatch.setattr(ups_status.os, "geteuid", lambda: 0)
    box = Box(tmp_path, SERVER)
    assert box.status()["ups"]["state"] == "online" and box.check()
    asked = [a for a in box.asked if any("upsc" in x for x in a)]
    assert len(asked) == 2
    for argv in asked:
        assert argv[0] == "setpriv" and argv[-1] == "rack@192.0.2.10"         # setpriv first: apply.system_run closes stdin
        assert {"--reuid=nut", "--regid=nut", "--clear-groups", "--no-new-privs", "--bounding-set=-all"} <= set(argv[:argv.index("timeout")])
    helper = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-priv-ro@.service").read_text()
    (caps,) = [x for x in helper.splitlines() if x.startswith("CapabilityBoundingSet=")]
    assert {"CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"} <= set(caps.partition("=")[2].split())


@pytest.mark.parametrize("line, refused", [
    ("Login on UPS [rack@192.0.2.10] failed - got [ERR ACCESS-DENIED]", True),
    ("Can't login to UPS [rack@192.0.2.10]: Access denied", True),
    ("Poll UPS [rack@192.0.2.10] failed - Server disconnected", False), ("", False),
])
def test_a_refused_sign_in_is_read_from_the_journal_of_the_monitor_that_runs(tmp_path, line, refused):
    box = Box(tmp_path, SERVER, journal=line)
    assert box.status()["refused"] is refused
    (asked,) = [a for a in box.asked if a[0] == "journalctl"]
    assert f"_SYSTEMD_INVOCATION_ID={INVOCATION}" in asked


def test_doctor_is_content(tmp_path):
    c = Box(tmp_path).check()
    assert (c.name, c.level) == ("ups", "ok") and c.detail == "ups@127.0.0.1: on mains power, battery 97 %, about 35 min"


def test_doctor_on_battery_is_no_finding(tmp_path):
    c = Box(tmp_path, upsc="ups.status: OB DISCHRG\n").check()
    assert c.level == "ok" and "on battery" in c.detail


@pytest.mark.parametrize("box, said, fix", [
    ({"down": (ups.DRIVER_UNIT,), "error": "Error: Driver not connected"}, "swirlgate-ups-driver not running", "USB cable"),
    ({"down": (ups.MONITOR_UNIT,)}, "swirlgate-upsmon not running", "journalctl -u swirlgate-upsmon"),
    ({"down": (ups.SHUTDOWN_PATH,)}, "a low battery would not shut the box down", "restart swirlgate-upsmon.service"),
    ({"down": (ups.EVENT_PATH,)}, "swirlgate-ups-event.path not running: no message", "restart swirlgate-upsmon.service"),
    ({"error": "Error: Data stale"}, "its data is stale", "USB cable"),
    ({"upsc": "ups.status: OL RB\n"}, "new battery", "replace the battery"),
    ({"config": SERVER}, "no password is stored", "ups-secret"),
    ({"config": SERVER, "upsc": "ups.status: FSD OL\n", "down": (ups.MONITOR_UNIT,)}, "still tells its clients to shut down",
     "restart the NUT server"),
    ({"config": SERVER, "error": "Error: Connection failure: No route to host"}, "cannot be reached", "[ups] server"),
])
def test_doctor_warns(tmp_path, box, said, fix):
    c = Box(tmp_path, **box).check()
    assert c.level == "warn" and said in c.detail and fix in c.fix and c.key.startswith("ups:")


def test_doctor_does_not_blame_a_monitor_that_waits_for_the_server(tmp_path):
    for box in (Box(tmp_path, SERVER, upsc="ups.status: FSD OL\n", down=(ups.MONITOR_UNIT,)),
                Box(tmp_path, SERVER, error="Error: Connection failure: Connection refused", down=(ups.MONITOR_UNIT,))):
        assert "not running" not in box.check().detail
    assert "swirlgate-upsmon not running" in Box(tmp_path, SERVER, down=(ups.MONITOR_UNIT,)).check().detail


def test_the_path_units_are_not_missed_without_a_monitor(tmp_path):
    c = Box(tmp_path, down=(ups.MONITOR_UNIT, ups.SHUTDOWN_PATH, ups.EVENT_PATH)).check()
    assert ".path" not in c.detail and "swirlgate-upsmon not running" in c.detail


def test_doctor_says_that_the_password_was_refused(tmp_path):
    ups_secret.write(tmp_path, "Correct-Horse-9")
    c = Box(tmp_path, SERVER, journal="Login on UPS [rack@192.0.2.10] failed - got [ERR ACCESS-DENIED]").check()
    assert c.level == "warn" and "refused the monitor's user or password" in c.detail
    assert "Correct-Horse-9" not in c.detail + c.fix
    assert Box(tmp_path, SERVER).check().level == "ok"


def test_doctor_listen_expects_upsd_on_loopback_only():
    def ss(addr):
        line = f'tcp LISTEN 0 16 {addr}:3493 0.0.0.0:* users:(("upsd",pid=9,fd=4))\n'
        return doctor.check_listen(lambda argv: subprocess.CompletedProcess(argv, 0, line, ""), True)
    assert ss("127.0.0.1").level == "ok"
    assert ss("0.0.0.0").level == "warn"


def verb(tmp_path, monkeypatch, capsys, name, given=None):
    ran = []
    if given is not None:
        import io
        monkeypatch.setattr("sys.stdin", io.StringIO(given))
    box = Box(tmp_path)

    def run(argv):
        ran.append(argv)
        return box(argv)
    code = priv.main([name], paths=apply.Paths(tmp_path), run=run)
    return code, json.loads(capsys.readouterr().out), ran


def test_the_status_verb(tmp_path, monkeypatch, capsys):
    code, out, _ = verb(tmp_path, monkeypatch, capsys, "ups-status")
    assert code == 0 and out["ups"]["state"] == "online"


def test_the_secret_verb_stores_and_the_running_monitor_signs_in_again(tmp_path, monkeypatch, capsys):
    code, out, ran = verb(tmp_path, monkeypatch, capsys, "ups-secret", "Correct-Horse-9\n")
    assert code == 0 and out == {"set": True}
    assert ran == [["systemctl", "try-restart", "--no-block", "swirlgate-upsmon.service"]]
    assert (tmp_path / "etc/swirlgate/ups/server.secret").read_text() == "Correct-Horse-9\n"
    assert verb(tmp_path, monkeypatch, capsys, "ups-secret", "\n")[1] == {"set": False, "removed": True}


def test_the_secret_verb_refuses_without_repeating(tmp_path, monkeypatch, capsys):
    code, out, ran = verb(tmp_path, monkeypatch, capsys, "ups-secret", "Horse 9\n")
    assert code == 2 and "Horse" not in out["error"] and ran == []
    assert verb(tmp_path, monkeypatch, capsys, "ups-secret", "")[0] == 2
    assert not (tmp_path / "etc/swirlgate/ups").exists()

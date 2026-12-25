"""Did the box go down in order before this start: the mark, the watchdog driver's word, the one message, the Status
page. A fake systemd and a fake /sys; nothing here needs root."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import bootmark, doctor
from tests.test_doctor import by_name, hardened_tree, put, runner
from tests.test_web_status import console

REPO = Path(__file__).resolve().parent.parent
CONF = REPO / "packaging/systemd/system.conf.d/50-swirlgate-watchdog.conf"


class Box:
    """One box across its boots."""

    def __init__(self, tmp_path):
        self.path, self.cls, self.said = tmp_path / "boot.json", tmp_path / "class", []
        self.cls.mkdir()

    def emit(self, *args, **kw):
        self.said.append(args)
        return True

    def start(self, boot, state="starting"):
        return bootmark.start(self.run(state), self.path, self.cls, boot, self.emit, lambda s: None)

    def stop(self, boot, state="stopping"):
        return bootmark.stop(self.run(state), self.path, boot)

    @staticmethod
    def run(state):
        return lambda argv: subprocess.CompletedProcess(argv, 1, state + "\n", "")

    def watchdog(self, bootstatus):
        d = self.cls / "watchdog0"
        d.mkdir(exist_ok=True)
        (d / "bootstatus").write_text(f"{bootstatus}\n")


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_an_orderly_reboot_is_no_news(box):
    assert box.start("a", state="running") is None              # the package was just installed: nothing to compare
    assert box.stop("a") is True
    assert box.start("b") is None and box.said == []


def test_a_start_without_the_mark_is_told_once(box):
    box.start("a")
    assert box.start("b") == "unasked"
    assert box.start("b") is None                               # the unit started again in the same boot
    (event, severity, title, text), = box.said
    assert (event, severity, title) == ("system", "warn", "The box restarted without being asked")
    assert "a power cut, a reset, a crash or a hang" in text and "does not say which" in text
    box.stop("b")
    assert box.start("c") is None and len(box.said) == 1


@pytest.mark.parametrize("bootstatus, said", [(0, "unasked"), (0x20, "watchdog"), (0x8020, "watchdog"), (0x1, "unasked")])
def test_the_watchdogs_driver_says_whether_it_was_its_reset(box, bootstatus, said):
    box.watchdog(bootstatus)
    box.start("a")
    assert box.start("b") == said
    assert ("watchdog" in box.said[0][2]) is (said == "watchdog")


def test_a_driver_that_keeps_its_flag_does_not_blame_an_orderly_reboot(box):
    box.watchdog(0x20)
    box.start("a")
    box.stop("a")
    assert box.start("b") is None and box.said == []


def test_the_unit_stopped_by_hand_leaves_no_mark(box):
    box.start("a")
    assert box.stop("a", state="running") is False
    assert box.start("b") == "unasked"


def test_the_unit_started_late_claims_nothing(box):
    """A package that comes back after other boots compares with an old record: it is no start of the box."""
    box.start("a")
    assert box.start("z", state="running") is None and box.said == []


@pytest.mark.parametrize("text", ["{", ""])
def test_a_damaged_or_emptied_record_and_no_boot_id_claim_nothing(box, text):
    box.path.write_text(text)
    assert box.start("b") is None and bootmark.read(box.path)["boot"] == "b"
    assert box.start("") is None and box.stop("") is False


def test_the_mark_keeps_how_this_boot_came_about(box):
    box.start("a")
    box.start("b")
    box.stop("b")
    assert bootmark.read(box.path) == {"boot": "b", "ended": True, "restart": "unasked"}


@pytest.mark.parametrize("restart, words", [("unasked", "restarted without being asked"),
                                            ("watchdog", "hung before: the watchdog restarted it"), (None, None)])
def test_the_status_page_says_it_for_this_boot_only(tmp_path, restart, words):
    root = tmp_path / "root"
    put(root, "proc/uptime", "120.0 100.0\n")
    put(root, "proc/sys/kernel/random/boot_id", "b\n")
    put(root, "var/lib/swirlgate/boot.json", json.dumps({"boot": "b", "ended": False, "restart": restart}))
    client, _ = console(tmp_path)
    html = client.get("/").text
    assert "Uptime" in html and (words in html if words else "without being asked" not in html)
    put(root, "var/lib/swirlgate/boot.json", json.dumps({"boot": "a", "ended": True, "restart": "unasked"}))
    assert "without being asked" not in client.get("/").text


def systemd(runtime="1min", ping="Fri 2027-01-15 08:00:00 UTC"):
    plain = runner()

    def run(argv):
        if argv[:2] == ["systemctl", "show"] and "WatchdogLastPingTimestamp" in argv[3]:
            return subprocess.CompletedProcess(argv, 0, f"RuntimeWatchdogUSec={runtime}\nWatchdogLastPingTimestamp={ping}\n", "")
        return plain(argv)
    return run


def check(root, run):
    return by_name(doctor.run_all(root, run, is_root=True))["watchdog"]


def test_the_doctor_reads_the_kernels_word(tmp_path):
    hardened_tree(tmp_path)
    c = check(tmp_path, systemd())
    assert c.level == "skip" and "stays hung" in c.detail
    for name, value in (("state", "active"), ("identity", "iTCO_wdt"), ("timeout", "60")):
        put(tmp_path, f"sys/class/watchdog/watchdog0/{name}", value + "\n")
    c = check(tmp_path, systemd())
    assert (c.level, c.detail) == ("ok", "the hardware watchdog (iTCO_wdt) is fed: a box that hangs restarts after 60 s")
    put(tmp_path, "sys/class/watchdog/watchdog0/state", "inactive\n")
    c = check(tmp_path, systemd(runtime="0", ping=""))
    assert c.level == "warn" and "RuntimeWatchdogSec=0" in c.detail and "daemon-reload" in c.fix
    c = check(tmp_path, systemd(ping=""))
    assert c.level == "warn" and "does not reach it" in c.detail


def test_the_doctor_without_the_kernels_word_takes_systemds(tmp_path):
    hardened_tree(tmp_path)
    (tmp_path / "sys/class/watchdog/watchdog0").mkdir(parents=True)     # a kernel without the attributes
    assert check(tmp_path, systemd()).level == "ok"
    assert check(tmp_path, systemd(runtime="0")).level == "warn"
    assert check(tmp_path, runner()).level == "warn"                      # no answer that says it is fed


def test_the_package_ships_the_values_the_unit_and_the_way_out():
    conf = dict(x.split("=", 1) for x in CONF.read_text().splitlines() if "=" in x and not x.startswith("#"))
    assert conf == {"RuntimeWatchdogSec": "60", "RebootWatchdogSec": "240"}
    build = (REPO / "packaging/build-deb.sh").read_text()
    assert '"$ROOT/usr/lib/systemd/system.conf.d/"' in build
    assert doctor.WATCHDOG_CONF == f"/usr/lib/systemd/system.conf.d/{CONF.name}"
    postinst = (REPO / "packaging/debian/postinst").read_text()
    enable = postinst.index("systemctl enable swirlgate-boot-mark.service")
    assert postinst.index("systemctl daemon-reload") < enable < postinst.index("systemctl start swirlgate-boot-mark.service")
    prerm = (REPO / "packaging/debian/prerm").read_text()
    assert "systemctl disable --now swirlgate-boot-mark.service" in prerm and prerm.count(": > /var/lib/swirlgate/boot.json") == 2
    unit = (REPO / "packaging/systemd/swirlgate-boot-mark.service").read_text()
    assert "RemainAfterExit=yes" in unit and "RequiresMountsFor=/var/lib/swirlgate" in unit      # stopped before the unmount

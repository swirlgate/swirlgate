"""`apt remove swirlgate` keeps the network up (only the
console, its helper sockets and the path units are disabled); `apt purge swirlgate` is the command that takes the
router down: the package's own units (by the list postinst kept in /var/lib/swirlgate), forwarding off when swirlgate
had a ruleset, its nft tables deleted, its runtime leftovers removed. Runs the real maintainer scripts with their
commands stubbed and every absolute path (/run, /var, /etc, /usr/lib/python3) moved into a temporary root."""
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
UNITS = sorted(p.name for p in (REPO / "packaging/systemd").iterdir()
               if p.is_file() and p.name.startswith("swirlgate-") and p.suffix in (".service", ".socket", ".timer", ".path"))
TRIGGERS = {u for u in UNITS if u.endswith((".timer", ".path", ".socket"))}
SERVICES = {u for u in UNITS if u.endswith(".service") and "@." not in u}
INSTANCE = "swirlgate-priv@3-1000.service"
PRERM_REMOVE = ["swirlgate-web.service", "swirlgate-priv.socket", "swirlgate-priv-ro.socket",
                "swirlgate-uplink-dns.path", "swirlgate-uplink-dns.service", "swirlgate-brain-wake.path",
                "swirlgate-issue.path", "swirlgate-ddns.path", "swirlgate-boot-mark.service"]


def stub(bin_dir: Path, name: str, body: str) -> None:
    f = bin_dir / name
    f.write_text("#!/bin/sh\n" + body)
    f.chmod(0o755)


class Box:
    def __init__(self, tmp_path: Path):
        self.root, self.bin, self.log = tmp_path / "root", tmp_path / "bin", tmp_path / "calls"
        self.bin.mkdir()
        r = self.root
        for d in ("run/systemd/system", "run/swirlgate", "var/lib/swirlgate/console", "etc/swirlgate",
                  "etc/systemd/system/timers.target.wants", "etc/systemd/system/multi-user.target.wants",
                  "etc/systemd/system/sysinit.target.wants", "usr/lib/python3/dist-packages/swirlgate/web/__pycache__"):
            (r / d).mkdir(parents=True, exist_ok=True)
        (r / "run/swirlgate/nftables.nft").write_text("table inet swirlgate {\n}\n")
        (r / "usr/lib/python3/dist-packages/swirlgate/web/__pycache__/app.cpython-313.pyc").write_text("")
        for u in ("swirlgate-notify.timer", "swirlgate-watch.timer"):
            (r / "etc/systemd/system/timers.target.wants" / u).symlink_to(f"/usr/lib/systemd/system/{u}")
        (r / "etc/systemd/system/sysinit.target.wants/swirlgate-firewall.service").symlink_to("/x")
        (r / "etc/systemd/system/multi-user.target.wants/crowdsec.service").symlink_to("/x")    # not ours
        listing = "\n".join([f"/usr/lib/systemd/system/{u}" for u in UNITS]
                            + ["/usr/lib/systemd/system/crowdsec.service.d/50-swirlgate.conf",
                               "/usr/lib/python3/dist-packages/swirlgate/__init__.py"])
        stub(self.bin, "dpkg-query", f"cat <<'X'\n{listing}\nX\n")
        stub(self.bin, "systemctl", f'''echo "systemctl $*" >> {self.log}
if [ "$1" = list-units ]; then
    case "$5" in swirlgate-priv@*) echo "{INSTANCE} loaded active running x";; esac
fi
exit 0
''')
        for name in ("sysctl", "nft", "update-initramfs", "deluser", "dpkg-maintscript-helper", "dpkg-divert",
                     "networkctl"):
            stub(self.bin, name, f'echo "{name} $*" >> {self.log}\n')
        stub(self.bin, "getent", "exit 2\n")

    def script(self, name: str, text: str | None = None) -> Path:
        text = (REPO / "packaging/debian" / name).read_text() if text is None else text
        text = re.sub(r"(?<![\w.$])/(run|var|etc|proc)/", lambda m: f"{self.root}/{m.group(1)}/", text)
        text = text.replace("/usr/lib/python3/", f"{self.root}/usr/lib/python3/")
        assert re.search(r"rm -rf /(var|etc|run)", text) is None
        out = self.root.parent / f"{name}.sh"
        out.write_text(text)
        return out

    def run(self, name: str, *args, text=None) -> list[str]:
        before = self.calls()
        env = {**os.environ, "PATH": f"{self.bin}:/usr/bin:/bin"}
        r = subprocess.run(["sh", str(self.script(name, text)), *args], env=env, capture_output=True, text=True,
                           timeout=30)
        assert r.returncode == 0, r.stderr
        return self.calls()[len(before):]

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def record_units(self):
        """postinst's unit-list step, as `configure` runs it."""
        text = (REPO / "packaging/debian/postinst").read_text()
        block = text[text.index("    { dpkg-query -L swirlgate"):text.index("    # Debian's dnscrypt-proxy reads")]
        return self.run("postinst-units", text="#!/bin/sh\nset -e\n" + block)


def downs(calls):
    return [c for c in calls if c.split()[0] in ("nft", "sysctl") or c.startswith(("systemctl stop",
                                                                                     "systemctl reset-failed"))]


@pytest.fixture
def box(tmp_path):
    b = Box(tmp_path)
    b.record_units()
    return b


def test_postinst_records_exactly_the_units_the_package_ships(box):
    assert sorted((box.root / "var/lib/swirlgate/package-units").read_text().split()) == UNITS


def test_the_unit_list_is_on_the_disk_before_it_replaces_the_old_one(box):
    stub(box.bin, "sync", f'echo "sync $*" >> {box.log}\n')
    (box.root / "var/lib/swirlgate/package-units").write_text("swirlgate-old.service\n")
    calls = box.record_units()
    new = f"{box.root}/var/lib/swirlgate/package-units.new"
    assert calls == [f"sync {new}", f"sync {box.root}/var/lib/swirlgate"]
    assert not (box.root / "var/lib/swirlgate/package-units.new").exists()
    assert sorted((box.root / "var/lib/swirlgate/package-units").read_text().split()) == UNITS


def test_remove_keeps_the_network_up(box):
    calls = box.run("prerm", "remove") + box.run("postrm", "remove")
    assert downs(calls) == []
    assert [c for c in calls if "systemctl disable" in c] == [
        "systemctl disable --now " + " ".join(PRERM_REMOVE), "systemctl disable --now swirlagent.service swirlgate-alert-stamp.service"]
    assert (box.root / "var/lib/swirlgate/package-units").exists()          # for a later purge
    assert (box.root / "etc/systemd/system/sysinit.target.wants/swirlgate-firewall.service").is_symlink()


def check_purged(box, calls):
    stops = [c for c in calls if c.startswith("systemctl stop")]
    assert len(stops) == 2
    assert set(stops[0].split()[2:]) == TRIGGERS                             # what starts services again first
    assert set(stops[1].split()[2:]) == SERVICES | {INSTANCE}
    assert "crowdsec" not in " ".join(c for c in calls if c.startswith("systemctl"))
    nfts = [c for c in calls if c.startswith("nft")]
    assert nfts == ["nft delete table inet swirlgate", "nft delete table bridge swirlgate",
                    "nft delete table netdev swirlgate", "nft delete table inet swirlgate_crowdsec",
                    "nft delete table ip swirlgate_multiwan", "nft delete table arp swirlgate"]
    assert calls.index(stops[1]) < calls.index(nfts[0])     # forwarding's order: test_purge_stops_forwarding
    assert any(c.startswith("systemctl reset-failed") and "swirlgate-notify.timer" in c for c in calls)
    wants = box.root / "etc/systemd/system"
    assert not list(wants.glob("*.wants/swirlgate-*"))
    assert (wants / "multi-user.target.wants/crowdsec.service").is_symlink()
    assert not (box.root / "run/swirlgate").exists() and not (box.root / "var/lib/swirlgate").exists()
    assert not (box.root / "usr/lib/python3/dist-packages/swirlgate").exists()


def test_purge_after_remove_takes_the_router_down(box):
    box.run("prerm", "remove")
    box.run("postrm", "remove")
    check_purged(box, box.run("postrm", "purge"))


def test_purge_directly_does_the_same(box):
    # dpkg --purge on an installed package: prerm remove, postrm remove, postrm purge
    calls = box.run("prerm", "remove") + box.run("postrm", "remove") + box.run("postrm", "purge")
    check_purged(box, calls)


def test_purge_of_a_box_swirlgate_never_made_a_router_keeps_its_forwarding(box):
    (box.root / "run/swirlgate/nftables.nft").unlink()
    calls = box.run("postrm", "purge")
    assert not [c for c in calls if c.startswith("sysctl")]


def test_remove_then_install_again_stops_nothing_and_records_the_units_again(box):
    calls = box.run("prerm", "remove") + box.run("postrm", "remove") + box.record_units()
    assert downs(calls) == []
    assert sorted((box.root / "var/lib/swirlgate/package-units").read_text().split()) == UNITS
    postinst = (REPO / "packaging/debian/postinst").read_text()
    assert "systemctl enable swirlgate-render.service swirlgate-boot-state.service swirlgate-firewall.service" in postinst


@pytest.mark.parametrize("args", [("upgrade", "0.0.69"), ("failed-upgrade", "0.0.59"),
                                  ("deconfigure", "in-favour", "x", "1")])
def test_an_upgrade_stops_nothing(box, args):
    calls = box.run("prerm", *args) + box.run("postrm", args[0], *args[1:])
    assert downs(calls) == [] and not [c for c in calls if "systemctl disable" in c]
    assert (box.root / "var/lib/swirlgate/package-units").exists()


LOOK = "systemctl disable --now swirlgate-actions-look.timer"
DDNS = "systemctl disable --now swirlgate-ddns.timer swirlgate-ddns.path"
CANARY = "systemctl disable --now swirlgate-canary.timer"
UNBOUND = "systemctl disable --now swirlgate-unbound-clock.timer swirlgate-unbound.service"
UPS = "systemctl disable --now swirlgate-upsmon.service swirlgate-upsd.service swirlgate-ups-driver.service"
METRICS = "systemctl disable --now swirlgate-metrics.service swirlgate-node-exporter.service"
BOOT_MARK = "systemctl disable --now swirlgate-boot-mark.service"
MODEL = "systemctl disable --now swirlgate-brain-model.timer"
DNS_LOOK = "systemctl disable --now swirlgate-uplink-dns-look.timer"
ALERT_STAMP = "systemctl disable --now swirlgate-alert-stamp.service"
MODULE_LOCK = "systemctl disable --now swirlgate-module-lock.service"


@pytest.mark.parametrize("target, disabled", [("0.0.60", [LOOK, DDNS, CANARY, UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.59", [LOOK, DDNS, CANARY, UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.61~pre1", [DDNS, CANARY, UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.61", [DDNS, CANARY, UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.62~pre1", [UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]), ("0.0.62", [UNBOUND, UPS, METRICS, BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.63~pre1", [BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]), ("0.0.64", [BOOT_MARK, MODEL, DNS_LOOK, ALERT_STAMP, MODULE_LOCK]), ("0.0.65~pre1", [DNS_LOOK, ALERT_STAMP, MODULE_LOCK]), ("0.0.65", [DNS_LOOK, ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.66~pre1", [ALERT_STAMP, MODULE_LOCK]), ("0.0.66", [ALERT_STAMP, MODULE_LOCK]),
                                              ("0.0.67~pre1", [MODULE_LOCK]), ("0.0.68", [MODULE_LOCK]),
                                              ("0.0.69~pre1", []), ("0.0.69", [])])
def test_a_downgrade_disables_the_units_the_older_version_does_not_have(box, target, disabled):
    calls = box.run("prerm", "upgrade", target)
    assert downs(calls) == []
    assert [c for c in calls if "systemctl disable" in c] == disabled


def test_the_boot_record_is_emptied_with_the_code_that_keeps_it(box):
    box.run("prerm", "remove")                                       # none there: none made
    assert not (box.root / "var/lib/swirlgate/boot.json").exists()
    record = box.root / "var/lib/swirlgate/boot.json"
    for args, kept in ((("upgrade", "0.0.65"), True), (("upgrade", "0.0.64"), False), (("remove",), False)):
        record.write_text("{}")
        box.run("prerm", *args)
        assert record.read_text() == ("{}" if kept else "")


def test_abort_remove_stops_nothing(box):
    text = (REPO / "packaging/debian/postinst").read_text()
    assert 'if [ "$1" = configure ]; then' in text and "abort-remove" not in text     # postinst acts on configure only
    calls = box.run("postinst", "abort-remove", "0.0.60")
    assert downs(calls) == []

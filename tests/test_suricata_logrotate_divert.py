"""Debian's /etc/logrotate.d/suricata (a conffile of the suricata package) rotates eve.json nightly
with copytruncate and a postrotate that signals /var/run/suricata.pid, which swirlgate-suricata.service never writes:
left in place, `logrotate.service` fails every night, and the copy defeats the severe index
(tests/test_copytruncate_rotation.py).
swirlgate rotates the add-ons' logs itself (logs-trim: rename to .1, then HUP the unit), so postinst diverts
Debian's file out of logrotate's way, idempotently, also before suricata is installed (dpkg then writes it to the
diverted name), and `apt purge swirlgate` puts it back; `apt remove` leaves it as it is (a remove stops
and undoes nothing). The real maintainer scripts run with dpkg-divert emulated in a temporary root."""
import json
from pathlib import Path

import pytest

from swirlgate import storage
from swirlgate.modules import logs
from tests.test_remove_keeps_network_up import REPO, Box, stub

DEBIAN_FILE = "/var/log/suricata/*.log /var/log/suricata/*.json {\n    copytruncate\n    postrotate\n" \
              "        /bin/kill -HUP $(cat /var/run/suricata.pid)\n    endscript\n}\n"

# dpkg-divert, as far as these scripts use it: --add/--remove with --rename and --divert, one diversion database
DIVERT = r'''echo "dpkg-divert $*" >> {log}
db={db}; touch "$db"; op=; to=; pkg=
while [ $# -gt 1 ]; do
    case "$1" in
        --add|--remove) op=$1 ;;
        --divert) shift; to=$1 ;;
        --package) shift; pkg=$1 ;;
    esac
    shift
done
from=$1
if [ "$op" = --add ]; then
    if grep -qxF "$from $to $pkg" "$db"; then exit 0; fi
    if grep -q "^$from " "$db"; then echo "clashes" >&2; exit 2; fi
    echo "$from $to $pkg" >> "$db"
    if [ -e "$from" ] && [ ! -e "$to" ]; then mv "$from" "$to"; fi
else
    grep -qxF "$from $to $pkg" "$db" || exit 0
    grep -vxF "$from $to $pkg" "$db" > "$db.new" || true; mv "$db.new" "$db"
    if [ -e "$to" ] && [ ! -e "$from" ]; then mv "$to" "$from"; fi
fi
'''


class DivertBox(Box):
    def __init__(self, tmp_path: Path):
        super().__init__(tmp_path)
        self.db = tmp_path / "diversions"
        self.logrotate = self.root / "etc/logrotate.d"
        self.logrotate.mkdir(parents=True)
        stub(self.bin, "dpkg-divert", DIVERT.format(log=self.log, db=self.db))

    def configure(self):
        """postinst's diversion step, as `configure` runs it."""
        text = (REPO / "packaging/debian/postinst").read_text()
        block = text[text.index("    # Debian's /etc/logrotate.d/suricata (suricata's conffile)"):text.index("    # swirlgate-actions runs in sysinit.target")]
        return self.run("postinst-divert", text="#!/bin/sh\nset -e\n" + block)

    def diverted(self) -> list[str]:
        return self.db.read_text().splitlines() if self.db.exists() else []


@pytest.fixture
def box(tmp_path):
    b = DivertBox(tmp_path)
    b.record_units()
    return b


def test_an_upgrade_from_an_older_release_diverts_debians_file_and_a_second_configure_changes_nothing(box):
    f = box.logrotate / "suricata"
    f.write_text(DEBIAN_FILE)
    box.configure()
    assert not f.exists()
    assert (box.logrotate / "suricata.swirlgate.disabled").read_text() == DEBIAN_FILE
    assert box.diverted() == [f"{f} {box.logrotate}/suricata.swirlgate.disabled swirlgate"]
    box.configure()                                                   # apt reinstall, the next upgrade
    assert not f.exists() and len(box.diverted()) == 1


def test_a_box_without_suricata_yet_gets_the_diversion_for_a_later_install(box):
    box.configure()
    assert len(box.diverted()) == 1 and list(box.logrotate.iterdir()) == []


def test_remove_leaves_it_and_purge_puts_debians_file_back(box):
    f = box.logrotate / "suricata"
    f.write_text(DEBIAN_FILE)
    box.configure()
    box.run("prerm", "remove")
    box.run("postrm", "remove")
    assert not f.exists() and len(box.diverted()) == 1                # remove: nothing undone
    box.run("postrm", "purge")
    assert f.read_text() == DEBIAN_FILE and box.diverted() == []
    assert not (box.logrotate / "suricata.swirlgate.disabled").exists()


def test_purge_after_suricata_went_too_only_drops_the_diversion(box):
    box.configure()
    box.run("postrm", "purge")
    assert box.diverted() == [] and list(box.logrotate.iterdir()) == []


def test_logrotate_skips_the_diverted_name():
    """logrotate's built-in taboo list includes `.disabled`: a file of that suffix in /etc/logrotate.d is not read."""
    assert "suricata.swirlgate.disabled".endswith(".disabled")


def test_swirlgate_rotates_suricata_by_rename_and_hup_of_its_own_unit(tmp_path):
    """What replaces Debian's rotation: logs-trim renames a live log past half the cap to .1 (a new inode for the
    severe index to follow) and HUPs swirlgate-suricata, which reopens its logs; no pid file involved."""
    spec = logs.ADDON_LOGS["suricata"]
    assert spec["unit"] == "swirlgate-suricata.service" and spec["reopen_on_hup"] is True
    d = tmp_path / "suricata"
    d.mkdir()
    eve = d / "eve.json"
    eve.write_bytes(b"x" * (3 * storage.MIB))
    state = tmp_path / "storage.json"
    state.write_text(json.dumps({"addon_mib": 4, "addons": [{"name": "suricata", "dirs": [str(d)],
                                                            "unit": "swirlgate-suricata.service",
                                                            "reopen_on_hup": True}]}))
    ino = eve.stat().st_ino
    ran = []
    out = storage.trim(lambda argv: ran.append(argv) or type("R", (), {"returncode": 0})(), state)
    assert out["suricata"]["rotated"] == [str(eve)]
    assert (d / "eve.json.1").stat().st_ino == ino
    assert ran == [["systemctl", "kill", "-s", "HUP", "swirlgate-suricata.service"]]

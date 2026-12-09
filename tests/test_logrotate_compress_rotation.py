"""Debian's /etc/logrotate.d/suricata (`copytruncate` + `compress`, no `delaycompress`) leaves only eve.json.1.gz,
which nothing reads, so the severe alerts written after the last read are lost at each rotation; and when eve.json
grows back past the last read's offset before the next read, the truncation would go unseen: the alert lost and
`severe_complete` true.

Swirlgate diverts Debian's logrotate file (its own logs-trim rotates by rename), and the index fingerprints the bytes
before its offset. The cases below use these sizes: the index at 5 MiB, then 0.5 MiB or 6 MiB after the rotation. A
rotation that leaves no readable copy is an honest gap in both, never a silent `severe_complete: true`; with a plain
copy beside it (a `delaycompress` config) the alert is kept."""
import gzip
import os
import shutil
import time

import pytest

from tests.test_severe_index_past_cap import ATTACKER, CHEAP, FLOODER, PAD, SEVERE, VICTIM, alerts, line

MIB = 1024 * 1024


def cheap(eve, mib, start, span):
    """About `mib` MiB of padded cheap alerts spread over `span` seconds from `start`."""
    n = int(mib * MIB / len(line(start, FLOODER, VICTIM, CHEAP, 3, PAD)))
    with open(eve, "a") as f:
        f.write("".join(line(start + i * span / max(n, 1), FLOODER, VICTIM, CHEAP, 3, PAD) for i in range(n)))


def logrotate(eve, compress=True):
    """Debian's file as the suricata package ships it: copytruncate, then gzip of the copy (no delaycompress)."""
    copy = eve.with_name("eve.json.1")
    shutil.copyfile(eve, copy)
    with open(eve, "r+b") as f:
        f.truncate(0)
    if compress:
        with open(copy, "rb") as src, gzip.open(str(copy) + ".gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
        os.unlink(copy)


@pytest.mark.parametrize("case, after_mib", [("shrunk", 0.5), ("grown_past_offset", 6)])
def test_debians_rotation_with_compress_is_an_honest_gap(tmp_path, case, after_mib):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "suricata-severe.json"
    eve.write_text("")
    cheap(eve, 5, now - 120, 20)
    first = alerts(eve, index, now - 99)                               # "read at 5 MiB"
    assert first["read"]["severe_complete"] is True
    with open(eve, "a") as f:
        f.write(line(now - 95, ATTACKER, VICTIM, SEVERE, 1))           # after the last read
    cheap(eve, 0.1, now - 94, 2)
    logrotate(eve)
    cheap(eve, after_mib, now - 90, 2)
    if case == "grown_past_offset":
        import json
        assert eve.stat().st_size > json.loads(index.read_text())["offset"]     # grown past the old offset
    nxt = alerts(eve, index, now)
    assert nxt["severity"]["high"] == 0                                # in eve.json.1.gz: not read (known)
    assert nxt["read"]["severe_complete"] is False                     # true if the truncation went unseen


@pytest.mark.parametrize("after_mib", [0.5, 6])
def test_with_a_plain_copy_beside_it_the_severe_alert_is_kept(tmp_path, after_mib):
    now = time.time()
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "suricata-severe.json"
    eve.write_text("")
    cheap(eve, 5, now - 120, 20)
    alerts(eve, index, now - 99)
    with open(eve, "a") as f:
        f.write(line(now - 95, ATTACKER, VICTIM, SEVERE, 1))
    cheap(eve, 0.1, now - 94, 2)
    logrotate(eve, compress=False)
    cheap(eve, after_mib, now - 90, 2)
    nxt = alerts(eve, index, now)
    assert nxt["severity"]["high"] == 1 and nxt["read"]["severe_complete"] is True


def test_the_iso_installs_logrotate_and_swirlgate_diverts_debians_file():
    """The Swirlgate ISO is a Debian 13 netinst whose base system has every package of priority `important`,
    logrotate among them (a cloud image leaves it out); swirlgate's own package neither depends on it nor recommends
    it, and its postinst diverts /etc/logrotate.d/suricata either way, also before suricata is installed."""
    from tests.test_remove_keeps_network_up import REPO
    control = (REPO / "packaging/build-deb.sh").read_text()
    assert "logrotate" not in control.split("Depends:", 1)[1].split("Section:", 1)[0]
    preseed = (REPO / "installer/preseed.cfg").read_text()
    assert "pkgsel/include" not in preseed or "logrotate" not in preseed        # nothing removes it either
    postinst = (REPO / "packaging/debian/postinst").read_text()
    assert "dpkg-divert" in postinst and "/etc/logrotate.d/suricata" in postinst

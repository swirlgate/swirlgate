"""Log rotation of eve.json with `copytruncate` (the same inode, the file shrinks) is not a gap in the severe index.
The index fingerprints the bytes before its offset, so a copy of the old file is recognised as eve.json.1 and its
rest is read; a cold start and the backward read go on into eve.json.1. (The packaging side, Swirlgate owning the
rotation, is tests/test_suricata_logrotate_divert.py.)"""
import json
import os
import shutil
import time

from swirlgate.addons import suricata_alerts as sa
from tests.test_severe_index_past_cap import ATTACKER, CHEAP, FLOODER, SEVERE, VICTIM, alerts, flood, line


def copytruncate(eve):
    """What logrotate's copytruncate does: copy eve.json to eve.json.1, then truncate eve.json in place."""
    shutil.copyfile(eve, eve.with_name("eve.json.1"))
    with open(eve, "r+b") as f:
        f.truncate(0)


def setup(tmp_path, now):
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.write_text(line(now - 300, FLOODER, VICTIM, CHEAP, 3))
    alerts(eve, index, now - 290)                                    # a warm index
    with open(eve, "a") as f:
        f.write(line(now - 280, ATTACKER, VICTIM, SEVERE, 1))
    flood(eve, now - 279, 200)
    alerts(eve, index, now - 270)                                    # it has read the severe alert
    with open(eve, "a") as f:                                        # and more comes before the rotation
        f.write(line(now - 260, "192.168.40.12", VICTIM, SEVERE, 1))
    return eve, index


def test_a_copytruncate_rotation_keeps_the_index_complete(tmp_path):
    now = time.time()
    eve, index = setup(tmp_path, now)
    ino = eve.stat().st_ino
    copytruncate(eve)
    assert eve.stat().st_ino == ino
    flood(eve, now - 250, 300)
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 2                             # the one indexed and the one after it
    assert suri["read"]["severe_complete"] is True                   # not a gap
    assert suri["read"]["complete"] is True                          # the read went on into eve.json.1


def test_a_copytruncate_that_grew_past_the_old_offset_is_still_told_from_new_bytes(tmp_path):
    now = time.time()
    eve, index = setup(tmp_path, now)
    offset = json.loads(index.read_text())["offset"]
    copytruncate(eve)
    flood(eve, now - 250, 2000)
    assert eve.stat().st_size > offset                               # the same inode, longer than before
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 2 and suri["read"]["severe_complete"] is True


def test_a_truncation_without_a_copy_is_still_a_gap(tmp_path):
    now = time.time()
    eve, index = setup(tmp_path, now)
    with open(eve, "r+b") as f:
        f.truncate(0)
    flood(eve, now - 250, 50)
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1                             # what it had indexed stays
    assert suri["read"]["severe_complete"] is False                  # honest: the bytes after its offset are gone


def test_a_cold_start_after_a_copytruncate_finds_the_severe_alert_in_eve_json_1(tmp_path):
    now = time.time()
    eve, index = setup(tmp_path, now)
    copytruncate(eve)
    flood(eve, now - 250, 300)
    index.unlink()                                                   # a cold start (index removed)
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 2                             # found in eve.json.1
    assert suri["read"]["severe_complete"] is True


def test_a_cold_start_after_a_rename_rotation_finds_it_too(tmp_path):
    now = time.time()
    eve, index = setup(tmp_path, now)
    os.rename(eve, tmp_path / "eve.json.1")
    eve.write_text("")
    flood(eve, now - 250, 300)
    index.unlink()
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 2 and suri["read"]["severe_complete"] is True


def test_a_cold_start_with_no_room_left_for_eve_json_1_does_not_claim_it(tmp_path, monkeypatch):
    now = time.time()
    eve, index = setup(tmp_path, now)
    copytruncate(eve)
    flood(eve, now - 250, 300)
    index.unlink()
    monkeypatch.setattr(sa, "INDEX_SCAN_MAX", eve.stat().st_size // 2)
    suri = alerts(eve, index, now)
    assert suri["read"]["severe_complete"] is False


def test_an_index_from_an_older_release_without_a_fingerprint_goes_on_and_gets_one(tmp_path):
    """An index written without a fingerprint is taken as it was (same inode, not shorter) and gets one."""
    now = time.time()
    eve, index = setup(tmp_path, now)
    st = json.loads(index.read_text())
    for k in ("fp", "fp_at"):
        st.pop(k)
    index.write_text(json.dumps(st))
    suri = alerts(eve, index, now - 255)
    assert suri["severity"]["high"] == 2 and suri["read"]["severe_complete"] is True
    assert "fp" in json.loads(index.read_text())


def test_the_backward_read_reaches_into_eve_json_1_with_what_is_left_of_its_budget(tmp_path):
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text(line(now - 400, FLOODER, VICTIM, CHEAP + 1, 3))
    copytruncate(eve)
    eve.write_text(line(now - 100, FLOODER, VICTIM, CHEAP, 3))
    out = sa.window(10, None, eve=eve, now=now, index=None)
    assert {r["signature_id"] for r in out["rows"]} == {CHEAP, CHEAP + 1} and out["complete"] is True
    small = sa.window(10, None, eve=eve, now=now, index=None, budget=len(eve.read_bytes()) + 10)
    assert small["complete"] is False                                # the budget ended inside eve.json.1


def test_right_after_a_rename_rotation_the_window_is_read_from_eve_json_1(tmp_path):
    """After `mv eve.json eve.json.1` + HUP and before Suricata writes its new eve.json, the window is
    read from eve.json.1 alone."""
    now = time.time()
    eve, index = setup(tmp_path, now)
    os.replace(eve, eve.with_name("eve.json.1"))
    assert not eve.exists()
    out = sa.window(10, eve=eve, now=now, index=None)
    assert out["available"] is not False and sum(r["count"] for r in out["rows"] if r.get("severity") == 1) == 2
    with_index = alerts(eve, index, now)                             # the console's path, with the severe index
    assert with_index["severity"]["high"] == 2

"""Rotations after a read at offset 0 (it saw an empty eve.json, e.g. right after a rotation).

The fingerprint of the 0 bytes before the offset matches any eve.json.1, so it cannot tell the file the last read
saw from another one; an empty fingerprint therefore tells nothing. Two rename rotations are a gap the answer admits
(`severe_complete` false), not a severe alert silently lost; one rotation (eve.json.1 is the old file itself) is
still read; and a copytruncate after an empty read (the same inode, nothing to fingerprint) is told by the
eve.json.1 that was not there, or not the same, at the last read: a gap too (one copy cannot be told from two)."""
import os
import shutil
import time

from tests.test_severe_index_past_cap import ATTACKER, CHEAP, FLOODER, SEVERE, VICTIM, alerts, line


def rename(eve):
    os.replace(eve, eve.with_name("eve.json.1"))
    eve.write_text("")


def start_empty(tmp_path, now):
    """An index whose last read was at offset 0: eve.json empty right after a rotation."""
    eve, index = tmp_path / "eve.json", tmp_path / "run" / "idx.json"
    eve.with_name("eve.json.1").write_text(line(now - 400, FLOODER, VICTIM, CHEAP, 3))
    eve.write_text("")
    first = alerts(eve, index, now - 300)
    assert first["read"]["severe_complete"] is True
    import json
    assert json.loads(index.read_text())["offset"] == 0
    return eve, index


def test_two_renames_after_an_empty_read_are_a_gap_not_a_silent_loss(tmp_path):
    now = time.time()
    eve, index = start_empty(tmp_path, now)
    with open(eve, "a") as f:
        f.write(line(now - 250, ATTACKER, VICTIM, SEVERE, 1))     # into the file that is rotated away twice
    rename(eve)
    with open(eve, "a") as f:
        f.write(line(now - 200, FLOODER, VICTIM, CHEAP, 3))
    rename(eve)                                                   # the severe one's file is gone (eve.json.2)
    with open(eve, "a") as f:
        f.write(line(now - 100, FLOODER, VICTIM, CHEAP, 3))
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 0
    assert suri["read"]["severe_complete"] is False               # a gap, not a silent true


def test_one_rename_after_an_empty_read_is_still_read_whole(tmp_path):
    now = time.time()
    eve, index = start_empty(tmp_path, now)
    with open(eve, "a") as f:
        f.write(line(now - 250, ATTACKER, VICTIM, SEVERE, 1))
    rename(eve)                                                   # eve.json.1 is the old file itself (its inode)
    with open(eve, "a") as f:
        f.write(line(now - 100, FLOODER, VICTIM, CHEAP, 3))
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1 and suri["read"]["severe_complete"] is True


def test_a_copytruncate_after_an_empty_read_is_not_taken_for_new_bytes(tmp_path):
    now = time.time()
    eve, index = start_empty(tmp_path, now)
    with open(eve, "a") as f:
        f.write(line(now - 250, ATTACKER, VICTIM, SEVERE, 1))
    # copytruncate by hand, as logrotate does it: the copy before moves on to .2, and eve.json.1 is a new file. Written
    # over the one that was there it would keep its inode, and with a line of the same length inside one tick of the
    # file system's clock nothing would tell it from the file the last read saw.
    os.replace(eve.with_name("eve.json.1"), eve.with_name("eve.json.2"))
    shutil.copyfile(eve, eve.with_name("eve.json.1"))             # eve.json itself keeps its inode
    with open(eve, "r+b") as f:
        f.truncate(0)
    with open(eve, "a") as f:
        f.write(line(now - 100, FLOODER, VICTIM, CHEAP, 3) * 3)   # regrown past the old offset (0, always)
    suri = alerts(eve, index, now)
    # one copy or two cannot be told apart after an empty read: the index says it has a gap. Calling it
    # complete would hold here only because the window's own read reaches eve.json.1; behind a flood it would not.
    assert suri["read"]["severe_complete"] is False
    assert suri["severity"]["high"] == 1                          # the window's read still finds it in the copy


def test_an_empty_read_with_nothing_rotated_stays_complete(tmp_path):
    now = time.time()
    eve, index = start_empty(tmp_path, now)
    with open(eve, "a") as f:
        f.write(line(now - 250, ATTACKER, VICTIM, SEVERE, 1))
    suri = alerts(eve, index, now)
    assert suri["severity"]["high"] == 1 and suri["read"]["severe_complete"] is True
    with open(eve, "a") as f:
        f.write(line(now - 50, FLOODER, VICTIM, CHEAP, 3))
    assert alerts(eve, index, now)["read"]["severe_complete"] is True

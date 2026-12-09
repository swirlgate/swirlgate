"""tests/vm/snapcheck.py — the suite's questions about snapshots-status, checked here.

The suite runs on a btrfs machine and cannot be run here, but its question-answering is pure
JSON in, exit code out, so every question it asks gets a case here. The shapes are the ones
swirlgate/snapshots.py's status() produces (see tests/test_snapshots.py). The device name is invented.
"""
import json
import subprocess
import sys
from pathlib import Path

SNAPCHECK = Path(__file__).parent / "vm" / "snapcheck.py"

STATUS = {"errors": [],
          "root_fs": {"fstype": "btrfs", "source": "/dev/nvme1n1p2", "options": "", "subvol": "/@rootfs"},
          "snapper": {"present": True, "config": {"TIMELINE_CREATE": "no"}},
          "snapshots": [{"number": 3, "type": "pre", "pre_number": "", "date": "2026-11-20 07:15:02",
                         "description": "apt", "cleanup": "number", "important": True},
                        {"number": 4, "type": "post", "pre_number": "3", "date": "2026-11-20 07:16:40",
                         "description": "apt", "cleanup": "number", "important": True},
                        {"number": 5, "type": "single", "pre_number": "", "date": "2026-11-21 00:00:00",
                         "description": "", "cleanup": "number", "important": False}],
          "space": None,
          "rollback": {"layout_ok": True, "reason": "", "source": "/dev/nvme1n1p2",
                       "staged": None, "done": None, "old_roots": []}}


def ask(what, *args, doc=STATUS):
    return subprocess.run([sys.executable, str(SNAPCHECK), what, *args],
                          input=json.dumps(doc), capture_output=True, text=True)


def test_yes_and_no_are_exit_codes_not_words():
    assert ask("layout").returncode == 0
    off = json.loads(json.dumps(STATUS))
    off["rollback"]["layout_ok"] = False
    assert ask("layout", doc=off).returncode == 1


def test_the_pair_and_its_numbers():
    assert ask("count").stdout.strip() == "3"
    assert ask("numbers").stdout.strip() == "3 4 5"
    assert ask("pre").stdout.strip() == "3"          # the apt pre, not the single
    assert ask("post").stdout.strip() == "4"         # the post that closes #3 (pre_number is a string)
    alone = {"snapshots": [s for s in STATUS["snapshots"] if s["type"] != "post"]}
    assert ask("post", doc=alone).returncode == 1    # no pair to close


def test_the_staged_questions():
    staged = json.loads(json.dumps(STATUS))
    staged["rollback"]["staged"] = {"number": 3, "old_root": "@rootfs.before-3-20251123-010000"}
    assert ask("staged", doc=staged).returncode == 0
    assert ask("staged").returncode == 1
    assert ask("staged-is", "3", doc=staged).returncode == 0
    assert ask("staged-is", "5", doc=staged).returncode == 1
    assert ask("staged-root", "@rootfs.before-3-", doc=staged).returncode == 0
    assert ask("staged-root", "@rootfs.before-5-", doc=staged).returncode == 1


def test_the_done_and_old_root_questions(tmp_path):
    done = json.loads(json.dumps(STATUS))
    done["rollback"]["done"] = {"number": 3}
    done["rollback"]["old_roots"] = [{"name": "@rootfs.before-3-20251123-010000", "size": 1000}]
    assert ask("done-is", "3", doc=done).returncode == 0
    assert ask("done-is", "3").returncode == 1
    assert ask("oldroot", "@rootfs.before-3-", doc=done).stdout.strip() == "@rootfs.before-3-20251123-010000"
    assert ask("oldroot", "@rootfs.before-9-", doc=done).returncode == 1
    assert ask("oldroots", doc=done).stdout.strip().startswith("@rootfs.before-3-")
    (tmp_path / "nums").write_text("3 4 5\n")
    assert ask("has-numbers", str(tmp_path / "nums")).returncode == 0
    (tmp_path / "gone").write_text("3 4 99\n")
    assert ask("has-numbers", str(tmp_path / "gone")).returncode == 1


def test_nonsense_is_2_not_1():
    bad = subprocess.run([sys.executable, str(SNAPCHECK), "layout"], input="not json",
                         capture_output=True, text=True)
    assert bad.returncode == 2
    assert ask("no-such-question").returncode == 2

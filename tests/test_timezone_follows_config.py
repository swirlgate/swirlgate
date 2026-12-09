"""The zone must survive a power cut shortly after it was set (with the root mounted `commit=120`, /etc/localtime may
not have reached the disk while the marker had). Apply sets the zone again whenever the marker and the zone the box
runs on disagree, even if the marker did not change, and the helper syncs the change to disk."""
from pathlib import Path

import pytest

from swirlgate.modules import firewall, timezone

HELPER = Path(__file__).resolve().parents[1] / "packaging/lib/timezone"


def tree(tmp_path, marker, running):
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/timezone").write_text(marker + "\n")
    (tmp_path / "etc/timezone").write_text(running + "\n")
    return tmp_path


@pytest.mark.parametrize("running, again", [("Etc/UTC", True), ("Etc/GMT-3", False)])
def test_apply_sets_the_zone_again_when_the_box_runs_on_another(tmp_path, monkeypatch, running, again):
    monkeypatch.setattr(timezone, "ROOT", tree(tmp_path, "Etc/GMT-3", running))
    # drift is judged only when the configuration being applied
    # sets the zone (its render)
    monkeypatch.setattr(timezone.MODULE, "want", "Etc/GMT-3")
    cmds = timezone.MODULE.reload(set())                         # the marker did not change
    assert (cmds[:1] == [[timezone.HELPER]]) is again
    if again:                                                    # and the time rules are read again on the new clock
        assert cmds[1:] == firewall.MODULE.reload({firewall.PATH})


def test_no_marker_no_zone_change(tmp_path, monkeypatch):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/timezone").write_text("Etc/UTC\n")
    monkeypatch.setattr(timezone, "ROOT", tmp_path)
    assert timezone.MODULE.reload(set()) == []


def test_the_helper_makes_the_change_durable():
    text = HELPER.read_text()
    after = text[text.index("timedatectl set-timezone"):]
    assert "sync -f /etc/localtime" in after


def test_a_stale_progress_temp_file_from_a_crashed_apply_is_removed(tmp_path):
    """A crash during an apply left `.apply-progress.json.<rand>.tmp` behind."""
    import os
    import time

    from swirlgate import apply
    paths = apply.Paths(tmp_path)
    paths.progress.parent.mkdir(parents=True, exist_ok=True)
    old = paths.progress.parent / f".{paths.progress.name}.abc123.tmp"
    new = paths.progress.parent / f".{paths.progress.name}.def456.tmp"
    other = paths.progress.parent / ".something-else.tmp"
    for f in (old, new, other):
        f.write_text("{}")
    os.utime(old, (time.time() - 3600, time.time() - 3600))
    os.utime(other, (time.time() - 3600, time.time() - 3600))
    apply._drop_stale_progress(paths)
    assert not old.exists() and new.exists() and other.exists()


# --- the zone the box runs on is the /etc/localtime link -----------------------------

def test_a_stale_etc_timezone_beside_the_right_link_is_no_drift(tmp_path, monkeypatch):
    """Debian 13's timedatectl no longer writes /etc/timezone; one left from Debian 12 stays stale. The link is what
    the clock follows: no drift, no helper and no firewall reload at every apply, and doctor is ok."""
    from swirlgate import doctor
    root = tree(tmp_path, "Etc/GMT-3", "Etc/UTC")                  # /etc/timezone: stale
    (root / "etc/localtime").symlink_to("/usr/share/zoneinfo/Etc/GMT-3")
    monkeypatch.setattr(timezone, "ROOT", root)
    assert timezone.os_zone(root) == "Etc/GMT-3" and timezone.MODULE.reload(set()) == []
    (root / "etc/swirlgate/swirlgate.toml").write_text("")               # doctor reads the zone the same way
    assert doctor.os_timezone(root) == "Etc/GMT-3"


def test_a_zone_that_cannot_be_read_never_reloads_at_every_apply(tmp_path, monkeypatch):
    root = tmp_path
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/timezone").write_text("Etc/GMT-3\n")   # no /etc/localtime, no /etc/timezone
    monkeypatch.setattr(timezone, "ROOT", root)
    assert timezone.os_zone(root) is None and timezone.MODULE.reload(set()) == []


def test_the_helper_keeps_an_existing_etc_timezone_in_step():
    text = HELPER.read_text()
    assert 'if [ -f /etc/timezone ]; then echo "$zone" > /etc/timezone; fi' in text
    assert "writes /etc/localtime and /etc/timezone" not in text


def test_a_removed_setting_leaves_an_old_marker_inert(tmp_path, monkeypatch):
    """`[system] timezone` removed from the configuration, the zone changed by hand: an old
    marker no longer turns the zone back (and reloads the firewall) at every apply."""
    from swirlgate.config import Config
    monkeypatch.setattr(timezone, "ROOT", tree(tmp_path, "Etc/GMT-3", "America/New_York"))
    cfg = type("C", (), {"system": type("S", (), {"timezone": None})()})()
    assert timezone.MODULE.render(cfg) == {}
    assert timezone.MODULE.reload(set()) == []
    assert Config  # the module is importable as configured

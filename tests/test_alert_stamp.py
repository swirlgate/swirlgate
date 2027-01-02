"""The stamps that say "something changed" for the brain's `wait`: who writes them, what changes them, and the two places
that start and stop the unit that writes one of them."""
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from swirlgate import addon_summary, alert_stamp, apply, brain, config, db, modules, priv
from swirlgate.modules import alert_stamp as module

ROOT = Path(__file__).resolve().parent.parent
UNIT = ROOT / "packaging/systemd" / alert_stamp.UNIT
INSIDE = "192.0.2.10"
OUTSIDE = "198.51.100.7"
NETS = ["192.0.2.0/24", "2001:db8:1::/64"]


def alert(src=INSIDE, dst=OUTSIDE, severity=1, **more) -> str:
    return json.dumps({"event_type": "alert", "src_ip": src, "dest_ip": dst,
                       "alert": {"signature_id": 9000001, "signature": "a test rule", "severity": severity}} | more,
                      separators=(",", ":")) + "\n"


@pytest.fixture
def log(tmp_path):
    """A watch over a log that already holds a severe alert."""
    eve, nets = tmp_path / "eve.json", tmp_path / "networks"
    eve.write_text(alert())
    nets.write_text("# a header\n" + "\n".join(NETS) + "\n")
    w = alert_stamp.Watch(eve, tmp_path / "run/stamp", alert_stamp.networks(nets))
    w.add = lambda text: eve.open("a").write(text)
    return w


def count(w) -> int:
    return alert_stamp.read(w.stamp)[0]


# --- the file --------------------------------------------------------------------------------------------------------

def test_a_stamp_is_two_numbers_and_nothing_else(log):
    log.add(alert())
    assert log.look(now=1_800_000_000.7)
    assert log.stamp.read_text() == "1 1800000000\n"
    assert alert_stamp.read(log.stamp) == (1, 1_800_000_000)
    assert log.stamp.stat().st_mode & 0o777 == 0o644                  # the console, another user, reads it


@pytest.mark.parametrize("content", ["", "x", "1", "1 2 3", "-1 5", "1 2\n3 4\n", "9" * 40 + " 1", "1 2 " + "x" * 100])
def test_what_is_no_stamp_counts_as_none(tmp_path, content):
    (tmp_path / "s").write_text(content)
    assert alert_stamp.read(tmp_path / "s") == (0, 0)


def test_a_link_a_fifo_or_nothing_at_the_stamps_name_counts_as_none(tmp_path):
    (tmp_path / "real").write_text("7 7\n")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    os.mkfifo(tmp_path / "fifo")                                      # opened like a file it would block for good
    assert [alert_stamp.read(tmp_path / n) for n in ("link", "fifo", "none")] == [(0, 0)] * 3


def test_the_counter_moves_with_either_stamp(tmp_path):
    seen = [alert_stamp.counter(tmp_path)]
    for path in (alert_stamp.ALERTS, alert_stamp.SIGN_INS, alert_stamp.ALERTS):
        alert_stamp.bump(tmp_path / path.relative_to("/"))
        seen.append(alert_stamp.counter(tmp_path))
    assert seen == [0, 1, 2, 3]


# --- what changes the alert stamp ------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    alert(), alert(OUTSIDE, INSIDE), alert("2001:db8:1::5", OUTSIDE), alert(OUTSIDE, "2001:DB8:1:0::5")])
def test_a_severe_alert_from_or_to_an_inside_address_changes_it(log, line):
    log.add(line)
    assert log.look() and count(log) == 1


@pytest.mark.parametrize("line", [
    alert(severity=2), alert(severity=3), alert(severity="1"), alert(severity=True), alert(severity=None),
    alert(OUTSIDE, "203.0.113.9"), alert(None, None), alert(5, ["192.0.2.10"]),
    alert(event_type="stats"), alert(alert="x"), alert(alert=None),
    alert(severity=2, http={"severity": 1}),                          # a field beside the alert's own is not its severity
    "not json\n", "[]\n", "\n", '"alert" "severity":1\n', "\x00\xff\n", '{"event_type":"alert","severity":1' + "[" * 50000 + "\n"])
def test_anything_else_does_not_and_the_line_after_it_still_counts(log, line):
    log.add(line)
    assert not log.look() and count(log) == 0
    log.add(alert())
    assert log.look() and count(log) == 1


def test_what_the_log_held_before_the_start_is_not_news(log):
    assert not log.look() and not log.stamp.exists()


def test_a_flood_is_one_change_a_look_and_a_look_is_a_second(log):
    log.add(alert() * 5000)
    assert log.look() and count(log) == 1
    assert not log.look()
    assert alert_stamp.EVERY >= 1


def test_half_a_line_waits_for_its_end(log):
    text = alert()
    log.add(text[:40])
    assert not log.look()
    log.add(text[40:])
    assert log.look()


def test_a_rotated_and_a_truncated_log_are_read_from_the_top(log):
    log.eve.rename(log.eve.with_name("eve.json.1"))
    assert not log.look()                                             # between the rename and the new file
    log.eve.write_text(alert())
    assert log.look() and count(log) == 1
    log.add(alert() * 3)
    assert log.look()
    log.eve.write_text(alert())                                       # copytruncate: the same file, shorter
    assert log.look() and count(log) == 3


def test_a_log_that_comes_later_is_read_from_its_top(tmp_path):
    w = alert_stamp.Watch(tmp_path / "eve.json", tmp_path / "stamp", [ipaddress.ip_network(NETS[0])])
    assert not w.look()
    w.eve.write_text(alert())
    assert w.look()


def test_a_stamp_that_cannot_be_written_is_owed_and_said_once(log, monkeypatch, capsys):
    real = alert_stamp.fsio.atomic_write
    monkeypatch.setattr(alert_stamp.fsio, "atomic_write", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    log.add(alert())
    assert not log.look() and not log.look()
    assert capsys.readouterr().err.count("No space left") == 1
    monkeypatch.setattr(alert_stamp.fsio, "atomic_write", real)
    assert log.look() and not log.look()


def test_a_restarted_watch_goes_on_with_the_counter(log):
    log.add(alert())
    log.look()
    again = alert_stamp.Watch(log.eve, log.stamp, log.inside)
    log.add(alert())
    assert again.look() and count(log) == 2


# --- the unit's file -------------------------------------------------------------------------------------------------

def settings() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in UNIT.read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_the_unit_has_the_summarys_hardening_and_no_network():
    s, summary = settings(), {}
    for line in (UNIT.parent / "swirlgate-addon-summary.service").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            summary.setdefault(k, []).append(v)
    for key in ("ProtectSystem", "ProtectHome", "PrivateTmp", "NoNewPrivileges", "RestrictSUIDSGID", "ProtectKernelTunables",
                "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups", "ProtectClock", "ProtectHostname",
                "LockPersonality", "RestrictRealtime", "RestrictNamespaces", "SystemCallArchitectures"):
        assert s.get(key) == summary[key], key
    assert s["PrivateNetwork"] == ["yes"] and s["RestrictAddressFamilies"] == ["none"] and s["IPAddressDeny"] == ["any"]


def test_the_unit_is_its_own_user_without_a_capability_and_writes_one_directory():
    s = settings()
    user = s["User"][0]
    assert user == s["Group"][0] == "swirlgate-alert-stamp" and s["SupplementaryGroups"] == ["suricata"]
    assert s["CapabilityBoundingSet"] == s["AmbientCapabilities"] == [""]
    assert "ReadWritePaths" not in s and "StateDirectory" not in s
    assert "/run/" + s["RuntimeDirectory"][0] == str(alert_stamp.ALERTS.parent) == s["BindPaths"][0]
    assert s["RuntimeDirectoryMode"] == ["0755"] and s["RuntimeDirectoryPreserve"] == ["yes"]
    assert s["TemporaryFileSystem"] == ["/run:ro"] and s["BindReadOnlyPaths"] == [str(alert_stamp.NETWORKS)]
    assert re.search(rf"^u {user} ", (ROOT / "packaging/sysusers/swirlgate-alert-stamp.conf").read_text(), re.M)
    assert "swirlgate-alert-stamp.conf" in (ROOT / "packaging/build-deb.sh").read_text()
    assert "systemd-sysusers swirlgate-alert-stamp.conf" in (ROOT / "packaging/debian/postinst").read_text()


def test_the_unit_starts_only_with_a_brain_and_suricata_in_the_configuration_and_never_by_a_timer():
    s = settings()
    assert s["ConditionPathExists"] == [str(alert_stamp.NETWORKS), "/usr/bin/suricata"]
    assert s["WantedBy"] == ["multi-user.target"]                     # a box that boots with the brain online has it
    assert s["ExecStart"] == ["/usr/bin/python3 -I -m swirlgate.alert_stamp watch"]
    named = [p.name for p in UNIT.parent.iterdir() if p.is_file() and p != UNIT and alert_stamp.UNIT in p.read_text()]
    assert named == []


# --- who starts and stops it -----------------------------------------------------------------------------------------

class Systemctl:
    def __init__(self, fails=()):
        self.calls, self.fails = [], fails

    def __call__(self, argv):
        assert argv[0] == "systemctl"
        self.calls.append(" ".join(argv[1:]))
        return subprocess.CompletedProcess(argv, int(argv[1] in self.fails), "", "it is masked\n" if argv[1] in self.fails else "")


ON = [f"enable {alert_stamp.UNIT}", f"start {alert_stamp.UNIT}"]
CHANGED = [f"enable {alert_stamp.UNIT}", f"restart {alert_stamp.UNIT}"]
OFF = [f"disable --now {alert_stamp.UNIT}"]


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", "/var/lib/swirlgate/console")
    return tmp_path


def database(box):
    return db.connect(box / "var/lib/swirlgate/console")


def paired(box):
    conn = database(box)
    brain.pair(conn, actor="admin", name="local", emit=lambda *a, **k: True)
    return conn


def follow(box, **kw):
    s = Systemctl()
    assert alert_stamp.follow(s, box, **kw) is None
    return s.calls


def test_the_unit_follows_the_brains_switch(box):
    assert follow(box) == OFF                                         # no console database yet
    database(box).close()
    assert follow(box) == OFF                                         # and none paired
    conn = paired(box)
    assert follow(box) == ON and follow(box, changed=True) == CHANGED
    brain.set_online(conn, None, False, actor="admin")
    assert follow(box) == follow(box, changed=True) == OFF
    brain.set_online(conn, None, True, actor="admin")
    assert follow(box) == ON
    brain.unpair(conn, actor="admin", emit=lambda *a, **k: True)
    assert follow(box) == OFF


def test_a_switch_that_cannot_be_read_leaves_the_unit_as_it_is(box):
    state = box / "var/lib/swirlgate/console"
    state.mkdir(parents=True)
    (state / "swirlgate.db").write_text("no database")
    s = Systemctl()
    assert "left as it is" in alert_stamp.follow(s, box) and s.calls == []


def test_a_unit_that_does_not_start_is_said(box):
    paired(box)
    assert "it is masked" in alert_stamp.follow(Systemctl(fails=("enable",)), box)


def test_every_switch_asks_root_and_a_switch_that_changes_nothing_does_not(box, alert_watch):
    conn = paired(box)
    brain.set_online(conn, None, True, actor="admin")
    assert alert_watch == []
    brain.set_online(conn, None, False, actor="admin")
    brain.set_online(conn, None, True, actor="cli")
    assert len(alert_watch) == 2


def test_the_daily_window_asks_after_its_edge_is_stored(box, monkeypatch):
    conn = paired(box)
    seen = []
    monkeypatch.setattr(brain, "follow_alert_watch", lambda: seen.append((conn.in_transaction, alert_stamp.online(box))))
    monkeypatch.setattr(brain, "window_edge", lambda window, now: ("end", "2026-01-02 end"))
    cfg = config.Config(brain=config.Brain(window="08:00-20:00"))
    assert brain._window(conn, cfg, 1_800_000_000, lambda *a, **k: True) == 1
    assert seen == [(False, False)]
    assert brain._window(conn, cfg, 1_800_000_000, lambda *a, **k: True) == 0 and len(seen) == 1


def test_the_helpers_verb_takes_no_argument_and_says_what_went_wrong(box, capsys):
    from swirlgate import verbs
    v = verbs.VERBS["brain-alert-watch"]
    assert v.console and not v.read_only and v.args == 0 and not v.stdin
    paired(box)
    s = Systemctl()
    assert priv.main(["brain-alert-watch"], apply.Paths(box), s) == 0 and s.calls == ON
    assert json.loads(capsys.readouterr().out) == {"ok": True}
    assert priv.main(["brain-alert-watch"], apply.Paths(box), Systemctl(fails=("enable",))) == 2
    assert "it is masked" in json.loads(capsys.readouterr().out)["error"]


BOTH = """[[network]]
name = "lan"
ports = ["lan1"]
zone = "lan"
address = "192.0.2.1/24"
address6 = "2001:db8:1::1/64"
[[network]]
name = "wan"
ports = ["wan1"]
zone = "wan"
proto = "dhcp"
"""
BRAIN, SURICATA = "[brain]\n", '[suricata]\nenabled = true\nnetworks = ["lan"]\n'


def rendered(text) -> dict:
    return module.MODULE.render(config.loads(BOTH + text)[0])


def test_the_file_is_there_exactly_with_a_brain_and_suricata_on():
    out = rendered(BRAIN + SURICATA)
    assert list(out) == [alert_stamp.NETWORKS]
    lines = out[alert_stamp.NETWORKS].splitlines()
    assert lines[0].startswith("#") and lines[1:] == NETS             # the uplink is not inside
    for text in ("", BRAIN, SURICATA, BRAIN + SURICATA.replace("true", "false")):
        assert rendered(text) == {}


def test_an_apply_that_changes_or_removes_the_file_asks_and_any_other_does_not():
    ask = [["python3", "-m", "swirlgate.alert_stamp", "follow", "--changed"]]
    assert module.MODULE.reload({alert_stamp.NETWORKS}) == ask
    assert module.MODULE.reload({Path("/run/swirlgate/suricata.yaml")}) == []
    assert ask[0] in apply.reload_commands(set(), {alert_stamp.NETWORKS})
    order = [m.name for m in modules.all_modules()]
    assert order.index("suricata") < order.index("alert_stamp")


def test_the_command_an_apply_runs_exists(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(alert_stamp, "follow", lambda changed: asked.append(changed) or ("it is masked" if changed else None))
    assert alert_stamp.main(["follow"]) == 0 and alert_stamp.main(["follow", "--changed"]) == 1
    assert asked == [False, True] and "it is masked" in capsys.readouterr().err
    assert alert_stamp.main([]) == 2


def test_the_log_is_the_summarys():
    assert addon_summary.EVE == Path("/var/log/suricata/eve.json")

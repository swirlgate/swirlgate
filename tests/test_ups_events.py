"""From NUT's monitor to the owner: the hook that leaves a name in a directory (packaging/lib/ups-notify), and the program
that turns the names into notifications (swirlgate/ups_events.py) without trusting them."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, notify, ups_events
from swirlgate.modules import ups

LIB = Path(__file__).resolve().parent.parent / "packaging/lib"


def hook(tmp_path, kind: str, sched: bool = False) -> list[str]:
    events, conf = tmp_path / "events", tmp_path / "conf"
    events.mkdir(exist_ok=True)
    conf.mkdir(exist_ok=True)
    if sched:
        (conf / "upssched.conf").write_text("")
    script = (LIB / "ups-notify").read_text()
    assert str(ups.EVENTS) in script and "/usr/sbin/upssched" in script
    script = script.replace(ups.EVENTS, str(events)).replace("exec /usr/sbin/upssched", f"exec touch {tmp_path}/timer")
    subprocess.run(["sh", "-c", script, "ups-notify", "UPS ups on battery $(touch /nonexistent)"], check=True,
                   env={"PATH": "/usr/bin:/bin", "NOTIFYTYPE": kind, "NUT_CONFPATH": str(conf)})
    return sorted(p.name for p in events.iterdir())


@pytest.mark.parametrize("kind", ups.EVENT_TYPES)
def test_the_hook_leaves_an_empty_file_the_reader_understands(tmp_path, kind):
    (name,) = hook(tmp_path, kind)
    assert ups_events.NAME_RE.fullmatch(name)[2] == kind and (tmp_path / "events" / name).read_bytes() == b""
    assert not (tmp_path / "timer").exists()
    assert ups_events.take(tmp_path / "events") == [kind]


@pytest.mark.parametrize("kind", ["NOCOMM", "", "../../x", "ONBATT; reboot"])
def test_the_hook_ignores_what_it_does_not_know(tmp_path, kind):
    assert hook(tmp_path, kind) == []


def test_the_hook_starts_the_timer_program_only_with_minutes_set(tmp_path):
    hook(tmp_path, "ONBATT", sched=True)
    assert (tmp_path / "timer").exists()


def test_every_problem_has_a_message_a_channel_takes_by_default_and_every_end_is_an_info():
    assert set(ups_events.MESSAGES) == {*ups.EVENT_TYPES, "HELD"}           # HELD: swirlgate/ups_files.py's own
    default = config.Notify(name="x", kind="webhook").min_severity
    order = config.NOTIFY_SEVERITIES
    for word, (severity, title, text) in ups_events.MESSAGES.items():
        assert severity == "info" if word in ups_events.ANSWERS else order.index(severity) >= order.index(default)
        assert title == notify.shorten(title, notify.TITLE_MAX) and text


def put(directory: Path, *names: str) -> None:
    directory.mkdir(exist_ok=True)
    for n in names:
        (directory / n).write_text("")


def test_events_come_in_order_each_word_once_in_its_last_place(tmp_path):
    d = tmp_path / "events"
    put(d, "30-1.ONBATT", "9-1.ONBATT", "20-1.ONLINE", "40-1.LOWBATT")
    assert ups_events.take(d) == ["ONLINE", "ONBATT", "LOWBATT"]
    assert list(d.iterdir()) == []


def test_hostile_entries_are_deleted_and_say_nothing(tmp_path):
    d, secret = tmp_path / "events", tmp_path / "secret"
    secret.write_text("kept")
    put(d, "ONBATT", "1-1.HACKED", "1-1.onbatt", "x-1.ONBATT", "1-1.ONBATT\n", "1-1.ONBATT.tmp", ".hidden")
    (d / "2-1.ONLINE").symlink_to(secret)
    (d / "a-directory").mkdir()
    os.mkfifo(d / "3-1.LOWBATT")                       # never opened: reading it would wait for ever
    assert ups_events.take(d) == ["ONLINE", "LOWBATT"]
    assert list(d.iterdir()) == [] and secret.read_text() == "kept"


def test_a_link_in_place_of_the_directory_is_refused(tmp_path):
    put(tmp_path / "real", "1-1.ONBATT")
    (tmp_path / "events").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        ups_events.take(tmp_path / "events")
    assert (tmp_path / "real/1-1.ONBATT").exists()
    assert ups_events.take(tmp_path / "missing") == []


def sender(tmp_path, words, status=None, now=1_900_000_000.0):
    out = []
    n = ups_events.send(words, status=lambda: status or {}, now=now, rate=tmp_path / "rate.json",
                        state=tmp_path / "open.json", emit=lambda *a, **k: out.append((*a, k["source"])) or True)
    assert n == len(out)
    return out


def test_the_message_carries_the_batterys_figures(tmp_path):
    (m,) = sender(tmp_path, ["ONBATT"], {"charge": 96.4, "runtime": 2130.0})
    assert m[:3] == ("system", "warn", "The power is out: the box runs on the UPS") and m[4] == "ups"
    assert m[3].endswith("The battery is at 96 %, enough for about 35 minutes.")


@pytest.mark.parametrize("status, text", [
    ({}, ""), ({"error": "stale"}, ""), ({"charge": 50.0, "runtime": None}, "The battery is at 50 %."),
    ({"charge": None, "runtime": 60.0}, "The battery lasts about 1 minute."),
    ({"charge": 3.0, "runtime": 20.0}, "The battery is at 3 %, enough for less than a minute."),
])
def test_figures(status, text):
    assert ups_events.figures(status) == text


def titles(messages):
    return [m[2] for m in messages]


def test_an_end_is_told_only_when_there_is_a_problem_to_end(tmp_path):
    assert sender(tmp_path, ["COMMOK", "ONLINE"]) == []                  # what every start of the monitor leaves
    sender(tmp_path, ["ONBATT"])
    assert titles(sender(tmp_path, ["COMMOK", "ONLINE"])) == ["The power is back"]
    assert sender(tmp_path, ["COMMOK", "ONLINE"]) == []
    sender(tmp_path, ["COMMBAD"])
    assert titles(sender(tmp_path, ["COMMOK", "ONLINE"])) == ["The UPS answers again"]


def test_a_shutdown_is_answered_by_the_next_start_also_with_a_date_that_went_back(tmp_path):
    sender(tmp_path, ["ONBATT", "LOWBATT", "SHUTDOWN"])
    assert titles(sender(tmp_path, ["COMMOK", "ONLINE"], now=1_700_000_000.0)) == ["The power is back"]


def test_a_clock_that_is_set_right_does_not_lose_the_end(tmp_path):
    def run(words, now, boot):
        out = []
        ups_events.send(words, status=dict, now=now, boot=boot, rate=tmp_path / "rate.json", state=tmp_path / "open.json",
                        emit=lambda *a, **k: out.append(a[2]) or True)
        return out
    assert run(["COMMBAD"], 1_900_000_000.0 - 40 * 86400, "one")
    assert run(["COMMOK"], 1_900_000_000.0, "one") == ["The UPS answers again"]
    run(["COMMBAD"], 1_900_000_000.0, "one")
    assert run(["COMMOK"], 1_900_000_000.0 + 40 * 86400, "two") == []


def test_a_ups_that_answers_late_after_the_shutdown_still_ends_the_power_cut(tmp_path):
    """The monitor calls it lost, then back, and never says that it is on mains power."""
    sender(tmp_path, ["SHUTDOWN"])
    sender(tmp_path, ["COMMBAD"])
    assert titles(sender(tmp_path, ["COMMOK"], {"state": "battery"})) == ["The UPS answers again"]
    sender(tmp_path, ["COMMBAD"])
    assert titles(sender(tmp_path, ["COMMOK"], {"state": "online"})) == ["The UPS answers again", "The power is back"]


def test_a_message_that_did_not_reach_the_spool_leaves_nothing_open(tmp_path):
    ups_events.send(["ONBATT"], status=dict, rate=tmp_path / "rate.json", state=tmp_path / "open.json", emit=lambda *a, **k: False)
    assert sender(tmp_path, ["ONLINE"]) == []


def test_a_power_cut_that_switches_the_box_off_end_to_end(tmp_path):
    """The channels of the default severity and of `urgent` only hear the end, in another boot, with an old date."""
    from tests.test_notify import Box, hook
    box = Box(tmp_path, hook("default"), hook("urgent", url="https://hooks.example.net/u", min_severity="urgent"),
              hook("other", url="https://hooks.example.net/o", events=["actions"]))
    box.spool.mkdir()

    def boot(words, now, name):
        ups_events.send(words, status=dict, now=now, boot=name, rate=tmp_path / "rate.json", state=tmp_path / "open.json",
                        emit=lambda *a, **k: notify.emit(*a, **k, spool=box.spool, state=box.state, now=now, mono=5.0, boot=name))
        notify.send(box.cfg, opener=box.net, now=now, spool=box.spool, state=box.state, secrets_dir=box.secrets, mono=6.0, boot=name)
        got = [(r.full_url[-1], json.loads(r.data)["title"]) for r, _ in box.net.reqs]
        box.net.reqs.clear()
        return got
    first = boot(["ONBATT", "SHUTDOWN"], 1_900_000_000.0, "one")
    assert [c for c, _ in first] == ["h", "h", "u"]
    assert boot(["COMMOK", "ONLINE"], 1_800_000_000.0, "two") == [("h", "The power is back"), ("u", "The power is back")]
    assert boot(["COMMOK", "ONLINE"], 1_800_000_100.0, "two") == []


HOUR = 1_900_000_800.0             # the first second of an hour
assert HOUR % 3600 == 0
BATTERY, MAINS, GONE = {"state": "battery"}, {"state": "online"}, {"error": "no-driver"}
KEEPS_SWITCHING, KEEPS_LOSING = ups_events.QUIET[ups_events.POWER][1], ups_events.QUIET[ups_events.COMM][1]


def flap(tmp_path, *pair, times=15, now=HOUR):
    return [titles(sender(tmp_path, [w], now=now + i)) for i in range(times) for w in pair]


def test_a_flapping_cable_leaves_room_for_the_power_cut_after_it(tmp_path):
    flap(tmp_path, "COMMBAD", "COMMOK")
    assert titles(sender(tmp_path, ["ONBATT"], now=HOUR + 60)) == ["The power is out: the box runs on the UPS"]


@pytest.mark.parametrize("pair, last", [(("ONBATT", "ONLINE"), KEEPS_SWITCHING), (("COMMBAD", "COMMOK"), KEEPS_LOSING)])
def test_the_last_word_of_an_hour_that_is_used_up_is_not_that_all_is_well(tmp_path, pair, last):
    told = flap(tmp_path, *pair)
    assert [len(x) for x in told] == [1] * 21 + [0] * 9                  # ten problems with their ends, then this one
    assert told[20] == [last]


@pytest.mark.parametrize("status, told", [
    (BATTERY, ["The power is out: the box runs on the UPS"]), (MAINS, ["The power is back"]), (GONE, []), ({}, []),
])
def test_the_next_hour_tells_how_it_stands_without_any_news(tmp_path, status, told):
    flap(tmp_path, "ONBATT", "ONLINE")
    assert sender(tmp_path, [], status, now=HOUR + 3500) == []           # not before
    assert titles(sender(tmp_path, [], status, now=HOUR + 3600)) == told
    assert sender(tmp_path, [], status, now=HOUR + 3700) == []           # once
    if not told:                                                         # the UPS could not say: the next hour asks again
        assert titles(sender(tmp_path, [], MAINS, now=HOUR + 7200)) == ["The power is back"]


@pytest.mark.parametrize("status, told", [(GONE, ["The UPS does not answer"]), (MAINS, ["The UPS answers again"])])
def test_the_same_for_a_ups_that_is_lost_and_found(tmp_path, status, told):
    flap(tmp_path, "COMMBAD", "COMMOK")
    assert titles(sender(tmp_path, [], status, now=HOUR + 3600)) == told


def test_a_server_that_still_says_shut_down_is_told_of_and_ends_with_the_monitors_start(tmp_path):
    (m,) = sender(tmp_path, ["HELD"])
    assert m[1] == "warn" and "still tells the box to shut down" in m[2]
    assert titles(sender(tmp_path, ["COMMOK", "ONLINE"])) == ["The UPS answers again"]
    flap(tmp_path, "COMMBAD", "COMMOK")
    assert sender(tmp_path, [], MAINS | {"told_to_stop": True}, now=HOUR + 3600) == []         # not "answers again" yet


def test_news_in_the_next_hour_says_how_it_stands_by_itself(tmp_path):
    flap(tmp_path, "ONBATT", "ONLINE")
    assert titles(sender(tmp_path, ["ONLINE"], now=HOUR + 3600)) == ["The power is back"]
    assert sender(tmp_path, [], MAINS, now=HOUR + 3601) == []


def test_a_low_battery_and_its_end_are_told_in_a_quiet_hour(tmp_path):
    flap(tmp_path, "ONBATT", "ONLINE")
    assert titles(sender(tmp_path, ["LOWBATT", "ONLINE"], {"state": "battery-low"}, now=HOUR + 60)) == [
        "The UPS battery is low", "The power is back"]
    assert titles(sender(tmp_path, ["ONBATT"], now=HOUR + 61)) == [KEEPS_SWITCHING]


def test_a_hostile_monitor_cannot_use_up_a_channels_hour(tmp_path):
    out = []
    for i in range(60):
        out += sender(tmp_path, ["ONBATT", "COMMBAD", "REPLBATT", "LOWBATT", "SHUTDOWN", "ONLINE", "COMMOK"], now=HOUR + i)
    warnings = [m for m in out if m[1] == "warn"]
    assert len([m for m in out if m[1] == "urgent"]) == ups_events.LIMITS["urgent"]
    assert len(warnings) < notify.HOURLY_CAP


def test_a_low_battery_on_mains_power_is_no_power_cut(tmp_path):
    """NUT's monitor says it at its first look after a power cut that emptied the battery, and nothing ends it."""
    sender(tmp_path, ["ONBATT", "LOWBATT", "SHUTDOWN"], {"state": "battery-low"})
    (back, low) = sender(tmp_path, ["COMMOK", "ONLINE", "LOWBATT"], {"state": "online", "charge": 9.0})
    assert back[2] == "The power is back"
    assert low[1] == "warn" and "with the power on" in low[2] and low[3].endswith("The battery is at 9 %.")
    assert sender(tmp_path, ["COMMOK", "ONLINE"], MAINS, now=1_900_000_000.0 + 20 * 86400) == []


@pytest.mark.parametrize("status", [{"state": "battery-low"}, {"error": "stale"}, {}])
def test_a_low_battery_in_a_power_cut_or_when_nobody_can_say_is_urgent(tmp_path, status):
    (m,) = sender(tmp_path, ["LOWBATT"], status)
    assert m[1] == "urgent"


@pytest.mark.parametrize("damaged", ["", "[]", '{"hour": "x"}', json.dumps({"hour": 527777, "urgent": "many", "other": 1})])
def test_a_damaged_count_does_not_silence(tmp_path, damaged):
    (tmp_path / "rate.json").write_text(damaged)
    assert len(sender(tmp_path, ["ONBATT"])) == 1


def test_it_reaches_the_spool_as_a_message_the_sender_takes(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    ups_events.send(["SHUTDOWN"], status=dict, rate=tmp_path / "rate.json", state=tmp_path / "open.json",
                    emit=lambda *a, **k: notify.emit(*a, **k, spool=spool, state=tmp_path / "state.json"))
    (f,) = spool.iterdir()
    assert notify._valid(json.loads(f.read_text())) and json.loads(f.read_text())["severity"] == "urgent"


def killpower(tmp_path, arg: str, *there: str) -> str:
    """Run the last step of a shutdown with the files of `there` in place; what it asked the driver controller."""
    script = (LIB / "ups-killpower").read_text()
    names = {"/run/swirlgate-ups/killpower": "flag", "/run/swirlgate/ups/ups.conf": "conf/ups.conf",
             "/usr/sbin/upsdrvctl": "upsdrvctl", "/dev/console": "console"}
    for path, local in names.items():
        assert path in script
        script = script.replace(path, str(tmp_path / local))
    script = script.replace("NUT_CONFPATH=/run/swirlgate/ups ", f"NUT_CONFPATH={tmp_path}/conf ")
    (tmp_path / "conf").mkdir(exist_ok=True)
    for name in there:
        (tmp_path / name).write_text('#!/bin/sh\necho "$NUT_CONFPATH $*"\n')
        (tmp_path / name).chmod(0o755)
    return subprocess.run(["sh", "-c", script, "swirlgate-ups", arg], capture_output=True, text=True, check=True).stdout


def test_the_ups_is_switched_off_only_when_the_battery_was_the_reason(tmp_path):
    assert killpower(tmp_path, "poweroff", "conf/ups.conf", "upsdrvctl") == ""          # an ordinary shutdown
    assert killpower(tmp_path, "reboot", "flag") == ""
    assert killpower(tmp_path, "poweroff") == f"{tmp_path}/conf shutdown\n"
    (tmp_path / "conf/ups.conf").unlink()                                               # a client: not its UPS
    assert killpower(tmp_path, "poweroff") == ""

"""[ups]: which configurations are taken, the exact files NUT gets, and what an apply does to its services."""
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config, ups_files
from swirlgate.addons import REGISTRY
from swirlgate.modules import ups

USB = '[ups]\nenabled = true\ndriver = "usbhid-ups"\n'
SERVER = '[ups]\nenabled = true\nserver = "192.0.2.10"\nname = "rack"\nuser = "monitor"\n'


def errors(text: str) -> list[str]:
    cfg, bad = config.loads(text)
    assert bad == []
    return [str(e) for e in ups.MODULE.validate(cfg)]


def files(text: str) -> dict[str, str]:
    cfg, _ = config.loads(text)
    assert ups.MODULE.validate(cfg) == []
    return {p.name: t for p, t in ups.MODULE.render(cfg).items()}


@pytest.mark.parametrize("text", [
    USB, SERVER, '[ups]\nenabled = true\nport = "auto"\n', USB + "shutdown_after = 1440\n",
    '[ups]\nenabled = true\ndriver = "dummy-ups"\nport = "/etc/swirlgate/rehearsal.dev"\n',
    '[ups]\nenabled = true\nserver = "nas.example.org"\nuser = "monitor"\n',
    '[ups]\nenabled = true\nserver = "2001:db8::10"\nuser = "monitor"\n',
    "[ups]\n", '[ups]\nenabled = false\ndriver = "usbhid-ups"\nserver = "192.0.2.10"\n',      # off: nothing contradicts
])
def test_accepted(text):
    assert errors(text) == []


@pytest.mark.parametrize("line, key", [
    ('enabled = "yes"', "ups.enabled"), ('driver = "snmp-ups"', "ups.driver"), ('driver = "../x"', "ups.driver"),
    ("driver = 3", "ups.driver"), ('port = "/dev/ttyS0"', "ups.port"), ('server = "a b"', "ups.server"),
    ('server = "fe80::1%lan"', "ups.server"), ('server = ""', "ups.server"),
    ('name = "ups@other"', "ups.name"), ('user = "two words"', "ups.user"), ('user = ""', "ups.user"),
    ("shutdown_after = 0", "ups.shutdown_after"), ("shutdown_after = 1441", "ups.shutdown_after"),
    ("shutdown_after = true", "ups.shutdown_after"), ('shutdown_after = "10"', "ups.shutdown_after"),
    ('password = "x"', "ups.password"),
])
def test_each_mistake_on_its_key(line, key):
    assert [e for e in errors(f"[ups]\n{line}\n") if e.startswith(key)]


@pytest.mark.parametrize("port", ["auto", "relative.dev", "/etc/passwd", "/etc/../x.dev", "ups@other.dev", "/a b.dev"])
def test_the_simulated_ups_reads_a_dev_or_seq_file_by_its_full_path(port):
    assert any(e.startswith("ups.port") for e in errors(f'[ups]\ndriver = "dummy-ups"\nport = "{port}"\n'))


def test_both_shapes_are_refused_with_both_named():
    (e,) = errors(USB + 'server = "192.0.2.10"\nuser = "monitor"\n')
    assert "driver" in e and "server" in e and "exclude each other" in e


def test_neither_shape_is_refused_with_both_named():
    (e,) = errors("[ups]\nenabled = true\n")
    assert "driver" in e and "server" in e


def test_a_server_needs_its_address_and_a_user():
    assert {e.split(":")[0] for e in errors('[ups]\nenabled = true\nname = "rack"\n')} == {"ups.server", "ups.user"}


def test_the_table_survives_a_round_trip():
    cfg, _ = config.loads(SERVER + "shutdown_after = 10\n")
    assert config.loads(config.dumps(cfg))[0].extra["ups"] == cfg.extra["ups"]


def test_off_renders_nothing():
    for text in ("", "[ups]\n", USB.replace("true", "false")):
        assert ups.MODULE.render(config.loads(text)[0]) == {}


def test_a_ups_on_the_box():
    got = files(USB)
    assert set(got) == {"nut.conf", "ups.conf", "upsd.conf", "upsd.users", "upsmon.conf"}
    assert "\nMODE=standalone\n" in got["nut.conf"]
    assert got["ups.conf"] == f"{ups.HEADER}\n[ups]\n    driver = usbhid-ups\n    port = auto\n"
    assert got["upsd.conf"] == f"{ups.HEADER}\nLISTEN 127.0.0.1 3493\n"
    assert got["upsd.users"] == f"{ups.HEADER}\n[swirlgate]\n    password = @password@\n    upsmon primary\n"
    lines = got["upsmon.conf"].splitlines()
    assert "MONITOR ups@127.0.0.1 1 swirlgate @password@ primary" in lines
    assert 'SHUTDOWNCMD "/usr/bin/touch /run/swirlgate-ups/shutdown"' in lines
    assert "POWERDOWNFLAG /run/swirlgate-ups/killpower" in lines
    assert "NOTIFYFLAG ONBATT SYSLOG+EXEC" in lines and "NOTIFYFLAG NOCOMM SYSLOG" in lines


def test_a_client_runs_no_server_and_never_switches_the_ups_off():
    got = files(SERVER)
    assert set(got) == {"nut.conf", "upsmon.conf"} and "\nMODE=netclient\n" in got["nut.conf"]
    assert "MONITOR rack@192.0.2.10 1 monitor @password@ secondary" in got["upsmon.conf"].splitlines()
    assert "POWERDOWNFLAG" not in got["upsmon.conf"]
    assert "MONITOR ups@[2001:db8::10] 1" in files(SERVER.replace("192.0.2.10", "2001:db8::10").replace("rack", "ups"))["upsmon.conf"]


@pytest.mark.parametrize("text", [USB, SERVER])
def test_minutes_on_battery_are_nuts_timer(text):
    assert "upssched.conf" not in files(text)
    lines = files(text + "shutdown_after = 10\n")["upssched.conf"].splitlines()
    assert "AT ONBATT * START-TIMER onbatt 600" in lines and "AT ONLINE * CANCEL-TIMER onbatt" in lines
    assert 'CMDSCRIPT "/usr/lib/nut/upsmon -c fsd"' in lines
    # NUT reads the file from the top: a timer line before these three ends it
    assert max(i for i, x in enumerate(lines) if x.split()[0] in ("CMDSCRIPT", "PIPEFN", "LOCKFN")) < lines.index(
        "AT ONBATT * START-TIMER onbatt 600")


def reload_trace(changed: set[Path], present: set[Path], tmp_path) -> list[str]:
    """What the reload's shell line runs, with the files of `present` there."""
    (cmd,) = ups.MODULE.reload(changed)
    tools, root = tmp_path / "bin", tmp_path / "root"
    tools.mkdir(exist_ok=True)
    (tools / "systemctl").write_text('#!/bin/sh\necho "$@"\n')
    (tools / "systemctl").chmod(0o755)
    (root / ups.DIR.relative_to("/")).mkdir(parents=True, exist_ok=True)
    for p in present:
        (root / p.relative_to("/")).write_text("")
    r = subprocess.run([*cmd[:2], cmd[2].replace(str(ups.DIR), str(root / ups.DIR.relative_to("/")))], text=True,
                       capture_output=True, env={"PATH": f"{tools}:/usr/bin:/bin"}, check=True)
    return r.stdout.splitlines()


def test_reload_starts_what_the_shape_needs_and_the_monitor_stops_first(tmp_path):
    pair = "swirlgate-ups-driver.service swirlgate-upsd.service"
    on_box = {ups.UPS_CONF, ups.UPSD_CONF, ups.UPSD_USERS, ups.UPSMON_CONF}
    assert reload_trace(on_box, on_box, tmp_path) == [
        "stop swirlgate-upsmon.service", f"restart --no-block {pair}", "start --no-block swirlgate-upsmon.service"]


def test_reload_to_the_client_shape_stops_the_driver(tmp_path):
    assert reload_trace({ups.UPS_CONF, ups.UPSMON_CONF}, {ups.UPSMON_CONF}, tmp_path) == [
        "stop swirlgate-upsmon.service", "stop swirlgate-ups-driver.service swirlgate-upsd.service",
        "start --no-block swirlgate-upsmon.service"]


def test_reload_to_off_stops_everything(tmp_path):
    assert reload_trace({ups.UPS_CONF, ups.UPSMON_CONF}, set(), tmp_path) == [
        "stop swirlgate-upsmon.service", "stop swirlgate-ups-driver.service swirlgate-upsd.service"]


def test_a_change_of_the_minutes_leaves_the_driver_alone(tmp_path):
    assert reload_trace({ups.UPSSCHED_CONF}, {ups.UPS_CONF, ups.UPSMON_CONF}, tmp_path) == [
        "stop swirlgate-upsmon.service", "start --no-block swirlgate-upsmon.service"]
    assert ups.MODULE.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []


def test_apply_refuses_without_the_addon(tmp_path):
    def run(argv):
        raise FileNotFoundError(argv[0])
    with pytest.raises(apply.ApplyError, match="install the UPS add-on first"):
        apply.check({ups.UPSMON_CONF: "x"}, run)


def test_the_box_makes_its_own_password_once_and_opens_the_rendered_directory(tmp_path):
    cfg, paths = config.loads(USB)[0], apply.Paths(tmp_path)
    apply._make_ups_password(cfg, paths)
    secret = tmp_path / "etc/swirlgate/ups/monitor.secret"
    first = secret.read_text()
    assert len(first.strip()) >= 32 and secret.stat().st_mode & 0o777 == 0o600 and secret.parent.stat().st_mode & 0o777 == 0o700
    apply._make_ups_password(cfg, paths)
    assert secret.read_text() == first
    rendered = ups.MODULE.render(cfg)
    apply.install(rendered, paths)
    (tmp_path / "run/swirlgate/ups").chmod(0o700)
    apply._open_ups_dir(rendered, paths)
    assert (tmp_path / "run/swirlgate/ups").stat().st_mode & 0o777 == 0o755
    assert not any(first.strip() in p.read_text() for p in (tmp_path / "run").rglob("*") if p.is_file())


def test_no_password_is_made_while_it_is_off(tmp_path):
    apply._make_ups_password(config.loads(USB.replace("true", "false"))[0], apply.Paths(tmp_path))
    assert not (tmp_path / "etc").exists()


UNITS = Path(__file__).resolve().parent.parent / "packaging/systemd"


def setting(unit: str, key: str) -> list[str]:
    return [x.split("=", 1)[1] for x in (UNITS / unit).read_text().splitlines() if x.startswith(key + "=")]


def test_the_units_agree_with_the_module():
    """The paths are written in the units, the module and the scripts; nothing at run time would say that two differ."""
    assert setting("swirlgate-ups-shutdown.path", "PathExists") == [ups.SHUTDOWN]
    assert setting("swirlgate-ups-event.path", "DirectoryNotEmpty") == [ups.EVENTS]
    assert setting("swirlgate-ups-shutdown.service", "ExecStart") == ["/usr/bin/systemctl poweroff -i"]
    assert setting("swirlgate-ups-shutdown.service", "ExecStartPre") == [f"-/usr/bin/rm -rf {ups.SHUTDOWN}"]
    for unit in (ups.DRIVER_UNIT, ups.UPSD_UNIT):
        assert str(ups.UPS_CONF) in setting(unit, "ConditionPathExists")
    assert str(ups.UPSMON_CONF) in setting(ups.MONITOR_UNIT, "ConditionPathExists")
    for service, unit in (("upsd", ups.UPSD_UNIT), ("upsmon", ups.MONITOR_UNIT)):
        directory = str(ups_files.SERVICES[service][0])
        assert setting(unit, "Environment") == [f"NUT_CONFPATH={directory}"]
        assert directory.removeprefix("/run/") in setting(unit, "RuntimeDirectory")[0].split()
        assert setting(unit, "ExecStartPre") == [f"/usr/bin/python3 -I -m swirlgate.ups_files {service}"]
    # the flag for the last step of the shutdown is read when the monitor has stopped
    assert setting(ups.MONITOR_UNIT, "RuntimeDirectoryPreserve") == ["yes"]
    assert set(REGISTRY["ups"].units) == {ups.DRIVER_UNIT, ups.UPSD_UNIT, ups.MONITOR_UNIT}


def test_a_request_the_monitors_user_repeats_for_ever_is_given_up():
    """An entry that cannot be deleted, or a loop that makes them, would start the services without end."""
    for unit in ("swirlgate-ups-event.path", "swirlgate-ups-shutdown.path"):
        interval, burst = (int(setting(unit, k)[0]) for k in ("TriggerLimitIntervalSec", "TriggerLimitBurst"))
        assert 10 <= burst <= 2 * interval                  # a start takes a good part of a second


def test_the_turn_of_the_hour_starts_the_program_that_held_news_back():
    assert "swirlgate-ups-event.timer" in setting(ups.MONITOR_UNIT, "Wants")[0].split()
    assert setting("swirlgate-ups-event.timer", "Unit") == ["swirlgate-ups-event.service"]
    assert setting("swirlgate-ups-event.timer", "PartOf") == [ups.MONITOR_UNIT]


def test_the_news_service_does_not_start_before_the_monitor_made_its_directory():
    """The timer runs with the monitor's unit also while the monitor's conditions hold it back (the add-on without
    [ups]): the service must be skipped then, not fail on the directory it is allowed to write."""
    assert ups.EVENTS in " ".join(setting("swirlgate-ups-event.service", "ReadWritePaths"))
    assert setting("swirlgate-ups-event.service", "ConditionPathExists") == [ups.EVENTS]
    assert ups.EVENTS.rsplit("/", 1)[1] in setting(ups.MONITOR_UNIT, "RuntimeDirectory")[0].split()


def test_the_monitor_cannot_run_without_the_way_to_shut_down():
    assert setting(ups.MONITOR_UNIT, "Requires") == ["swirlgate-ups-shutdown.path"]
    assert "swirlgate-ups-event.path" in setting(ups.MONITOR_UNIT, "Wants")[0]


def test_the_package_carries_the_two_scripts():
    build = (UNITS.parent / "build-deb.sh").read_text()
    assert ups.NOTIFY_CMD in build and '"$ROOT/usr/lib/systemd/system-shutdown/swirlgate-ups"' in build

"""[backup] time: the hour of the nightly backup, from the config to the loaded timer."""
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config
from swirlgate.modules import backup as module
from tests.conftest import EXAMPLE

BASE = EXAMPLE.read_text() + '\n[backup]\ndir = "/srv/backup/swirlgate"\n'
UNITS = Path(__file__).parent.parent / "packaging/systemd"
RELOAD = ["systemctl", "daemon-reload"]


def loaded(extra=""):
    return config.loads(BASE + extra)


class Calls(list):
    def __call__(self, argv):
        self.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")


def test_the_default_is_the_packaged_timers_and_renders_no_drop_in():
    cfg, errors = loaded()
    assert errors == [] and cfg.backup.time == "03:10"
    assert "OnCalendar=*-*-* 03:10\n" in (UNITS / "swirlgate-backup.timer").read_text()
    assert module.TIMER_DROP_IN not in module.MODULE.render(cfg)
    assert "time" not in config.dumps(cfg).split("[backup]")[1]


def test_another_time_replaces_the_packaged_one_and_leaves_the_random_delay_alone():
    cfg, errors = loaded('time = "22:45"\n')
    assert errors == [] and config.loads(config.dumps(cfg))[0].backup.time == "22:45"
    text = module.MODULE.render(cfg)[module.TIMER_DROP_IN]
    assert text.endswith("[Timer]\nOnCalendar=\nOnCalendar=*-*-* 22:45\n")
    assert "RandomizedDelaySec=20min" in (UNITS / "swirlgate-backup.timer").read_text() and "Random" not in text


@pytest.mark.parametrize("bad", ['"24:00"', '"3:10"', '"03:60"', '"03:10:00"', '"03:10 Mon"', '"0٣:1٠"', '""', "310", "03:10:00"])
def test_what_is_not_a_time_of_day_is_refused(bad):
    assert any(e.path == "backup.time" for e in loaded(f"time = {bad}\n")[1])


def test_the_drop_in_comes_and_goes_with_one_reload_of_systemd(tmp_path):
    paths, run = apply.Paths(tmp_path), Calls()
    drop = paths.real(module.TIMER_DROP_IN)
    apply.activate(loaded('time = "22:45"\n')[0], paths, run, [module.MODULE])
    assert drop.is_file() and run == [RELOAD]
    run.clear()
    apply.activate(loaded('time = "22:45"\n')[0], paths, run, [module.MODULE])
    assert run == []
    apply.activate(loaded()[0], paths, run, [module.MODULE])
    assert not drop.exists() and run == [RELOAD]


def test_a_boot_has_systemd_read_the_drop_in_the_early_boot_wrote(tmp_path):
    paths, run = apply.Paths(tmp_path), Calls()
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(BASE)
    apply.boot(paths, [module.MODULE], run)
    assert RELOAD not in run                          # too early in the boot
    apply.boot_state(paths, run, [module.MODULE])
    assert run.count(RELOAD) == 1                     # the drop-in for the place the archives go to
    run.clear()
    paths.running.write_text(EXAMPLE.read_text())
    apply.boot(paths, [module.MODULE], run)
    apply.boot_state(paths, run, [module.MODULE])
    assert RELOAD not in run                          # no [backup]: nothing to read again
    paths.running.write_text(BASE + 'time = "22:45"\n')
    apply.boot(paths, [module.MODULE], run)
    apply.boot_state(paths, run, [module.MODULE])
    assert run.count(RELOAD) == 1
    after = next(x for x in (UNITS / "swirlgate-backup.service").read_text().splitlines() if x.startswith("After="))
    assert "swirlgate-boot-state.service" in after

"""`swirlgate-priv services-status` — one systemctl show for a fixed list of units."""
import json
import subprocess
from pathlib import Path

from swirlgate import priv, services_status
from swirlgate.apply import Paths

SHOW = """Id=swirlgate-web.service
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=60000000

Id=swirlgate-suricata.service
LoadState=loaded
ActiveState=activating
SubState=auto-restart
UnitFileState=enabled
Result=exit-code
NRestarts=7
ActiveEnterTimestampMonotonic=0

Id=swirlgate-backup.service
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=static
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=0

Id=swirlgate-render.service
LoadState=loaded
ActiveState=failed
SubState=failed
UnitFileState=static
Result=exit-code
NRestarts=0
ActiveEnterTimestampMonotonic=0

Id=swirlgate-zeek.service
LoadState=not-found
ActiveState=inactive
SubState=dead
UnitFileState=
Result=success
NRestarts=0
ActiveEnterTimestampMonotonic=0
"""


class Run:
    def __init__(self, text=SHOW, code=0):
        self.text, self.code, self.calls = text, code, []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, self.text, "")


def root(tmp_path: Path) -> Path:
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/uptime").write_text("100.50 400.0\n")
    return tmp_path


def test_a_running_a_restarting_and_a_failed_unit_are_listed_and_the_rest_left_out(tmp_path):
    out = services_status.status(Run(), root(tmp_path))
    units = {u["unit"]: u for u in out["units"]}
    assert set(units) == {"swirlgate-web.service", "swirlgate-suricata.service", "swirlgate-render.service"}
    assert units["swirlgate-web.service"]["state"] == "active" and units["swirlgate-web.service"]["since_s"] == 40
    assert units["swirlgate-suricata.service"]["state"] == "restarting" and units["swirlgate-suricata.service"]["restarts"] == 7
    assert units["swirlgate-render.service"]["state"] == "failed" and units["swirlgate-render.service"]["enabled"] is False


def test_systemctl_asked_once_with_the_fixed_list(tmp_path):
    run = Run()
    services_status.status(run, root(tmp_path))
    assert len(run.calls) == 1 and run.calls[0][:2] == ["systemctl", "show"]
    assert set(services_status.UNITS) <= set(run.calls[0])


def test_systemctl_failing_is_an_error_line_not_a_crash(tmp_path):
    assert services_status.status(Run("", 1), root(tmp_path)) == {"units": [], "error": "systemctl did not answer"}


def test_the_verb_prints_the_status(tmp_path, capsys):
    root(tmp_path)
    assert priv.main(["services-status"], Paths(tmp_path), Run()) == 0
    assert json.loads(capsys.readouterr().out)["units"][0]["unit"] == "swirlgate-web.service"

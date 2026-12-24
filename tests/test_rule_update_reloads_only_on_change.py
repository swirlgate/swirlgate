"""The daily Suricata rule update reloads Suricata only when the ruleset file changed: not when
suricata-update reports no changes, and never after a failed update. Runs the unit's own three command lines
(hash before, update, compare and reload) with suricata-update and systemctl stubbed and the paths moved into a
temporary directory."""
import os
import re
import subprocess
from pathlib import Path

import pytest

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-suricata-update.service"


def run(tmp_path, update_body: str, planted=None, running: bool = True) -> list:
    ruleset, log = tmp_path / "suricata.rules", tmp_path / "calls"
    (planted or (lambda p: p.write_text("alert ip any any -> any any (sid:1;)\n")))(ruleset)
    upd, sysctl = tmp_path / "suricata-update", tmp_path / "systemctl"
    upd.write_text(f"#!/bin/sh\necho \"suricata-update $*\" >> {log}\n{update_body.format(ruleset=ruleset)}\n")
    # `systemctl -q is-active` answers whether Suricata runs and is not a call the tests count
    sysctl.write_text(f"#!/bin/sh\n[ \"$2\" != is-active ] || exit {0 if running else 3}\n"
                      f"echo \"systemctl $*\" >> {log}\n")
    upd.chmod(0o755)
    sysctl.chmod(0o755)
    def command(line):
        line = line.split("=", 1)[1].lstrip("+-").replace("$$", "$")
        line = (line.replace("/var/lib/suricata/rules/suricata.rules", str(ruleset))
                .replace("/run/swirlgate-suricata-update", str(tmp_path))
                .replace("/usr/bin/suricata-update", str(upd)).replace("/bin/systemctl", str(sysctl)))
        quoted = re.fullmatch(r"/bin/sh -c '(.*)'", line)
        return ["sh", "-c", quoted.group(1) if quoted else line]

    def commands(key):
        return [command(ln) for ln in UNIT.read_text().splitlines() if ln.startswith(key + "=")]

    # as systemd runs a oneshot: ExecStartPost only when ExecStart succeeded
    for argv in commands("ExecStartPre"):
        subprocess.run(argv, check=True, timeout=10)
    r = subprocess.run(commands("ExecStart")[0], capture_output=True, text=True, timeout=10)
    if r.returncode == 0:
        for argv in commands("ExecStartPost"):
            subprocess.run(argv, check=True, timeout=10)
    calls = log.read_text().splitlines() if log.exists() else []
    return [r.returncode] + calls


@pytest.mark.parametrize("body,reload,rc", [
    ("exit 0", False, 0),                                                         # "No changes detected"
    ("printf 'alert ip any any -> any any (sid:1;)\\n' > {ruleset}", False, 0),   # rewritten, the same
    ("printf 'alert ip any any -> any any (sid:2;)\\n' > {ruleset}", True, 0),    # a new ruleset
    ("printf 'x\\n' > {ruleset}; exit 1", False, 1),                               # failed: no reload, the unit fails
])
def test_reload_only_when_the_ruleset_changed(tmp_path, body, reload, rc):
    out = run(tmp_path, body)
    assert out[0] == rc and out[1] == "suricata-update --no-reload"
    assert (out[2:] == ["systemctl reload swirlgate-suricata.service"]) is reload


def test_a_suricata_that_does_not_run_is_not_asked_to_reload(tmp_path):
    """The first update after the add-on is installed comes before the first start: systemd logs a refused reload
    as an error."""
    out = run(tmp_path, "printf 'alert ip any any -> any any (sid:2;)\\n' > {ruleset}", running=False)
    assert out == [0, "suricata-update --no-reload"]


def test_a_fifo_at_the_rulesets_path_is_replaced_and_does_not_hang_the_update(tmp_path):
    out = run(tmp_path, "printf 'alert ip any any -> any any (sid:2;)\\n' > {ruleset}", planted=os.mkfifo)
    assert out == [0, "suricata-update --no-reload", "systemctl reload swirlgate-suricata.service"]


def test_the_reload_is_asked_for_in_one_place():
    """The update itself never signals Suricata (--no-reload), so the compare is the only way to a reload."""
    text = UNIT.read_text()
    assert text.count("systemctl reload") == 1 and "suricata-update --no-reload" in text

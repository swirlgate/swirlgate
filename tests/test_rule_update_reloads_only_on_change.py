"""The daily Suricata rule update reloads Suricata only when the ruleset file changed: not when
suricata-update reports no changes, and never after a failed update. Runs the unit's own ExecStart with
suricata-update and systemctl stubbed and the ruleset moved into a temporary directory."""
import re
import subprocess
from pathlib import Path

import pytest

UNIT = Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-suricata-update.service"


def run(tmp_path, update_body: str) -> list:
    ruleset, log = tmp_path / "suricata.rules", tmp_path / "calls"
    ruleset.write_text("alert ip any any -> any any (sid:1;)\n")
    upd, sysctl = tmp_path / "suricata-update", tmp_path / "systemctl"
    upd.write_text(f"#!/bin/sh\necho \"suricata-update $*\" >> {log}\n{update_body.format(ruleset=ruleset)}\n")
    sysctl.write_text(f"#!/bin/sh\necho \"systemctl $*\" >> {log}\n")
    upd.chmod(0o755)
    sysctl.chmod(0o755)
    line = next(ln for ln in UNIT.read_text().splitlines() if ln.startswith("ExecStart="))
    script = re.fullmatch(r"ExecStart=/bin/sh -c '(.*)'", line).group(1).replace("$$", "$")
    script = (script.replace("/var/lib/suricata/rules/suricata.rules", str(ruleset))
              .replace("/usr/bin/suricata-update", str(upd)).replace("/bin/systemctl", str(sysctl)))
    r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=10)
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


def test_the_unit_has_no_exec_start_post_reload():
    assert "ExecStartPost" not in UNIT.read_text()

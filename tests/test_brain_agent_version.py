"""The agent on the box has the firewall's version, always: the upgrade run that would part them stops before it changes
anything, the postinsts restart the agent once both are new, and the doctor says when the two differ."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import brain_local, doctor
from swirlgate.addons import install
from tests.test_brain_addon import Box, root  # noqa: F401 (a fixture)
from tests.test_brain_local import box_root  # noqa: F401 (a fixture)
from tests.test_updates import run_script

ROOT = Path(__file__).resolve().parents[1]
BOTH = "swirlagent 1.1.0\nswirlgate 1.1.0\n"
NEW = "swirlagent 1.2.0\nswirlgate 1.2.0\n"


def inst(name, to, old="1.1.0"):
    return f'echo "Inst {name} [{old}] ({to} Swirlgate:stable [all])"\n'


def upgrade(tmp_path, plan, before=BOTH, after=NEW, state="installed", fetch="", held=""):
    """The script with apt answering the simulation with `plan` and the download with `fetch`."""
    apt = f'''case " $* " in
*" -s "*) {plan or "true"}
;;
*" --download-only "*) {fetch or "true"}
;;
*" upgrade "*) echo "Setting up swirlgate (1.2.0)"; echo "Setting up swirlagent (1.2.0)";;
esac'''
    query = tmp_path / "query"
    query.write_text(f'''#!/bin/sh
case "$*" in
*Status-Status*) printf %s "{state}"; exit 0;;
esac
if [ -e {tmp_path}/asked ]; then printf %s "{after}"; else : > {tmp_path}/asked; printf %s "{before}"; fi
''')
    query.chmod(0o755)
    r, where = run_script(tmp_path, apt_body=apt, held=held, env_extra={"SWIRLGATE_UPGRADE_DPKGQ": str(query)})
    calls = [c for c in (tmp_path / "calls.log").read_text().splitlines() if c.startswith("apt LC_ALL")]
    ran = [c for c in calls if " upgrade " in f"{c} " and " -s " not in c]
    return r, json.loads((where / "last.json").read_text()), ran, calls


def test_both_go_to_the_same_version_in_one_run(tmp_path):
    r, doc, ran, calls = upgrade(tmp_path, inst("swirlagent", "1.2.0") + inst("swirlgate", "1.2.0"))
    assert r.returncode == 0 and doc["result"] == "upgraded" and len(ran) == 1
    assert {(u["name"], u["to"]) for u in doc["upgraded"]} == {("swirlagent", "1.2.0"), ("swirlgate", "1.2.0")}
    fetched = next(c for c in calls if "--download-only" in c)
    assert fetched.endswith("swirlgate=1.2.0 swirlagent=1.2.0") and calls.index(fetched) < calls.index(ran[0])


@pytest.mark.parametrize("plan", [inst("swirlgate", "1.2.0"), inst("swirlagent", "1.2.0"),
                                  inst("swirlgate", "1.3.0") + inst("swirlagent", "1.2.0")])
def test_a_run_that_would_part_them_stops_before_it_changes_anything(tmp_path, plan):
    r, doc, ran, _ = upgrade(tmp_path, plan, after=BOTH)
    assert r.returncode == 1 and ran == [] and doc["upgraded"] == []
    assert doc["result"] == "failed" and "they must have one version; nothing was changed" in doc["outcome"]


def test_the_refusal_names_both_versions_and_is_not_cut(tmp_path):
    _, doc, _, _ = upgrade(tmp_path, inst("swirlgate", "1.2.0"), after=BOTH)
    assert "swirlgate would be at 1.2.0" in doc["outcome"] and "(swirlagent) at 1.1.0" in doc["outcome"]
    assert doc["outcome"].endswith("run this again")


def test_an_archive_that_cannot_be_fetched_stops_the_run(tmp_path):
    r, doc, ran, _ = upgrade(tmp_path, inst("swirlagent", "1.2.0") + inst("swirlgate", "1.2.0"), after=BOTH,
                             fetch='echo "E: Failed to fetch"; exit 100')
    assert r.returncode == 1 and ran == [] and "could not both be downloaded; nothing was changed" in doc["outcome"]


def test_a_plan_apt_cannot_make_stops_the_run(tmp_path):
    r, doc, ran, _ = upgrade(tmp_path, 'echo "E: broken"; exit 100', after=BOTH)
    assert r.returncode == 1 and ran == [] and "apt could not say" in doc["outcome"] and doc["error"] == "E: broken"


def test_other_packages_upgrade_and_nothing_is_fetched_twice(tmp_path):
    r, _, ran, calls = upgrade(tmp_path, inst("openssl", "3.0"), after=BOTH)
    assert r.returncode == 0 and len(ran) == 1 and not any("--download-only" in c for c in calls)


@pytest.mark.parametrize("before,state", [("swirlgate 1.1.0\n", "installed"), (BOTH, "config-files")])
def test_without_the_agent_nothing_is_asked(tmp_path, before, state):
    r, _, ran, calls = upgrade(tmp_path, inst("swirlgate", "1.2.0"), before=before, state=state)
    assert r.returncode == 0 and len(ran) == 1 and not any(" -s " in c for c in calls)


def restart_line(path, tmp_path, firewall, agent):
    """The postinst's own restart condition, run with a fake dpkg-query."""
    text = (ROOT / path).read_text()
    block = re.search(r'if \[ -d /run/systemd/system \] && \[ -f /etc/swirlagent/pairing\.json \].*?\n    fi\n', text, re.S).group()
    block = block.replace("-d /run/systemd/system", "-d /").replace("-f /etc/swirlagent/pairing.json", "-d /")
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "dpkg-query").write_text(f'#!/bin/sh\ncase "$*" in *swirlgate) printf %s "{firewall}";; *) printf %s "{agent}";; esac\n')
    (bin_ / "systemctl").write_text(f'#!/bin/sh\necho "$*" >> {tmp_path}/restarts\n')
    for f in bin_.iterdir():
        f.chmod(0o755)
    (tmp_path / "restarts").write_text("")
    subprocess.run([shutil.which("sh"), "-ec", block], env={"PATH": f"{bin_}:/usr/bin:/bin"}, check=True)
    return (tmp_path / "restarts").read_text().split()


def test_the_agents_postinst_restarts_it_only_beside_a_firewall_of_its_version(tmp_path):
    agent = "packaging/agent/postinst"
    assert restart_line(agent, tmp_path, "installed 1.2.0", "1.2.0") == ["try-restart", "swirlagent.service"]
    assert restart_line(agent, tmp_path, "unpacked 1.2.0", "1.2.0") == []
    assert restart_line(agent, tmp_path, "installed 1.1.0", "1.2.0") == []


def test_the_firewalls_postinst_restarts_the_agent_after_the_console():
    text = (ROOT / "packaging/debian/postinst").read_text()
    assert text.index("systemctl restart swirlgate-web.service") < text.index("            reactivate_step\n") \
        < text.index("systemctl try-restart swirlagent.service")


# --- doctor brain-agent

@pytest.fixture
def switched_on(box_root):                               # noqa: F811
    box = Box()
    install.install("brain", box, box_root)
    return box_root, box


def look(root, box, enabled="enabled", active="active", is_root=True):      # noqa: F811
    def run(argv):
        if argv[:2] in (["systemctl", "is-enabled"], ["systemctl", "is-active"]):
            return subprocess.CompletedProcess(argv, 0, (enabled if argv[1] == "is-enabled" else active) + "\n", "")
        return box(argv)
    return doctor.check_brain_agent(root, run, is_root)


def test_doctor_ok_with_the_brain_on(switched_on):
    c = look(*switched_on)
    assert (c.level, c.detail) == ("ok", "swirlagent 1.2.0 runs and is paired with the console")


def test_doctor_skips_with_the_brain_off(box_root):      # noqa: F811
    assert look(box_root, Box()).level == "skip"


def test_doctor_says_when_the_versions_differ(switched_on):
    root_, box = switched_on
    box.installed["swirlagent"] = "1.1.0"
    c = look(root_, box)
    assert c.level == "fail" and "swirlagent is 1.1.0 and swirlgate 1.2.0" in c.detail and doctor.BRAIN_ON in c.fix


@pytest.mark.parametrize("enabled,active", [("disabled", "active"), ("enabled", "failed")])
def test_doctor_says_when_the_service_is_off(switched_on, enabled, active):
    c = look(*switched_on, enabled=enabled, active=active)
    assert c.level == "fail" and f"swirlagent.service is {active} and {enabled}" in c.detail


def test_doctor_says_what_is_wrong_with_the_pairing(switched_on):
    root_, box = switched_on
    pairing = root_ / brain_local.ETC / "pairing.json"
    whole = pairing.read_text()
    pairing.write_text(json.dumps(json.loads(whole) | {"key_pin": "0" * 64}))
    assert "the console's key was replaced" in look(root_, box).detail
    pairing.unlink()
    assert "pairing file is missing" in look(root_, box).detail
    assert look(root_, box, is_root=False).level == "ok"             # it cannot see that, and does not claim to
    pairing.write_text(whole)
    (root_ / brain_local.ETC / "token").unlink()
    assert "token is missing" in look(root_, box).detail


def test_doctor_says_when_the_console_forgot_the_pairing(switched_on):
    from swirlgate import db
    root_, box = switched_on
    conn = db.connect(root_ / "var/lib/swirlgate/console")
    conn.execute("DELETE FROM brain")
    conn.close()
    assert "the console knows of no pairing" in look(root_, box).detail

"""Switching the brain on and off through the root helper: the package, the pairing with the console, the service. And
what follows from it: the doctor's check, the secrets the agent is handed, the backup, a package update."""
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from swirlgate import backup, brain, brain_local, brain_unit, config, db, doctor, notify, safefs
from swirlgate.addons import install
from swirlgate.addons.install import AddonError
from tests.test_brain_addon import OTHER, SITE, Box, root  # noqa: F401 (root is a fixture)

ROOT = Path(__file__).resolve().parents[1]
CONFIG = '[brain]\nmay_enter = "defense"\n'
UID = 990


@pytest.fixture
def told(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda event, severity, title, text, **k: out.append((title, text)) or True)
    return out


@pytest.fixture
def box_root(root, told, monkeypatch):                   # noqa: F811
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", "/var/lib/swirlgate/console")
    monkeypatch.setattr(brain_local, "agent_uid", lambda: UID)
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(CONFIG)
    conn_of(root).close()                                # the console made its database
    return root


def conn_of(root):                                       # noqa: F811
    return db.connect(root / "var/lib/swirlgate/console")


def token_of(root):                                      # noqa: F811
    return brain_local.token_path(root).read_text().strip()


def ask(root, token, peer=f"uid:{UID}"):                 # noqa: F811
    return brain.client_for(conn_of(root), "Bearer " + token, peer, SimpleNamespace(brain=config.Brain()))


def on(root, box=None, **kw):                            # noqa: F811
    box = box or Box()
    return box, install.install("brain", box, root, **kw)


def test_switching_on_installs_pairs_and_starts_in_this_order(box_root):
    box, out = on(box_root)
    assert out == {"name": "brain", "installed": True, "versions": {"swirlagent": "1.2.0"}}
    steps = [" ".join(c) for c in box.calls]
    package = next(i for i, c in enumerate(steps) if c.endswith("install --no-install-recommends swirlagent"))
    assert package < steps.index("systemctl daemon-reload") < steps.index("systemctl enable swirlagent.service") \
        < steps.index("systemctl reset-failed swirlagent.service") < steps.index("systemctl restart swirlagent.service")
    client, why = ask(box_root, token_of(box_root))
    assert why is None and client.kind == "brain"


def test_who_asked_is_in_the_rows_and_the_message_and_the_token_nowhere(box_root, told):
    box, out = on(box_root, actor="alice")
    token = token_of(box_root)
    install.remove("brain", box, box_root, actor="bob")
    rows = [tuple(r) for r in conn_of(box_root).execute("SELECT actor, action FROM audit ORDER BY id")]
    assert rows == [("alice", "brain.pair"), ("bob", "brain.unpair")]
    assert "alice paired the brain" in told[0][1] and "switch it off on Brain → Status" in told[0][1]
    assert token not in json.dumps(out) + str(box.calls) + str(told)
    assert token.encode() not in (box_root / "var/lib/swirlgate/console/swirlgate.db").read_bytes()


def test_the_token_works_for_the_agents_user_alone(box_root):
    on(box_root)
    token = token_of(box_root)
    for peer in ("127.0.0.1", "::1", "192.0.2.77", "uid:0", None):
        assert ask(box_root, token, peer)[0] is None, peer


def test_without_the_section_nothing_is_installed(box_root):
    (box_root / "etc/swirlgate/swirlgate.toml").write_text("[system]\n")
    box = Box()
    with pytest.raises(AddonError, match=r"no \[brain\] section"):
        on(box_root, box)
    assert not box.changed()


def nothing_left(root, box):                             # noqa: F811
    assert box.installed["swirlagent"] is None
    assert not brain_local.token_path(root).parent.exists()
    assert brain.get(conn_of(root)) is None


def test_a_refused_package_changes_nothing(box_root):
    box = Box(offers={"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", OTHER)]})
    with pytest.raises(AddonError, match="installing the package failed"):
        on(box_root, box)
    assert not box.changed()
    nothing_left(box_root, box)


def test_a_token_that_cannot_be_written_takes_the_package_off_again(box_root, monkeypatch, told):
    monkeypatch.setattr(safefs, "install", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    box = Box()
    with pytest.raises(AddonError, match="pairing the agent with the console failed.*No space left"):
        on(box_root, box)
    assert told == []
    nothing_left(box_root, box)


def test_a_console_with_no_database_is_not_given_one_of_roots(box_root):
    shutil.rmtree(box_root / "var/lib/swirlgate/console")
    box = Box()
    with pytest.raises(AddonError, match="the console has no database yet"):
        on(box_root, box)
    assert box.installed["swirlagent"] is None and not (box_root / "var/lib/swirlgate/console").exists()


def test_a_service_that_does_not_start_undoes_the_pairing_and_the_package(box_root):
    box = Box()
    box.fail["systemctl restart swirlagent.service"] = "Job failed"
    with pytest.raises(AddonError, match="starting the agent failed.*Job failed"):
        on(box_root, box)
    assert ["systemctl", "disable", "--now", "swirlagent.service"] in box.calls
    nothing_left(box_root, box)


def test_an_undo_that_fails_is_said(box_root):
    box = Box()
    box.fail["systemctl restart swirlagent.service"] = "Job failed"
    box.fail["apt-get -q -y -o DPkg::Lock::Timeout=120 remove"] = "E: dpkg is broken"
    with pytest.raises(AddonError, match="removing the package failed too.*dpkg is broken"):
        on(box_root, box)


def test_a_working_brain_survives_a_second_switch_on_that_finds_no_source(box_root):
    on(box_root)
    token = token_of(box_root)
    box = Box(agent="1.2.0", offers={})
    with pytest.raises(AddonError, match="installing the package failed"):
        on(box_root, box)
    assert box.installed["swirlagent"] == "1.2.0" and ask(box_root, token)[0] is not None
    assert not any(c[:2] == ["systemctl", "disable"] for c in box.calls)


def test_a_second_switch_on_that_fails_later_leaves_no_agent_with_a_dead_token(box_root):
    on(box_root)
    box = Box(agent="1.2.0")
    box.fail["systemctl restart swirlagent.service"] = "Job failed"
    with pytest.raises(AddonError):
        on(box_root, box)
    assert ["systemctl", "disable", "--now", "swirlagent.service"] in box.calls
    assert brain.get(conn_of(box_root)) is None and box.installed["swirlagent"] == "1.2.0"


def test_switching_on_again_makes_a_new_token_and_ends_the_old_one(box_root):
    on(box_root)
    old = token_of(box_root)
    on(box_root, Box(agent="1.2.0"))
    assert ask(box_root, old)[0] is None and ask(box_root, token_of(box_root))[0] is not None


class Service(Box):
    """A box whose systemctl knows the agent's service. `starts`: the token each start was handed."""

    def __init__(self, root, **kw):                      # noqa: F811
        super().__init__(**kw)
        self.root, self.active, self.enabled, self.starts = root, False, False, []

    def __call__(self, argv):
        if argv[0] == "systemctl" and argv[-1] == "swirlagent.service":
            self.calls.append(argv)
            if argv[1] in ("is-active", "is-enabled"):
                word = ("active" if self.active else "inactive") if argv[1] == "is-active" \
                    else "enabled" if self.enabled else "disabled"
                return subprocess.CompletedProcess(argv, 0, word + "\n", "")
            if argv[1] == "restart":
                self.active = True
                self.starts.append(token_of(self.root))
            elif argv[1] == "enable":
                self.enabled = True
            elif argv[1] in ("stop", "disable"):
                self.active, self.enabled = False, self.enabled and argv[1] == "stop"
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().__call__(argv)


def test_the_button_pressed_twice_starts_the_agent_once_and_keeps_its_token(box_root):
    box = Service(box_root)
    _, first = on(box_root, box)
    calls = len(box.calls)
    _, second = on(box_root, box)
    assert first == second and box.starts == [token_of(box_root)]
    assert not any("apt-get" in c for c in box.calls[calls:])
    rows = [r[0] for r in conn_of(box_root).execute("SELECT action FROM audit")]
    assert rows == ["brain.pair"]


def test_the_second_of_two_requests_waits_for_the_first(box_root):
    import threading
    box = Service(box_root)
    answers = []
    both = [threading.Thread(target=lambda: answers.append(on(box_root, box)[1])) for _ in range(2)]
    for t in both:
        t.start()
    for t in both:
        t.join(30)
    assert len(answers) == 2 and answers[0] == answers[1] and box.starts == [token_of(box_root)]


@pytest.mark.parametrize("broken", ["token gone", "token of another pairing", "row gone", "stopped", "not enabled"])
def test_a_brain_that_is_on_only_in_part_is_paired_anew_and_no_agent_runs_while_it_is(box_root, monkeypatch, broken):
    box = Service(box_root)
    on(box_root, box)
    old = token_of(box_root)
    if broken == "token gone":
        brain_local.remove_token(box_root)
    elif broken == "token of another pairing":
        brain_local._write_token(box_root, brain.PREFIX + "of-another-pairing")
    elif broken == "row gone":
        with conn_of(box_root) as conn:
            conn.execute("DELETE FROM brain")
    elif broken == "stopped":
        box.active = False
    else:
        box.enabled = False
    ran, pair = [], brain.pair
    monkeypatch.setattr(brain, "pair", lambda *a, **k: (ran.append(box.active), pair(*a, **k))[1])
    on(box_root, box)
    assert ran == [False] and len(box.starts) == 2 and box.starts[-1] == token_of(box_root) != old
    assert box.active and box.enabled and ask(box_root, token_of(box_root))[0] is not None


def test_switching_off_stops_first_leaves_no_token_that_works_and_keeps_the_data(box_root):
    box, _ = on(box_root)
    token = token_of(box_root)
    book = box_root / "var/lib/swirlagent.img"
    book.write_text("")
    before = len(box.calls)
    out = install.remove("brain", box, box_root)
    assert out["installed"] is False and out["kept"] == ["/var/lib/swirlagent.img"] and book.exists()
    assert box.calls[before:].index(["systemctl", "disable", "--now", "swirlagent.service"]) \
        < box.calls[before:].index(box.changed()[-1])
    nothing_left(box_root, box)
    assert ask(box_root, token)[0] is None


def test_the_state_file_goes_with_the_data(box_root):
    box, _ = on(box_root)
    (box_root / "var/lib/swirlagent.img").write_text("")
    (box_root / "var/lib/swirlagent").mkdir()
    out = install.remove("brain", box, box_root, delete=True)
    assert out["deleted"] == ["/var/lib/swirlagent.img", "/var/lib/swirlagent"] and "purge" in box.changed()[-1]
    assert not (box_root / "var/lib/swirlagent.img").exists() and not (box_root / "var/lib/swirlagent").exists()


def test_the_token_is_dead_also_when_apt_cannot_remove_the_package(box_root):
    box, _ = on(box_root)
    token = token_of(box_root)
    box.fail["apt-get -q -y -o DPkg::Lock::Timeout=120 remove"] = "E: dpkg is broken"
    with pytest.raises(AddonError, match="dpkg is broken"):
        install.remove("brain", box, box_root)
    assert ask(box_root, token)[0] is None and not brain_local.paired(box_root)


def test_a_pairing_without_its_package_can_be_switched_off(box_root):
    """A restored backup on a fresh box: the console knows a brain, and dpkg never heard of the agent."""
    on(box_root)
    fresh = Box(offers={})
    out = install.remove("brain", fresh, box_root)
    assert out["installed"] is False and not fresh.changed()
    nothing_left(box_root, fresh)


# --- the root helper's verbs

@pytest.fixture
def helper(box_root, monkeypatch, capsys):
    """swirlgate-priv on this box: (verb, *args, stdin=...) -> (exit code, its answer)."""
    import io
    from swirlgate import priv
    from swirlgate.apply import Paths
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)

    def call(*argv, run, stdin=""):
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
        code = priv.main(list(argv), Paths(box_root), run)
        return code, json.loads(capsys.readouterr().out)
    return call


def test_the_helper_writes_down_who_the_console_says_asked(helper, box_root):
    box = Box()
    assert helper("addon-install", "brain", run=box, stdin="alice\n")[0] == 0
    assert brain.get(conn_of(box_root))["paired_by"] == "alice"
    assert helper("addon-remove", "brain", run=box, stdin="")[0] == 0
    last = conn_of(box_root).execute("SELECT actor, action FROM audit ORDER BY id DESC").fetchone()
    assert tuple(last) == ("root", "brain.unpair")


class Active(Box):
    def __init__(self, state="active", **kw):
        super().__init__(agent="1.2.0", **kw)
        self.state = state

    def __call__(self, argv):
        if argv[:2] == ["systemctl", "is-active"]:
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, self.state + "\n", "")
        return super().__call__(argv)


MODEL = CONFIG + '[brain.model]\napi = "openai"\nurl = "http://192.168.50.20:8081/v1"\nmodel = "m"\n'
RESTART = ["systemctl", "try-restart", "swirlagent.service"]


@pytest.mark.parametrize("line", ["test-key-NOT-a-real-secret\n", "\n"])
def test_a_model_key_stored_or_removed_restarts_a_running_agent(helper, box_root, line):
    (box_root / "etc/swirlgate/swirlgate.toml").write_text(MODEL)
    box = Active()
    code, out = helper("brain-model-key", run=box, stdin=line)
    assert (code, out) == (0, {"set": line != "\n"}) and RESTART in box.calls


def test_with_no_agent_running_a_model_key_restarts_nothing(helper, box_root):
    (box_root / "etc/swirlgate/swirlgate.toml").write_text(MODEL)
    box = Active("inactive")
    assert helper("brain-model-key", run=box, stdin="k\n") == (0, {"set": True}) and RESTART not in box.calls


def test_a_restart_that_fails_is_said_and_the_key_is_stored(helper, box_root):
    (box_root / "etc/swirlgate/swirlgate.toml").write_text(MODEL)
    box = Active()
    box.fail["try-restart"] = "no"
    code, out = helper("brain-model-key", run=box, stdin="k\n")
    assert code == 0 and out["set"] is True and "still has the key from before" in out["warning"]


def test_a_key_that_leaves_with_its_model_restarts_the_agent():
    from swirlgate import apply
    box = Active()
    apply._restart_brain_without_key(["notify.secret phone (removed)"], box)
    assert box.calls == []
    apply._restart_brain_without_key(["brain.model.key removed: [brain.model] left the configuration"], box)
    assert RESTART in box.calls


class Renders:
    name = "fake"

    def validate(self, cfg):
        return []

    def render(self, cfg):
        return {}

    def reload(self, changed):
        return []


def waiting_key(root):                                  # noqa: F811
    """A model's key that was stored with a form, for a model no configuration has (any more)."""
    from swirlgate import brain_model, pending_secrets
    file = brain_model.path(root)
    file.write_text("test-key-NOT-a-real-secret\n")
    pending_secrets.note(root, pending_secrets.MODEL_KEY, "", config.loads(CONFIG)[0])
    return file


@pytest.mark.parametrize("path", ["discard", "rollback", "confirm", "reactivate"])
def test_a_key_that_was_never_applied_leaves_the_running_agent_too(helper, box_root, path):
    from swirlgate import apply
    paths = apply.Paths(box_root)
    box = Active()
    if path != "discard":
        other = CONFIG.replace("defense", "monitoring")
        if path == "reactivate":
            apply.record_confirmed(paths, CONFIG)
        else:
            apply.apply(other, paths, box, modules=[Renders()])
    file = waiting_key(box_root)
    box.calls.clear()
    if path == "discard":
        assert helper("secrets-sweep", run=box)[1]["removed"]
    elif path == "rollback":
        apply.rollback(paths, box, [Renders()])
    elif path == "confirm":
        apply.confirm(paths, box)
    else:
        apply.reactivate(paths, box, [Renders()])
    assert not file.exists() and box.calls.count(RESTART) == 1


def test_a_sweep_that_removes_another_secret_restarts_nothing(helper, box_root):
    from swirlgate import pending_secrets
    pending_secrets.note(box_root, pending_secrets.NOTIFY, "phone", config.loads(CONFIG)[0])
    box = Active()
    assert helper("secrets-sweep", run=box)[1]["removed"] and RESTART not in box.calls


# --- the backup

def test_a_backup_holds_the_models_key_and_not_the_pairing(box_root, tmp_path):
    on(box_root)
    (box_root / "etc/swirlgate/brain-model.secret").write_text("k\n")
    names = tarfile.open(backup.make(box_root, tmp_path / "a.tgz")).getnames()
    assert "etc/swirlgate/swirlgate.toml" in names and "etc/swirlgate/brain-model.secret" in names
    assert not any("brain-agent" in n for n in names)


# --- doctor brain-agent

def look(root, box, enabled="enabled", is_root=True, now=None, **unit):      # noqa: F811
    show = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success", "NRestarts": "0"} | unit

    def run(argv):
        if argv[:2] == ["systemctl", "is-enabled"]:
            return subprocess.CompletedProcess(argv, 0, enabled + "\n", "")
        if argv[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(argv, 0, "".join(f"{k}={v}\n" for k, v in show.items()), "")
        return box(argv)
    return doctor.check_brain_agent(root, run, is_root, now)


@pytest.fixture
def switched_on(box_root):
    return box_root, on(box_root)[0]


def test_doctor_ok_with_the_brain_on(switched_on):
    c = look(*switched_on)
    assert (c.level, c.detail) == ("ok", "swirlagent 1.2.0 beside swirlgate 1.2.0 runs and is paired with the console")


def test_doctor_names_two_versions_and_does_not_fail_for_them(switched_on):
    root_, box = switched_on
    box.installed["swirlagent"] = "1.1.0"
    c = look(root_, box)
    assert c.level == "ok" and "swirlagent 1.1.0 beside swirlgate 1.2.0" in c.detail


def test_doctor_skips_with_the_brain_off(box_root):
    assert look(box_root, Box()).level == "skip"


def test_doctor_skips_for_the_package_alone_and_not_for_one_that_runs_unpaired(box_root):
    idle = dict(enabled="disabled", ActiveState="inactive", SubState="dead")
    c = look(box_root, Box(agent="1.2.0"), **idle)
    assert (c.level, c.detail) == ("skip", "the brain is switched off (swirlagent 1.2.0 is installed and does nothing)")
    assert doctor.BRAIN_ON in c.fix and "apt purge swirlagent" in c.fix
    assert look(box_root, Box(agent="1.2.0"), **(idle | {"enabled": "enabled"})).level == "fail"
    assert "not paired" in look(box_root, Box(agent="1.2.0")).detail                 # it runs, and the console knows of no pairing


def test_doctor_says_when_the_agent_is_gone_and_the_pairing_is_not(switched_on):
    root_, box = switched_on
    box.installed["swirlagent"] = None
    c = look(root_, box)
    assert c.level == "fail" and "is not installed" in c.detail and "addon-remove brain" in c.fix
    assert look(root_, box, is_root=False).level == "skip"          # it cannot see the pairing


def test_doctor_words_a_stopped_agent_as_the_silent_message_does(switched_on):
    c = look(*switched_on, ActiveState="failed", SubState="failed", Result="watchdog")
    assert c.level == "fail" and "it hung and was killed" in c.detail and doctor.BRAIN_ON in c.fix


def test_doctor_says_when_the_agent_does_not_start_with_the_box(switched_on):
    c = look(*switched_on, enabled="disabled")
    assert c.level == "fail" and "is disabled: it does not start with the box" in c.detail


def test_doctor_says_when_the_agent_runs_and_is_not_heard(switched_on):
    paired_at = brain.get(conn_of(switched_on[0]))["paired_at"]
    c = look(*switched_on, now=paired_at + brain.SILENT_AFTER + 5)
    assert c.level == "warn" and "does not reach the console" in c.detail and c.fix == brain_unit.JOURNAL


def test_doctor_says_when_the_section_left_the_configuration(switched_on):
    (switched_on[0] / "etc/swirlgate/swirlgate.toml").write_text("[system]\n")
    c = look(*switched_on)
    assert c.level == "warn" and "no [brain] section" in c.detail


def test_doctor_says_what_is_wrong_with_the_pairing(switched_on):
    root_, box = switched_on
    f = brain_local.token_path(root_)
    whole = f.read_text()
    f.write_text("swirlgate_brain_another\n")
    assert "not the one the console knows" in look(root_, box).detail
    f.unlink()
    assert "token is missing" in look(root_, box).detail
    assert look(root_, box, is_root=False).level == "ok"             # it cannot see that, and does not claim to
    f.write_text(whole)
    conn_of(root_).execute("DELETE FROM brain")
    c = look(root_, box)
    assert c.level == "fail" and "the console knows of no pairing" in c.detail and "swirlgate_brain_" not in c.detail


# --- the packages: neither waits for the other

def test_nothing_of_the_firewalls_upgrade_asks_for_the_agent():
    for path in ("packaging/lib/upgrade", "swirlgate/updates.py"):
        assert "swirlagent" not in (ROOT / path).read_text(), path
    control = (ROOT / "packaging/build-agent-deb.sh").read_text()
    assert "swirlgate" not in re.search(r"^Depends: .*$", control, re.M).group()


def test_the_firewalls_removal_stops_the_agent():
    text = (ROOT / "packaging/debian/prerm").read_text()
    removal = text[text.index('if [ "$1" = remove ]'):text.index("\nfi\n")]
    assert "systemctl disable --now swirlagent.service" in removal


def agent_postinst(tmp_path, swirlgate):
    """The postinst's `configure`, with every path under tmp_path and dpkg answering `swirlgate` for the firewall."""
    text = (ROOT / "packaging/agent/postinst").read_text()
    text = re.sub(r"(?<=[ =])/(etc|var|run)/", rf"{tmp_path}/\1/", text)
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (tmp_path / "run/systemd/system").mkdir(parents=True, exist_ok=True)
    stubs = {"dpkg-query": f'[ -n "{swirlgate}" ] || exit 1\nprintf %s "{swirlgate}"', "systemctl": f'echo "$*" >> {tmp_path}/calls',
             "adduser": "", "getent": "exit 0", "install": ""}
    for name, body in stubs.items():
        (bin_ / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_ / name).chmod(0o755)
    r = subprocess.run([shutil.which("sh"), "-c", text, "postinst", "configure"], capture_output=True, text=True,
                       env={"PATH": f"{bin_}:/usr/bin:/bin"})
    return r, (tmp_path / "calls").read_text().splitlines()


@pytest.mark.parametrize("state", ["", "not-installed", "config-files"])
def test_on_a_machine_without_swirlgate_the_agents_package_says_so_and_installs(tmp_path, state):
    r, _ = agent_postinst(tmp_path, state)
    lines = r.stdout.splitlines()
    assert r.returncode == 0 and r.stderr == "" and len(lines) == 1
    assert "swirlgate is not installed on this machine" in lines[0] and "sudo apt purge swirlagent" in lines[0]


@pytest.mark.parametrize("state", ["installed", "unpacked", "half-configured"])
def test_beside_swirlgate_it_says_nothing_and_restarts_a_running_agent(tmp_path, state):
    r, calls = agent_postinst(tmp_path, state)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")
    assert calls[-1] == "try-restart swirlagent.service"


def test_the_watch_for_severe_alerts_runs_from_the_switch_on_to_the_switch_off(box_root):
    from swirlgate.alert_stamp import UNIT
    box, _ = on(box_root)
    steps = [" ".join(c) for c in box.calls]
    assert steps.index("systemctl restart swirlagent.service") < steps.index(f"systemctl enable {UNIT}") < steps.index(f"systemctl start {UNIT}")
    assert f"systemctl disable --now {UNIT}" not in steps
    install.remove("brain", box, box_root)
    assert f"systemctl disable --now {UNIT}" in [" ".join(c) for c in box.calls]


def test_a_switch_on_that_fails_leaves_no_watch_for_severe_alerts(box_root):
    from swirlgate.alert_stamp import UNIT

    class Broken(Box):
        def __call__(self, argv, *a, **k):
            r = super().__call__(argv, *a, **k)
            return subprocess.CompletedProcess(argv, 1, "", "no") if argv[:3] == ["systemctl", "restart", "swirlagent.service"] else r
    box = Broken()
    with pytest.raises(AddonError, match="starting the agent failed"):
        on(box_root, box)
    steps = [" ".join(c) for c in box.calls]
    assert f"systemctl disable --now {UNIT}" in steps and f"systemctl start {UNIT}" not in steps

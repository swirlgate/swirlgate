"""The model's API key (the file, the verb, the backup, the prune on apply) and the `brain_config` tool,
the one place the key leaves the box. No network, no root."""
import io
import json
import os
import re
import subprocess
import tarfile

import pytest

from swirlgate import apply, backup, brain_model, config, db, priv, privsock, verbs
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE
from tests.test_brain import BRAIN_IP, GRANTS, LINK
from tests.test_web_brain import call, code_for, pair, peer_client, rpc, sent, tool_names  # noqa: F401
from tests.web_util import env  # noqa: F401

POLL = {"digest_hour": 7, "poll_management": 30, "poll_monitoring": 30, "poll_defense": 10}
LIMITS = {"max_action_minutes": 240, "actions_per_hour": 20}
NO_LISTS = {"protected": [], "testers": [], "brain": [BRAIN_IP]}     # its own address, no MAC learnt (FakePriv)
KEY = "test-key-NOT-a-real-secret-0123"
MODEL = '\n[brain.model]\napi = "anthropic"\nurl = "https://api.example.net/v1"\nmodel = "big-one"\nallow_external = true\n'
LAN_BRAIN = EXAMPLE.read_text() + LINK


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def box(tmp_path):
    p = Paths(root=tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(LAN_BRAIN + GRANTS + MODEL)
    return p


def stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def key_file(box):
    return box.root / "etc/swirlgate/brain-model.secret"


def test_the_key_is_written_0600_one_line_owner_set(box):
    owned = []
    out = brain_model.set_key(box.root, config.loads(box.running.read_text())[0], KEY, chown=owned.append)
    assert out == {"set": True}
    f = key_file(box)
    assert f.read_text() == KEY + "\n" and f.stat().st_mode & 0o777 == 0o600
    assert owned == [f] and brain_model.is_set(box.root) and brain_model.read(box.root) == KEY
    assert not list(f.parent.glob(".*.tmp"))


@pytest.mark.parametrize("bad", ["a b", "a\tb", "x" * 513, "ğ", "two\nlines"])
def test_a_bad_key_is_refused_and_nothing_is_written(box, bad):
    with pytest.raises(brain_model.SecretError):
        brain_model.write(box.root, bad, chown=lambda p: None)
    assert not key_file(box).exists()


def test_the_verb_reads_stdin_never_argv_or_output(box, monkeypatch, capsys):
    stdin(monkeypatch, KEY + "\n")
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 0
    cap = capsys.readouterr()
    assert KEY not in cap.out + cap.err and json.loads(cap.out) == {"set": True}
    assert key_file(box).read_text() == KEY + "\n"
    assert priv.main(["brain-model-key", KEY], paths=box, run=Runner()) == 2          # not as an argument


def test_a_bad_key_through_the_verb_is_not_echoed(box, monkeypatch, capsys):
    stdin(monkeypatch, "has space\n")
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 2
    assert "has space" not in capsys.readouterr().out


def test_an_empty_line_removes_the_key(box, monkeypatch, capsys):
    stdin(monkeypatch, KEY + "\n")
    priv.main(["brain-model-key"], paths=box, run=Runner())
    capsys.readouterr()
    stdin(monkeypatch, "\n")
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 0
    assert json.loads(capsys.readouterr().out) == {"set": False} and not key_file(box).exists()
    stdin(monkeypatch, "\n")                                       # nothing there already: still fine
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 0


def test_no_model_in_the_applied_config_no_key(box, monkeypatch, capsys):
    box.running.write_text(LAN_BRAIN + GRANTS)
    stdin(monkeypatch, KEY + "\n")
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 2
    assert "brain.model" in json.loads(capsys.readouterr().out)["error"] and not key_file(box).exists()
    box.running.unlink()
    stdin(monkeypatch, KEY + "\n")
    assert priv.main(["brain-model-key"], paths=box, run=Runner()) == 2


def test_the_verb_is_a_console_admin_verb_with_no_argument():
    v = verbs.VERBS["brain-model-key"]
    assert v.console and not v.read_only and v.args == 0
    argv, text = privsock.check_request(json.dumps({"argv": ["brain-model-key"], "input": "x\n"}).encode())
    assert argv == ["brain-model-key"] and text == "x\n"


def test_read_ignores_a_missing_or_odd_file(box):
    assert brain_model.read(box.root) is None
    key_file(box).parent.mkdir(parents=True, exist_ok=True)
    key_file(box).write_text("has a space\n")
    assert brain_model.read(box.root) is None


def test_activate_never_prunes_the_key(box):
    # activate also runs for a change on trial; only the confirmed config decides
    brain_model.write(box.root, KEY, chown=lambda p: None)
    apply.activate(config.loads(LAN_BRAIN + GRANTS)[0], box, Runner(), modules=[])
    assert key_file(box).read_text() == KEY + "\n"


def test_a_trial_without_the_model_and_its_rollback_keep_the_key(box):
    # a change on trial must not delete the key: a rollback could not bring it back
    brain_model.write(box.root, KEY, chown=lambda p: None)
    before = key_file(box).read_bytes()
    apply.apply(LAN_BRAIN + GRANTS, box, Runner(), modules=[])
    assert key_file(box).read_bytes() == before                     # on trial: nothing destroyed
    apply.rollback(box, Runner(), modules=[])
    assert key_file(box).read_bytes() == before
    apply.apply(LAN_BRAIN, box, Runner(), modules=[])             # [brain] gone altogether: the same
    assert key_file(box).read_bytes() == before
    apply.rollback(box, Runner(), modules=[])
    assert key_file(box).read_bytes() == before


def test_a_confirmed_removal_takes_the_key_and_says_so(box):
    brain_model.write(box.root, KEY, chown=lambda p: None)
    rows = []
    apply.apply(LAN_BRAIN + GRANTS, box, Runner(), modules=[])
    out = apply.confirm(box, Runner(), audit=lambda action, detail: rows.append((action, detail)))
    assert not key_file(box).exists()
    assert rows == [("brain.model.key", "removed: [brain.model] left the configuration")]
    assert out["removed"] == ["brain.model.key removed: [brain.model] left the configuration"]
    assert KEY not in repr(rows) + repr(out)


def test_a_confirm_that_keeps_the_model_keeps_the_key(box):
    brain_model.write(box.root, KEY, chown=lambda p: None)
    rows = []
    apply.apply(box.running.read_text().replace("big-one", "bigger-one"), box, Runner(), modules=[])
    out = apply.confirm(box, Runner(), audit=lambda *a: rows.append(a))
    assert key_file(box).read_text() == KEY + "\n" and rows == [] and out["removed"] == []


def test_reactivate_prunes_what_the_confirmed_config_lacks(box):
    # a box whose key outlived its model (an older swirlgate, a hand-made file): the upgrade's reactivate tidies it
    box.running.write_text(LAN_BRAIN + GRANTS)
    brain_model.write(box.root, KEY, chown=lambda p: None)
    rows = []
    out = apply.reactivate(box, Runner(), modules=[], audit=lambda *a: rows.append(a))
    assert not key_file(box).exists() and [r[0] for r in rows] == ["brain.model.key"]
    assert out["removed"] and out["failures"] == []


def test_the_root_helper_audits_a_removal_as_swirlgate(monkeypatch):
    rows = []
    monkeypatch.setattr(priv, "_audit", lambda action, detail, actor: rows.append((action, detail, actor)) or True)
    priv._secret_audit("brain.model.key", "removed: [brain.model] left the configuration")
    assert rows == [("brain.model.key", "removed: [brain.model] left the configuration", "swirlgate")]


def test_backup_carries_and_restores_the_key(tmp_path):
    root = tmp_path / "root"
    brain_model.write(root, KEY, chown=lambda p: None)
    (root / "etc/swirlgate/swirlgate.toml").write_text(LAN_BRAIN + MODEL)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    with tarfile.open(out) as tar:
        m = tar.getmember("etc/swirlgate/brain-model.secret")
        assert m.mode & 0o777 == 0o600 and m.uid == os.getuid()
        tar.extract(m, tmp_path / "restored", filter="data")
    assert (tmp_path / "restored/etc/swirlgate/brain-model.secret").read_text() == KEY + "\n"


def test_the_dumped_config_has_no_key_field():
    cfg, errors = config.loads(LAN_BRAIN + MODEL)
    assert errors == [] and "key" not in config.BrainModel.__dataclass_fields__
    assert "key" not in config.dumps(cfg).replace("allow_external", "")


# --- the brain_config tool ---------------------------------------------------------------------------

@pytest.fixture
def mbox(env, sent):                                              # noqa: F811
    """The brain's setup with [brain.model] in the running config and a key on disk."""
    admin, csrf, stage, priv_, running = env
    running.write_text(LAN_BRAIN + GRANTS + MODEL)
    brain_model.write(running.parent.parent, KEY, chown=lambda p: None)
    conn = db.connect(running.parent.parent / "console")
    yield admin, peer_client(admin, BRAIN_IP), conn, sent, running
    conn.close()


def paired(mbox):
    admin, bc, conn, sent_, running = mbox
    token = pair(bc, code_for(conn)).json()["token"]
    sent_.msgs.clear()
    return token


def test_brain_config_hands_the_paired_brain_its_model_without_the_key(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    assert "brain_config" in tool_names(bc, token)
    r = call(bc, token, "brain_config")["result"]
    assert r["isError"] is False
    assert r["structuredContent"] == {"model": {"api": "anthropic", "url": "https://api.example.net/v1", "model": "big-one",
                                                "context_tokens": 32768},
                                      "fallback": "act", "actions": NO_LISTS, "limits": LIMITS, "poll": POLL, "updates": None}


def test_brain_config_carries_the_poll_intervals_and_their_settings(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(running.read_text().replace('address = "192.168.50.7"', 'address = "192.168.50.7"\npoll_management = 600\npoll_monitoring = 5\npoll_defense = 3600', 1))
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["poll"] == {
        "digest_hour": 7, "poll_management": 600, "poll_monitoring": 5, "poll_defense": 3600}


def test_brain_config_carries_the_digest_hour_in_poll(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["poll"] == POLL
    running.write_text(running.read_text().replace('address = "192.168.50.7"', 'address = "192.168.50.7"\ndigest_hour = 21', 1))
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["poll"] == {**POLL, "digest_hour": 21}


def test_brain_config_carries_what_the_box_resolved_the_models_name_to(mbox):
    import time

    from swirlgate import brain_egress
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    f = running.parent.parent / str(brain_egress.ANSWERS).lstrip("/")
    f.parent.mkdir(parents=True, exist_ok=True)

    def told(host, port=443):
        now = time.time()
        f.write_text(json.dumps({"host": host, "port": port, "addresses": {
            "203.0.113.1": now - 1800, "203.0.113.2": now - 60, "203.0.113.3": now - 3601}}))
        return call(bc, token, "brain_config")["result"]["structuredContent"]["model"].get("addresses")
    assert told("api.example.net") == ["203.0.113.2", "203.0.113.1"]       # the newest first, none older than an hour
    assert told("other.example.net") is None and told("api.example.net", 8443) is None
    running.write_text(running.read_text().replace("https://api.example.net/v1", "https://203.0.113.9/v1"))
    assert told("203.0.113.9") is None                                     # an address needs none


def test_brain_config_without_a_model(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(LAN_BRAIN.replace('address = "192.168.50.7"', 'address = "192.168.50.7"\nfallback = "notify"') + GRANTS)
    out = call(bc, token, "brain_config")["result"]["structuredContent"]
    assert out == {"model": None, "fallback": "notify", "actions": NO_LISTS, "limits": LIMITS, "poll": POLL, "updates": None}


def test_brain_config_carries_the_protected_list_and_the_testers(mbox):
    """The brain learns `[actions] protected` and `testers` from brain_config."""
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    running.write_text(running.read_text() + '\n[actions]\nprotected = ["192.0.2.10", "02:00:00:00:00:01"]\n'
                                              'testers = ["192.0.2.50", "198.51.100.0/24"]\n')
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["actions"] == {
        "protected": ["192.0.2.10", "02:00:00:00:00:01"], "testers": ["192.0.2.50", "198.51.100.0/24"],
        "brain": [BRAIN_IP]}


def test_brain_config_names_the_brains_own_host_with_the_mac_it_paired_from(mbox):
    """The brain's address and the MACs the firewall holds for it (paired, wake_mac), never-act targets."""
    from swirlgate import brain_host
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    brain_host.record_mac(conn, "02:00:00:00:b2:01")
    running.write_text(running.read_text().replace(f'address = "{BRAIN_IP}"', f'address = "{BRAIN_IP}"\nwake_mac = "02:00:00:00:b2:02"', 1))
    assert call(bc, token, "brain_config")["result"]["structuredContent"]["actions"]["brain"] == [
        BRAIN_IP, "02:00:00:00:b2:01", "02:00:00:00:b2:02"]


def test_the_audit_row_says_brain_config_and_nothing_else(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    call(bc, token, "brain_config")
    call(bc, token, "brain_config")
    rows = [(r["actor"], r["action"], r["detail"]) for r in conn.execute("SELECT actor, action, detail FROM audit")
            if r["action"] == "brain.config"]
    assert rows == [("brain:test", "brain.config", "")] * 2
    dump = json.dumps([tuple(r) for r in conn.execute("SELECT * FROM audit")])
    assert KEY not in dump and "mcp.call.brain_config" not in dump


def test_a_plain_token_does_not_see_or_call_brain_config(mbox):
    admin, bc, conn, sent_, running = mbox
    csrf = admin.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    t = re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>",
                  admin.post("/mcp-tokens/add", data={"csrf": csrf, "name": "p", "scope": "traffic"}).text).group(1)
    assert "brain_config" not in tool_names(admin, t)
    r = rpc(admin, t, "tools/call", {"name": "brain_config"}).json()
    assert "error" in r and KEY not in json.dumps(r)


def test_brain_config_from_another_address_is_refused(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    call_ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "brain_config", "arguments": {}}}
    r = peer_client(admin, "192.0.2.77").post("/mcp", json=call_, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401 and KEY not in r.text


def test_the_key_is_in_no_tools_result_and_on_no_page(mbox):
    admin, bc, conn, sent_, running = mbox
    token = paired(mbox)
    assert call(bc, token, "mode_set", {"mode": "defense", "reason": "look at everything"})["result"]["isError"] is False
    seen = {}
    for name in tool_names(bc, token):
        args = {"mode": "defense", "reason": "again"} if name == "mode_set" else {}
        seen[name] = json.dumps(rpc(bc, token, "tools/call", {"name": name, "arguments": args}).json())
    assert [n for n, text in seen.items() if KEY in text] == []
    assert "brain_config" in seen
    assert {"status", "config", "leases", "dns_queries"} <= set(seen)
    pages = sorted({r.path for r in admin.app.routes if "GET" in getattr(r, "methods", ())
                    and "{" not in r.path and r.path not in ("/docs", "/openapi.json", "/redoc")})
    assert "/" in pages and "/brain" in pages
    for path in pages:
        assert KEY not in admin.get(path, follow_redirects=True).text, path
    assert KEY not in rpc(bc, token, "initialize", {"protocolVersion": "2025-06-18"}).text
    assert KEY not in rpc(bc, token, "tools/list").text
    assert KEY not in running.read_text() and KEY not in admin.app.state.staging.running_text()


def test_a_secret_that_will_not_go_does_not_fail_the_confirm(box, monkeypatch):
    # the change is confirmed before the prune; an OSError there is a line, not an error
    apply.apply(LAN_BRAIN + GRANTS, box, Runner(), modules=[])
    def boom(*args, **kwargs):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(brain_model, "prune", boom)
    out = apply.confirm(box, Runner())
    assert out["state"] == "idle" and out["removed"] == ["a secret could not be removed: Permission denied"]
    assert box.running.read_text() == LAN_BRAIN + GRANTS

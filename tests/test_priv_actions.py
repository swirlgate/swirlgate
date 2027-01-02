"""The root helper's timed-action verbs — shape of the request, validation again, audit, the socket's
verb lists, the reload hook and the boot unit."""
import io
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import actions, db, notify, priv, privsock
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

REPO = Path(__file__).resolve().parent.parent


class Nft:
    """A runner that takes `input` like actions.nft_run does, and records the nft scripts."""
    def __init__(self, fail: str | None = None):
        self.scripts: list[str] = []
        self.fail = fail

    def __call__(self, argv, input=None):
        if argv[:2] == ["ip", "-j"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        self.scripts.append(input)
        if self.fail:
            return subprocess.CompletedProcess(argv, 1, "", self.fail)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    paths = Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text())
    return paths


def call(box, run, verb, *args, stdin="", capsys=None):
    import sys
    sys.stdin = io.StringIO(stdin)
    try:
        code = priv.main([verb, *args], box, run)
    finally:
        sys.stdin = sys.__stdin__
    return code, json.loads(capsys.readouterr().out)


def add_req(**kw):
    return json.dumps({"kind": "block_ip", "target": "203.0.113.7", "minutes": 15, "reason": "scan",
                       "actor": "alice", **kw})


def audit_rows():
    conn = db.connect()
    rows = [(r["actor"], r["action"], r["detail"]) for r in conn.execute("SELECT * FROM audit ORDER BY id")]
    conn.close()
    return rows


def test_action_add_validates_runs_nft_and_audits(box, capsys):
    run = Nft()
    code, out = call(box, run, "action-add", stdin=add_req(), capsys=capsys)
    assert code == 0 and out["action"]["target"] == "203.0.113.7" and out["action"]["seconds_left"] > 800
    assert run.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 900s }\n"]
    assert audit_rows() == [("alice", "action.add", "block_ip 203.0.113.7 15 — scan")]


def test_action_add_defaults_to_30_minutes_and_root(box, capsys):
    run = Nft()
    code, out = call(box, run, "action-add", stdin=json.dumps({"kind": "isolate_device", "target": "02:00:00:aa:bb:cc"}),
                     capsys=capsys)
    assert code == 0 and out["action"]["actor"] == "root"
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 1800s }\n"]


def test_action_add_checks_the_shape_of_the_request(box, capsys):
    run = Nft()
    for bad in ("not json", "[]", "{}", json.dumps({"kind": "block_ip"}),
                json.dumps({"kind": "block_ip", "target": "203.0.113.7", "extra": 1}),
                json.dumps({"kind": "block_ip", "target": 5}),
                json.dumps({"kind": "block_ip", "target": "203.0.113.7", "minutes": True}),
                json.dumps({"kind": "block_ip", "target": "203.0.113.7", "force": "yes"})):
        code, out = call(box, run, "action-add", stdin=bad, capsys=capsys)
        assert code == 2 and "error" in out, bad
    assert run.scripts == [] and audit_rows() == []


def test_action_add_validates_the_action_itself_against_the_running_config(box, capsys):
    run = Nft()
    for target in ("192.168.40.1", "127.0.0.1", "203.0.0.0/15"):
        code, out = call(box, run, "action-add", stdin=add_req(target=target), capsys=capsys)
        assert code == 2 and out["error"], target
    code, out = call(box, run, "action-add", stdin=add_req(minutes=9999), capsys=capsys)
    assert code == 2 and "minutes" in out["error"]
    assert run.scripts == [] and audit_rows() == []


def test_force_reaches_the_engine_only_when_the_request_carries_it(box, capsys):
    box.running.write_text(EXAMPLE.read_text() + '\n[actions]\nprotected = ["198.51.100.0/24"]\n')
    run = Nft()
    code, out = call(box, run, "action-add", stdin=add_req(target="198.51.100.5"), capsys=capsys)
    assert code == 2 and "protected" in out["error"]
    code, out = call(box, run, "action-add", stdin=add_req(target="198.51.100.5", force=True), capsys=capsys)
    assert code == 0 and len(run.scripts) == 1


def test_action_add_without_a_running_config_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    code, out = call(Paths(tmp_path / "empty"), Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 2 and "no running config" in out["error"]


def test_nft_refusing_is_an_error_and_leaves_no_row_and_no_audit(box, capsys):
    code, out = call(box, Nft(fail="Error: nope"), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 2 and "nft refused it" in out["error"]
    code, status = call(box, Nft(), "actions-status", capsys=capsys)
    assert status == {"live": [], "recent": []} and audit_rows() == []


def test_actions_status_lists_live_with_seconds_left_and_the_ended(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    call(box, Nft(), "action-add", stdin=add_req(target="203.0.113.8"), capsys=capsys)
    call(box, Nft(), "action-release", "2", stdin="bob\n", capsys=capsys)
    code, out = call(box, Nft(), "actions-status", capsys=capsys)
    assert code == 0
    assert [a["id"] for a in out["live"]] == [1] and 890 < out["live"][0]["seconds_left"] <= 900
    assert [(a["id"], a["released_by"]) for a in out["recent"]] == [(2, "bob")]


def test_action_release_takes_the_actor_from_stdin_and_audits(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    run = Nft()
    code, out = call(box, run, "action-release", "1", stdin="carol\n", capsys=capsys)
    assert code == 0 and out["action"]["released_by"] == "carol"
    assert run.scripts == ["delete element inet swirlgate act_block_v4 { 203.0.113.7 }\n"]
    assert audit_rows()[-1] == ("carol", "action.release", "block_ip 203.0.113.7 15 — scan")
    code, out = call(box, run, "action-release", "1", stdin="carol\n", capsys=capsys)
    assert code == 2 and "already released" in out["error"]
    code, out = call(box, run, "action-release", "7", capsys=capsys)
    assert code == 2 and "no action 7" in out["error"]
    code, out = call(box, run, "action-release", "1; rm", capsys=capsys)
    assert code == 2 and "number" in out["error"]


def test_action_extend_lengthens_audits_and_answers_the_new_end(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    run = Nft()
    code, out = call(box, run, "action-extend", capsys=capsys,
                     stdin=json.dumps({"id": 1, "minutes": 60, "reason": "goes on", "actor": "alice"}))
    assert code == 0 and out["action"]["seconds_left"] == 3600 and out["action"]["extended_by"] == "alice"
    assert run.scripts == ["delete element inet swirlgate act_block_v4 { 203.0.113.7 }\n"
                           "add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 3600s }\n"]
    actor, action, detail = audit_rows()[-1]
    assert (actor, action) == ("alice", "action.extend")
    assert detail.startswith("action 1: block_ip 203.0.113.7, end 20") and detail.endswith(" \u2014 goes on")
    code, out = call(box, Nft(), "actions-status", capsys=capsys)
    assert [(a["id"], a["extended_by"]) for a in out["live"]] == [(1, "alice")] and 3590 < out["live"][0]["seconds_left"] <= 3600


def test_action_extend_checks_the_request_and_answers_the_engines_refusal(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    run, rows = Nft(), audit_rows()
    for bad in ("not json", "[]", "{}", json.dumps({"id": 1}), json.dumps({"id": True, "minutes": 30}),
                json.dumps({"id": "1", "minutes": 30}), json.dumps({"id": 1, "minutes": 30, "force": True}),
                json.dumps({"id": 1, "minutes": 30, "actor": 7})):
        code, out = call(box, run, "action-extend", stdin=bad, capsys=capsys)
        assert code == 2 and "error" in out, bad
    for req, words in (({"id": 1, "minutes": 60, "actor": "bob"}, "was not started by bob"),
                       ({"id": 1, "minutes": 5, "actor": "alice"}, "is not longer"),
                       ({"id": 7, "minutes": 60, "actor": "alice"}, "there is no action 7"),
                       ({"id": 1, "minutes": 60, "actor": "alice", "max_total_minutes": 30}, "above the ceiling of 30 min")):
        code, out = call(box, run, "action-extend", stdin=json.dumps(req), capsys=capsys)
        assert code == 2 and words in out["error"]
    assert run.scripts == [] and audit_rows() == rows


def test_a_persons_action_is_never_lengthened_past_a_day_in_all(box, capsys, monkeypatch):
    at = [1000.0]
    monkeypatch.setattr(actions, "_mono", lambda: at[0])
    call(box, Nft(), "action-add", stdin=add_req(minutes=60), capsys=capsys)
    at[0] += 1800
    code, out = call(box, Nft(), "action-extend", stdin=json.dumps({"id": 1, "minutes": 1440, "actor": "alice"}), capsys=capsys)
    assert code == 2 and "above the ceiling of 1440 min" in out["error"]
    code, _ = call(box, Nft(), "action-extend", stdin=json.dumps({"id": 1, "minutes": 1410, "actor": "alice"}), capsys=capsys)
    assert code == 0


def test_the_verbs_have_the_right_arity(box, capsys):
    assert priv.main(["actions-status", "x"], box, Nft()) == 2
    assert priv.main(["action-add", "x"], box, Nft()) == 2
    assert priv.main(["action-extend", "1"], box, Nft()) == 2
    assert priv.main(["action-release"], box, Nft()) == 2
    assert priv.main(["action-release", "1", "2"], box, Nft()) == 2


def test_the_console_socket_knows_the_verbs_with_the_right_shape():
    assert {"actions-status", "action-add", "action-extend"} <= privsock.SIMPLE_VERBS and "action-release" in privsock.NAMED_VERBS
    assert privsock.check_request(b'{"argv": ["action-release", "12"], "input": "alice"}') == (["action-release", "12"], "alice")
    assert privsock.check_request(json.dumps({"argv": ["action-add"], "input": add_req()}).encode())[0] == ["action-add"]
    for bad in ({"argv": ["action-add", "x"]}, {"argv": ["action-release"]}, {"argv": ["action-release", "-1"]}):
        with pytest.raises(privsock.Refused):
            privsock.check_request(json.dumps(bad).encode())
    assert privsock.quiet("actions-status") and not privsock.quiet("action-add")


def test_the_firewall_reload_refills_the_actions_after_the_block_feeds():
    from swirlgate.modules import firewall
    # one command, one nft transaction: the ruleset, the chains, the feeds, the actions, then the model's addresses
    assert firewall.MODULE.reload({firewall.PATH}) == [["python3", "-m", "swirlgate.egress", "reload"]]
    from swirlgate import egress
    assert [p[0] for p in egress._set_scripts()] == ["blockfeed", "actions", "brain model"]


def unit_keys(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (REPO / "packaging/systemd" / name).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).extend(v.split())
    return out


def test_boot_unit_runs_load_after_the_firewall_and_the_mount():
    unit = (REPO / "packaging/systemd/swirlgate-actions.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.actions load" in unit
    assert "RequiresMountsFor=/var/lib/swirlgate" in unit and "After=swirlgate-firewall.service" in unit
    assert "swirlgate-actions.service" in (REPO / "packaging/debian/postinst").read_text()


def test_the_running_actions_are_in_the_sets_before_the_network_comes_up():
    """By construction, not by luck. networkd waits for network-pre.target before it makes a
    bridge or brings a link up; both the ruleset (with the egress chains) and the ledger's actions come before it."""
    fw, act = unit_keys("swirlgate-firewall.service"), unit_keys("swirlgate-actions.service")
    for u in (fw, act):
        assert "network-pre.target" in u["Before"] and "network-pre.target" in u["Wants"]
        assert u["DefaultDependencies"] == ["no"] and u["WantedBy"] == ["sysinit.target"]
    assert "swirlgate-firewall.service" in act["After"]
    # nothing it waits for may itself wait for the network: boot-state runs after networkd (a cycle otherwise)
    assert act["After"] == ["swirlgate-firewall.service"]
    assert "systemd-networkd.service" in unit_keys("swirlgate-boot-state.service")["After"]
    assert "network" not in " ".join(act.get("Requires", []) + act.get("Wants", [])).replace("network-pre.target", "")
    postinst = (REPO / "packaging/debian/postinst").read_text()
    assert any("systemctl enable " in line and " swirlgate-actions.service" in line for line in postinst.splitlines())


# --- the helper tells the owner, next to the audit row --------------------------------------

def spooled(box) -> list[dict]:
    spool = box.real(notify.SPOOL_DIR)
    return [json.loads(p.read_text()) for p in sorted(spool.glob("*.json"))] if spool.exists() else []


def test_an_added_block_is_announced_as_a_warning(box, capsys):
    code, _ = call(box, Nft(), "action-add", stdin=add_req(minutes=30, actor="alice", reason="scanning me"),
                   capsys=capsys)
    assert code == 0
    [msg] = spooled(box)
    assert (msg["event"], msg["severity"], msg["source"]) == ("actions", "warn", "actions")
    assert msg["title"] == "Blocked 203.0.113.7 for 30 min"
    assert "alice" in msg["text"] and "scanning me" in msg["text"]


def test_an_isolate_is_announced_with_its_mac_and_hours(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(kind="isolate_device", target="02:00:00:aa:bb:cc",
                                                  minutes=240, reason=""), capsys=capsys)
    [msg] = spooled(box)
    assert msg["title"] == "Isolated 02:00:00:aa:bb:cc for 4 h" and "no reason given" in msg["text"]


def test_a_release_is_announced_as_info_with_who_released_it(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(actor="alice"), capsys=capsys)
    call(box, Nft(), "action-release", "1", stdin="bob\n", capsys=capsys)
    added, released = spooled(box)
    assert (released["event"], released["severity"]) == ("actions", "info")
    assert released["title"] == "Released 203.0.113.7"
    assert "bob" in released["text"] and "alice" in released["text"]


def test_a_refusal_announces_nothing(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(target="127.0.0.1"), capsys=capsys)
    call(box, Nft(fail="boom"), "action-add", stdin=add_req(), capsys=capsys)
    call(box, Nft(), "action-release", "9", capsys=capsys)
    assert spooled(box) == []


def test_an_action_that_ended_by_itself_announces_nothing(box, capsys):
    call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    conn = db.connect()
    conn.execute("UPDATE actions SET expires_at = 1")
    conn.execute("DELETE FROM settings WHERE key = ?", (actions.CLOCK_KEY,))        # no look has seen it: its own end counts
    conn.close()
    code, out = call(box, Nft(), "action-release", "1", capsys=capsys)
    assert code == 2 and "ended by itself" in out["error"]
    assert len(spooled(box)) == 1                        # only the add's


def test_a_full_spool_does_not_fail_the_action(box, capsys):
    spool = box.real(notify.SPOOL_DIR)
    spool.mkdir(parents=True)
    for i in range(notify.SPOOL_MAX):
        (spool / f"{i:015d}-x.json").write_text("{}")
    code, out = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 0 and out["action"]["id"] == 1
    assert len(list(spool.glob("*.json"))) == notify.SPOOL_MAX


# --- the helper writes both tables when the rendered ruleset has the bridge one -----------------------

def bridged_box(box):
    from swirlgate import actions
    f = box.real(actions.RENDERED)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("table inet swirlgate {\n}\n\ntable bridge swirlgate {\n}\n")
    return box


def test_bridged_action_add_puts_both_lines_in_one_nft_input(box, capsys):
    run = Nft()
    code, out = call(bridged_box(box), run, "action-add", capsys=capsys,
                     stdin=json.dumps({"kind": "isolate_device", "target": "02:00:00:aa:bb:cc", "minutes": 10}))
    assert code == 0
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 600s }\n"
                           "add element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 600s }\n"]


def test_bridged_action_release_removes_both(box, capsys):
    call(bridged_box(box), Nft(), "action-add", capsys=capsys,
         stdin=json.dumps({"kind": "isolate_device", "target": "02:00:00:aa:bb:cc"}))
    run = Nft()
    code, _ = call(box, run, "action-release", "1", stdin="carol\n", capsys=capsys)
    assert code == 0
    assert run.scripts == ["delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"
                           "delete element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"]


def test_without_a_bridge_table_the_helper_touches_only_the_inet_set(box, capsys):
    run = Nft()
    call(box, run, "action-add", capsys=capsys, stdin=json.dumps({"kind": "isolate_device", "target": "02:00:00:aa:bb:cc"}))
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 1800s }\n"]


def test_the_boot_restore_puts_an_isolate_back_on_both_with_its_time_left(tmp_path, monkeypatch):
    """`python3 -m swirlgate.actions load` (apply after nft -f, swirlgate-actions.service at boot)."""
    import time
    from swirlgate import actions, config
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "nftables.nft")
    (tmp_path / "nftables.nft").write_text("table inet swirlgate {\n}\n\ntable bridge swirlgate {\n}\n")
    cfg, _ = config.loads(EXAMPLE.read_text())
    conn = db.connect()
    actions.add(conn, cfg, "isolate_device", "02:00:00:aa:bb:cc", 30, actor="root", reason="", run=Nft(), now=time.time())
    conn.close()
    run = Nft()
    assert actions.main(["load"], run) == 0
    adds = [ln for ln in run.scripts[0].splitlines() if ln.startswith("add element")]
    assert [ln.split(" timeout ")[0] for ln in adds] == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc",
                                                         "add element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc"]
    left = {int(ln.split(" timeout ")[1].rstrip("s }")) for ln in adds}
    assert len(left) == 1 and 1700 < left.pop() <= 1800


def test_the_helper_writes_the_netdev_table_too_when_the_ruleset_has_it(box, capsys):
    """A single-port network's egress chain drops towards the MAC: its set gets the element in the same input."""
    from swirlgate import actions
    f = box.real(actions.RENDERED)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("table inet swirlgate {\n}\n\ntable netdev swirlgate {\n}\n")
    run = Nft()
    code, _ = call(box, run, "action-add", capsys=capsys,
                   stdin=json.dumps({"kind": "isolate_device", "target": "02:00:00:aa:bb:cc", "minutes": 10}))
    assert code == 0
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 600s }\n"
                           "add element netdev swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 600s }\n"]
    run = Nft()
    assert call(box, run, "action-release", "1", stdin="carol\n", capsys=capsys)[0] == 0
    assert run.scripts == ["delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"
                           "delete element netdev swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"]


# --- a protected list that is applied but not confirmed yet --------------------------------------------

def _on_trial(box, protected: str | None):
    """A change waiting for its confirmation: the running config as it is, the change's own `[actions]`."""
    extra = f'\n[actions]\nprotected = [{protected}]\n' if protected is not None else ""
    box.pending.parent.mkdir(parents=True, exist_ok=True)
    box.state_file.parent.mkdir(parents=True, exist_ok=True)
    box.pending.write_text(EXAMPLE.read_text() + extra)
    box.state_file.write_text(json.dumps({"state": "pending"}))


def test_a_target_protected_on_trial_is_refused_at_once(box, capsys):
    _on_trial(box, '"203.0.113.7"')
    code, out = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 2 and "[actions] protected" in out["error"] and "on trial" in out["error"]


def test_a_target_whose_protection_is_removed_on_trial_stays_protected_until_the_confirm(box, capsys):
    box.running.write_text(EXAMPLE.read_text() + '\n[actions]\nprotected = ["203.0.113.7"]\n')
    _on_trial(box, None)
    code, out = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 2 and "[actions] protected" in out["error"] and "on trial" not in out["error"]


def test_a_rollback_ends_the_protection_that_was_only_on_trial(box, capsys):
    _on_trial(box, '"203.0.113.7"')
    box.pending.unlink()
    box.state_file.write_text(json.dumps({"state": "idle"}))
    code, out = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 0 and out["action"]["target"] == "203.0.113.7"


def test_a_pending_file_left_after_the_state_went_idle_protects_nothing(box, capsys):
    _on_trial(box, '"203.0.113.7"')
    box.state_file.write_text(json.dumps({"state": "idle"}))
    code, _ = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 0


def test_a_forced_request_still_goes_past_a_protection_on_trial(box, capsys):
    _on_trial(box, '"203.0.113.7"')
    code, _ = call(box, Nft(), "action-add", stdin=add_req(force=True), capsys=capsys)
    assert code == 0


def test_a_confirm_makes_the_protection_the_running_one(box, capsys):
    _on_trial(box, '"203.0.113.7"')
    box.running.write_text(box.pending.read_text())
    box.pending.unlink()
    box.state_file.write_text(json.dumps({"state": "idle"}))
    code, out = call(box, Nft(), "action-add", stdin=add_req(), capsys=capsys)
    assert code == 2 and "on trial" not in out["error"]

"""Swirlgate/actions.py — the ledger, the refusals, nft through a fake, load, release, the cap."""
import ipaddress
import json
import subprocess
import time

import pytest

from swirlgate import actions, config, db
from tests.conftest import EXAMPLE

NOW = 1_800_000_000


class Nft:
    """A fake `run`: records what nft was given, answers `ip -j addr show` from `addrs`, and can fail."""
    def __init__(self, addrs=(), fail: str | None = None, stderr: str = "Error: nope"):
        self.scripts: list[str] = []
        self.calls: list[list[str]] = []
        self.addrs, self.fail, self.stderr = list(addrs), fail, stderr

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        if argv[:2] == ["ip", "-j"]:
            out = json.dumps([{"ifname": "x0", "addr_info": [{"local": a} for a in self.addrs]}])
            return subprocess.CompletedProcess(argv, 0, out, "")
        self.scripts.append(input)
        if self.fail and self.fail in input:
            return subprocess.CompletedProcess(argv, 1, "", self.stderr)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


def cfg_with(extra: str = ""):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    assert errors == [], errors
    return cfg


@pytest.fixture
def cfg():
    return cfg_with()


def block(conn, cfg, target="203.0.113.7", minutes=30, run=None, **kw):
    kw.setdefault("actor", "root")
    kw.setdefault("reason", "test")
    return actions.add(conn, cfg, "block_ip", target, minutes, run=run or Nft(), now=NOW, **kw)


def isolate(conn, cfg, mac="02:00:00:aa:bb:cc", minutes=5, **kw):
    kw.setdefault("run", Nft())
    return actions.add(conn, cfg, "isolate_device", mac, minutes, actor="root", reason="", now=NOW, **kw)


def refused(conn, cfg, kind, target, match, **kw):
    run = Nft()
    with pytest.raises(actions.ActionError, match=match):
        actions.add(conn, cfg, kind, target, 30, actor="root", reason="", run=run, now=NOW, **kw)
    assert run.scripts == [] and conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_block_adds_a_ledger_row_and_one_nft_element_with_its_timeout(conn, cfg):
    run = Nft()
    a = block(conn, cfg, "203.0.113.7", 30, run=run, reason="scanning")
    assert (a.id, a.kind, a.target, a.minutes, a.actor, a.reason) == (1, "block_ip", "203.0.113.7", 30, "root", "scanning")
    assert a.expires_at == NOW + 1800 and a.released_at is None
    assert run.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 1800s }\n"]
    assert [x.id for x in actions.live(conn, NOW)] == [1]


def test_prefixes_v6_and_isolation_go_to_their_own_sets(conn, cfg):
    run = Nft()
    block(conn, cfg, "198.51.100.77/24", 5, run=run)                    # host bits are dropped
    block(conn, cfg, "2001:db8:1::/48", 60, run=run)
    isolate(conn, cfg, "02:00:00:AA:BB:CC", 1, run=run)
    assert run.scripts == [
        "add element inet swirlgate act_block_v4 { 198.51.100.0/24 timeout 300s }\n",
        "add element inet swirlgate act_block_v6 { 2001:db8:1::/48 timeout 3600s }\n",
        "add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 60s }\n"]


def test_lifetime_reason_and_actor_are_checked(conn, cfg):
    for bad in (0, 1441, -5, "30", 1.5, True, None):
        with pytest.raises(actions.ActionError, match="minutes"):
            block(conn, cfg, minutes=bad)
    block(conn, cfg, "203.0.113.1", 1)
    block(conn, cfg, "203.0.113.2", 1440)
    with pytest.raises(actions.ActionError, match="reason"):
        block(conn, cfg, "203.0.113.3", reason="x" * 201)
    with pytest.raises(actions.ActionError, match="reason"):
        block(conn, cfg, "203.0.113.3", reason="two\nlines")
    with pytest.raises(actions.ActionError, match="actor"):
        block(conn, cfg, "203.0.113.3", actor="")
    with pytest.raises(actions.ActionError, match="unknown kind"):
        actions.add(conn, cfg, "forward_all", "203.0.113.3", 5, actor="a", reason="", run=Nft(), now=NOW)


@pytest.mark.parametrize("target, match", [
    ("127.0.0.1", "loopback"), ("::1", "loopback"),
    ("169.254.10.1", "link-local"), ("fe80::1", "link-local"),
    ("224.0.0.1", "multicast"), ("ff02::1", "multicast"),
    ("0.0.0.0", "unspecified"), ("::", "unspecified"),
    ("0.1.2.3", "0.0.0.0/8"),
    ("203.0.0.0/15", "wider than /16"), ("2001:db8::/31", "wider than /32"),
    ("not-an-address", "not an IP"), ("203.0.113.7/99", "not an IP"),
])
def test_block_refuses_each_unsafe_or_malformed_target(conn, cfg, target, match):
    refused(conn, cfg, "block_ip", target, match)


def test_block_refuses_the_boxs_own_addresses_and_prefixes_containing_them(conn, cfg):
    refused(conn, cfg, "block_ip", "192.168.40.1", "address of this box")        # from the config
    refused(conn, cfg, "block_ip", "192.168.40.0/24", "address of this box")     # a prefix containing it
    run = Nft(addrs=["198.51.100.9", "2001:db8:5::9"])                           # from the kernel
    for target in ("198.51.100.9", "198.51.100.0/24", "2001:db8:5::/64"):
        with pytest.raises(actions.ActionError, match="address of this box"):
            actions.add(conn, cfg, "block_ip", target, 5, actor="root", reason="", run=run, now=NOW)
    assert run.scripts == []
    block(conn, cfg, "192.168.40.77")                                            # a client in the same network is fine


def test_reserved_addresses_hook_is_honoured(conn, cfg, monkeypatch):
    monkeypatch.setattr(actions, "reserved_addresses", lambda c: [ipaddress.ip_network("203.0.113.0/28")])
    refused(conn, cfg, "block_ip", "203.0.113.5", "reserves")
    refused(conn, cfg, "block_ip", "203.0.113.0/24", "reserves")
    block(conn, cfg, "203.0.113.200")


def test_the_brains_address_is_reserved():
    assert actions.reserved_addresses(cfg_with()) == []
    cfg = cfg_with('\n[brain]\n')
    assert actions.reserved_addresses(cfg) == [ipaddress.ip_network("192.168.50.7/32")]


def test_nobody_can_block_the_brain_with_a_timed_action(conn):
    cfg = cfg_with('\n[brain]\n')
    run = Nft()
    for target in ("192.168.50.7", "192.168.50.4/30"):
        with pytest.raises(actions.ActionError, match="reserves"):
            actions.add(conn, cfg, "block_ip", target, 5, actor="brain:test", reason="", run=run, now=NOW)
    assert run.scripts == []
    block(conn, cfg, "192.168.50.77")                                            # a neighbour is fine


def test_isolate_refuses_multicast_and_the_boxs_own_ports(conn, cfg, tmp_path):
    refused(conn, cfg, "isolate_device", "01:00:5e:00:00:01", "not a unicast")
    refused(conn, cfg, "isolate_device", "02:00:00:00:00:03", "own ports")       # [[port]] mac
    refused(conn, cfg, "isolate_device", "aa-bb-cc-dd-ee-ff", "not a MAC")
    sys_net = tmp_path / "root" / "sys" / "class" / "net" / "eth9"
    sys_net.mkdir(parents=True)
    (sys_net / "address").write_text("02:00:00:77:77:77\n")                       # the kernel's current MAC
    refused(conn, cfg, "isolate_device", "02:00:00:77:77:77", "own ports", root=tmp_path / "root")
    clone = cfg_with()
    clone.ports[0].clone_mac = "02:00:00:88:88:88"
    refused(conn, clone, "isolate_device", "02:00:00:88:88:88", "own ports")


def test_a_duplicate_of_a_live_action_is_refused_and_says_which(conn, cfg):
    a = block(conn, cfg, "203.0.113.7")
    with pytest.raises(actions.ActionError, match=f"action {a.id} already covers 203.0.113.7"):
        block(conn, cfg, "203.0.113.7")
    b = isolate(conn, cfg, "02:00:00:aa:bb:cc")
    with pytest.raises(actions.ActionError, match=f"action {b.id} already covers 02:00:00:aa:bb:cc"):
        isolate(conn, cfg, "02:00:00:AA:BB:CC")


def test_an_overlapping_prefix_is_refused_because_an_interval_set_would_refuse_it(conn, cfg):
    a = block(conn, cfg, "203.0.113.0/24")
    for target in ("203.0.113.9", "203.0.113.128/25"):
        with pytest.raises(actions.ActionError, match=f"overlaps 203.0.113.0/24.*action {a.id}"):
            block(conn, cfg, target)
    block(conn, cfg, "198.51.100.9")


def test_an_ended_action_does_not_count_as_a_duplicate(conn, cfg):
    block(conn, cfg, "203.0.113.7", 1)
    again = actions.add(conn, cfg, "block_ip", "203.0.113.7", 1, actor="root", reason="", run=Nft(), now=NOW + 61,
                         mono=time.monotonic() + 61)          # the box's own clock has run on too
    assert again.id == 2


def test_nft_failing_takes_the_row_back(conn, cfg):
    run = Nft(fail="add element", stderr="Error: Could not process rule")
    with pytest.raises(actions.ActionError, match="nft refused it: Error: Could not process rule"):
        block(conn, cfg, run=run)
    assert conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0
    block(conn, cfg)                                                             # the target is free again


def test_the_501st_live_action_is_refused(conn, cfg):
    conn.executemany("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_ip', ?, ?, ?, 'r')",
                     [(f"198.51.{i // 250 + 100}.{i % 250}", NOW, NOW + 3600) for i in range(500)])
    with pytest.raises(actions.ActionError, match="500 actions are running"):
        block(conn, cfg, "203.0.113.7")
    conn.execute("UPDATE actions SET expires_at = ? WHERE id = 1", (NOW - 1,))   # one ended: room for one
    assert block(conn, cfg, "203.0.113.7").id == 501


def test_protected_targets_are_refused_unless_forced(conn):
    cfg = cfg_with('\n[actions]\nprotected = ["198.51.100.0/24", "2001:db8:9::1", "02:00:00:aa:00:01"]\n')
    refused(conn, cfg, "block_ip", "198.51.100.20", "protected")                 # inside a protected prefix
    refused(conn, cfg, "block_ip", "198.51.100.0/25", "protected")
    refused(conn, cfg, "block_ip", "198.51.0.0/16", "protected")                 # a prefix that covers one
    refused(conn, cfg, "block_ip", "2001:db8:9::1", "protected")
    refused(conn, cfg, "isolate_device", "02:00:00:AA:00:01", "protected")
    run = Nft()
    a = actions.add(conn, cfg, "block_ip", "198.51.100.20", 5, actor="admin", reason="", run=run, force=True, now=NOW)
    assert a.target == "198.51.100.20" and len(run.scripts) == 1
    isolate(conn, cfg, "02:00:00:aa:00:01", force=True)


def test_force_does_not_lift_the_hard_refusals(conn, cfg):
    refused(conn, cfg, "block_ip", "127.0.0.1", "loopback", force=True)
    refused(conn, cfg, "block_ip", "192.168.40.1", "address of this box", force=True)
    refused(conn, cfg, "isolate_device", "02:00:00:00:00:01", "own ports", force=True)


def test_release_deletes_the_element_and_marks_the_row(conn, cfg):
    a = block(conn, cfg, "203.0.113.7")
    run = Nft()
    r = actions.release(conn, a.id, actor="alice", run=run, now=NOW + 10)
    assert run.scripts == ["delete element inet swirlgate act_block_v4 { 203.0.113.7 }\n"]
    assert (r.released_at, r.released_by) == (NOW + 10, "alice")
    assert actions.live(conn, NOW + 10) == [] and [x.id for x in actions.recent(conn, 50, NOW + 10)] == [a.id]


def test_release_paths_that_are_errors(conn, cfg):
    a = block(conn, cfg, "203.0.113.7", 1)
    with pytest.raises(actions.ActionError, match="no action 99"):
        actions.release(conn, 99, actor="root", run=Nft(), now=NOW)
    # One second past the end, not on it: the steady clock is a float, and `(start + 60) - start` comes out a hair
    # under 60 for some readings of it, which leaves the action running at the very second it ends.
    with pytest.raises(actions.ActionError, match="already ended by itself"):
        actions.release(conn, a.id, actor="root", run=Nft(), now=NOW + 61, mono=uptime(conn, 61))
    b = block(conn, cfg, "203.0.113.8")
    actions.release(conn, b.id, actor="root", run=Nft(), now=NOW)
    with pytest.raises(actions.ActionError, match="already released"):
        actions.release(conn, b.id, actor="root", run=Nft(), now=NOW)
    with pytest.raises(actions.ActionError, match="a number"):
        actions.release(conn, "1; drop", actor="root", run=Nft(), now=NOW)


def test_release_of_an_element_nft_no_longer_has_still_closes_the_row(conn, cfg):
    a = block(conn, cfg)
    run = Nft(fail="delete element", stderr="Error: Could not process rule: No such file or directory")
    assert actions.release(conn, a.id, actor="root", run=run, now=NOW + 1).released_at == NOW + 1
    b = block(conn, cfg, "203.0.113.8")
    with pytest.raises(actions.ActionError, match="nft refused it"):
        actions.release(conn, b.id, actor="root", run=Nft(fail="delete element", stderr="Error: busy"), now=NOW + 1)
    assert actions.live(conn, NOW + 1)[0].id == b.id


def test_live_and_recent(conn, cfg):
    a, b, c = (block(conn, cfg, t, m) for t, m in (("203.0.113.1", 1), ("203.0.113.2", 30), ("203.0.113.3", 30)))
    actions.release(conn, c.id, actor="root", run=Nft(), now=NOW + 5)
    assert [x.id for x in actions.live(conn, NOW + 30)] == [a.id, b.id]
    later = uptime(conn, 61)
    assert [x.id for x in actions.live(conn, NOW + 61, later)] == [b.id]
    assert [x.id for x in actions.recent(conn, 50, NOW + 61, later)] == [c.id, a.id]          # newest first
    assert [x.id for x in actions.recent(conn, 1, NOW + 61, later)] == [c.id]
    assert actions.live(conn, NOW + 30, uptime(conn, 30))[0].seconds_left(NOW + 30) == 30


def uptime(conn, seconds):
    """The monotonic clock `seconds` after the ledger's last look: what the time left is counted on."""
    return actions._tick(conn)["mono"] + seconds


def test_load_puts_back_the_remaining_time_in_one_transaction_and_skips_the_nearly_expired(conn, cfg):
    block(conn, cfg, "203.0.113.1", 30)
    block(conn, cfg, "203.0.113.2", 1)                       # 3 s left at NOW + 57
    block(conn, cfg, "2001:db8:2::/48", 60)
    isolate(conn, cfg, "02:00:00:aa:bb:cc", 10)
    gone = block(conn, cfg, "203.0.113.4", 30)
    actions.release(conn, gone.id, actor="root", run=Nft(), now=NOW)
    run = Nft()
    assert actions.load(conn, run, now=NOW + 57, mono=uptime(conn, 57)) == 3
    assert len(run.scripts) == 1 and run.calls == [["nft", "-f", "-"]]
    assert run.scripts[0].splitlines() == [
        "flush set inet swirlgate act_block_v4", "flush set inet swirlgate act_block_v6",
        "flush set inet swirlgate act_isolate",
        "add element inet swirlgate act_block_v4 { 203.0.113.1 timeout 1743s }",
        "add element inet swirlgate act_block_v6 { 2001:db8:2::/48 timeout 3543s }",
        "add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 543s }"]


def test_load_with_nothing_live_only_flushes(conn):
    run = Nft()
    assert actions.load(conn, run, now=NOW) == 0
    assert run.scripts[0].count("flush set") == 3 and "add element" not in run.scripts[0]


def test_load_never_lets_a_tampered_row_into_nft_text(conn):
    for kind, target in (("block_ip", "203.0.113.1 } ; flush ruleset ; {"), ("isolate_device", "zz:00:00:00:00:00"),
                         ("block_ip", "203.0.113.2")):
        conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES (?, ?, ?, ?, 'x')",
                     (kind, target, NOW, NOW + 600))
    run = Nft()
    assert actions.load(conn, run, now=NOW) == 1
    assert "flush ruleset" not in run.scripts[0] and "203.0.113.2 timeout 600s" in run.scripts[0]


def test_load_caps_a_far_future_expiry_at_a_day(conn):
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('block_ip', '203.0.113.2', ?, ?, 'x')",
                 (NOW, NOW + 10 ** 9))
    run = Nft()
    actions.load(conn, run, now=NOW)
    assert "timeout 86400s" in run.scripts[0]


def test_load_reports_nft_failing(conn):
    with pytest.raises(actions.ActionError, match="nft refused it: Error: no such set"):
        actions.load(conn, Nft(fail="flush set", stderr="Error: no such set"), now=NOW)


def test_main_load_without_a_ruleset_or_database_does_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "missing.nft")
    run = Nft()
    assert actions.main(["load"], run) == 0 and run.scripts == []
    assert actions.main(["unload"], run) == 2
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "present.nft")
    (tmp_path / "present.nft").write_text("")
    assert actions.main(["load"], run) == 0 and run.scripts == []                # no database yet: nothing is created


def test_main_load_reads_the_console_database(tmp_path, monkeypatch, cfg):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "nftables.nft")
    (tmp_path / "nftables.nft").write_text("")
    conn = db.connect()
    actions.add(conn, cfg, "block_ip", "203.0.113.7", 30, actor="root", reason="", run=Nft(), now=time.time())
    conn.close()
    run = Nft()
    assert actions.main(["load"], run) == 0
    assert "203.0.113.7 timeout" in run.scripts[0]
    assert actions.main(["load"], Nft(fail="flush", stderr="Error: boom")) == 1


def test_the_migration_creates_the_ledger(conn):
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(actions)")]
    assert cols == ["id", "kind", "target", "created_at", "expires_at", "actor", "reason", "released_at", "released_by"]
    with pytest.raises(Exception):
        conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES ('rm', 'x', 1, 2, 'a')")


def test_the_announcement_for_an_add_and_a_release(conn, cfg):
    a = block(conn, cfg, minutes=90, actor="alice", reason="scan")
    assert actions.announcement("action.add", a) == (
        "Blocked 203.0.113.7 for 90 min", "Started by alice. Reason: scan.")
    r = actions.release(conn, a.id, actor="bob", run=Nft(), now=NOW + 60)
    title, text = actions.announcement("action.release", r)
    assert title == "Released 203.0.113.7" and "bob" in text and "alice" in text and "90 min" in text
    i = isolate(conn, cfg, minutes=1440)
    assert actions.announcement("action.add", i)[0] == "Isolated 02:00:00:aa:bb:cc for 24 h"


# --- the bridge table's act_isolate, in the same transaction ---------------------------------------

BRIDGED_RULESET = "table inet swirlgate {\n}\n\ntable bridge swirlgate {\n\tset act_isolate {\n\t}\n}\n"


def test_bridge_table_is_read_from_the_rendered_ruleset(tmp_path):
    f = tmp_path / "nftables.nft"
    assert not actions.bridge_table(f)                                     # no ruleset: no bridge table
    f.write_text("table bridge swirlgate\ndelete table bridge swirlgate\n\ntable inet swirlgate {\n}\n")
    assert not actions.bridge_table(f)                                     # only the delete pair
    f.write_text(BRIDGED_RULESET)
    assert actions.bridge_table(f)


def test_bridged_isolate_goes_into_both_sets_in_one_transaction(conn, cfg):
    run = Nft()
    isolate(conn, cfg, "02:00:00:aa:bb:cc", 5, run=run, bridged=True)
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"
                           "add element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"]
    assert run.calls[0] == ["nft", "-f", "-"]
    assert run.calls[1:] == [["ip", "-j", "neigh", "show"]]        # entries of the MAC forgotten


def test_bridged_block_stays_in_the_inet_table_only(conn, cfg):
    run = Nft()
    block(conn, cfg, "203.0.113.7", 30, run=run, bridged=True)
    assert run.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 1800s }\n"]


def test_without_the_bridge_table_an_isolate_touches_only_the_inet_set(conn, cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "missing.nft")
    run = Nft()
    isolate(conn, cfg, run=run)                                            # bridged=None: read from RENDERED
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"]


def test_the_rendered_ruleset_decides_when_bridged_is_not_given(conn, cfg, tmp_path, monkeypatch):
    (tmp_path / "nftables.nft").write_text(BRIDGED_RULESET)
    monkeypatch.setattr(actions, "RENDERED", tmp_path / "nftables.nft")
    run = Nft()
    a = isolate(conn, cfg, run=run)
    assert "bridge swirlgate act_isolate" in run.scripts[0]
    actions.release(conn, a.id, actor="root", run=run, now=NOW)
    assert run.scripts[1].count("delete element") == 2


def test_bridged_isolate_nft_failing_takes_the_row_back(conn, cfg):
    with pytest.raises(actions.ActionError, match="nft refused it"):
        isolate(conn, cfg, run=Nft(fail="bridge swirlgate"), bridged=True)
    assert conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_bridged_release_removes_both_in_one_transaction(conn, cfg):
    a = isolate(conn, cfg, bridged=True)
    run = Nft()
    actions.release(conn, a.id, actor="alice", run=run, now=NOW + 1, bridged=True)
    assert run.scripts == ["delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"
                           "delete element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"]


def test_bridged_release_when_one_set_lost_the_element_still_removes_the_other(conn, cfg):
    """One missing element fails the whole two-line transaction: then each line goes alone."""
    a = isolate(conn, cfg, bridged=True)
    run = Nft(fail="bridge swirlgate", stderr="Error: Could not process rule: No such file or directory")
    assert actions.release(conn, a.id, actor="root", run=run, now=NOW + 1, bridged=True).released_at == NOW + 1
    assert run.scripts[1:] == ["delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n",
                               "delete element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"]
    b = isolate(conn, cfg, "02:00:00:aa:bb:dd", bridged=True)
    with pytest.raises(actions.ActionError, match="nft refused it"):
        actions.release(conn, b.id, actor="root", run=Nft(fail="bridge swirlgate", stderr="Error: busy"),
                        now=NOW + 1, bridged=True)
    assert actions.live(conn, NOW + 1)[0].id == b.id


def test_bridged_load_restores_the_time_left_on_both(conn, cfg):
    block(conn, cfg, "203.0.113.1", 30)
    isolate(conn, cfg, "02:00:00:aa:bb:cc", 10, bridged=True)
    run = Nft()
    assert actions.load(conn, run, now=NOW + 57, bridged=True, mono=uptime(conn, 57)) == 2
    assert len(run.scripts) == 1 and run.calls == [["nft", "-f", "-"]]
    assert run.scripts[0].splitlines() == [
        "flush set inet swirlgate act_block_v4", "flush set inet swirlgate act_block_v6",
        "flush set inet swirlgate act_isolate", "flush set bridge swirlgate act_isolate",
        "add element inet swirlgate act_block_v4 { 203.0.113.1 timeout 1743s }",
        "add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 543s }",
        "add element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 543s }"]


def test_unbridged_load_never_names_the_bridge_table(conn, cfg):
    isolate(conn, cfg)
    run = Nft()
    actions.load(conn, run, now=NOW, bridged=False)
    assert "bridge" not in run.scripts[0]


# --- the netdev table of the single-port networks' egress chains ---------------------

def test_netdev_table_is_read_from_the_rendered_ruleset(tmp_path):
    f = tmp_path / "nftables.nft"
    f.write_text("table inet swirlgate {\n}\n\ntable netdev swirlgate {\n}\n")
    assert actions.netdev_table(f) and not actions.bridge_table(f)
    f.write_text("table netdev swirlgate\ndelete table netdev swirlgate\n")       # the delete pair alone is no table
    assert not actions.netdev_table(f)


def test_an_isolate_goes_into_every_table_in_one_transaction(conn, cfg):
    run = Nft()
    isolate(conn, cfg, "02:00:00:aa:bb:cc", 5, run=run, bridged=True, netdev=True)
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"
                           "add element bridge swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"
                           "add element netdev swirlgate act_isolate { 02:00:00:aa:bb:cc timeout 300s }\n"]
    run = Nft()
    isolate(conn, cfg, "02:00:00:aa:bb:dd", 5, run=run, bridged=False, netdev=True)
    assert run.scripts == ["add element inet swirlgate act_isolate { 02:00:00:aa:bb:dd timeout 300s }\n"
                           "add element netdev swirlgate act_isolate { 02:00:00:aa:bb:dd timeout 300s }\n"]


def test_a_block_never_goes_into_the_netdev_table(conn, cfg):
    run = Nft()
    block(conn, cfg, "203.0.113.7", 30, run=run, bridged=True, netdev=True)
    assert run.scripts == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 1800s }\n"]


def test_release_and_load_cover_the_netdev_table(conn, cfg):
    a = isolate(conn, cfg, netdev=True, bridged=False)
    run = Nft()
    actions.release(conn, a.id, actor="root", run=run, now=NOW + 1, netdev=True, bridged=False)
    assert run.scripts == ["delete element inet swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"
                           "delete element netdev swirlgate act_isolate { 02:00:00:aa:bb:cc }\n"]
    isolate(conn, cfg, "02:00:00:aa:bb:dd", 10, netdev=True, bridged=True)
    run = Nft()
    assert actions.load(conn, run, now=NOW + 60, bridged=True, netdev=True, mono=uptime(conn, 60)) == 1
    lines = run.scripts[0].splitlines()
    assert lines[:5] == ["flush set inet swirlgate act_block_v4", "flush set inet swirlgate act_block_v6",
                         "flush set inet swirlgate act_isolate", "flush set bridge swirlgate act_isolate",
                         "flush set netdev swirlgate act_isolate"]
    assert lines[5:] == [f"add element {t} act_isolate {{ 02:00:00:aa:bb:dd timeout 540s }}"
                         for t in ("inet swirlgate", "bridge swirlgate", "netdev swirlgate")]


def test_a_release_with_one_table_missing_the_element_still_removes_the_others(conn, cfg):
    a = isolate(conn, cfg, bridged=True, netdev=True)
    run = Nft(fail="netdev swirlgate", stderr="Error: Could not process rule: No such file or directory")
    assert actions.release(conn, a.id, actor="root", run=run, now=NOW + 1, bridged=True, netdev=True).released_at
    assert run.scripts[1:] == [f"delete element {t} act_isolate {{ 02:00:00:aa:bb:cc }}\n"
                               for t in ("inet swirlgate", "bridge swirlgate", "netdev swirlgate")]

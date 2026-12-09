"""A reload that cannot read the ledger of timed actions (the console database held exclusively, or damaged) must
not load the new ruleset with every act_isolate empty. The read is retried (bounded); a ledger that still cannot be
read keeps the kernel's elements in the same transaction and the reload fails loudly; doctor `actions-sync` compares
the sets with the ledger and FAILs when it cannot read it; the hourly watch loads the ledger when they differ."""
import json
import sqlite3
import subprocess
import time

import pytest

from pathlib import Path

from swirlgate import actions, db, doctor, egress, watch

NOW = 1_800_000_000
MAC_A, MAC_B = "02:00:00:00:b5:01", "02:00:00:00:b5:02"


def _set_json(name, elems):
    return json.dumps({"nftables": [{"metainfo": {}}, {"set": {
        "family": "inet", "table": "swirlgate", "name": name, "flags": ["timeout"],
        **({"elem": elems} if elems else {})}}]})


class Sets:
    """The kernel's three action sets of table inet swirlgate: name -> [(val, expires)] (None: cannot list)."""

    def __init__(self, sets):
        self.sets, self.scripts = sets, []

    def __call__(self, argv, input=None):
        if argv[:4] == ["nft", "-j", "list", "set"]:
            if self.sets is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            elems = [{"elem": {"val": v, "timeout": 1800, "expires": e}} if e is not None else v
                     for v, e in self.sets.get(argv[-1], [])]
            return subprocess.CompletedProcess(argv, 0, _set_json(argv[-1], elems), "")
        if argv[:2] == ["ip", "-j"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        self.scripts.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def box(tmp_path, monkeypatch):
    state = tmp_path / "var/lib/swirlgate/console"
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(state))
    rendered = tmp_path / "run/swirlgate/nftables.nft"
    rendered.parent.mkdir(parents=True)
    rendered.write_text("table inet swirlgate\ndelete table inet swirlgate\n\ntable inet swirlgate {\n"
                        "\tset act_isolate {\n\t\ttype ether_addr\n\t\tflags timeout\n\t}\n}\n"
                        "\ntable bridge swirlgate {\n\tset act_isolate {\n\t}\n}\n")
    monkeypatch.setattr(actions, "RENDERED", rendered)
    conn = db.connect(state)
    yield tmp_path, conn
    conn.close()


def _isolate(conn, mac, created, minutes=30):
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES "
                 "('isolate_device', ?, ?, ?, 'root', 't')", (mac, int(created), int(created) + minutes * 60))


def _hold_exclusive(state, conn=None):
    """Another connection in exclusive locking mode holding a write lock (in WAL mode that
    needs every other connection closed first)."""
    if conn is not None:
        conn.close()
    c = sqlite3.connect(state / "swirlgate.db", isolation_level=None)
    c.execute("PRAGMA locking_mode = EXCLUSIVE")
    c.execute("BEGIN EXCLUSIVE")
    return c


def test_a_locked_ledger_is_tried_again_bounded_then_unreadable(box, monkeypatch):
    root, conn = box
    _isolate(conn, MAC_A, time.time())
    monkeypatch.setattr(actions, "LEDGER_WAIT_S", 0.05)
    tries = []
    real = db.connect
    monkeypatch.setattr(db, "connect", lambda *a, **k: (tries.append(1), real(*a, **k))[1])
    holder = _hold_exclusive(root / "var/lib/swirlgate/console", conn)
    try:
        t0 = time.monotonic()
        with pytest.raises(actions.LedgerUnreadable, match="locked"):
            actions.current_script(pause=0.01)
        assert time.monotonic() - t0 < 5
    finally:
        holder.close()
    assert len(tries) == actions.LEDGER_TRIES
    assert MAC_A in actions.current_script()                       # free again: the ledger's refill


def test_a_lock_that_goes_away_between_tries_gives_the_ledger(box, monkeypatch):
    root, conn = box
    _isolate(conn, MAC_A, time.time())
    real, n = db.connect, [0]

    def flaky(*a, **k):
        n[0] += 1
        if n[0] == 1:
            raise sqlite3.OperationalError("database is locked")
        return real(*a, **k)
    monkeypatch.setattr(db, "connect", flaky)
    assert f"add element inet swirlgate act_isolate {{ {MAC_A} timeout" in actions.current_script(pause=0)


def test_a_damaged_ledger_is_not_waited_for(box, monkeypatch):
    root, conn = box
    n = [0]

    def damaged(*a, **k):
        n[0] += 1
        raise sqlite3.DatabaseError("file is not a database")
    monkeypatch.setattr(db, "connect", damaged)
    with pytest.raises(actions.LedgerUnreadable):
        actions.current_script(pause=0)
    assert n[0] == 1


def test_carry_over_keeps_the_kernels_elements_with_their_time_in_every_table(box):
    run = Sets({"act_isolate": [(MAC_A, 1500), (MAC_B, 3), ("x } ; flush ruleset ; {", 900)],
                "act_block_v4": [("198.51.100.1", 600), ({"prefix": {"addr": "203.0.113.0", "len": 28}}, 700)],
                "act_block_v6": []})
    script, why = actions.carry_over(RuntimeError("database is locked"), run=run)
    assert script.splitlines()[:4] == ["flush set inet swirlgate act_block_v4", "flush set inet swirlgate act_block_v6",
                                       "flush set inet swirlgate act_isolate", "flush set bridge swirlgate act_isolate"]
    assert f"add element inet swirlgate act_isolate {{ {MAC_A} timeout 1500s }}" in script
    assert f"add element bridge swirlgate act_isolate {{ {MAC_A} timeout 1500s }}" in script
    assert MAC_B not in script                                       # about to expire: not worth putting back
    assert "flush ruleset" not in script                             # nothing but an address or a MAC reaches nft
    assert "add element inet swirlgate act_block_v4 { 198.51.100.1 timeout 600s }" in script
    assert "add element inet swirlgate act_block_v4 { 203.0.113.0/28 timeout 700s }" in script
    assert "the ledger could not be read (database is locked)" in why and "keep the 3 element(s)" in why
    with pytest.raises(actions.ActionError):
        actions.carry_over(RuntimeError("x"), run=Sets(None))


def test_end_to_end_a_reload_with_the_ledger_held_keeps_the_isolations_and_fails_loudly(box, monkeypatch, tmp_path):
    """The database in exclusive locking mode during a firewall-changing reload."""
    root, conn = box
    now = time.time()
    _isolate(conn, MAC_A, now - 60)
    _isolate(conn, MAC_B, now - 60)
    monkeypatch.setattr(actions, "LEDGER_WAIT_S", 0.05)
    kernel = Sets({"act_isolate": [(MAC_A, 1700), (MAC_B, 1700)], "act_block_v4": [], "act_block_v6": []})
    monkeypatch.setattr(actions, "nft_run", kernel)
    egress_file = tmp_path / "egress.nft"
    egress_file.write_text("")
    taken = []

    def nft(argv, input=None):
        taken.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(egress, "_set_scripts", lambda: [
        ("actions", lambda: actions.current_script(pause=0.01), actions.carry_over)])
    holder = _hold_exclusive(root / "var/lib/swirlgate/console", conn)
    try:
        problems = egress.reload(rendered=actions.RENDERED, path=egress_file, sys_net=tmp_path / "sys",
                                 bound=tmp_path / "bound.json", lock=tmp_path / "lock", run=nft)
    finally:
        holder.close()
    assert len(taken) == 1                                           # still one transaction
    for mac in (MAC_A, MAC_B):
        assert f"add element inet swirlgate act_isolate {{ {mac} timeout 1700s }}" in taken[0]
        assert f"add element bridge swirlgate act_isolate {{ {mac} timeout 1700s }}" in taken[0]
    assert len(problems) == 1 and problems[0].startswith("actions: its sets were not refilled: the ledger could not")
    # egress.main exits 1 on any problem: the apply answers "reload failed: ..." with it


@pytest.fixture
def doctor_paths(monkeypatch):
    # doctor reads the rendered file under its root, as on a box
    monkeypatch.setattr(actions, "RENDERED", Path("/run/swirlgate/nftables.nft"))


def test_doctor_fails_when_the_ledger_cannot_be_read(box, monkeypatch, doctor_paths):
    root, conn = box
    _isolate(conn, MAC_A, time.time() - 60)
    monkeypatch.setattr(actions, "LEDGER_WAIT_S", 0.05)
    run = Sets({"act_isolate": [], "act_block_v4": [], "act_block_v6": []})
    holder = _hold_exclusive(root / "var/lib/swirlgate/console", conn)
    try:
        c = doctor.check_actions_sync(root, lambda argv: run(argv), True)
    finally:
        holder.close()
    assert c.level == "fail" and "the ledger of timed actions cannot be read" in c.detail
    assert "swirlgate.actions load" in c.fix


def test_doctor_fails_when_the_sets_lack_a_running_isolate(box, doctor_paths):
    """The ledger holds two live isolations and the sets are empty: doctor fails, it does not say OK '0 isolated'."""
    root, conn = box
    _isolate(conn, MAC_A, time.time() - 60)
    _isolate(conn, MAC_B, time.time() - 60)
    run = Sets({"act_isolate": [], "act_block_v4": [], "act_block_v6": []})
    c = doctor.check_actions_sync(root, lambda argv: run(argv), True)
    assert c.level == "fail"
    assert f"{MAC_A} (action 1) is not in act_isolate: it is not isolated" in c.detail
    assert f"{MAC_B} (action 2) is not in act_isolate" in c.detail


def test_doctor_ok_when_the_sets_match_the_ledger_and_a_just_started_action_is_no_drift(box, doctor_paths):
    root, conn = box
    now = time.time()
    _isolate(conn, MAC_A, now - 60)
    _isolate(conn, MAC_B, now)                                       # its nft element follows in milliseconds
    sets = {"act_isolate": [(MAC_A, 1700)], "act_block_v4": [], "act_block_v6": []}

    def run(argv):
        if argv[:4] == ["nft", "-j", "list", "set"] and argv[4] == "bridge":
            return subprocess.CompletedProcess(argv, 0, _set_json("act_isolate", [MAC_A]), "")
        return Sets(sets)(argv)
    c = doctor.check_actions_sync(root, run, True)
    assert c.level == "ok", c.detail
    assert c.detail == "1 isolated device(s), in both tables; 0 blocked address(es); the sets match the ledger"


def test_doctor_names_an_element_no_running_action_holds(box):
    root, conn = box
    run = Sets({"act_isolate": [(MAC_A, 1700)], "act_block_v4": [("198.51.100.9", 900)], "act_block_v6": []})
    odd = actions.drift(conn, run)
    assert odd == ["198.51.100.9 in act_block_v4 has no running action in the ledger",
                   f"{MAC_A} in act_isolate has no running action in the ledger"]
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason, released_at, released_by) "
                 "VALUES ('isolate_device', ?, ?, ?, 'root', '', ?, 'root')",
                 (MAC_A, int(time.time()) - 100, int(time.time()) + 1000, int(time.time()) - 2))
    assert actions.drift(conn, run) == ["198.51.100.9 in act_block_v4 has no running action in the ledger"]


def test_a_single_table_box_with_a_ledger_is_compared_too(box, monkeypatch):
    root, conn = box
    actions.RENDERED.write_text("table inet swirlgate {\n\tset act_isolate {\n\t}\n}\n")
    _isolate(conn, MAC_A, time.time() - 60)
    monkeypatch.setattr(actions, "RENDERED", Path("/run/swirlgate/nftables.nft"))
    c = doctor.check_actions_sync(root, lambda argv: Sets({"act_isolate": [], "act_block_v4": [],
                                                           "act_block_v6": []})(argv), True)
    assert c.level == "fail" and MAC_A in c.detail
    c = doctor.check_actions_sync(root, lambda argv: Sets({"act_isolate": [(MAC_A, 1700)], "act_block_v4": [],
                                                           "act_block_v6": []})(argv), True)
    assert c.level == "ok" and c.detail.startswith("1 isolated device(s), in one table"), c.detail


def test_reconcile_loads_the_ledger_when_the_sets_differ_and_not_otherwise(box):
    root, conn = box
    _isolate(conn, MAC_A, time.time() - 60)
    run = Sets({"act_isolate": [], "act_block_v4": [], "act_block_v6": []})
    fixed = actions.reconcile(run)
    assert fixed == [f"{MAC_A} (action 1) is not in act_isolate: it is not isolated"]
    assert len(run.scripts) == 1 and f"add element inet swirlgate act_isolate {{ {MAC_A} timeout" in run.scripts[0]
    assert f"add element bridge swirlgate act_isolate {{ {MAC_A}" in run.scripts[0]
    run = Sets({"act_isolate": [(MAC_A, 1700)], "act_block_v4": [], "act_block_v6": []})
    assert actions.reconcile(run) == [] and run.scripts == []


def test_reconcile_with_the_ledger_held_does_nothing_and_never_raises(box, monkeypatch):
    root, conn = box
    monkeypatch.setattr(actions, "LEDGER_WAIT_S", 0.05)
    run = Sets({"act_isolate": [], "act_block_v4": [], "act_block_v6": []})
    holder = _hold_exclusive(root / "var/lib/swirlgate/console", conn)
    try:
        assert actions.reconcile(run) == []
    finally:
        holder.close()
    assert run.scripts == []


def test_the_watch_tells_what_it_put_back(tmp_path):
    sent = []
    n = watch.watch(run_checks=lambda: [], path=tmp_path / "w.json",
                    emit=lambda *a, **k: sent.append(a) or True,
                    refill=lambda: [f"{MAC_A} (action 1) is not in act_isolate: it is not isolated"])
    assert n == 1 and sent[0][:3] == ("system", "warn", "Timed actions put back into their sets")
    assert MAC_A in sent[0][3]
    assert watch.watch(run_checks=lambda: [], path=tmp_path / "w.json", emit=lambda *a, **k: True,
                       refill=lambda: []) == 0

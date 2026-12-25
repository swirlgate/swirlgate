"""Swirlgate/brain.py — the pairing code, the pair exchange, the token's address rule, the heartbeat,
the watch. No network, no root: a temp database and a recording `emit`."""
import sqlite3
from pathlib import Path
import time

import pytest

from swirlgate import brain, config, db
from tests.conftest import EXAMPLE

NOW = 1_800_000_000
BRAIN_IP = "192.168.50.7"                      # inside the example's `srv` network
LINK = f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n'
GRANTS = ('\n[brain.grants]\nmanagement = ["health", "config", "alerts", "notify", "maintain"]\n'
          'monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]\n'
          'defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]\n')


class Sent:
    """A recording stand-in for notify.emit."""
    def __init__(self):
        self.msgs = []

    def __call__(self, event, severity, title, text, **kw):
        self.msgs.append((event, severity, title, text, kw))
        return True


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


@pytest.fixture
def cfg():
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK + GRANTS)
    assert errors == [], errors
    return cfg


@pytest.fixture
def sent():
    return Sent()


def pair(conn, cfg, sent, code, peer=BRAIN_IP, name="test", now=NOW):
    return brain.pair(conn, cfg, peer, code, name, "0.1.0", now=now, emit=sent)


def paired(conn, cfg, sent, now=NOW):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=now)
    token = pair(conn, cfg, sent, code, now=now)
    sent.msgs.clear()
    return token


def test_the_migration_makes_a_one_row_table_with_the_mode_columns(conn):
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(brain)")}
    assert cols >= {"name", "token_hash", "paired_at", "paired_by", "agent_version", "last_seen_at", "silent",
                    "mode", "mode_since", "mode_by", "mode_reason"}
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by) VALUES (1, 'a', 'x', 1, 'u')")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by) VALUES (2, 'b', 'y', 1, 'u')")
    assert brain.get(conn)["mode"] == "management" and brain.get(conn)["silent"] == 0


def test_a_code_needs_the_link_in_the_config_and_no_brain_paired(conn, sent):
    plain, _ = config.loads(EXAMPLE.read_text())
    with pytest.raises(brain.BrainError, match=r"\[brain\]"):
        brain.make_code(conn, plain, actor="admin", now=NOW)
    cfg, _ = config.loads(EXAMPLE.read_text() + LINK)
    paired(conn, cfg, sent)
    with pytest.raises(brain.BrainError, match="already paired"):
        brain.make_code(conn, cfg, actor="admin", now=NOW)


def test_the_code_is_stored_hashed_and_the_audit_row_has_no_code(conn, cfg):
    code, expires = brain.make_code(conn, cfg, actor="admin", now=NOW)
    assert expires == NOW + 600
    stored = db.get_setting(conn, brain.CODE_KEY)
    assert code not in stored and code.replace("-", "") not in stored
    assert all(code not in r["detail"] and code not in r["action"] for r in conn.execute("SELECT * FROM audit"))
    assert brain.code_state(conn, NOW)["by"] == "admin"


def test_a_code_works_once(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    token = pair(conn, cfg, sent, code.lower())            # case and dashes do not matter
    assert token.startswith("swirlgate_brain_") and len(token) >= len("swirlgate_brain_") + 43
    assert brain.code_state(conn, NOW) is None
    with pytest.raises(brain.PairRefused):
        pair(conn, cfg, sent, code, name="second")
    row = brain.get(conn)
    assert row["name"] == "test" and row["paired_by"] == "admin" and row["agent_version"] == "0.1.0"
    assert row["token_hash"] != token and token not in str(tuple(row))


def test_a_code_expires_after_ten_minutes(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    with pytest.raises(brain.PairRefused):
        pair(conn, cfg, sent, code, now=NOW + 600)
    assert brain.get(conn) is None
    assert pair(conn, cfg, sent, code, now=NOW + 599)


def test_five_wrong_tries_kill_the_code_even_for_the_right_one(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    for _ in range(5):
        with pytest.raises(brain.PairRefused):
            pair(conn, cfg, sent, "AAAA-AAAA-AAAA")
    with pytest.raises(brain.PairRefused):
        pair(conn, cfg, sent, code)
    assert brain.get(conn) is None and brain.code_state(conn, NOW) is None


def test_a_wrong_address_learns_nothing_and_costs_no_try(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    for peer in ("192.0.2.77", "", None, "not-an-address", "::ffff:192.0.2.77"):
        with pytest.raises(brain.PairRefused):
            pair(conn, cfg, sent, code, peer=peer)
    assert brain.code_state(conn, NOW)["tries"] == 0
    assert pair(conn, cfg, sent, code, peer=f"::ffff:{BRAIN_IP}")        # a v4-mapped peer is the same peer


def test_a_bad_name_is_a_400_and_keeps_the_code(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    for name in ("", "x" * 33, "a b", "a/b", None, 5):
        with pytest.raises(brain.BadRequest):
            pair(conn, cfg, sent, code, name=name)
    with pytest.raises(brain.BadRequest):
        brain.pair(conn, cfg, BRAIN_IP, code, "ok", "v" * 33, now=NOW, emit=sent)
    assert brain.code_state(conn, NOW)["tries"] == 0 and brain.get(conn) is None


def test_no_link_in_the_config_no_pairing(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    plain, _ = config.loads(EXAMPLE.read_text())
    with pytest.raises(brain.PairRefused):
        pair(conn, plain, sent, code)


def test_pairing_is_audited_and_announced_without_a_secret(conn, cfg, sent):
    code, _ = brain.make_code(conn, cfg, actor="admin", now=NOW)
    token = pair(conn, cfg, sent, code)
    row = conn.execute("SELECT * FROM audit WHERE action = 'brain.pair'").fetchone()
    assert row["actor"] == "brain:test" and "admin" in row["detail"]
    (event, severity, title, text, kw), = sent.msgs
    assert (event, severity, title) == ("brain", "warn", "A brain was paired: test")
    assert token not in text and code not in text
    assert all(token not in str(tuple(r)) for r in conn.execute("SELECT * FROM audit"))


def test_the_token_works_from_the_brains_address_only(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    auth = f"Bearer {token}"
    client, why = brain.client_for(conn, auth, BRAIN_IP, cfg)
    assert why is None and (client.id, client.name, client.kind) == (1, "test", "brain")
    assert client.allows("health") and client.allows("brain") and not client.allows("devices")
    for peer in ("192.0.2.77", None, "", "bogus"):
        assert brain.client_for(conn, auth, peer, cfg)[0] is None
    assert brain.client_for(conn, "Bearer swirlgate_brain_nope", BRAIN_IP, cfg)[0] is None
    assert brain.client_for(conn, None, BRAIN_IP, cfg)[0] is None
    assert brain.client_for(conn, "Bearer swirlgate_mcp_whatever", BRAIN_IP, cfg)[0] is None


def test_the_token_dies_when_brain_leaves_the_config(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    plain, _ = config.loads(EXAMPLE.read_text())
    client, why = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, plain)
    assert client is None and "running configuration" in why
    assert brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)[0] is not None   # back with the link


def test_unpair_deletes_the_row_and_the_token_dies(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    brain.unpair(conn, actor="admin", emit=sent)
    assert brain.get(conn) is None
    assert brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)[0] is None
    assert conn.execute("SELECT detail FROM audit WHERE action = 'brain.unpair'").fetchone()["detail"] == "test"
    assert [m[1:3] for m in sent.msgs] == [("warn", "The brain was unpaired: test")]
    with pytest.raises(brain.BrainError):
        brain.unpair(conn, actor="admin", emit=sent)


def test_refused_is_audited_at_most_once_a_minute(conn):
    t = brain.Throttle()
    for i in range(5):
        brain.audit_refused(conn, t, "192.0.2.77", "unknown token", now=NOW + i)
    brain.audit_refused(conn, t, "192.0.2.77", "unknown token", now=NOW + 61)
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.refused'").fetchone()[0] == 2


def test_the_throttle_counts_per_window():
    t = brain.Throttle()
    assert [t.allow("k", 3, NOW) for _ in range(4)] == [True, True, True, False]
    assert t.allow("k", 3, NOW + 61) and t.allow("other", 3, NOW)


def test_heartbeat_sets_last_seen_and_answers_mode_and_time(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    out = brain.heartbeat(conn, client, {"agent_version": "0.2.0", "model_ok": None, "note": "ok"},
                          now=NOW + 30, emit=sent)
    assert out["mode"] == "management" and out["time"].endswith("Z")
    assert out["incident_seq"] == {}                                     # no incident reports yet
    row = brain.get(conn)
    assert row["last_seen_at"] == NOW + 30 and row["agent_version"] == "0.2.0"
    assert sent.msgs == []


@pytest.mark.parametrize("args", [{"agent_version": "x" * 33}, {"agent_version": 5}, {"model_ok": "yes"},
                                  {"note": "n" * 121}, {"note": 3}])
def test_heartbeat_checks_its_arguments(conn, cfg, sent, args):
    token = paired(conn, cfg, sent)
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    with pytest.raises(brain.HeartbeatError):
        brain.heartbeat(conn, client, args, now=NOW, emit=sent)


def test_silent_and_back_each_emit_once(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    brain.heartbeat(conn, client, {}, now=NOW + 10, emit=sent)
    assert brain.watch(conn, now=NOW + 10 + 90, emit=sent) == 0            # 90 s is still alive
    assert brain.watch(conn, now=NOW + 10 + 91, emit=sent) == 1            # silent
    for minute in range(2, 6):                                             # every minute after: nothing new
        assert brain.watch(conn, now=NOW + 10 + 60 * minute, emit=sent) == 0
    assert brain.get(conn)["silent"] == 1
    assert [(m[0], m[1]) for m in sent.msgs] == [("brain", "urgent")]
    assert sent.msgs[0][2].startswith("The brain is silent since ")
    brain.heartbeat(conn, client, {}, now=NOW + 400, emit=sent)            # and back
    brain.heartbeat(conn, client, {}, now=NOW + 430, emit=sent)
    assert [(m[1], m[2]) for m in sent.msgs] == [("urgent", sent.msgs[0][2]), ("info", "The brain is back")]
    assert brain.get(conn)["silent"] == 0
    assert brain.watch(conn, now=NOW + 440, emit=sent) == 0
    assert brain.watch(conn, now=NOW + 600, emit=sent) == 1                # silent again: one more
    actions = [r["action"] for r in conn.execute("SELECT action FROM audit WHERE action LIKE 'brain.%' ORDER BY id")]
    assert actions.count("brain.silent") == 2 and actions.count("brain.back") == 1


def test_a_brain_that_never_beat_is_measured_from_the_pairing(conn, cfg, sent):
    paired(conn, cfg, sent)
    assert brain.watch(conn, now=NOW + 60, emit=sent) == 0
    assert brain.watch(conn, now=NOW + 120, emit=sent) == 1


def test_watch_with_no_brain_does_nothing(conn, sent):
    assert brain.watch(conn, now=NOW, emit=sent) == 0 and sent.msgs == []


def test_main_exits_at_once_with_no_database(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "none"))
    assert brain.main(["watch"]) == 0 and not (tmp_path / "none" / "swirlgate.db").exists()
    assert brain.main(["bogus"]) == 2


def test_the_watch_unit_and_timer_ship_and_postinst_enables_the_timer():
    from pathlib import Path
    repo = Path(__file__).resolve().parent.parent
    svc = (repo / "packaging/systemd/swirlgate-brain-watch.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.brain watch" in svc
    assert "User=swirlgate" in svc and "Type=oneshot" in svc and "PrivateNetwork=yes" in svc
    timer = (repo / "packaging/systemd/swirlgate-brain-watch.timer").read_text()
    assert "OnUnitActiveSec=60" in timer and "WantedBy=timers.target" in timer
    lines = (repo / "packaging/debian/postinst").read_text().splitlines()
    for verb in ("systemctl enable", "systemctl start"):
        line = next(x for x in lines if verb in x and "blockfeed.timer" in x)
        assert "swirlgate-brain-watch.timer" in line


def test_the_cli_verb_prints_a_code_and_only_root_may_run_it(tmp_path, monkeypatch, capsys):
    from swirlgate import cli
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + LINK)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert cli.main(["brain", "pair-code"]) == 2
    assert "needs root" in capsys.readouterr().err and not (tmp_path / "state").exists()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["brain", "pair-code"]) == 0
    out, err = capsys.readouterr()
    code = out.strip()
    assert len(code) == 14 and code.count("-") == 2 and "valid until" in err and code not in err
    conn = db.connect(tmp_path / "state")
    cfg, _ = config.loads(path.read_text())
    assert brain.code_state(conn)["by"] == "root"
    assert brain.pair(conn, cfg, BRAIN_IP, code, "cli", "0.1.0", emit=Sent())
    assert all(code not in str(tuple(r)) for r in conn.execute("SELECT * FROM audit"))
    conn.close()


def test_the_cli_verb_runs_as_the_console_user_after_roots_rerun(tmp_path, monkeypatch, capsys):
    # sudo swirlgate brain pair-code execs itself as `swirlgate`; that second process must not be refused.
    from swirlgate import cli
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + LINK)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli, "_is_console_user", lambda: True)
    assert cli.main(["brain", "pair-code"]) == 0
    out, err = capsys.readouterr()
    assert len(out.strip()) == 14 and "needs root" not in err


def test_is_console_user_matches_only_the_console_users_uid(monkeypatch):
    import pwd
    from types import SimpleNamespace
    from swirlgate import cli
    monkeypatch.setattr(cli.os, "geteuid", lambda: 999)
    monkeypatch.setattr(cli, "_console_user", lambda: "swirlgate")
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="swirlgate" if uid == 999 else "x"))
    assert cli._is_console_user()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert not cli._is_console_user()
    monkeypatch.setattr(cli, "_console_user", lambda: None)       # a box without the package's user
    monkeypatch.setattr(cli.os, "geteuid", lambda: 999)
    assert not cli._is_console_user()


def test_the_cli_verb_refuses_without_a_link_or_with_a_brain_paired(tmp_path, monkeypatch, capsys):
    from swirlgate import cli
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text())
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    assert cli.main(["brain", "pair-code"]) == 2
    assert "[brain]" in capsys.readouterr().err
    path.write_text(EXAMPLE.read_text() + LINK)
    conn = db.connect(tmp_path / "state")
    cfg, _ = config.loads(path.read_text())
    paired(conn, cfg, Sent())
    conn.close()
    assert cli.main(["brain", "pair-code"]) == 2
    assert "already paired" in capsys.readouterr().err


# --- the groups of a mode, mode_get / mode_set -----------------------------------------------

def test_the_brains_groups_are_its_own_and_those_the_running_config_grants_for_the_mode(cfg):
    assert brain.groups_for(cfg, "management") == {"brain", "health", "config", "alerts", "notify", "maintain"}
    assert brain.groups_for(cfg, "monitoring") >= {"devices", "dns", "traffic"}
    assert {"block", "isolate"} <= brain.groups_for(cfg, "defense") and "block" not in brain.groups_for(cfg, "monitoring")


def test_no_grants_grant_nothing_and_a_missing_mode_grants_nothing():
    bare, _ = config.loads(EXAMPLE.read_text() + LINK)
    assert all(brain.groups_for(bare, m) == {"brain"} for m in brain.MODES)
    some, _ = config.loads(EXAMPLE.read_text() + LINK + '\n[brain.grants]\nmanagement = ["health"]\n')
    assert brain.groups_for(some, "management") == {"brain", "health"} and brain.groups_for(some, "defense") == {"brain"}


def test_the_client_carries_the_mode_and_its_groups(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    assert client.mode == "management" and client.allows("config") and not client.allows("devices")
    conn.execute("UPDATE brain SET mode = 'monitoring'")
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    assert client.allows("devices") and not client.allows("block")


def test_the_brain_goes_up_to_may_enter_and_not_above(conn, cfg, sent):
    paired(conn, cfg, sent)
    cfg.brain.may_enter = "monitoring"
    assert brain.set_mode(conn, cfg, "monitoring", "a suspicion", actor="brain:test", by_brain=True, now=NOW,
                          emit=sent) == {"mode": "monitoring", "changed": True, "from": "management"}
    with pytest.raises(brain.BrainError, match="may not enter defense.*monitoring"):
        brain.set_mode(conn, cfg, "defense", "an attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    assert brain.get(conn)["mode"] == "monitoring"
    # an admin has no limit
    brain.set_mode(conn, cfg, "defense", "drill", actor="admin", by_brain=False, now=NOW, emit=sent)
    assert brain.get(conn)["mode"] == "defense" and brain.get(conn)["mode_by"] == "admin"


def test_a_change_is_audited_and_told_by_severity_and_down_is_always_allowed(conn, cfg, sent):
    paired(conn, cfg, sent)
    for mode, severity in (("monitoring", "warn"), ("defense", "urgent"), ("management", "info")):
        brain.set_mode(conn, cfg, mode, "because", actor="brain:test", by_brain=True, now=NOW, emit=sent)
        assert sent.msgs[-1][:2] == ("brain", severity)
    rows = [r["detail"] for r in conn.execute("SELECT detail FROM audit WHERE action = 'brain.mode' ORDER BY id")]
    assert rows == ["management → monitoring — because", "monitoring → defense — because", "defense → management — because"]
    cfg.brain.may_enter = "management"                   # lowered after the fact: down still works
    brain.set_mode(conn, cfg, "defense", "admin", actor="admin", by_brain=False, now=NOW, emit=sent)
    brain.set_mode(conn, cfg, "monitoring", "down", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    assert brain.get(conn)["mode"] == "monitoring"


def test_a_renewal_restarts_the_defense_clock_and_is_audited_not_told(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    sent.msgs.clear()
    brain.set_mode(conn, cfg, "defense", "still going", actor="brain:test", by_brain=True, now=NOW + 1800, emit=sent)
    row = brain.get(conn)
    assert row["mode_since"] == NOW + 1800 and row["mode_reason"] == "still going" and sent.msgs == []
    assert brain.defense_ends(row, cfg) == NOW + 1800 + 3600
    last = conn.execute("SELECT detail FROM audit WHERE action = 'brain.mode' ORDER BY id DESC").fetchone()["detail"]
    assert last == "defense → defense — still going (renewed)"


def test_mode_set_wants_a_known_mode_and_a_reason(conn, cfg, sent):
    paired(conn, cfg, sent)
    for mode, reason in (("panic", "x"), ("defense", ""), ("defense", "  "), ("defense", "x" * 201), ("defense", None)):
        with pytest.raises(brain.BrainError):
            brain.set_mode(conn, cfg, mode, reason, actor="brain:test", by_brain=True, now=NOW, emit=sent)
    assert brain.get(conn)["mode"] == "management"


def test_mode_info_says_where_the_mode_stands(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    info = brain.mode_info(brain.get(conn), cfg, brain.groups_for(cfg, "defense"))
    assert info["mode"] == "defense" and info["by"] == "brain:test" and info["reason"] == "attack"
    assert info["may_enter"] == "defense" and info["since"].endswith("Z") and info["defense_ends_at"].endswith("Z")
    assert "block" in info["groups"]


# --- the defense clock ---------------------------------------------------------------------------

def in_defense(conn, cfg, sent, by="brain:test", at=NOW):
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor=by, by_brain=by.startswith("brain:"), now=at, emit=sent)
    conn.execute("UPDATE brain SET last_seen_at = ?", (at + 7200,))      # alive all along: only the clock is tested
    sent.msgs.clear()


def test_defense_falls_back_to_monitoring_when_its_time_is_up(conn, cfg, sent):
    in_defense(conn, cfg, sent)
    assert brain.watch(conn, now=NOW + 3599, emit=sent, cfg=cfg) == 0 and brain.get(conn)["mode"] == "defense"
    assert brain.watch(conn, now=NOW + 3600, emit=sent, cfg=cfg) == 1
    row = brain.get(conn)
    assert (row["mode"], row["mode_by"], row["mode_reason"], row["mode_since"]) == \
        ("monitoring", "swirlgate", "defense time is up", NOW + 3600)
    assert [m[:3] for m in sent.msgs] == [("brain", "warn", "The brain is in monitoring mode")]
    last = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.mode' ORDER BY id DESC").fetchone()
    assert (last["actor"], last["detail"]) == ("swirlgate", "defense → monitoring — defense time is up")
    assert brain.watch(conn, now=NOW + 3700, emit=sent, cfg=cfg) == 0 and len(sent.msgs) == 1      # told once


def test_a_renewal_moves_the_end_of_defense(conn, cfg, sent):
    in_defense(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "still", actor="brain:test", by_brain=True, now=NOW + 3000, emit=sent)
    assert brain.watch(conn, now=NOW + 3700, emit=sent, cfg=cfg) == 0
    assert brain.watch(conn, now=NOW + 6600, emit=sent, cfg=cfg) == 1


def test_the_clock_uses_defense_minutes_and_applies_to_an_admins_defense_too(conn, cfg, sent):
    cfg.brain.defense_minutes = 10
    in_defense(conn, cfg, sent, by="admin")
    assert brain.watch(conn, now=NOW + 599, emit=sent, cfg=cfg) == 0
    assert brain.watch(conn, now=NOW + 600, emit=sent, cfg=cfg) == 1 and brain.get(conn)["mode"] == "monitoring"


def test_without_a_readable_config_the_default_minutes_apply(conn, cfg, sent):
    in_defense(conn, cfg, sent)
    assert brain.watch(conn, now=NOW + 3599, emit=sent) == 0
    assert brain.watch(conn, now=NOW + 3600, emit=sent) == 1


def test_other_modes_never_time_out_and_a_silent_brain_keeps_its_mode(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "monitoring", "x", actor="admin", by_brain=False, now=NOW, emit=sent)
    sent.msgs.clear()
    assert brain.watch(conn, now=NOW + 10 * 86400, emit=sent, cfg=cfg) == 1       # the silent message only
    assert brain.get(conn)["mode"] == "monitoring" and [m[2][:9] for m in sent.msgs] == ["The brain"]


def test_a_silent_brain_in_defense_still_falls_back(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    sent.msgs.clear()
    assert brain.watch(conn, now=NOW + 3600, emit=sent, cfg=cfg) == 2
    assert brain.get(conn)["mode"] == "monitoring" and brain.get(conn)["silent"] == 1


def test_unpairing_resets_the_mode_for_the_next_brain(conn, cfg, sent):
    in_defense(conn, cfg, sent)
    brain.unpair(conn, actor="admin", emit=sent)
    paired(conn, cfg, sent, now=NOW + 5)
    assert brain.get(conn)["mode"] == "management"


def test_the_watch_command_reads_the_config_only_for_a_running_defense(conn, cfg, sent, tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + LINK.replace("address", "defense_minutes = 10\naddress") + GRANTS)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(brain.notify, "emit", sent)
    from swirlgate import db as dbm
    c = dbm.connect()
    cfg2, _ = config.loads(path.read_text())
    paired(c, cfg2, sent, now=int(time.time()) - 700)
    brain.set_mode(c, cfg2, "defense", "attack", actor="brain:test", by_brain=True, now=time.time() - 650, emit=sent)
    c.execute("UPDATE brain SET last_seen_at = ?", (int(time.time()),))
    c.close()
    assert brain.main(["watch"]) == 0
    c = dbm.connect()
    assert brain.get(c)["mode"] == "monitoring"           # 10 minutes from the file, not the default 60
    c.close()


def test_a_mode_change_and_a_heartbeat_are_one_write_transaction_each(conn, cfg, sent):
    """The tools run in worker threads: the read of the row and its update must be one IMMEDIATE transaction."""
    token = paired(conn, cfg, sent)
    client, _ = brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg)
    seen = []
    conn.set_trace_callback(lambda sql: seen.append(sql.split()[0].upper() if sql.strip() else ""))
    brain.set_mode(conn, cfg, "monitoring", "odd scan", actor="brain:test", by_brain=True, now=NOW + 1, emit=sent)
    after_mode, seen[:] = list(seen), []
    brain.heartbeat(conn, client, {}, now=NOW + 2, emit=sent)
    conn.set_trace_callback(None)
    for stmts in (after_mode, seen):
        assert stmts[0] == "BEGIN" and stmts[-1] == "COMMIT" and stmts.count("BEGIN") == 1
        assert stmts.index("SELECT") > stmts.index("BEGIN")                         # the read is inside it


def test_a_refused_mode_change_rolls_its_transaction_back(conn, cfg, sent):
    paired(conn, cfg, sent)
    cfg.brain.may_enter = "management"
    with pytest.raises(brain.BrainError):
        brain.set_mode(conn, cfg, "defense", "x", actor="brain:test", by_brain=True, now=NOW + 1, emit=sent)
    assert not conn.in_transaction and brain.get(conn)["mode"] == "management"


def test_the_firewall_and_the_agent_work_out_the_same_key_pin(tmp_path):
    """Two copies of the DER walk (the agent is a package of its own): they must agree with each other and
    with openssl, or the fingerprint a person compares would differ."""
    import hashlib
    import ssl
    import subprocess
    from swirlagent import channel
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=x",
                    "-keyout", str(tmp_path / "tls.key"), "-out", str(tmp_path / "tls.crt")], check=True, capture_output=True)
    pub = subprocess.run(["openssl", "x509", "-in", str(tmp_path / "tls.crt"), "-pubkey", "-noout"],
                         check=True, capture_output=True).stdout
    want = hashlib.sha256(subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, check=True,
                                         capture_output=True).stdout).hexdigest()
    der = ssl.PEM_cert_to_DER_cert((tmp_path / "tls.crt").read_text())
    assert channel.key_pin_of(der) == want
    shown = brain.console_fingerprint(tmp_path)
    assert shown.replace(":", "").lower() == want


def test_the_login_screen_prints_the_key_pin_beside_the_certificate_fingerprint():
    text = (Path(__file__).resolve().parent.parent / "packaging/lib/issue").read_text()
    assert 'echo "  certificate  $fp"' in text and 'echo "  console key  $kp"' in text


# --- online and offline -------------------------------------------------------------------------

def brain_client(conn, cfg, token, emit=None):
    return brain.client_for(conn, f"Bearer {token}", BRAIN_IP, cfg, emit=emit or (lambda *a, **k: True))[0]


def test_the_migration_adds_the_online_columns_and_a_new_pairing_starts_online(conn, cfg, sent):
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(brain)")}
    assert cols >= {"online", "online_since", "online_by", "offline_at", "came_up"}
    paired(conn, cfg, sent)
    row = brain.get(conn)
    assert (row["online"], row["online_since"], row["came_up"], row["offline_at"]) == (1, NOW, 1, None)
    assert brain.state(row, cfg, NOW + 10) == "online"


def test_a_brain_paired_before_the_migration_stays_online(tmp_path, monkeypatch):
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "ADD COLUMN online " in s)
    monkeypatch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:upto])
    old = db.connect(tmp_path)
    old.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, last_seen_at) "
                "VALUES (1, 'old', 'x', ?, 'admin', ?)", (NOW, NOW))
    old.close()
    monkeypatch.undo()
    new = db.connect(tmp_path)
    row = brain.get(new)
    assert (row["online"], row["came_up"], row["offline_at"]) == (1, 1, None)
    assert brain.state(row, None, NOW + 30) == "online" and brain.state(row, None, NOW + 91) == "silent"
    new.close()


def test_each_state_from_the_row_and_a_clock(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    assert brain.state(None, cfg, NOW) is None
    assert brain.state(brain.get(conn), cfg, NOW + 90) == "online"
    assert brain.state(brain.get(conn), cfg, NOW + 91) == "silent"           # came up, then quiet
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 100, emit=sent)
    assert brain.state(brain.get(conn), cfg, NOW + 100) == "offline"
    assert brain.state(brain.get(conn), cfg, NOW + 10 * 86400) == "offline"  # never silent offline
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 200, emit=sent)
    row = brain.get(conn)
    assert (row["online"], row["online_since"], row["online_by"], row["came_up"]) == (1, NOW + 200, "admin", 0)
    assert brain.state(row, cfg, NOW + 200 + 90) == "starting"               # the agent is on the box: 90 s, like any beat
    assert brain.state(row, cfg, NOW + 200 + 91) == "silent"
    brain.heartbeat(conn, brain_client(conn, cfg, token), {}, now=NOW + 300, emit=sent)
    assert brain.get(conn)["came_up"] == 1 and brain.state(brain.get(conn), cfg, NOW + 330) == "online"


def test_offline_drops_defense_to_management_and_keeps_live_actions(conn, cfg, sent):
    from swirlgate import actions
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) "
                 "VALUES ('block_ip', '203.0.113.9', ?, ?, 'brain:test')", (NOW, NOW + 1800))
    sent.msgs.clear()
    assert brain.set_online(conn, cfg, False, actor="admin", reason="done for today", now=NOW + 60,
                            emit=sent) == {"online": False, "changed": True}
    row = brain.get(conn)
    assert (row["online"], row["offline_at"], row["mode"], row["mode_by"], row["mode_reason"]) == \
        (0, NOW + 60, "management", "admin", "offline")
    assert sent.msgs == []                                                   # a person switched: no message
    rows = [(r["actor"], r["action"], r["detail"]) for r in
            conn.execute("SELECT actor, action, detail FROM audit WHERE action IN ('brain.mode', 'brain.offline') "
                         "ORDER BY id")][-2:]
    assert rows == [("admin", "brain.mode", "defense → management — offline"),
                    ("admin", "brain.offline", "test — done for today")]
    live = actions.live(conn, NOW + 61)
    assert [a.target for a in live] == ["203.0.113.9"] and live[0].expires_at == NOW + 1800


def test_the_same_state_again_is_a_no_op_with_no_row(conn, cfg, sent):
    paired(conn, cfg, sent)
    count = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    assert brain.set_online(conn, cfg, True, actor="admin", now=NOW + 5, emit=sent) == {"online": True, "changed": False}
    assert brain.get(conn)["online_since"] == NOW
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 6, emit=sent)
    assert brain.set_online(conn, cfg, False, actor="admin", now=NOW + 7, emit=sent)["changed"] is False
    assert brain.get(conn)["offline_at"] == NOW + 6
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == count + 1


def test_switching_needs_a_paired_brain(conn, cfg, sent):
    with pytest.raises(brain.BrainError, match="no brain"):
        brain.set_online(conn, cfg, True, actor="admin", now=NOW, emit=sent)


def test_offline_the_client_has_only_the_heartbeat_tool(conn, cfg, sent):
    from swirlgate import mcp
    token = paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 1, emit=sent)
    client = brain_client(conn, cfg, token)
    assert client is not None and client.online is False and client.groups == frozenset()
    assert [t.name for t in mcp.tools_for(client)] == ["heartbeat"]
    ctx = mcp.Context(running_text=lambda: "", priv=lambda *a, **k: (2, {}), sys_root=Path("/"), conn=conn,
                      client=client)
    listed, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, client, ctx)
    assert [t["name"] for t in listed["result"]["tools"]] == ["heartbeat"]
    for name in ("status", "mode_set", "report", "action_release"):
        out, tool = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name}},
                               client, ctx)
        assert out["error"]["message"] == "the brain is offline" and tool == name
    init, _ = mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}}, client, ctx)
    assert "offline" in init["result"]["instructions"]
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 2, emit=sent)
    assert "status" in {t.name for t in mcp.tools_for(brain_client(conn, cfg, token))}


def test_a_call_while_offline_is_audited_once_a_minute(conn):
    t = brain.Throttle()
    for i in range(5):
        brain.audit_offline(conn, t, "test", "status", now=NOW + i)
    brain.audit_offline(conn, t, "test", "status", now=NOW + 61)
    rows = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.refused'").fetchall()
    assert [(r["actor"], r["detail"]) for r in rows] == [("brain:test", "status: the brain is offline")] * 2


def test_the_heartbeat_says_online_or_offline(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    out = brain.heartbeat(conn, brain_client(conn, cfg, token), {"agent_version": "0.2.0"}, now=NOW + 5, emit=sent)
    assert (out["state"], out["online_since"], out["offline_at"]) == ("online", brain._iso(NOW), None)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 10, emit=sent)
    out = brain.heartbeat(conn, brain_client(conn, cfg, token), {"agent_version": "0.3.0"}, now=NOW + 20, emit=sent)
    assert (out["state"], out["online_since"], out["offline_at"]) == ("offline", None, brain._iso(NOW + 10))
    row = brain.get(conn)
    assert row["last_seen_at"] == NOW + 20 and row["agent_version"] == "0.2.0" and row["online"] == 0
    assert sent.msgs == []


def test_the_mode_cannot_be_set_while_offline(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 1, emit=sent)
    for by_brain in (True, False):
        with pytest.raises(brain.BrainError, match="offline"):
            brain.set_mode(conn, cfg, "monitoring", "x", actor="admin", by_brain=by_brain, now=NOW + 2, emit=sent)
    assert brain.get(conn)["mode"] == "management"


def test_the_switch_by_the_window_tells_the_channels_and_a_persons_does_not(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="cli", now=NOW + 1, emit=sent)
    brain.set_online(conn, cfg, True, actor="cli", now=NOW + 2, emit=sent)
    assert sent.msgs == []
    brain.set_online(conn, cfg, False, actor="swirlgate", reason="window", now=NOW + 3, emit=sent)
    brain.set_online(conn, cfg, True, actor="swirlgate", reason="window", now=NOW + 4, emit=sent)
    assert [m[:3] for m in sent.msgs] == [("brain", "info", "The brain is offline"), ("brain", "info", "The brain is online")]


def test_unpair_clears_the_switch_and_the_next_pairing_starts_online(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 1, emit=sent)
    brain.unpair(conn, actor="admin", emit=sent)
    paired(conn, cfg, sent, now=NOW + 100)
    row = brain.get(conn)
    assert (row["online"], row["online_since"], row["offline_at"], row["came_up"]) == (1, NOW + 100, None, 1)


# --- the watch — the window, "did not come up", no silence offline ---------------------------------

MIDNIGHT = NOW - 8 * 3600                      # NOW is 08:00 UTC


def at(hh, mm=0, day=0):
    return MIDNIGHT + day * 86400 + hh * 3600 + mm * 60


@pytest.fixture
def utc(monkeypatch):
    """The window is in the firewall's local time: the tests run it in UTC."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture
def win(conn, cfg, sent, utc):
    """A paired brain (online, at 08:00), the window 09:00-10:00, and one watch before it that applied the side
    it was on (outside: offline), as the first watch after the window is configured does."""
    cfg.brain.window = "09:00-10:00"
    paired(conn, cfg, sent)
    assert brain.watch(conn, now=at(8, 30), emit=sent, cfg=cfg) == 1 and brain.get(conn)["online"] == 0
    sent.msgs.clear()
    return cfg


def window_msgs(sent):
    return [m[2] for m in sent.msgs if m[2] in ("The brain is online", "The brain is offline")]


def beat(conn, cfg, now):
    """A heartbeat from the brain (its client as /mcp would make it; the token is not needed here)."""
    from swirlgate.mcp_tokens import Client
    brain.heartbeat(conn, Client(1, "test", "brain", kind="brain"), {}, now=now, emit=lambda *a, **k: True)


def test_window_edges_apply_once_each(conn, win, sent):
    for minute in range(31, 60):                              # 08:31-08:59: nothing
        brain.watch(conn, now=at(8, minute), emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 0 and window_msgs(sent) == []
    for minute in range(0, 60):                               # 09:00-09:59: online at 09:00, once
        brain.watch(conn, now=at(9, minute) + 7, emit=sent, cfg=win)
        beat(conn, win, at(9, minute) + 8)
    assert window_msgs(sent) == ["The brain is online"] and brain.get(conn)["online_by"] == "swirlgate"
    assert brain.get(conn)["online_since"] == at(9) + 7
    for minute in range(0, 30):                               # 10:00 on: offline at 10:00, once
        brain.watch(conn, now=at(10, minute), emit=sent, cfg=win)
    assert window_msgs(sent) == ["The brain is online", "The brain is offline"] and brain.get(conn)["online"] == 0
    assert brain.watch(conn, now=at(9, 0, day=1), emit=sent, cfg=win) == 1      # the next day again
    assert window_msgs(sent)[-1] == "The brain is online"
    edges = [r["detail"] for r in conn.execute("SELECT detail FROM audit WHERE action IN ('brain.online', 'brain.offline') "
                                               "AND actor = 'swirlgate' ORDER BY id")]
    assert edges == ["test — window"] * 4                     # 08:30's offline, 09:00, 10:00, the next 09:00


def test_a_missed_minute_still_applies_the_edge(conn, win, sent):
    assert brain.watch(conn, now=at(9, 3), emit=sent, cfg=win) == 1             # 09:00-09:02 never ran
    assert brain.get(conn)["online"] == 1


def test_a_second_run_or_a_restart_does_not_repeat_an_edge(conn, win, sent, tmp_path):
    brain.watch(conn, now=at(9, 0), emit=sent, cfg=win)
    brain.watch(conn, now=at(9, 0) + 30, emit=sent, cfg=win)                     # the same minute again
    conn.close()
    again = db.connect(tmp_path / "state")                                       # a restart: a new process
    brain.watch(again, now=at(9, 1), emit=sent, cfg=win)
    assert window_msgs(sent) == ["The brain is online"]
    assert db.get_setting(again, brain.WINDOW_EDGE_KEY) == time.strftime("%Y-%m-%d", time.gmtime(at(9))) + " start"
    again.close()


def test_a_firewall_off_across_edges_applies_only_the_current_side_once(conn, win, sent):
    # the last watch was 08:30 (offline); the box was off through 09:00 and 10:00 and comes back at 11:00
    assert brain.watch(conn, now=at(11, 0), emit=sent, cfg=win) == 0             # outside: offline already
    assert brain.get(conn)["online"] == 0 and window_msgs(sent) == []
    assert db.get_setting(conn, brain.WINDOW_EDGE_KEY).endswith(" end")
    # off again from 11:00 until the next day 09:30: inside, so online, once
    assert brain.watch(conn, now=at(9, 30, day=1), emit=sent, cfg=win) == 1
    assert brain.watch(conn, now=at(9, 31, day=1), emit=sent, cfg=win) == 0
    assert window_msgs(sent) == ["The brain is online"]


def test_a_persons_switch_inside_the_window_holds_until_the_next_edge(conn, win, sent):
    brain.watch(conn, now=at(9, 0), emit=sent, cfg=win)
    brain.set_online(conn, win, False, actor="admin", now=at(9, 10), emit=sent)
    for minute in range(11, 60):
        brain.watch(conn, now=at(9, minute), emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 0
    brain.watch(conn, now=at(10, 0), emit=sent, cfg=win)                         # the end: already offline
    brain.set_online(conn, win, True, actor="admin", now=at(10, 5), emit=sent)   # and on after it: holds too
    for minute in range(6, 60):
        brain.watch(conn, now=at(10, minute), emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 1
    assert window_msgs(sent) == ["The brain is online"]                          # the 10:00 edge changed nothing


def test_the_end_edge_waits_for_defense_to_end_by_its_clock(conn, win, sent):
    brain.watch(conn, now=at(9, 0), emit=sent, cfg=win)
    beat(conn, win, at(9, 1))
    brain.set_mode(conn, win, "defense", "attack", actor="brain:test", by_brain=True, now=at(9, 50), emit=sent)
    for minute in range(0, 50):                                                  # 10:00-10:49: held
        beat(conn, win, at(10, minute))
        brain.watch(conn, now=at(10, minute) + 1, emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 1 and brain.get(conn)["mode"] == "defense"
    brain.watch(conn, now=at(10, 50) + 1, emit=sent, cfg=win)                     # the clock runs out: then offline
    row = brain.get(conn)
    assert (row["online"], row["mode"]) == (0, "management")
    assert window_msgs(sent) == ["The brain is online", "The brain is offline"]


def test_the_end_edge_waits_for_the_brain_to_leave_defense(conn, win, sent):
    brain.watch(conn, now=at(9, 0), emit=sent, cfg=win)
    beat(conn, win, at(9, 1))
    brain.set_mode(conn, win, "defense", "attack", actor="brain:test", by_brain=True, now=at(9, 50), emit=sent)
    beat(conn, win, at(10, 0))
    brain.watch(conn, now=at(10, 0) + 1, emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 1
    brain.set_mode(conn, win, "monitoring", "contained", actor="brain:test", by_brain=True, now=at(10, 20), emit=sent)
    beat(conn, win, at(10, 21))
    brain.watch(conn, now=at(10, 21) + 1, emit=sent, cfg=win)
    assert brain.get(conn)["online"] == 0 and brain.get(conn)["mode"] == "management"


def test_no_window_switches_nothing(conn, cfg, sent, utc):
    paired(conn, cfg, sent)
    for hour in range(24):
        beat(conn, cfg, at(hour))
        brain.watch(conn, now=at(hour) + 1, emit=sent, cfg=cfg)
    assert brain.get(conn)["online"] == 1 and sent.msgs == [] and db.get_setting(conn, brain.WINDOW_EDGE_KEY) is None


def test_a_window_across_midnight(conn, cfg, sent, utc):
    cfg.brain.window = "23:30-00:30"
    paired(conn, cfg, sent)
    brain.watch(conn, now=at(23, 45), emit=sent, cfg=cfg)                         # inside: stays online
    assert brain.get(conn)["online"] == 1
    assert db.get_setting(conn, brain.WINDOW_EDGE_KEY) == time.strftime("%Y-%m-%d", time.gmtime(at(23))) + " start"
    beat(conn, cfg, at(0, 10, day=1))
    brain.watch(conn, now=at(0, 15, day=1), emit=sent, cfg=cfg)                   # still inside, the next day
    assert brain.get(conn)["online"] == 1
    brain.watch(conn, now=at(0, 30, day=1), emit=sent, cfg=cfg)
    assert brain.get(conn)["online"] == 0
    assert db.get_setting(conn, brain.WINDOW_EDGE_KEY) == time.strftime("%Y-%m-%d", time.gmtime(at(0, 30, day=1))) + " end"


def test_the_next_edge_for_the_page(utc):
    assert brain.next_edge(None, NOW) is None and brain.next_edge("bogus", NOW) is None
    assert brain.next_edge("09:00-10:00", at(8, 30)) == ("start", at(9))
    assert brain.next_edge("09:00-10:00", at(9, 0) + 20) == ("end", at(10))
    assert brain.next_edge("09:00-10:00", at(10, 0)) == ("start", at(9, day=1))
    assert brain.next_edge("23:30-00:30", at(23, 45)) == ("end", at(0, 30, day=1))


@pytest.fixture
def berlin(monkeypatch):
    """The box in a zone that changes its clocks: Berlin goes forward 2026-03-29 and back 2026-10-25."""
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_the_next_edge_across_the_autumn_clock_change(berlin):
    """The evening before the autumn change (Berlin goes back 2026-10-25 03:00 → 02:00): at 20:00 CEST on
    2026-10-24, the window 07:00-08:30 starts at 07:00 on the 25th — 11 clock hours away, but 12 hours in
    epoch seconds, because that night is 25 hours long."""
    now = 1_792_864_800                                     # 2026-10-24 18:00 UTC = 20:00 CEST (+0200)
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(now)) == "2026-10-24 20:00 +0200"
    edge, when = brain.next_edge("07:00-08:30", now)
    assert (edge, when - now) == ("start", 12 * 3600)       # 11 h + the extra winter hour, not 11 h
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(when)) == "2026-10-25 07:00 +0100"
    assert brain.next_edge("07:00-08:30", when - 60) == ("start", when)          # nothing nearer before it
    assert brain.next_edge("07:00-08:30", when + 60) == ("end", when + 5400)     # 08:30, also winter time


def test_the_next_edge_across_the_spring_clock_change(berlin):
    """The evening before the spring change (Berlin goes forward 2026-03-29 02:00 → 03:00): at 20:00 CET on
    2026-03-28 the next 07:00 is 11 clock hours away but 10 hours in epoch seconds — that night is 23 hours."""
    now = 1_774_724_400                                     # 2026-03-28 19:00 UTC = 20:00 CET (+0100)
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(now)) == "2026-03-28 20:00 +0100"
    edge, when = brain.next_edge("07:00-08:30", now)
    assert (edge, when - now) == ("start", 10 * 3600)       # 11 h - the hour the clocks skipped
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(when)) == "2026-03-29 07:00 +0200"


def test_an_edge_time_the_spring_jump_skips_is_what_mktime_makes_of_it(berlin):
    """02:30 does not exist on 2026-03-29: the clocks jump from 02:00 to 03:00. mktime normalises it to
    03:00 CEST (+0200) — the page shows that, rather than an hour that never was."""
    now = 1_774_724_400                                     # 2026-03-28 20:00 CET, as above
    edge, when = brain.next_edge("02:00-02:30", now)
    assert edge == "start"
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(when)) == "2026-03-29 03:00 +0200"


def test_an_ordinary_day_in_a_zone_that_changes_is_the_same_answer(berlin):
    """Between the changes a normal day gives the same answer the plain tests show."""
    now = 1_763_627_400                                     # 2025-11-20 08:30 UTC = 09:30 CET (+0100)
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(now)) == "2025-11-20 09:30 +0100"
    assert brain.next_edge("09:00-10:00", now) == ("end", 1_763_629_200)     # 10:00 CET, 30 minutes away
    assert time.strftime("%Y-%m-%d %H:%M %z", time.localtime(1_763_629_200)) == "2025-11-20 10:00 +0100"


def test_an_agent_that_says_nothing_after_the_switch_online_is_silent(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 10, emit=sent)
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 1000, emit=sent)
    assert brain.watch(conn, now=NOW + 1090, emit=sent, cfg=cfg) == 0
    for minute in range(2, 40):
        brain.watch(conn, now=NOW + 1000 + 60 * minute, emit=sent, cfg=cfg)
    at = time.strftime("%H:%M", time.localtime(NOW + 1000))                       # since the switch, not the old heartbeat
    assert [m[:3] for m in sent.msgs] == [("brain", "urgent", f"The brain is silent since {at}")]
    brain.heartbeat(conn, brain_client(conn, cfg, token), {}, now=NOW + 4000, emit=sent)
    assert sent.msgs[-1][2] == "The brain is back" and brain.state(brain.get(conn), cfg, NOW + 4001) == "online"


# --- the model after a switch online: its time to come up, the one warning, what the heartbeats say ----------------

class Period:
    """A brain switched online at `t0`, an agent that sends heartbeats and a watch that looks every minute."""

    def __init__(self, conn, cfg, sent, minutes=15):
        self.conn, self.cfg, self.sent, self.t0 = conn, cfg, sent, NOW + 1000
        cfg.brain.start_minutes = minutes
        cfg.brain.model = config.BrainModel(api="openai", url="http://192.168.50.20:8081/v1", model="m")
        self.token = paired(conn, cfg, sent)
        self.switch()

    def switch(self):
        brain.set_online(self.conn, self.cfg, False, actor="admin", now=self.t0 - 10, emit=self.sent)
        brain.set_online(self.conn, self.cfg, True, actor="admin", now=self.t0, emit=self.sent)

    def minute(self, n, ok):
        t = self.t0 + 60 * n
        brain.heartbeat(self.conn, brain_client(self.conn, self.cfg, self.token), {"model_ok": ok}, now=t, emit=self.sent)
        brain.watch(self.conn, now=t, emit=self.sent, cfg=self.cfg)
        return brain.model_state(self.conn, brain.get(self.conn), self.cfg, t)

    def titles(self):
        return [m[2] for m in self.sent.msgs]


def test_a_model_that_does_not_come_up_is_told_once(conn, cfg, sent):
    p = Period(conn, cfg, sent)
    assert p.minute(0, True) is None                       # sent before the agent knew of the switch: old news
    assert {p.minute(n, False) for n in range(1, 16)} == {"waiting"} and sent.msgs == []
    assert {p.minute(n, False) for n in range(16, 60)} == {"down"}
    (event, severity, title, text, _), = sent.msgs
    assert (event, severity, title) == ("brain", "warn", "The model did not come up")
    assert "192.168.50.20:8081 has not answered within 15 minutes" in text and 'fallback = "act"' in text
    assert "Wake-on-LAN" not in text
    assert brain.state(brain.get(conn), cfg, p.t0 + 59 * 60) == "online"          # the agent works on
    assert [r["detail"] for r in conn.execute("SELECT detail FROM audit WHERE action = 'brain.model'")] == \
        ["no answer from 192.168.50.20:8081 within 15 minutes"]
    assert p.minute(60, True) == "up" and len(sent.msgs) == 1
    p.t0 += 7200                                           # the next switch online has its own time and its own message
    p.switch()
    p.minute(0, True)
    assert p.minute(1, False) == "waiting"
    p.minute(16, False)
    assert p.titles() == ["The model did not come up"] * 2


def test_a_model_that_came_up_and_went_away_is_shown_and_not_told(conn, cfg, sent):
    p = Period(conn, cfg, sent)
    p.minute(0, None)
    assert p.minute(3, True) == "up" and p.minute(4, False) == "down"
    for n in range(5, 40):
        p.minute(n, False)
    assert sent.msgs == []


def test_an_agent_that_cannot_tell_is_no_model_that_is_down(conn, cfg, sent):
    """A model with no free probe (null), no model at all, offline."""
    p = Period(conn, cfg, sent)
    assert {p.minute(n, None) for n in range(0, 40)} == {None} and sent.msgs == []
    p.minute(41, False)
    cfg.brain.model = None
    assert p.minute(60, False) is None
    brain.set_online(conn, cfg, False, actor="admin", now=p.t0 + 3700, emit=sent)
    assert brain.watch(conn, now=p.t0 + 9000, emit=sent, cfg=cfg) == 0


def test_a_model_changed_while_online_has_its_time_from_then(conn, cfg, sent):
    p = Period(conn, cfg, sent, minutes=5)
    for n in range(0, 60):
        p.minute(n, True)
    cfg.brain.model.url = "http://192.168.50.21:8081/v1"
    assert {p.minute(n, False) for n in range(60, 66)} == {"waiting"} and sent.msgs == []
    p.minute(66, False)
    assert p.titles() == ["The model did not come up"]


def test_the_warning_names_the_wake_and_the_fallback(conn, cfg, sent):
    p = Period(conn, cfg, sent, minutes=1)
    cfg.brain.wake_mac, cfg.brain.fallback = "02:00:00:00:00:42", "notify"
    for n in range(0, 3):
        p.minute(n, False)
    text = sent.msgs[0][3]
    assert "Wake-on-LAN packet" in text and "only tells you" in text and 'fallback = "notify"' in text


def test_a_brain_that_came_up_and_went_quiet_is_still_urgent(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 10, emit=sent)
    brain.set_online(conn, cfg, True, actor="admin", now=NOW + 100, emit=sent)
    brain.heartbeat(conn, brain_client(conn, cfg, token), {}, now=NOW + 120, emit=sent)
    assert brain.watch(conn, now=NOW + 120 + 91, emit=sent, cfg=cfg) == 1
    assert [m[1] for m in sent.msgs] == ["urgent"] and sent.msgs[0][2].startswith("The brain is silent since")


def test_offline_is_never_silent(conn, cfg, sent):
    paired(conn, cfg, sent)
    brain.set_online(conn, cfg, False, actor="admin", now=NOW + 10, emit=sent)
    for hour in range(0, 240, 3):
        assert brain.watch(conn, now=NOW + hour * 3600, emit=sent, cfg=cfg) == 0
    assert sent.msgs == [] and brain.get(conn)["silent"] == 0
    assert not conn.execute("SELECT 1 FROM audit WHERE action = 'brain.silent'").fetchone()


def test_the_watch_command_reads_the_window_from_the_config(conn, cfg, sent, tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    # a window that is never now: the first watch applies the side it is on (outside: offline)
    lt = time.localtime()
    start = (lt.tm_hour * 60 + lt.tm_min + 120) % 1440
    window = f"{start // 60:02d}:{start % 60:02d}-{(start + 30) % 1440 // 60:02d}:{(start + 30) % 60:02d}"
    path.write_text(EXAMPLE.read_text() + LINK.replace("address", f'window = "{window}"\naddress') + GRANTS)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(brain.notify, "emit", sent)
    c = db.connect()
    cfg2, _ = config.loads(path.read_text())
    paired(c, cfg2, sent, now=int(time.time()) - 30)
    c.close()
    assert brain.main(["watch"]) == 0
    c = db.connect()
    assert brain.get(c)["online"] == 0 and sent.msgs[-1][2] == "The brain is offline"
    c.close()


# --- swirlgate brain online | offline | status -----------------------------------------------------

@pytest.fixture
def cli_box(tmp_path, monkeypatch):
    from swirlgate import cli
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + LINK.replace("address", 'wake_mac = "02:00:00:00:00:42"\naddress') + GRANTS)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    c = db.connect(tmp_path / "state")
    cfg, _ = config.loads(path.read_text())
    paired(c, cfg, Sent(), now=int(time.time()))
    c.close()
    return cli, tmp_path / "state"


def test_the_cli_switches_the_brain_as_cli_and_prints_the_state(cli_box, capsys):
    cli, state = cli_box
    assert cli.main(["brain", "offline"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("test: offline since ") and " by cli; mode management; last heartbeat " in out
    assert cli.main(["brain", "offline"]) == 0 and "already offline" in capsys.readouterr().err
    assert not (state / brain.WAKE_FILE).exists()
    assert cli.main(["brain", "online"]) == 0
    assert capsys.readouterr().out.startswith("test: starting since ")
    assert (state / brain.WAKE_FILE).read_text() == "02:00:00:00:00:42\n"       # the wake request
    assert cli.main(["brain", "status"]) == 0
    line = capsys.readouterr().out
    assert line.startswith("test: starting") and "swirlgate_brain_" not in line
    c = db.connect(state)
    rows = [(r["actor"], r["action"]) for r in c.execute("SELECT actor, action FROM audit WHERE action IN "
                                                       "('brain.online', 'brain.offline') ORDER BY id")]
    c.close()
    assert rows == [("cli", "brain.offline"), ("cli", "brain.online")]


def test_the_cli_switch_needs_root_or_the_console_user(cli_box, monkeypatch, capsys):
    cli, state = cli_box
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli, "_is_console_user", lambda: False)
    for verb in ("online", "offline", "status"):
        assert cli.main(["brain", verb]) == 2
        assert f"swirlgate brain {verb} needs root" in capsys.readouterr().err
    monkeypatch.setattr(cli, "_is_console_user", lambda: True)
    assert cli.main(["brain", "offline"]) == 0


def test_the_cli_switch_with_no_brain_paired(cli_box, capsys):
    cli, state = cli_box
    c = db.connect(state)
    brain.unpair(c, actor="admin", emit=Sent())
    c.close()
    for verb in ("online", "offline", "status"):
        assert cli.main(["brain", verb]) == 2 and "no brain is paired" in capsys.readouterr().err


def test_the_cli_unpair_does_what_the_pages_button_does(cli_box, monkeypatch, capsys):
    cli, state = cli_box
    sent = Sent()
    monkeypatch.setattr(brain.notify, "emit", sent)
    c = db.connect(state)
    token = c.execute("SELECT token_hash FROM brain").fetchone()["token_hash"]
    c.close()
    assert token
    assert cli.main(["brain", "unpair"]) == 0
    assert "unpaired" in capsys.readouterr().out
    c = db.connect(state)
    assert brain.get(c) is None
    rows = [tuple(r) for r in c.execute("SELECT actor, action, detail FROM audit WHERE action = 'brain.unpair'")]
    c.close()
    assert rows == [("root", "brain.unpair", "test")]
    assert [m[1:3] for m in sent.msgs] == [("warn", "The brain was unpaired: test")]
    assert "root removed the brain 'test'" in sent.msgs[0][3]
    assert cli.main(["brain", "status"]) == 2 and "no brain is paired" in capsys.readouterr().err


def test_the_cli_unpair_with_nothing_paired_is_refused_like_the_page(cli_box, monkeypatch, capsys):
    cli, state = cli_box
    sent = Sent()
    monkeypatch.setattr(brain.notify, "emit", sent)
    assert cli.main(["brain", "unpair"]) == 0
    assert cli.main(["brain", "unpair"]) == 2 and capsys.readouterr().err.strip() == "no brain is paired"
    assert len(sent.msgs) == 1
    c = db.connect(state)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.unpair'").fetchone()[0] == 1
    c.close()


def test_the_cli_unpair_needs_no_configuration_and_needs_root(cli_box, monkeypatch, tmp_path, capsys):
    """A box whose [brain] section is gone, or whose config cannot be read, can still drop a dead pairing."""
    cli, state = cli_box
    monkeypatch.setattr(brain.notify, "emit", Sent())
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli, "_is_console_user", lambda: False)
    assert cli.main(["brain", "unpair"]) == 2 and "swirlgate brain unpair needs root" in capsys.readouterr().err
    c = db.connect(state)
    assert brain.get(c) is not None
    c.close()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(config, "DEFAULT_PATH", tmp_path / "none" / "swirlgate.toml")
    assert cli.main(["brain", "unpair"]) == 0


def test_the_cli_brain_verbs_on_a_box_with_no_configuration_say_so_in_one_line(cli_box, monkeypatch, tmp_path, capsys):
    """No /etc/swirlgate/swirlgate.toml is one plain line and exit 2, not a FileNotFoundError traceback."""
    cli, state = cli_box
    missing = tmp_path / "none" / "swirlgate.toml"
    monkeypatch.setattr(config, "DEFAULT_PATH", missing)
    for verb in ("online", "offline", "status", "pair-code"):
        assert cli.main(["brain", verb]) == 2
        err = capsys.readouterr().err
        assert err == f"no configuration: {missing} does not exist\n"


def test_the_cli_status_says_the_link_is_gone_like_the_page(cli_box, capsys):
    """With [brain] removed from the applied config while a brain is paired, the CLI says so like the page does."""
    cli, state = cli_box
    config.DEFAULT_PATH.write_text(EXAMPLE.read_text())
    assert cli.main(["brain", "status"]) == 0
    assert "paired, but the link is gone from the config" in capsys.readouterr().out
    config.DEFAULT_PATH.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    assert cli.main(["brain", "status"]) == 0
    assert "link is gone" not in capsys.readouterr().out


def test_the_cli_status_of_a_silent_brain_is_since_its_last_heartbeat_and_names_nobody(cli_box, capsys):
    """A silent brain is "silent since <last heartbeat>" with no name; one that never came up counts from its switch-on."""
    cli, state = cli_box
    c = db.connect(state)
    last = int(time.time()) - 600
    c.execute("UPDATE brain SET online = 1, online_since = ?, online_by = 'root', came_up = 1, last_seen_at = ?, "
              "silent = 1 WHERE id = 1", (last - 3600, last))
    c.close()
    assert cli.main(["brain", "status"]) == 0
    out = capsys.readouterr().out
    assert f"silent since {time.strftime('%Y-%m-%d %H:%M', time.localtime(last))};" in out and " by " not in out
    c = db.connect(state)                                        # switched online and never came up: since then
    c.execute("UPDATE brain SET came_up = 0, online_since = ?, last_seen_at = NULL WHERE id = 1", (last - 7200,))
    c.close()
    assert cli.main(["brain", "status"]) == 0
    out = capsys.readouterr().out
    assert f"silent since {time.strftime('%Y-%m-%d %H:%M', time.localtime(last - 7200))};" in out and " by " not in out


def test_a_flapping_brain_is_told_six_mode_changes_an_hour_then_once(conn, cfg, sent):
    """A brain flipping its mode could fill each channel's urgent room. Six changes are told an hour, then one
    warning, then the audit trail only (entries into defense are not among the six)."""
    paired(conn, cfg, sent)
    for i in range(10):
        brain.set_mode(conn, cfg, "monitoring" if i % 2 == 0 else "management", f"flip {i}", actor="brain:test",
                       by_brain=True, now=NOW + i, emit=sent)
    titles = [m[2] for m in sent.msgs]
    assert len(titles) == brain.MODE_TOLD_PER_HOUR + 1 and titles[-1] == brain.MODE_FLAP_TITLE
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.mode'").fetchone()[0] == 10


def test_an_entry_into_defense_is_told_past_the_six_and_has_its_own_four(conn, cfg, sent):
    """Six other changes spent, a defense entry is still told; the fifth in an hour is not."""
    paired(conn, cfg, sent)
    for i in range(6):
        brain.set_mode(conn, cfg, "monitoring" if i % 2 == 0 else "management", f"other {i}", actor="brain:test",
                       by_brain=True, now=NOW + i, emit=sent)
    assert len(sent.msgs) == 6
    told_defense = []
    for k in range(5):
        before = len(sent.msgs)
        brain.set_mode(conn, cfg, "defense", f"attack {k}", actor="brain:test", by_brain=True, now=NOW + 10 + k,
                       emit=sent)
        told_defense.append([m[2] for m in sent.msgs[before:]])
        conn.execute("UPDATE brain SET mode = 'monitoring' WHERE id = 1")        # down by hand: not a brain change
    assert told_defense[:4] == [["The brain is in defense mode"]] * 4
    assert told_defense[4] == []                                                  # the fifth: audit only
    assert brain.MODE_FLAP_TITLE not in [m[2] for m in sent.msgs]
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.mode' AND detail LIKE '% → defense%'"
                        ).fetchone()[0] == 5
    brain.set_mode(conn, cfg, "management", "a person", actor="admin", by_brain=False, now=NOW + 20, emit=sent)
    assert sent.msgs[-1][2] == "The brain is in management mode"          # an admin is always told


def test_a_reason_ending_in_renewed_does_not_hide_a_mode_change(conn, cfg, sent):
    """The count reads the firewall's own "old → new" head, not the brain's reason."""
    paired(conn, cfg, sent)
    for i in range(10):
        brain.set_mode(conn, cfg, "monitoring" if i % 2 == 0 else "management", "x (renewed)", actor="brain:test",
                       by_brain=True, now=NOW + i, emit=sent)
    assert len(sent.msgs) == brain.MODE_TOLD_PER_HOUR + 1


# --- a lowered may_enter ends a higher mode at once ----------------------------------------

def test_lowering_may_enter_below_a_running_defense_drops_the_mode_at_once_told_once(conn, cfg, sent):
    from swirlgate import actions, brain_act
    token = paired(conn, cfg, sent)
    assert brain_client(conn, cfg, token).mode == "management"         # the firewall records the limit it follows
    brain.set_mode(conn, cfg, "defense", "protected host attacked", actor="brain:test", by_brain=True,
                   now=NOW, emit=sent)
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) "
                 "VALUES ('isolate_device', '02:00:5e:10:00:01', ?, ?, 'brain:test')", (NOW, NOW + 1800))
    sent.msgs.clear()
    cfg.brain.may_enter = "monitoring"                                   # the owner applies a lower limit
    client = brain_client(conn, cfg, token, emit=sent)
    assert client.mode == "monitoring" and not client.allows("isolate") and not client.allows("block")
    row = brain.get(conn)
    assert (row["mode"], row["mode_by"]) == ("monitoring", "swirlgate")
    assert [m[:3] for m in sent.msgs] == [("brain", "warn", "The brain is in monitoring mode")]
    assert "may_enter was lowered to monitoring" in sent.msgs[0][3] and "keep their time" in sent.msgs[0][3]
    # no action from then on: the second lock (brain_act's gate) refuses too
    with pytest.raises(brain_act.Refused, match="monitoring mode does not grant isolate"):
        brain_act.start(conn, client, cfg, lambda *a, **k: (0, {"action": {"id": 9}}), brain_act.ISOLATE_DEVICE,
                        {"mac": "02:00:5e:10:00:02", "minutes": 10, "reason": "x"}, NOW + 10)
    # the brain cannot climb back above the new limit
    with pytest.raises(brain.BrainError, match="may not enter defense"):
        brain.set_mode(conn, cfg, "defense", "again", actor="brain:test", by_brain=True, now=NOW + 20, emit=sent)
    # the earlier timed action keeps its lifetime, as on a person's lowering or an offline switch
    assert [a.target for a in actions.live(conn, NOW + 30)] == ["02:00:5e:10:00:01"]
    # told once: the next calls and the watch change nothing
    for _ in (31, 32):
        brain_client(conn, cfg, token, emit=sent)
    conn.execute("UPDATE brain SET last_seen_at = ?", (NOW + 40,))
    assert brain.watch(conn, now=NOW + 41, emit=sent, cfg=cfg) == 0 and len(sent.msgs) == 1
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.mode' AND actor = 'swirlgate'"
                        ).fetchone()[0] == 1


def test_the_watch_follows_a_lowered_may_enter_too_and_to_management(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    brain_client(conn, cfg, token)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    conn.execute("UPDATE brain SET last_seen_at = ?", (NOW + 50,))
    sent.msgs.clear()
    cfg.brain.may_enter = "management"
    assert brain.watch(conn, now=NOW + 60, emit=sent, cfg=cfg) == 1
    assert brain.get(conn)["mode"] == "management" and [m[1] for m in sent.msgs] == ["info"]


def test_an_admin_may_set_a_mode_above_the_new_limit_afterwards_and_it_stands(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    brain_client(conn, cfg, token)
    cfg.brain.may_enter = "monitoring"
    brain_client(conn, cfg, token)                                      # the lowering is seen with nothing to end
    brain.set_mode(conn, cfg, "defense", "drill", actor="admin", by_brain=False, now=NOW, emit=sent)
    assert brain_client(conn, cfg, token).mode == "defense"            # no edge now: the admin's choice stands
    conn.execute("UPDATE brain SET last_seen_at = ?", (NOW + 1,))
    assert brain.watch(conn, now=NOW + 2, emit=sent, cfg=cfg) == 0 and brain.get(conn)["mode"] == "defense"


def test_raising_may_enter_or_the_same_limit_changes_nothing(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    cfg.brain.may_enter = "monitoring"
    brain_client(conn, cfg, token)
    brain.set_mode(conn, cfg, "monitoring", "look", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    cfg.brain.may_enter = "defense"
    assert brain_client(conn, cfg, token).mode == "monitoring"
    assert db.get_setting(conn, brain.MAY_ENTER_KEY) == "defense"


def test_with_no_record_yet_only_a_brains_own_mode_above_the_limit_is_lowered(conn, cfg, sent):
    token = paired(conn, cfg, sent)
    cfg.brain.may_enter = "monitoring"
    brain.set_mode(conn, cfg, "defense", "drill", actor="admin", by_brain=False, now=NOW, emit=sent)
    db.set_setting(conn, brain.MAY_ENTER_KEY, "")                       # no limit recorded yet
    assert brain_client(conn, cfg, token).mode == "defense"            # an admin's defense is not second-guessed
    db.set_setting(conn, brain.MAY_ENTER_KEY, "")
    conn.execute("UPDATE brain SET mode_by = 'brain:test'")
    assert brain_client(conn, cfg, token).mode == "monitoring"


def test_a_grant_removed_mid_defense_takes_the_tool_away_at_the_next_call(conn, cfg, sent):
    from swirlgate import brain_act
    token = paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    assert brain_client(conn, cfg, token).allows("isolate")
    cfg.brain.grants.defense = [g for g in cfg.brain.grants.defense if g not in ("isolate", "block")]
    client = brain_client(conn, cfg, token)
    assert client.mode == "defense" and not client.allows("isolate") and not client.allows("block")
    for tool, args in ((brain_act.ISOLATE_DEVICE, {"mac": "02:00:5e:10:00:02"}),
                       (brain_act.BLOCK_IP, {"address": "203.0.113.7"})):
        with pytest.raises(brain_act.Refused, match="does not grant"):
            brain_act.start(conn, client, cfg, lambda *a, **k: (0, {"action": {"id": 9}}), tool,
                            args | {"minutes": 10, "reason": "x"}, NOW + 10)


def test_an_admin_setting_the_running_mode_is_a_decision_now(conn, cfg, sent):
    """An admin who sets the mode that is already running changes `mode_by` and restarts `mode_since`. A brain
    that sets the running management or monitoring changes neither (it would turn a person's decision into the
    brain's with the person's time)."""
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "monitoring", "a suspicion", actor="brain:test", by_brain=True, now=NOW, emit=sent)
    brain.set_mode(conn, cfg, "monitoring", "I looked", actor="admin", by_brain=False, now=NOW + 600, emit=sent)
    row = brain.get(conn)
    assert (row["mode_by"], row["mode_since"]) == ("admin", int(NOW + 600))
    brain.set_mode(conn, cfg, "monitoring", "a suspicion", actor="brain:test", by_brain=True, now=NOW + 900, emit=sent)
    row = brain.get(conn)
    assert (row["mode_by"], row["mode_since"], row["mode_reason"]) == ("admin", int(NOW + 600), "I looked")
    info = brain.mode_info(row, cfg, set(), now=NOW + 901)
    assert info["now"] == brain._iso(NOW + 901) and info["by"] == "admin"


def test_mode_get_says_the_mode_before_and_its_clock(conn, cfg, sent):
    """`from` (the mode before the last change: a person's raise holds nothing, a lowering does) and the
    firewall's clock with its fraction."""
    paired(conn, cfg, sent)
    assert brain.mode_info(brain.get(conn), cfg, set(), now=NOW + 0.25)["from"] is None
    brain.set_mode(conn, cfg, "monitoring", "a look", actor="admin", by_brain=False, now=NOW, emit=sent)
    info = brain.mode_info(brain.get(conn), cfg, set(), now=NOW + 0.25)
    assert info["from"] == "management" and info["clock"] == NOW + 0.25
    brain.set_mode(conn, cfg, "management", "enough", actor="admin", by_brain=False, now=NOW + 60, emit=sent)
    assert brain.mode_info(brain.get(conn), cfg, set())["from"] == "monitoring"


def test_a_mode_from_older_than_the_last_change_is_unknown(conn, cfg, sent):
    """A firewall downgraded (an older version changed the mode without writing `mode_from`) and upgraded
    again: the left-over `from` belongs to an earlier change and is not given (a lowering must not read as a raise)."""
    paired(conn, cfg, sent)
    brain.set_mode(conn, cfg, "defense", "drill", actor="admin", by_brain=False, now=NOW, emit=sent)
    assert brain.mode_info(brain.get(conn), cfg, set())["from"] == "management"
    conn.execute("UPDATE brain SET mode = 'monitoring', mode_since = ? WHERE id = 1", (int(NOW + 60),))   # the old code
    assert brain.mode_info(brain.get(conn), cfg, set())["from"] is None
    conn.execute("UPDATE brain SET mode_from = 'management' WHERE id = 1")                               # the later form
    assert brain.mode_info(brain.get(conn), cfg, set())["from"] is None

"""swirlgate/brain_local.py: the pairing root makes and ends (the token's file, the row with its hash) and who the
agent is. No root: owners are recorded, not set."""
import os
import stat

import pytest

from swirlgate import brain, brain_local, brain_model, brain_proposals, config, db, notify, safefs
from tests.conftest import EXAMPLE
from tests.test_brain import AGENT, LINK, NOW


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


@pytest.fixture(autouse=True)
def _no_spool(monkeypatch):
    """The pairing tells the owner; the box's own spool is not the tests'."""
    monkeypatch.setattr(notify, "emit", lambda *a, **k: True)


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    (r / "etc/swirlgate").mkdir(parents=True)
    return r


@pytest.fixture
def cfg():
    return config.loads(EXAMPLE.read_text() + LINK)[0]


def make(root, conn, now=NOW):
    assert brain_local.make_pairing(root, conn, actor="alice", now=now) is None
    return brain_local.token_path(root).read_text().removesuffix("\n")


def accepted(conn, cfg, token):
    return brain.client_for(conn, f"Bearer {token}", AGENT, cfg)[0] is not None


def rows(conn):
    return [(r["actor"], r["action"], r["detail"]) for r in conn.execute("SELECT * FROM audit ORDER BY id")]


def test_the_token_is_roots_file_in_roots_directory(root, conn, monkeypatch):
    owners = []
    real = safefs.install
    monkeypatch.setattr(safefs, "install", lambda *a, owner=None: owners.append(owner) or real(*a, owner=owner))
    token = make(root, conn)
    f = root / "etc/swirlgate/brain-agent/token"
    assert f == brain_local.token_path(root) and brain_local.paired(root)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    assert owners == [(0, 0)] and os.listdir(f.parent) == ["token"]
    assert token.startswith(brain.PREFIX) and len(token) >= len(brain.PREFIX) + 43


def test_a_directory_that_stands_open_is_closed(root, conn):
    d = brain_local.token_path(root).parent
    d.mkdir(mode=0o755)
    make(root, conn)
    assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_the_row_holds_the_hash_and_the_brain_is_online(root, conn, cfg):
    token = make(root, conn)
    row = brain.get(conn)
    assert row["token_hash"] == brain.token_hash(token) and token not in str(tuple(row))
    assert (row["name"], row["paired_by"], row["agent_version"]) == ("local", "alice", "")
    assert (row["online"], row["came_up"], row["paired_at"], row["mode"]) == (1, 0, NOW, "management")
    assert accepted(conn, cfg, token)


def test_an_agent_that_never_speaks_is_starting_and_then_silent(root, conn, cfg):
    make(root, conn)
    row = brain.get(conn)
    assert [brain.state(row, cfg, NOW + s) for s in (0, 90, 91)] == ["starting", "starting", "silent"]


def test_made_twice_only_the_second_token_works(root, conn, cfg):
    first = make(root, conn)
    conn.execute("UPDATE brain SET mode = 'defense', name = 'another', mac = '02:00:00:00:b2:01', online = 0")
    second = make(root, conn, now=NOW + 5)
    assert first != second and not accepted(conn, cfg, first) and accepted(conn, cfg, second)
    row = brain.get(conn)                                 # and nothing of the pairing before is left in the row
    assert (row["name"], row["mode"], row["mac"], row["online"], row["paired_at"]) == ("local", "management", None, 1, NOW + 5)


def test_the_token_is_in_no_audit_row_and_no_setting(root, conn):
    tokens = [make(root, conn), make(root, conn)]
    brain_local.drop_pairing(root, conn, actor="alice")
    said = rows(conn)
    assert [r[:2] for r in said] == [("alice", "brain.pair"), ("alice", "brain.pair"), ("alice", "brain.unpair")]
    kept = str(said) + str([tuple(r) for r in conn.execute("SELECT * FROM settings")])
    assert all(t not in kept and brain.token_hash(t) not in kept for t in tokens)


def test_a_link_in_place_of_the_file_is_replaced_and_its_target_untouched(root, conn, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("mine\n")
    f = brain_local.token_path(root)
    f.parent.mkdir(mode=0o700)
    f.symlink_to(target)
    make(root, conn)
    assert target.read_text() == "mine\n" and not f.is_symlink() and f.is_file()


@pytest.mark.parametrize("there", [True, False])
def test_a_link_in_place_of_the_directory_is_refused_and_nothing_is_paired(root, conn, tmp_path, there):
    target = tmp_path / "elsewhere"
    if there:
        target.mkdir()
    brain_local.token_path(root).parent.symlink_to(target)
    with pytest.raises(OSError) as e:
        brain_local.make_pairing(root, conn, actor="alice", now=NOW)
    assert brain.PREFIX not in str(e.value)
    assert (os.listdir(target) == []) if there else not target.exists()
    assert brain.get(conn) is None and rows(conn) == []


def test_the_owner_is_told_of_a_pairing_that_was_made_and_of_its_end(root, conn, monkeypatch):
    told = []
    monkeypatch.setattr(notify, "emit", lambda event, severity, title, text, **k: told.append((title, text)))
    token = make(root, conn)
    brain_local.drop_pairing(root, conn, actor="alice")
    assert [t for t, _ in told] == ["A brain was paired: local", "The brain was unpaired: local"]
    assert token not in str(told)
    monkeypatch.setattr(safefs, "install", lambda *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError):
        brain_local.make_pairing(root, conn, actor="alice", now=NOW)
    assert len(told) == 2


def test_a_token_that_cannot_be_written_leaves_the_pairing_as_it_was(root, conn, cfg, monkeypatch):
    first = make(root, conn)

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(safefs, "install", full)
    with pytest.raises(OSError):
        brain_local.make_pairing(root, conn, actor="alice", now=NOW)
    assert brain_local.token_path(root).read_text().strip() == first and accepted(conn, cfg, first)
    assert len(rows(conn)) == 1


def test_dropped_the_token_is_refused_and_nothing_is_left(root, conn, cfg, monkeypatch):
    forgot = []
    monkeypatch.setattr(brain_proposals, "forget_list", lambda c: forgot.append(True))
    token = make(root, conn)
    (brain_local.token_path(root).parent / ".new-0011").write_text("half")      # what a power cut leaves
    brain_local.drop_pairing(root, conn, actor="alice")
    assert brain.client_for(conn, f"Bearer {token}", AGENT, cfg) == (None, "unknown token")
    assert brain.get(conn) is None and forgot == [True] and not brain_local.paired(root)
    assert os.listdir(root / "etc/swirlgate") == [] and rows(conn)[-1] == ("alice", "brain.unpair", "local")


def test_dropping_what_is_not_there_is_no_error(root, conn):
    brain_local.drop_pairing(root, conn, actor="alice")
    assert [r[:2] for r in rows(conn)] == [("alice", "brain.unpair")]


def test_dropping_removes_a_link_in_place_of_the_directory_not_its_target(root, conn, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "token").write_text("mine\n")
    d = brain_local.token_path(root).parent
    d.symlink_to(target)
    brain_local.drop_pairing(root, conn, actor="alice")
    assert (target / "token").read_text() == "mine\n" and not d.is_symlink()


def test_paired_as_somebody_who_may_not_look(root, conn):
    make(root, conn)
    d = brain_local.token_path(root).parent
    d.chmod(0)
    try:
        assert brain_local.paired(root)
    finally:
        d.chmod(0o700)


def test_the_models_key_is_closed_by_the_pairing(root, conn, tmp_path):
    key = brain_model.path(root)
    key.write_text("test-key-NOT-a-real-secret\n")
    key.chmod(0o640)
    make(root, conn)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600 and brain_model.read(root) == "test-key-NOT-a-real-secret"
    other = tmp_path / "other"
    other.write_text("x")
    other.chmod(0o644)
    key.unlink()
    key.symlink_to(other)
    brain_model.tighten(root)
    assert stat.S_IMODE(other.stat().st_mode) == 0o644                          # a link is not followed


def test_only_the_agents_user_is_the_agent(monkeypatch):
    monkeypatch.setattr(brain_local, "agent_uid", lambda: 990)
    assert brain_local.is_agent_peer("uid:990")
    for peer in ("uid:0", "uid:99", "uid:9900", "uid:", "990", "127.0.0.1", "::1", "", None):
        assert not brain_local.is_agent_peer(peer), peer
    monkeypatch.setattr(brain_local, "agent_uid", lambda: None)                 # the box has no such user
    assert not any(brain_local.is_agent_peer(p) for p in ("uid:990", "uid:None", "uid:", None))

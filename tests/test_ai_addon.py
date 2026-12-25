"""With the AI add-on off, the brain and MCP are absent outside the console too: the watch exits,
`swirlgate brain …` refuses, and `[brain]` in a config is refused where a new config is accepted
(`swirlgate validate`, apply). The console's half is tests/test_web_ai_gate.py."""
import pytest

from swirlgate import apply, brain, cli, config, db
from swirlgate.addons import ai, marker
from swirlgate.apply import ApplyError, Paths
from tests.ai_switch import REAL_INSTALLED as REAL_AI_INSTALLED
from tests.conftest import EXAMPLE
from tests.test_apply import FakeModule, Runner
from tests.test_brain import LINK


def test_installed_is_the_marker_file(tmp_path):
    assert REAL_AI_INSTALLED(tmp_path) is False
    marker("ai", tmp_path).parent.mkdir(parents=True)
    marker("ai", tmp_path).write_text("")
    assert REAL_AI_INSTALLED(tmp_path) is True


def test_brain_section_needs_the_addon(ai_addon):
    cfg, errors = config.loads(EXAMPLE.read_text() + LINK)
    assert errors == [] and ai.config_errors(cfg) == []
    ai_addon.on = False
    assert [str(e) for e in ai.config_errors(cfg)] == [f"brain: {ai.NEEDS_ADDON}"]
    assert ai.config_errors(config.loads(EXAMPLE.read_text())[0]) == []       # no [brain], nothing to say
    # config.validate itself stays out of it: it also runs at boot, before /var/lib/swirlgate is mounted
    assert config.loads(EXAMPLE.read_text() + LINK)[1] == []


def test_validate_refuses_brain_without_the_addon(tmp_path, capsys, ai_addon):
    f = tmp_path / "s.toml"
    f.write_text(EXAMPLE.read_text() + LINK)
    assert cli.main(["validate", str(f)]) == 0
    ai_addon.on = False
    assert cli.main(["validate", str(f)]) == 2
    assert "needs the AI add-on" in capsys.readouterr().err


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(EXAMPLE.read_text())
    return p


def test_apply_refuses_brain_without_the_addon(paths, ai_addon):
    ai_addon.on = False
    with pytest.raises(ApplyError, match=r"config is invalid:\n  brain: needs the AI add-on"):
        apply.apply(EXAMPLE.read_text() + LINK, paths, Runner(), modules=[FakeModule()])
    assert not paths.pending.exists()


def test_apply_takes_brain_with_the_addon(paths, ai_addon):
    out = apply.apply(EXAMPLE.read_text() + LINK, paths, Runner(), modules=[FakeModule()])
    assert out["state"] == "pending"


def test_boot_renders_an_accepted_brain_config_even_without_the_marker(paths, ai_addon):
    """Boot runs before /var/lib/swirlgate is mounted, so it never asks: what was confirmed comes back."""
    paths.running.write_text(EXAMPLE.read_text() + LINK)
    ai_addon.on = False
    assert apply.boot(paths, [FakeModule()]) == []


def test_the_watch_exits_at_once_without_the_addon(tmp_path, monkeypatch, ai_addon):
    state = tmp_path / "state"
    db.connect(state).close()
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(state))
    seen = []
    monkeypatch.setattr(brain, "watch", lambda conn, cfg=None, unit=None: seen.append(1) or 0)
    assert brain.main(["watch"]) == 0 and seen == [1]
    ai_addon.on = False
    assert brain.main(["watch"]) == 0 and seen == [1]          # the database was not even opened


def test_the_wake_exits_at_once_without_the_addon(tmp_path, monkeypatch, ai_addon):
    """The `python3 -m swirlgate.brain wake`: a pending wake request is left alone with the add-on off."""
    state = tmp_path / "state"
    db.connect(state).close()
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(state))
    brain.request_wake("02:00:00:00:00:42")
    seen = []
    monkeypatch.setattr(brain, "_wake_main", lambda: seen.append(1) or 0)
    ai_addon.on = False
    assert brain.main(["wake"]) == 0 and seen == []
    ai_addon.on = True
    assert brain.main(["wake"]) == 0 and seen == [1]


def test_the_brain_cli_refuses_without_the_addon(tmp_path, monkeypatch, capsys, ai_addon):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / "swirlgate.toml"
    path.write_text(EXAMPLE.read_text() + LINK)
    monkeypatch.setattr(config, "DEFAULT_PATH", path)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    ai_addon.on = False
    for verb in ("unpair", "online", "offline", "status"):      # the verbs refuse the same way
        assert cli.main(["brain", verb]) == 2, verb
        out, err = capsys.readouterr()
        assert out == "" and "the AI add-on is not installed" in err and not (tmp_path / "state").exists()
    ai_addon.on = True
    assert cli.main(["brain", "status"]) == 2 and "no brain is paired" in capsys.readouterr().err


# --- an existing box keeps AI when it uses it; any other box comes up with it off ------------------

def _box(root, running=None):
    """An upgraded box at `root`: a console database (MCP tokens, brain row) and a running config."""
    from swirlgate.addons.ai import _state
    conn = db.connect(_state(root))
    if running is not None:
        path = root / "etc/swirlgate/swirlgate.toml"
        path.parent.mkdir(parents=True)
        path.write_text(running)
    return conn


def _on(root):
    return REAL_AI_INSTALLED(root)


def test_upgrade_keeps_ai_on_a_box_with_an_mcp_token(tmp_path):
    from swirlgate import mcp_tokens
    conn = _box(tmp_path, EXAMPLE.read_text())
    mcp_tokens.create(conn, "laptop", "status", actor="admin")
    conn.close()
    out = ai.upgrade(tmp_path)
    assert out["decided"] and out["installed"] and _on(tmp_path)
    assert out["because"] == ["1 MCP token (revoke it on Add-ons → MCP)"]


def test_upgrade_keeps_ai_on_a_box_with_a_brain_row(tmp_path):
    conn = _box(tmp_path, EXAMPLE.read_text())
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by) VALUES (1, 'gpu-box', 'x', 1, 'admin')")
    conn.close()
    assert ai.upgrade(tmp_path)["installed"] and _on(tmp_path)


def test_upgrade_keeps_ai_on_a_box_with_brain_in_the_running_config(tmp_path):
    _box(tmp_path, EXAMPLE.read_text() + LINK).close()
    assert ai.upgrade(tmp_path)["installed"] and _on(tmp_path)


def test_upgrade_leaves_a_clean_box_with_ai_off(tmp_path):
    _box(tmp_path, EXAMPLE.read_text()).close()
    out = ai.upgrade(tmp_path)
    assert out == {"decided": True, "installed": False, "because": []} and not _on(tmp_path)
    assert (tmp_path / "var/lib/swirlgate/addons").is_dir()


def test_a_fresh_install_comes_up_with_ai_off(tmp_path):
    """No console database, no running config: the postinst of a new box."""
    assert ai.upgrade(tmp_path)["installed"] is False and not _on(tmp_path)
    assert not (ai._state(tmp_path) / "swirlgate.db").exists()          # nothing was created to ask


def test_the_upgrade_decides_once(tmp_path):
    """A later upgrade leaves the owner's choice alone: removed stays removed, installed stays installed."""
    from swirlgate.addons import install
    from tests.test_addons import Runner as AddonRunner
    _box(tmp_path, EXAMPLE.read_text() + LINK).close()
    assert ai.upgrade(tmp_path)["decided"] and _on(tmp_path)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    install.remove("ai", AddonRunner(), root=tmp_path)
    (tmp_path / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text() + LINK)
    assert ai.upgrade(tmp_path) == {"decided": False, "installed": False} and not _on(tmp_path)


def test_an_unreadable_database_keeps_ai_on(tmp_path):
    db_path = ai._state(tmp_path) / "swirlgate.db"
    db_path.parent.mkdir(parents=True)
    db_path.write_text("not a database")
    out = ai.upgrade(tmp_path)
    assert out["installed"] and "could not be read" in out["because"][0] and _on(tmp_path)


def test_the_postinst_decides_before_it_re_renders(tmp_path, capsys):
    from pathlib import Path
    from swirlgate import priv
    _box(tmp_path, EXAMPLE.read_text() + LINK).close()
    assert priv.main(["ai-upgrade"], Paths(tmp_path)) == 0
    assert '"installed": true' in capsys.readouterr().out and _on(tmp_path)
    lines = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text().splitlines()
    at = next(i for i, x in enumerate(lines) if "swirlgate-priv ai-upgrade" in x and not x.lstrip().startswith("#"))
    assert at < next(i for i, x in enumerate(lines) if "swirlgate-priv reactivate" in x)
    assert lines[at].startswith("    ")                                    # inside `configure`, every time

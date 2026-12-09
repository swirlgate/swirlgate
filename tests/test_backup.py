"""[backup] and swirlgate backup: the archive's contents, atomic write, pruning, refusals."""
import json
import os
import sqlite3
import tarfile

import pytest

from swirlgate import backup, config
from swirlgate.modules import backup as backup_module
from tests.conftest import EXAMPLE


def box(tmp_path):
    root = tmp_path / "root"
    (root / "etc/swirlgate/wireguard").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    (root / "etc/swirlgate/wireguard/wg0.key").write_text("secret\n")
    os.chmod(root / "etc/swirlgate/wireguard/wg0.key", 0o600)
    (root / "var/lib/swirlgate/history").mkdir(parents=True)
    (root / "var/lib/swirlgate/history/20251122-010000.toml").write_text("old\n")
    (root / "var/lib/swirlgate/console").mkdir()
    db = sqlite3.connect(root / "var/lib/swirlgate/console/swirlgate.db")
    db.execute("CREATE TABLE users (name TEXT)")
    db.execute("INSERT INTO users VALUES ('admin')")
    db.commit()
    db.close()
    (root / "var/lib/swirlgate/dns-block.d").mkdir()
    (root / "var/lib/swirlgate/dns-block.d/big.conf").write_text("local=/x/\n")
    return root


def test_archive_holds_state_and_secrets_not_caches(tmp_path):
    root = box(tmp_path)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    with tarfile.open(out) as tar:
        names = set(tar.getnames())
        assert {"etc/swirlgate/swirlgate.toml", "etc/swirlgate/wireguard/wg0.key", "var/lib/swirlgate/history/20251122-010000.toml",
                "var/lib/swirlgate/console/swirlgate.db", "swirlgate-backup.json"} <= names
        assert not any("dns-block" in n for n in names)
        assert tar.getmember("etc/swirlgate/wireguard/wg0.key").mode & 0o777 == 0o600
        tar.extract("var/lib/swirlgate/console/swirlgate.db", tmp_path / "x", filter="data")
    rows = sqlite3.connect(tmp_path / "x/var/lib/swirlgate/console/swirlgate.db").execute("SELECT name FROM users").fetchall()
    assert rows == [("admin",)]
    assert not [p for p in out.parent.iterdir() if p.name.startswith(".swirlgate-backup-")]


def test_scheduled_writes_prunes_and_refuses_a_missing_dir(tmp_path, monkeypatch):
    root = box(tmp_path)
    target = tmp_path / "share"
    (root / "run/swirlgate").mkdir(parents=True)
    (root / "run/swirlgate/backup.json").write_text(json.dumps({"dir": str(target), "keep": 2}))
    with pytest.raises(backup.BackupError, match="mounted"):
        backup.scheduled(root)
    target.mkdir()
    monkeypatch.setattr(backup.socket, "gethostname", lambda: "gw")
    (target / "notes.txt").write_text("keep me")
    (target / "swirlgate-other-20200101-000000.tar.gz").write_text("another box")
    for i in range(4):
        backup.scheduled(root, now=1_700_000_000 + i * 86400)
    mine = sorted(p.name for p in target.glob("swirlgate-gw-*"))
    assert len(mine) == 2 and (target / "notes.txt").exists() and (target / "swirlgate-other-20200101-000000.tar.gz").exists()
    (root / "run/swirlgate/backup.json").unlink()
    with pytest.raises(backup.BackupError, match="no \\[backup\\]"):
        backup.scheduled(root)


def test_config_and_render():
    base = EXAMPLE.read_text()
    cfg, e = config.loads(base + '\n[backup]\ndir = "/srv/backup/swirlgate"\n')
    assert e == [] and cfg.backup.keep == 14
    assert backup_module.MODULE.render(cfg) == {backup.PATH: '{"dir": "/srv/backup/swirlgate", "keep": 14}\n'}
    assert config.loads(config.dumps(cfg))[0].backup == cfg.backup
    assert backup_module.MODULE.render(config.loads(base)[0]) == {}
    for bad in ('dir = "/etc/swirlgate"', 'dir = "/var/lib/swirlgate/x"', 'dir = "rel/path"', 'dir = "/srv/../etc"',
                'dir = "/tmp"', 'dir = "/srv/a b"'):
        assert any("backup.dir" in str(x) for x in config.loads(base + f"\n[backup]\n{bad}\n")[1]), bad
    for keep in (0, 366, "3"):
        k = f'"{keep}"' if isinstance(keep, str) else keep
        assert any("backup.keep" in str(x) for x in config.loads(base + f'\n[backup]\ndir = "/srv/b"\nkeep = {k}\n')[1])

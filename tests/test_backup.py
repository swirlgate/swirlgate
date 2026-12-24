"""[backup] and swirlgate backup: the archive's contents, atomic write, pruning, refusals."""
import json
import os
import sqlite3
import tarfile

import pytest

from swirlgate import backup, backup_target, config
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
    (root / "var/lib/swirlgate/confirmed.toml").write_text("old\n")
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
                "var/lib/swirlgate/confirmed.toml", "var/lib/swirlgate/console/swirlgate.db", "swirlgate-backup.json"} <= names
        assert not any("dns-block" in n for n in names)
        assert tar.getmember("etc/swirlgate/wireguard/wg0.key").mode & 0o777 == 0o600
        tar.extract("var/lib/swirlgate/console/swirlgate.db", tmp_path / "x", filter="data")
    rows = sqlite3.connect(tmp_path / "x/var/lib/swirlgate/console/swirlgate.db").execute("SELECT name FROM users").fetchall()
    assert rows == [("admin",)]
    assert not [p for p in out.parent.iterdir() if p.name.startswith(".swirlgate-backup-")]


def _tls_pair(root):
    d = root / "var/lib/swirlgate/console"
    for n, text in (("tls.crt", "certificate\n"), ("tls.key", "private key\n")):
        (d / n).write_text(text)
        os.chmod(d / n, 0o600)
    kept = root / "var/lib/swirlgate/console-keys"
    kept.mkdir(parents=True, exist_ok=True)
    for n, text in (("selfsigned.crt", "first certificate\n"), ("selfsigned.key", "first key\n")):
        (kept / n).write_text(text)
        os.chmod(kept / n, 0o600)
    return d


def test_the_consoles_certificate_and_key_travel_with_their_modes(tmp_path):
    root = box(tmp_path)
    _tls_pair(root)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    with tarfile.open(out) as tar:
        for n in ("tls.crt", "tls.key"):
            assert tar.getmember(f"var/lib/swirlgate/console/{n}").mode & 0o777 == 0o600
        for n in backup.KEPT_TLS:
            assert tar.getmember(f"var/lib/swirlgate/console-keys/{n}").mode & 0o777 == 0o600
    # a restore on another box puts back the very bytes: the key a paired brain pinned
    fresh = tmp_path / "fresh"
    (fresh / "var/lib/swirlgate/console").mkdir(parents=True)
    (fresh / "var/lib/swirlgate/console/tls.key").write_text("the new box's own key\n")
    with tarfile.open(out) as tar:
        tar.extractall(fresh, filter="data")
    d = fresh / "var/lib/swirlgate/console"
    assert (d / "tls.key").read_text() == "private key\n" and (d / "tls.crt").read_text() == "certificate\n"
    assert (fresh / "var/lib/swirlgate/console-keys/selfsigned.key").read_text() == "first key\n"
    assert sqlite3.connect(d / "swirlgate.db").execute("SELECT name FROM users").fetchall() == [("admin",)]


def test_a_box_without_a_certificate_pair_still_backs_up(tmp_path):
    root = box(tmp_path)
    with tarfile.open(backup.make(root, tmp_path / "b.tar.gz")) as tar:
        assert not [n for n in tar.getnames() if n.endswith((".crt", ".key")) and "console" in n]


def test_the_console_download_carries_the_same_certificate_files(tmp_path):
    import io
    root = box(tmp_path)
    _tls_pair(root)
    with tarfile.open(fileobj=io.BytesIO(backup.make_bytes(root))) as tar:
        assert ({"var/lib/swirlgate/console/tls.crt", "var/lib/swirlgate/console/tls.key",
                 "var/lib/swirlgate/console-keys/selfsigned.crt", "var/lib/swirlgate/console-keys/selfsigned.key"}
                <= set(tar.getnames()))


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


@pytest.fixture
def nightly(tmp_path, monkeypatch):
    """A run into the directory `share` as the host gw; nightly(keep) returns what `scheduled` does."""
    root, share = box(tmp_path), tmp_path / "share"
    share.mkdir()
    (root / "run/swirlgate").mkdir(parents=True)
    monkeypatch.setattr(backup.socket, "gethostname", lambda: "gw")

    def conf(keep=2):
        (root / "run/swirlgate/backup.json").write_text(json.dumps({"dir": str(share), "keep": keep}))

    def run(keep=2, now=1_700_000_000):
        conf(keep)
        return backup.scheduled(root, now=now)
    run.share, run.root, run.conf = share, root, conf
    return run


def test_archives_of_the_future_in_a_directory_cannot_push_out_the_one_just_written(nightly):
    for day in ("20380101", "20380102"):
        (nightly.share / f"swirlgate-gw-{day}-000000.tar.gz").write_text("")
    out = nightly(keep=2)
    assert os.path.getsize(out["archive"]) > 0
    assert sorted(a["name"] for a in out["archives"]) == sorted(p.name for p in nightly.share.iterdir())
    assert out["pruned"] == [str(nightly.share / "swirlgate-gw-20380101-000000.tar.gz")]


@pytest.mark.parametrize("by", ["the nightly run", "swirlgate backup --out"])
def test_the_owner_of_the_directory_cannot_redirect_the_archive_into_a_file_of_its_own(nightly, monkeypatch, tmp_path, by):
    theirs = tmp_path / "theirs"
    theirs.write_text("")
    opened, chmod = tarfile.open, os.chmod

    def swap():
        for p in nightly.share.iterdir():                # the temporary file: another one stands at its name now
            p.unlink()
            p.symlink_to(theirs)

    def tar_open(*a, **kw):
        swap()
        return opened(*a, **kw)
    monkeypatch.setattr(tarfile, "open", tar_open)
    monkeypatch.setattr(os, "chmod", lambda p, m, **kw: (chmod(p, m, **kw), swap()))
    if by == "the nightly run":
        nightly()
    else:
        backup.make(nightly.root, nightly.share / "b.tar.gz")
    assert theirs.read_text() == "" and theirs.stat().st_size == 0


def test_a_directory_is_not_given_up_on_for_its_many_files(nightly, monkeypatch):
    monkeypatch.setattr(backup_target, "MAX_ENTRIES", 3)
    for i in range(5):
        (nightly.share / str(i)).write_text("")
    assert len(nightly()["archives"]) == 1


def test_a_directory_whose_disk_is_not_mounted_any_more_fails_the_run_and_gets_nothing(nightly, monkeypatch):
    def go(day):
        nightly.conf()
        return backup.run_scheduled(nightly.root, 1_700_000_000 + day * 86400, emit=lambda *a, **kw: True)
    monkeypatch.setattr(backup, "on_own_disk", lambda *a: False)
    go(0)
    before = list(nightly.share.iterdir())
    monkeypatch.setattr(backup, "on_own_disk", lambda *a: True)
    for day in (1, 2):                                   # a failed run does not make it forget
        with pytest.raises(backup.BackupError, match="the disk or share is not mounted there"):
            go(day)
    assert list(nightly.share.iterdir()) == before
    monkeypatch.setattr(backup, "on_own_disk", lambda *a: False)
    go(3)
    assert backup.read_state(nightly.root)["last"]["ok"] is True


def test_a_directory_on_the_boxs_own_disk_from_the_first_run_on_keeps_working(nightly):
    nightly.conf()
    for day in range(3):
        backup.run_scheduled(nightly.root, 1_700_000_000 + day * 86400, emit=lambda *a, **kw: True)
        assert backup.read_state(nightly.root)["own_disk"] is backup.on_own_disk(nightly.share)


def test_what_counts_as_the_boxs_own_disk(tmp_path, monkeypatch):
    mounts = ("/dev/sda2 / btrfs rw 0 0\n/dev/sda2 /var/log btrfs rw 0 0\n/dev/sdb1 /srv/the\\040disk ext4 rw 0 0\n"
              "auto /srv/nas autofs rw 0 0\nnas:/x /srv/nas nfs4 rw 0 0\n")
    for path, device in (("/", "/dev/sda2"), ("/srv", "/dev/sda2"), ("/var/log/x", "/dev/sda2"), ("/srv/nas/gw", "nas:/x"),
                         ("/srv/the disk/a", "/dev/sdb1"), ("/srv/nas2", "/dev/sda2")):
        assert backup._source(path, mounts) == device, path
    assert backup._source("/x", "") == ""
    # another device number, as each btrfs subvolume has: the device that is mounted decides
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text(mounts)
    stat = os.stat
    monkeypatch.setattr(backup.os, "stat", lambda p, **kw: (
        os.stat_result((0, 0, 99, *[0] * 7)) if str(p) == str(tmp_path) else stat(p, **kw)))
    for path, own in (("var/log/x", True), ("srv/nas/gw", False)):
        (tmp_path / path).mkdir(parents=True)
        assert backup.on_own_disk(tmp_path / path, tmp_path) is own, path


def test_config_and_render():
    base = EXAMPLE.read_text()
    cfg, e = config.loads(base + '\n[backup]\ndir = "/srv/backup/swirlgate"\n')
    assert e == [] and cfg.backup.keep == 14
    files = backup_module.MODULE.render(cfg)
    assert files.pop(backup.PATH) == '{"dir": "/srv/backup/swirlgate", "keep": 14}\n'
    drop = files.pop(backup_module.PLACE_DROP_IN)
    assert files == {} and drop.endswith("\n[Service]\nReadWritePaths=-/srv/backup/swirlgate\n")
    assert config.loads(config.dumps(cfg))[0].backup == cfg.backup
    assert backup_module.MODULE.render(config.loads(base)[0]) == {}
    for bad in ('dir = "/etc/swirlgate"', 'dir = "/var/lib/swirlgate/x"', 'dir = "rel/path"', 'dir = "/srv/../etc"',
                'dir = "/tmp"', 'dir = "/srv/a b"', 'dir = "//"', 'dir = "/."', 'dir = "//etc/swirlgate"', 'dir = "/./etc"',
                'dir = "/etc/"', 'dir = "/var//lib/swirlgate"'):
        assert any("backup.dir" in str(x) for x in config.loads(base + f"\n[backup]\n{bad}\n")[1]), bad
    for odd in ("/srv//backup/", "//srv/./backup"):              # another way to write a good one: opened as what it is
        cfg, e = config.loads(base + f'\n[backup]\ndir = "{odd}"\n')
        assert e == [] and "\nReadWritePaths=-/srv/backup\n" in backup_module.MODULE.render(cfg)[backup_module.PLACE_DROP_IN]
    for keep in (0, 366, "3"):
        k = f'"{keep}"' if isinstance(keep, str) else keep
        assert any("backup.keep" in str(x) for x in config.loads(base + f'\n[backup]\ndir = "/srv/b"\nkeep = {k}\n')[1])


def test_a_link_in_the_consoles_directory_is_not_followed_into_the_archive(tmp_path):
    root = box(tmp_path)
    secret = tmp_path / "root-only.db"
    sqlite3.connect(secret).executescript("CREATE TABLE s(v); INSERT INTO s VALUES ('top secret');")
    d = root / "var/lib/swirlgate/console"
    (d / "swirlgate.db").unlink()
    (d / "swirlgate.db").symlink_to(secret)
    (d / "tls.key").symlink_to(secret)
    with tarfile.open(backup.make(root, tmp_path / "b.tar.gz")) as tar:
        names = tar.getnames()
        assert "var/lib/swirlgate/console/swirlgate.db" not in names and "var/lib/swirlgate/console/tls.key" not in names

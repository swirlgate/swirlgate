"""Root's readers and the log trim over directories whose owner, the user an engine runs as, is hostile: links,
FIFOs, directories swapped while root works, files of any size, lines of any JSON."""
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from swirlgate import addon_summary, storage, suricata_stats
from swirlgate.addons import suricata_alerts, zeek_status
from swirlgate.modules import logs as logs_module

NOW = 1_800_000_000.0
MIB = 1 << 20
REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def no_hang():
    """A blocked open must fail the test, not stop the run."""
    def late(*_):
        raise AssertionError("an open or a read blocked")
    old = signal.signal(signal.SIGALRM, late)
    signal.alarm(90)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


def ok(argv):
    return subprocess.CompletedProcess(argv, 0, "", "")


def state(root: Path, *addons: dict, cap: int = 1) -> None:
    (root / "run/swirlgate").mkdir(parents=True, exist_ok=True)
    (root / "run/swirlgate/storage.json").write_text(json.dumps({"addon_mib": cap, "addons": list(addons)}))


def spec(d: Path, name="zeek", hup=False) -> dict:
    return {"name": name, "dirs": [str(d)], "unit": f"swirlgate-{name}.service", "reopen_on_hup": hup}


def sparse(p: Path, size: int, mtime: float) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("wb") as f:
        f.truncate(size)
    os.utime(p, (mtime, mtime))


def ts(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))


def alert(t=NOW, sev=1, sid=7) -> str:
    return json.dumps({"timestamp": ts(t), "event_type": "alert", "src_ip": "198.51.100.7", "dest_ip": "192.0.2.4",
                       "alert": {"severity": sev, "signature_id": sid, "signature": "x", "action": "allowed"}},
                      separators=(",", ":"))


# the trim

def trim(root: Path, now: float) -> dict:
    return storage.trim(ok, root / "run/swirlgate/storage.json", now=now, held=set)


def test_trim_deletes_nothing_outside_when_a_directory_is_swapped_for_a_link(tmp_path):
    """The owner swaps a directory for a link as soon as the first deletion shows that the listing is done."""
    now = time.time()
    for n in range(8):
        base = tmp_path / str(n)
        logs, outside = base / "logs", base / "outside"
        outside.mkdir(parents=True)
        (outside / "shadow").write_text("not a log")
        for i in range(300):
            sparse(logs / "a" / f"{i:03}", 10, now - 9000 + i)
        sparse(logs / "b" / "shadow", 4 * MIB, now - 5000)
        state(base, spec(logs))
        first, done = logs / "a" / "000", threading.Event()

        def swap():
            while first.exists() and not done.is_set():
                pass
            os.rename(logs / "b", logs / "c")
            (logs / "b").symlink_to(outside)
        t = threading.Thread(target=swap)
        t.start()
        try:
            trim(base, now)
        finally:
            done.set()
            t.join()
        assert (outside / "shadow").read_text() == "not a log"


def test_trim_renames_nothing_outside_when_a_directory_is_swapped_for_a_link(tmp_path, monkeypatch):
    now = time.time()
    logs, outside = tmp_path / "logs", tmp_path / "outside"
    outside.mkdir()
    (outside / "eve.json").write_text("not a log")
    sparse(logs / "sub" / "eve.json", MIB, now)
    state(tmp_path, spec(logs, "suricata", hup=True))
    real = storage._files

    def listed_then_swapped(dirs):
        out = real(dirs)
        if not (logs / "sub").is_symlink():
            shutil.rmtree(logs / "sub")
            (logs / "sub").symlink_to(outside)
        return out
    monkeypatch.setattr(storage, "_files", listed_then_swapped)
    trim(tmp_path, now)
    assert [p.name for p in outside.iterdir()] == ["eve.json"]


def test_a_rename_that_fails_does_not_end_the_trim_of_the_other_add_ons(tmp_path):
    now = time.time()
    suri, zeek = tmp_path / "suri", tmp_path / "zeek"
    sparse(suri / "eve.json", 2 * MIB, now)
    (suri / "eve.json.1" / "x").mkdir(parents=True)
    sparse(zeek / "old.log", 2 * MIB, now - 9000)
    state(tmp_path, spec(suri, "suricata", hup=True), spec(zeek))
    trim(tmp_path, now)
    assert (suri / "eve.json").exists() and not (zeek / "old.log").exists()


def test_trim_leaves_links_alone(tmp_path):
    now = time.time()
    logs, outside = tmp_path / "logs", tmp_path / "outside"
    sparse(outside / "big", 4 * MIB, now - 9000)
    logs.mkdir()
    (logs / "current").symlink_to(outside)
    (logs / "big").symlink_to(outside / "big")
    state(tmp_path, spec(logs))
    trim(tmp_path, now)
    assert (outside / "big").exists() and (logs / "current").is_symlink() and (logs / "big").is_symlink()


def test_trim_keeps_a_file_that_is_held_open(tmp_path):
    now = time.time()
    logs = tmp_path / "logs"
    sparse(logs / "live.log", 2 * MIB, now - 9000)
    state(tmp_path, spec(logs))
    with (logs / "live.log").open():
        storage.trim(ok, tmp_path / "run/swirlgate/storage.json", now=now)
        assert (logs / "live.log").exists()
    storage.trim(ok, tmp_path / "run/swirlgate/storage.json", now=now)
    assert not (logs / "live.log").exists()


# the tmpfs mounts

def test_log_storage_in_ram_belongs_to_the_user_the_add_on_runs_as(monkeypatch):
    ids = {"suricata": (901, 902), "swirlgate-zeek": (903, 904)}

    def getpwnam(name):
        uid, gid = ids[name]
        return SimpleNamespace(pw_uid=uid, pw_gid=gid)
    monkeypatch.setattr(pwd, "getpwnam", getpwnam)
    st = {"mode": "ram", "addon_mib": 512, "addons": [{"name": n, **a} for n, a in logs_module.ADDON_LOGS.items()]}

    def mounted():
        cmds = storage.addon_mount_cmds(st, [], lambda unit: False)
        return [c for c in cmds if c[0] == "mount"]
    assert mounted() == [
        ["mount", "-t", "tmpfs", "-o", "size=512M,mode=0755,nosuid,nodev,noexec,uid=901,gid=902", "tmpfs", "/var/log/suricata"],
        ["mount", "-t", "tmpfs", "-o", "size=256M,mode=0755,nosuid,nodev,noexec,uid=903,gid=904", "tmpfs", "/opt/zeek/logs"],
        ["mount", "-t", "tmpfs", "-o", "size=256M,mode=0755,nosuid,nodev,noexec,uid=903,gid=904", "tmpfs", "/opt/zeek/spool"]]
    ids.clear()                                 # no such user: the add-on never ran on this box
    assert {c[4] for c in mounted()} == {"size=512M,mode=0755,nosuid,nodev,noexec", "size=256M,mode=0755,nosuid,nodev,noexec"}


# the readers

def eve_readers(eve: Path, index: Path) -> dict:
    return {"recent": lambda: suricata_alerts.recent(eve),
            "window": lambda: suricata_alerts.window(60, eve=eve, now=NOW, index=index)["rows"],
            "stats": lambda: [x for x in suricata_stats.report(eve) if "alert" in x],
            "summary": lambda: addon_summary.read_appended(eve, {})[0]}


@pytest.mark.parametrize("name", ["recent", "window", "stats", "summary"])
@pytest.mark.parametrize("which", ["eve.json", "eve.json.1"])
@pytest.mark.parametrize("kind", ["fifo", "link", "directory"])
def test_a_reader_neither_blocks_nor_follows(tmp_path, name, which, kind):
    d = tmp_path / "log"
    d.mkdir()
    (tmp_path / "elsewhere").write_text(alert() + "\n")
    if which == "eve.json.1":
        (d / "eve.json").write_text("")
    if kind == "fifo":
        os.mkfifo(d / which)
    elif kind == "link":
        (d / which).symlink_to(tmp_path / "elsewhere")
    else:
        (d / which).mkdir()
    assert eve_readers(d / "eve.json", tmp_path / "index")[name]() == []


def test_a_log_that_becomes_a_fifo_between_the_index_and_the_read(tmp_path):
    """The index was built from a good file; every later open has to stand on its own."""
    eve, index = tmp_path / "eve.json", tmp_path / "index"
    eve.write_text(alert() + "\n")
    assert len(suricata_alerts.window(60, eve=eve, now=NOW, index=index)["rows"]) == 1
    eve.unlink()
    os.mkfifo(eve)
    suricata_alerts.window(60, eve=eve, now=NOW, index=index)


def test_a_sparse_log_costs_no_memory(tmp_path):
    """40 GB without a newline: in a process that may use 1.5 GB of address space."""
    eve = tmp_path / "eve.json"
    sparse(eve, 40 << 30, NOW)
    code = f"""
import resource
from pathlib import Path
from swirlgate import addon_summary, suricata_stats
from swirlgate.addons import suricata_alerts as sa
resource.setrlimit(resource.RLIMIT_AS, ({3 << 29}, {3 << 29}))
eve = Path({str(eve)!r})
sa.READ_BUDGET = 64 << 20
assert sa.recent(eve) == []
sa.window(60, eve=eve, now={NOW}, index=Path({str(tmp_path / 'index')!r}))
suricata_stats.report(eve)
assert len(addon_summary.read_appended(eve, {{}})[0]) <= 1
"""
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, timeout=80)
    assert r.returncode == 0, r.stderr


def test_an_overlong_line_is_skipped_and_the_alerts_around_it_are_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata_alerts, "LINE_MAX", 3000)
    monkeypatch.setattr(suricata_alerts, "CHUNK", 1000)
    eve = tmp_path / "eve.json"
    for middle in ("x" * 20_000, "x" * 2999, "x" * 3001, "x" * 1000):
        eve.write_text(alert(NOW - 30, sid=1) + "\n" + middle + "\n" + alert(NOW - 20, sid=2) + "\n")
        for index in (None, tmp_path / f"index-{len(middle)}"):
            rows = suricata_alerts.window(60, eve=eve, now=NOW, index=index)["rows"]
            assert sorted(r["signature_id"] for r in rows) == [1, 2], (len(middle), index)
        rows: dict = {}
        end, _ = suricata_alerts._scan(eve, 0, None, rows, False)
        assert end == eve.stat().st_size and len(rows) == 2


ODD = ["[{\"local_orig\":true}]", "\"\\\"alert\\\"\"", "[\"alert\",\"stats\"]", "17", "null",
       '{"event_type":"alert","alert":[1],"stats":"stats"}', '{"event_type":"alert","alert":{"severity":"x"}}',
       '{"event_type":"alert","alert":{"severity":1e999}}', '{"event_type":"alert","timestamp":{},"alert":"alert"}',
       '{"event_type":"stats","stats":[1]}', '{"event_type":"stats","stats":{"capture":3,"detect":{"engines":{}}}}',
       '{"event_type":"stats","stats":{"ips":{"accepted":1,"blocked":[2]}}}',
       '{"local_orig":true,"id.orig_h":["a"],"ts":"x"}', '{"local_orig":true,"id.orig_h":{},"id.resp_p":[]}',
       "[" * 100_000 + '"alert""local_orig":true']


@pytest.mark.parametrize("odd", ODD, ids=range(len(ODD)))
def test_a_line_of_another_shape_is_stepped_over_by_every_reader(tmp_path, odd):
    eve = tmp_path / "log" / "eve.json"
    eve.parent.mkdir()
    eve.write_text(alert(NOW - 30, sid=1) + "\n" + odd + "\n" + alert(NOW - 20, sid=2) + "\n")
    assert {1, 2} <= {a["signature_id"] for a in suricata_alerts.recent(eve)}
    for index in (None, tmp_path / "index"):
        rows = suricata_alerts.window(60, eve=eve, now=NOW, index=index)["rows"]
        assert {1, 2} <= {r["signature_id"] for r in rows}
    suricata_stats.report(eve)
    logs = tmp_path / "zeek" / "logs"
    (logs / "current").mkdir(parents=True)
    conn = '{"ts":%f,"id.orig_h":"192.0.2.%d","id.resp_h":"192.0.2.9","local_orig":true}\n'
    (logs / "current" / "conn.log").write_text(conn % (NOW - 9, 1) + odd + "\n" + conn % (NOW - 8, 2))
    (logs / "current" / "known_hosts.log").write_text(odd + "\n" + '{"ts":%f,"host":"192.0.2.3"}\n' % (NOW - 7))
    out = update(tmp_path, eve, logs)
    assert out["suricata"]["alerts_24h"] >= 2 and out["zeek"]["hosts_24h"] == 3
    # stepped over: the next run reads nothing again
    cursor = json.loads((tmp_path / "cursor.json").read_text())
    assert cursor["suricata"]["cur"]["off"] == eve.stat().st_size
    assert cursor["zeek"]["conn"]["off"] == (logs / "current" / "conn.log").stat().st_size


def update(tmp_path: Path, eve: Path, logs: Path, now: float = NOW) -> dict:
    return addon_summary.update(now=now, cursor=tmp_path / "cursor.json", summary=tmp_path / "summary.json", eve=eve,
                                logs=logs, root=tmp_path, scans_file=tmp_path / "scans.json")


def zeek_tree(tmp_path: Path) -> tuple[Path, Path]:
    logs, node = tmp_path / "zeek/logs", tmp_path / "zeek/spool/zeek"
    logs.mkdir(parents=True)
    node.mkdir(parents=True)
    (logs / "current").symlink_to(node)
    return logs, node


@pytest.mark.parametrize("name", ["conn.log", "known_hosts.log"])
def test_a_fifo_among_zeeks_logs_does_not_stop_the_summary(tmp_path, name):
    logs, node = zeek_tree(tmp_path)
    os.mkfifo(node / name)
    eve = tmp_path / "eve.json"
    eve.write_text(alert(NOW - 5) + "\n")
    out = update(tmp_path, eve, logs)
    assert out["suricata"]["alerts_24h"] == 1 and out["zeek"]["connections_1h"] == 0


def test_a_linked_log_or_directory_is_not_read(tmp_path):
    logs, node = zeek_tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "conn.log").write_text('{"local_orig":true,"id.orig_h":"192.0.2.1"}\n' * 5)
    (node / "conn.log").symlink_to(outside / "conn.log")
    assert update(tmp_path, tmp_path / "none", logs)["zeek"]["connections_1h"] == 0
    assert zeek_status.log_sizes(logs / "current") == []
    (logs / "current").unlink()
    (logs / "current").symlink_to(outside)
    assert "zeek" not in update(tmp_path, tmp_path / "none", logs)
    assert zeek_status.log_sizes(logs / "current") == []


@pytest.mark.parametrize("broken", ["suricata", "zeek"])
def test_one_sensor_that_fails_leaves_the_other_and_moves_its_own_cursor(tmp_path, monkeypatch, capsys, broken):
    logs, node = zeek_tree(tmp_path)
    (node / "conn.log").write_text('{"ts":1,"local_orig":true,"id.orig_h":"192.0.2.1"}\n')
    eve = tmp_path / "eve.json"
    eve.write_text(alert(NOW - 5) + "\n")
    real = getattr(addon_summary, broken)

    def fails(state, *a):
        real(state, *a)
        raise TypeError("bad \x1b[2J\nvalue")
    monkeypatch.setattr(addon_summary, broken, fails)
    out = update(tmp_path, eve, logs)
    other = {"suricata": "zeek", "zeek": "suricata"}[broken]
    assert other in out and broken not in out and json.loads((tmp_path / "summary.json").read_text()) == out
    err = capsys.readouterr().err
    assert broken in err and "\x1b" not in err and err.count("\n") == 1
    monkeypatch.setattr(addon_summary, broken, real)
    assert broken in update(tmp_path, eve, logs)
    kept = json.loads((tmp_path / "cursor.json").read_text())[broken]
    assert kept["cur" if broken == "suricata" else "conn"]["off"] > 0
    if broken == "suricata":
        assert not kept.get("hours")                        # the line was not read a second time


def test_a_kept_state_of_another_shape_does_not_stop_the_summary(tmp_path):
    logs, node = zeek_tree(tmp_path)
    (node / "conn.log").write_text("")
    for text in ("[]", "3", '{"zeek": []}', '{"zeek": {"minutes": [1], "seen": 4}}'):
        (tmp_path / "cursor.json").write_text(text)
        update(tmp_path, tmp_path / "none", logs)
        assert "zeek" in update(tmp_path, tmp_path / "none", logs)


def test_the_statistics_printed_to_a_terminal_carry_no_escape_sequence(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps({"event_type": "stats", "timestamp": "\x1b[2Jnow",
                               "stats": {"uptime": 1, "ips": {"accepted": 1, "blocked": "\x1b[31m"}}}) + "\n")
    assert "\x1b" not in "".join(suricata_stats.report(eve))

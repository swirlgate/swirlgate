"""The snapshot rollback swaps `@rootfs` and the snapshot's copy in one step where the kernel allows it, and where
it does not, leaves a record that says how to finish the two renames if power is lost between them."""
import json

import pytest

from swirlgate import snapshots
from tests.test_snapshots import OLD, STAMP, TOP, FakeFS, exchanger


def stage(fs, tmp_path):
    return snapshots.stage(fs, "3", now=STAMP, root=tmp_path)


def test_the_exchange_leaves_no_moment_without_a_root(tmp_path, monkeypatch):
    fs = FakeFS()
    seen = []
    swap = exchanger(fs)

    def watching(a, b):
        swap(a, b)
        seen.append(set(fs.names))
    monkeypatch.setattr(snapshots, "EXCHANGE", watching)
    stage(fs, tmp_path)
    assert all("@rootfs" in names for names in seen)
    assert [o for o in fs.ops if o.startswith("mv")] == [f"mv {TOP}/@rootfs.new -> {TOP}/{OLD}"]   # only the old root's name
    assert set(fs.names) == {"@snapshots", "@var_log", "@var_lib_swirlgate", OLD, "@rootfs"}
    assert fs.ids["@rootfs"] != fs.running and fs.ids[OLD] == 256
    assert not (tmp_path / snapshots.INFLIGHT_STATE).exists()


class Watching(FakeFS):
    """A fake filesystem that notes whether the in-flight record is on disk at each rename."""
    def __init__(self, record, **kw):
        super().__init__(**kw)
        self.record, self.seen = record, []

    def __call__(self, argv):
        if argv[0] == "mv":
            self.seen.append((argv[-2], self.record.is_file()))
        return super().__call__(argv)


def test_a_kernel_that_cannot_exchange_gets_the_two_renames_and_a_record_that_ends_with_them(tmp_path, monkeypatch):
    def refuse(a, b):
        raise OSError(22, "Invalid argument")
    monkeypatch.setattr(snapshots, "EXCHANGE", refuse)
    fs = Watching(tmp_path / snapshots.INFLIGHT_STATE)
    stage(fs, tmp_path)
    assert [name.rsplit("/", 1)[-1] for name, _ in fs.seen] == ["@rootfs", "@rootfs.new"]
    assert all(present for _, present in fs.seen)                     # the record was there before each rename
    assert not (tmp_path / snapshots.INFLIGHT_STATE).exists()         # and is gone once both are done
    assert "@rootfs" in fs.names and OLD in fs.names


def test_the_record_stays_when_the_second_rename_and_the_way_back_both_fail(tmp_path, monkeypatch):
    fs = FakeFS(fail={f"mv {TOP}/@rootfs.new": (1, "mv: input/output error"), f"mv {TOP}/{OLD}": (1, "mv: input/output error")})
    monkeypatch.setattr(snapshots, "EXCHANGE", lambda a, b: (_ for _ in ()).throw(OSError(95, "not supported")))
    with pytest.raises(snapshots.RollbackError) as e:
        stage(fs, tmp_path)
    assert "move it back" in e.value.args[0]
    marker = json.loads((tmp_path / snapshots.INFLIGHT_STATE).read_text())
    assert marker == {"old_root": OLD, "copy": "@rootfs.new"}


def test_a_failed_first_rename_changes_nothing_and_drops_the_record(tmp_path, monkeypatch):
    fs = FakeFS(fail={f"mv {TOP}/@rootfs ": (1, "mv: busy")})
    monkeypatch.setattr(snapshots, "EXCHANGE", lambda a, b: (_ for _ in ()).throw(OSError(22, "x")))
    with pytest.raises(snapshots.RollbackError):
        stage(fs, tmp_path)
    assert not (tmp_path / snapshots.INFLIGHT_STATE).exists() and "@rootfs.new" not in fs.names


def test_an_unwritable_record_refuses_before_anything_is_renamed(tmp_path, monkeypatch):
    fs = FakeFS()
    monkeypatch.setattr(snapshots, "EXCHANGE", lambda a, b: (_ for _ in ()).throw(OSError(22, "x")))
    state = tmp_path / "var/lib/swirlgate"
    state.mkdir(parents=True)
    state.chmod(0o500)
    try:
        with pytest.raises(snapshots.RollbackError) as e:
            stage(fs, tmp_path)
    finally:
        state.chmod(0o700)
    assert "nothing was changed" in e.value.args[0]
    assert not [o for o in fs.ops if o.startswith("mv")] and "@rootfs.new" not in fs.names


def test_the_real_exchange_fails_cleanly_where_there_is_nothing_to_swap(tmp_path):
    with pytest.raises(OSError):
        snapshots._exchange_subvolumes(str(tmp_path / "a"), str(tmp_path / "b"))


# --- finishing a rollback that power cut between the renames -------------------------------------------------

MARK = {"old_root": OLD, "copy": "@rootfs.new"}
OTHERS = ["@snapshots", "@var_log", "@var_lib_swirlgate"]


@pytest.mark.parametrize("names,marker,plan", [
    (OTHERS + [OLD, "@rootfs.new"], MARK, [("@rootfs.new", "@rootfs")]),                # cut after the first rename
    (OTHERS + [OLD], MARK, [(OLD, "@rootfs")]),                                          # the copy is gone: go back
    (OTHERS + ["@rootfs", OLD], MARK, []),                                               # nothing missing: stale record
    (OTHERS + ["@rootfs", "@rootfs.new"], MARK, []),
    (OTHERS, MARK, []),                                                                  # neither is there: a person
    (OTHERS + [OLD, "@rootfs.new"], None, []),
    (OTHERS + [OLD, "@rootfs.new"], {"old_root": "@rootfs", "copy": "@rootfs.new"}, []),  # not a name this wrote
    (OTHERS + [OLD, "@rootfs.new"], {"old_root": OLD, "copy": "@var_log"}, []),
    (OTHERS + [OLD, "@rootfs.new"], {"old_root": OLD}, []),
])
def test_the_repair_decision(names, marker, plan):
    got, why = snapshots.repair_plan(names, marker)
    assert got == plan and why


def test_repair_renames_and_drops_the_record(tmp_path):
    top = tmp_path / "top"
    (top / "@var_lib_swirlgate").mkdir(parents=True)
    (top / "@var_lib_swirlgate" / "rollback-inflight.json").write_text(json.dumps(MARK))
    names = OTHERS + [OLD, "@rootfs.new"]
    calls = []

    class Fake:
        def __call__(self, argv):
            import subprocess
            calls.append(argv)
            if argv[:3] == ["btrfs", "subvolume", "list"]:
                return subprocess.CompletedProcess(argv, 0, "".join(f"ID {i} top level 5 path {n}\n" for i, n in enumerate(names)), "")
            return subprocess.CompletedProcess(argv, 0, "", "")
    done = snapshots.repair(str(top), Fake())
    assert ["mv", f"{top}/@rootfs.new", f"{top}/@rootfs"] in calls
    assert done[-1] == "renamed @rootfs.new to @rootfs"
    assert not (top / "@var_lib_swirlgate" / "rollback-inflight.json").exists()


def test_repair_with_nothing_to_do_touches_nothing(tmp_path, capsys):
    top = tmp_path / "top"
    top.mkdir()
    assert snapshots.main(["repair", str(top)]) == 0
    assert "nothing to repair" in capsys.readouterr().out
    assert snapshots.main(["repair"]) == 2

"""The fetch of [[zeek.intel]] feeds: when one is due, what the file for Zeek holds after it, the credential, the row."""
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, cli, config, doctor, private_files, source_secret, sources, zeek_intel
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

REPO = Path(__file__).resolve().parents[1]
URL = "https://feeds.example/i.txt?key=hush"
HEAD = "#fields\tindicator\tindicator_type\tmeta.source\tmeta.do_notice\tmeta.remove\n"


def cfg_of(*feeds, extra=""):
    text = EXAMPLE.read_text() + '\n[zeek]\nenabled = true\nnetworks = ["iot"]\n' + extra
    for name, more in feeds:
        text += f'\n[[zeek.intel]]\nname = "{name}"\n' + (more if "url" in more else f'url = "{URL}"\n{more}')
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


ONE = ("vendor", 'every = "1h"\n')


def dat(root, name="vendor"):
    return root / f"var/lib/swirlgate/zeek-intel/{name}.dat"


def boom(url, *a):
    raise OSError(f"cannot reach {url}")


def row(indicator, kind="DOMAIN", flags="T\tF", name="vendor"):
    return f"{indicator}\tIntel::{kind}\t{name}\t{flags}\n"


def test_a_due_feed_is_written_for_zeek_and_waits_for_its_interval(tmp_path):
    asked = []
    get = lambda url: asked.append(url) or "Bad.example\n198.51.100.7\nrubbish\n"  # noqa: E731
    st = zeek_intel.update(cfg_of(ONE), get, now=1000, root=tmp_path)
    assert dat(tmp_path).read_text() == HEAD + row("198.51.100.7", "ADDR") + row("bad.example")
    assert dat(tmp_path).stat().st_mode & 0o777 == 0o644                    # Zeek's user reads it
    assert (tmp_path / "var/lib/swirlgate/zeek-intel/state.json").stat().st_mode & 0o777 == 0o600
    assert (st["vendor"]["entries"], st["vendor"]["dropped"], st["vendor"]["ok"], st["vendor"]["error"]) == (2, 1, 1000, None)
    zeek_intel.update(cfg_of(ONE), get, now=1060, root=tmp_path)
    assert asked == [URL]
    zeek_intel.update(cfg_of(ONE), get, now=4600, root=tmp_path)
    assert asked == [URL, URL]


def test_what_left_the_feed_is_taken_out_of_zeek_and_then_out_of_the_file(tmp_path):
    zeek_intel.update(cfg_of(ONE), lambda u: "a.example\nb.example\n", now=1000, root=tmp_path)
    st = zeek_intel.update(cfg_of(ONE), lambda u: "b.example\nc.example\n", now=4600, root=tmp_path)
    assert dat(tmp_path).read_text() == HEAD + row("b.example") + row("c.example") + row("a.example", flags="F\tT")
    assert st["vendor"]["entries"] == 2
    zeek_intel.update(cfg_of(ONE), boom, now=4600 + 599, root=tmp_path)
    assert "a.example" in dat(tmp_path).read_text()
    zeek_intel.update(cfg_of(ONE), boom, now=4600 + 600, root=tmp_path)
    assert dat(tmp_path).read_text() == HEAD + row("b.example") + row("c.example")


def test_the_removing_lines_go_also_from_a_feed_that_is_fetched_every_minute(tmp_path):
    cfg = cfg_of(("vendor", 'every = "1m"\n'))
    zeek_intel.update(cfg, lambda u: "a.example\nb.example\n", now=1000, root=tmp_path)
    for i in range(1, 13):
        zeek_intel.update(cfg, lambda u: "b.example\n", now=1000 + 60 * i, root=tmp_path)
    assert dat(tmp_path).read_text() == HEAD + row("b.example")


def test_an_unchanged_list_leaves_the_file_alone(tmp_path):
    zeek_intel.update(cfg_of(ONE), lambda u: "a.example\n", now=1000, root=tmp_path)
    inode = dat(tmp_path).stat().st_ino
    st = zeek_intel.update(cfg_of(ONE), lambda u: "A.example\n# new comment\n", now=4600, root=tmp_path)
    assert dat(tmp_path).stat().st_ino == inode and st["vendor"]["ok"] == 4600


@pytest.mark.parametrize("answer, why", [
    (boom, "cannot reach https://feeds.example"), (lambda u: "", "came back empty"),
    (lambda u: "<html>\nSign in\n</html>\n", "none of its 3 lines is an indicator")])
def test_a_feed_that_fails_keeps_its_last_good_file(tmp_path, answer, why):
    zeek_intel.update(cfg_of(ONE), lambda u: "a.example\n", now=1000, root=tmp_path)
    st = zeek_intel.update(cfg_of(ONE), answer, now=4600, root=tmp_path)
    assert why in st["vendor"]["error"] and "hush" not in st["vendor"]["error"] and st["vendor"]["ok"] == 1000
    assert dat(tmp_path).read_text() == HEAD + row("a.example")


def test_a_feed_that_never_worked_is_not_asked_every_minute(tmp_path):
    asked = []
    get = lambda url: asked.append(url) or "nothing here\n"  # noqa: E731
    for t in (1000, 1060, 1120):
        zeek_intel.update(cfg_of(ONE), get, now=t, root=tmp_path)
    assert len(asked) == 1 and not dat(tmp_path).exists()


def test_a_lost_file_another_address_or_other_networks_make_it_due(tmp_path):
    asked = []
    get = lambda url: asked.append(url) or "a.example\n198.18.5.5\n"  # noqa: E731
    zeek_intel.update(cfg_of(ONE), get, now=1000, root=tmp_path)
    dat(tmp_path).unlink()
    zeek_intel.update(cfg_of(ONE), get, now=1060, root=tmp_path)
    assert len(asked) == 2 and dat(tmp_path).exists()
    other = cfg_of(("vendor", 'url = "https://feeds.example/other"\nevery = "1h"\n'))
    zeek_intel.update(other, get, now=1120, root=tmp_path)
    assert asked[2:] == ["https://feeds.example/other"]
    net = next(n for n in other.networks if n.name == "iot")
    net.address = "198.18.5.1/24"
    zeek_intel.update(other, get, now=1180, root=tmp_path)
    zeek_intel.update(other, get, now=1240, root=tmp_path)
    assert len(asked) == 4 and dat(tmp_path).read_text() == HEAD + row("a.example") + row("198.18.5.5", "ADDR", "F\tT")


def test_the_files_of_a_feed_that_left_are_removed(tmp_path):
    two = cfg_of(ONE, ("second", ""))
    zeek_intel.update(two, lambda u: "a.example\n", now=1000, root=tmp_path)
    zeek_intel.update(cfg_of(ONE), boom, now=1060, root=tmp_path)
    assert dat(tmp_path).exists() and not dat(tmp_path, "second").exists()
    assert zeek_intel.update(cfg_of(), boom, now=1120, root=tmp_path) == {}
    assert list(dat(tmp_path).parent.iterdir()) == []                       # the unit's second start condition
    unit = (REPO / "packaging/systemd/swirlgate-zeek-intel.service").read_text()
    assert "\nConditionDirectoryNotEmpty=|/var/lib/swirlgate/zeek-intel\n" in unit
    assert "\nConditionPathExists=|/run/swirlgate/zeek/intel\n" in unit


def test_a_run_stops_starting_downloads_when_its_time_is_up(tmp_path):
    clock = [0]

    def slow(url):
        clock[0] += 200
        return "a.example\n"
    cfg = cfg_of(*((f"f{i}", "") for i in range(3)))
    st = zeek_intel.update(cfg, slow, now=1000, root=tmp_path, clock=lambda: clock[0])
    assert ["ok" in st[f"f{i}"] for i in range(3)] == [True, True, False]


def test_a_redirect_off_https_is_not_read(monkeypatch):
    class Answer(io.BytesIO):
        def geturl(self):
            return "http://feeds.example/i.txt"
    monkeypatch.setattr(source_secret, "urlopen", lambda req, authorization=None: Answer(b"a.example\n"))
    with pytest.raises(ValueError, match="not https"):
        zeek_intel.fetch(URL)


# --- the credential --------------------------------------------------------------------------------

SIGNED = ("vendor", 'every = "1h"\nauth = "bearer"\n')


def test_nothing_is_asked_without_the_credential_and_it_is_in_no_file(tmp_path):
    asked = []
    get = lambda url, authorization=None: asked.append(authorization) or "a.example\n"  # noqa: E731
    st = zeek_intel.update(cfg_of(SIGNED), get, now=1000, root=tmp_path)
    assert asked == [] and "sudo swirlgate zeek-intel-secret vendor" in st["vendor"]["error"]
    p = source_secret.write(tmp_path, "zeek_intel", "vendor", "bearer", "t0ken")
    assert p == tmp_path / "etc/swirlgate/sources/zeek_intel/vendor.secret"
    st = zeek_intel.update(cfg_of(SIGNED), get, now=1060, root=tmp_path)
    assert asked == ["Bearer t0ken"] and st["vendor"]["error"] is None
    assert not any("t0ken" in f.read_text() for f in dat(tmp_path).parent.iterdir())


def test_the_command_stores_it_for_an_applied_feed_only(tmp_path, monkeypatch, capsys):
    at = tmp_path / "swirlgate.toml"
    at.write_text(config.dumps(cfg_of(SIGNED, ("open", ""))))
    monkeypatch.setattr(config, "DEFAULT_PATH", at)
    monkeypatch.setattr(cli, "_need_root", lambda cmd: True)
    real = source_secret.set_feed_secret
    monkeypatch.setattr(source_secret, "set_feed_secret", lambda root, *a: real(tmp_path, *a))

    def run(name, text):
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        return cli.main(["zeek-intel-secret", name])
    assert run("vendor", "t0ken\n") == 0
    assert (tmp_path / "etc/swirlgate/sources/zeek_intel/vendor.secret").read_text() == "t0ken\n"
    assert run("vendor", "t0 ken\n") == 2 and run("open", "t0ken\n") == 2 and run("nope", "t0ken\n") == 2
    out = capsys.readouterr()
    assert "t0" not in out.out + out.err and "no Zeek intel feed of that name" in out.err


def test_a_confirm_without_the_feed_removes_it_and_leaves_a_block_feeds(tmp_path):
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    p = source_secret.write(tmp_path, "zeek_intel", "vendor", "bearer", "t0ken")
    paths.running.write_text(config.dumps(cfg_of(SIGNED)))
    assert apply.prune_secrets(cfg_of(SIGNED), paths) == [] and p.exists()
    block = '\n[[block_feed]]\nname = "vendor"\nurl = "https://lists.example/d"\nauth = "bearer"\n'
    other = source_secret.write(tmp_path, "block_feed", "vendor", "bearer", "t0ken")
    paths.running.write_text(config.dumps(cfg_of(extra=block)))
    rows = []
    apply.prune_secrets(cfg_of(extra=block), paths, lambda *a: rows.append(a))
    assert not p.exists() and other.exists() and [r[0] for r in rows] == ["zeek.intel.secret"]


def test_the_files_have_their_modes_after_a_restore(tmp_path):
    p = source_secret.write(tmp_path, "zeek_intel", "vendor", "bearer", "t0ken")
    zeek_intel.update(cfg_of(SIGNED), lambda *a: "a.example\n", now=1000, root=tmp_path)
    state = dat(tmp_path).with_name("state.json")
    p.chmod(0o644), state.chmod(0o644)
    private_files.settle(tmp_path)
    assert p.stat().st_mode & 0o777 == 0o640 and state.stat().st_mode & 0o777 == 0o600


# --- the row, the doctor, the units ----------------------------------------------------------------

def silent(argv):
    return subprocess.CompletedProcess(argv, 1, "", "")


def test_the_row_and_the_doctors_line(tmp_path):
    cfg = cfg_of(SIGNED, ("open", ""))
    at = tmp_path / "etc/swirlgate/swirlgate.toml"
    at.parent.mkdir(parents=True)
    at.write_text(config.dumps(cfg))
    zeek_intel.update(cfg, lambda *a: "a.example\n", now=1000, root=tmp_path)
    rows = {r["name"]: r for r in sources.rows(cfg, tmp_path, silent) if r["kind"] == "zeek_intel"}
    assert rows["open"] == {"kind": "zeek_intel", "name": "open", "url": "https://feeds.example/i.txt", "on": True,
                            "interval": 86400, "updated": 1000, "entries": 1, "error": None, "error_at": None, "secret": None}
    assert rows["vendor"]["secret"] is False and "hush" not in json.dumps(rows)
    os.utime(at, (1000, 1000))
    c = doctor.check_sources(tmp_path, silent, True, now=1000 + 2 * 86400 + 1)
    assert c.level == "warn" and "Zeek intel feed 'open' has not updated since" in c.detail
    assert "Zeek intel feed 'vendor' has `auth` and no stored credential" in c.detail
    assert "sudo swirlgate zeek-intel-secret vendor ([[zeek.intel]] in swirlgate.toml)" in c.fix


def test_a_file_edited_by_hand_into_something_apply_refuses_fetches_nothing(monkeypatch, capsys):
    monkeypatch.setattr(zeek_intel, "update", lambda cfg: 1 / 0)
    for bad in ('name = "../../x"\nurl = "https://feeds.example/i"', 'name = "x"\nurl = "http://feeds.example/i"'):
        read = config.loads(EXAMPLE.read_text() + f'\n[zeek]\nenabled = true\nnetworks = ["iot"]\n[[zeek.intel]]\n{bad}\n')
        monkeypatch.setattr(config, "load", lambda read=read: read)
        assert zeek_intel.main([]) == 2
    assert "nothing fetched" in capsys.readouterr().err


def test_the_timer_is_enabled_like_the_block_feeds():
    postinst = (REPO / "packaging/debian/postinst").read_text().splitlines()
    for verb in ("systemctl enable", "systemctl start"):
        assert "swirlgate-zeek-intel.timer" in next(x for x in postinst if verb in x and "blockfeed.timer" in x)
    assert "swirlgate-zeek-intel.timer" in doctor.PACKAGE_TIMERS
    unit = (REPO / "packaging/systemd/swirlgate-zeek-intel.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.zeek_intel\n" in unit and "TimeoutStartSec=900\n" in unit

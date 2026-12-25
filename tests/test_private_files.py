"""Who may read the files that hold the configuration or an address out of it (swirlgate/private_files.py)."""
import json
import os
import stat
from pathlib import Path

import pytest

from swirlgate import apply, backup, blockfeed, blocklist, cli, config, configcheck, doctor, private_files

REPO = Path(__file__).resolve().parent.parent
URL = "https://lists.example.com/feed?token=UrlToken"


def mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def put(root, rel, text="x", bits=0o644):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(bits)
    return path


WANTED = {"etc/swirlgate/swirlgate.toml": 0o640,
          "var/lib/swirlgate/state.json": 0o640,
          "var/lib/swirlgate/history/20250101-000000.toml": 0o640,
          "var/lib/swirlgate/history/index.json": 0o640,
          "var/lib/swirlgate/dns-block/state.json": 0o640,
          "var/lib/swirlgate/dns-block/cache/ads.names": 0o600,
          "var/lib/swirlgate/block-feed/state.json": 0o600,
          "run/issue.d/50-swirlgate.issue": 0o600}


def test_settle_closes_what_an_earlier_version_left_and_a_second_run_finds_nothing(tmp_path):
    files = {put(tmp_path, rel): want for rel, want in WANTED.items()}
    other = put(tmp_path, "var/lib/swirlgate/dns-block.d/blocklist.conf")          # dnsmasq reads it as its own user
    assert sorted(private_files.wide(tmp_path)) == sorted("/" + rel for rel in WANTED)
    changed, problems = private_files.settle(tmp_path)
    assert sorted(changed) == sorted("/" + rel for rel in WANTED) and problems == []
    assert {p: mode(p) for p in files} == files and mode(other) == 0o644
    assert private_files.wide(tmp_path) == [] and private_files.settle(tmp_path) == ([], [])


def test_a_file_too_narrow_for_the_console_is_opened_to_it(tmp_path):
    toml = put(tmp_path, "etc/swirlgate/swirlgate.toml", bits=0o600)
    private_files.settle(tmp_path)
    assert mode(toml) == 0o640


def test_a_link_is_left_with_its_target(tmp_path):
    target = put(tmp_path, "elsewhere")
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/swirlgate.toml").symlink_to(target)
    assert private_files.settle(tmp_path) == ([], []) and mode(target) == 0o644


def test_as_root_the_group_is_the_consoles_before_the_name_is_taken(tmp_path, monkeypatch):
    target, given = tmp_path / "x.toml", []
    monkeypatch.setattr(private_files.os, "geteuid", lambda: 0)
    monkeypatch.setattr(private_files.shutil, "chown",
                        lambda p, user, group: given.append((p.name != target.name, target.exists(), user, group)))
    private_files.write(target, "a")
    assert given == [(True, False, "root", "swirlgate")] and mode(target) == 0o640

    def no_group(p, user, group):
        raise LookupError(group)
    monkeypatch.setattr(private_files.shutil, "chown", no_group)
    private_files.write(target, "b")                     # no group, no console: the write still happens
    assert target.read_text() == "b"


def test_the_records_that_hold_a_feeds_address_are_written_closed(tmp_path):
    cfg = config.Config()
    cfg.dns.feed = [config.Feed("ads", URL)]
    cfg.block_feeds = [config.BlockFeed("bad", URL)]
    cache, state = tmp_path / "cache", tmp_path / "state.json"
    blocklist.update(cfg, out=tmp_path / "out.conf", get=lambda u: "ads.example.com\n", log=lambda m: None,
                     cache=cache, state=state)
    assert URL in state.read_text() and mode(state) == 0o640
    assert URL in (cache / "ads.names").read_text() and mode(cache / "ads.names") == 0o600
    assert URL not in (tmp_path / "out.conf").read_text() and mode(tmp_path / "out.conf") == 0o644      # dnsmasq's
    feed_state = tmp_path / "feed.json"
    blockfeed.update(cfg, get=lambda u: "198.51.100.7\n", cache=tmp_path / "fc", state=feed_state)
    assert URL in feed_state.read_text() and mode(feed_state) == 0o600


def test_every_way_the_config_is_rewritten_keeps_it_closed(tmp_path):
    paths = apply.Paths(tmp_path)
    text = '[system]\nhostname = "fw"\n'
    put(tmp_path, "etc/swirlgate/swirlgate.toml", text)
    cfg, _ = config.loads(text)
    configcheck.heal(paths, text, cfg)
    assert mode(paths.running) == 0o640
    paths.running.write_text("# edited\n" + text)
    paths.running.chmod(0o644)
    apply._put_etc_back(paths, text)
    assert paths.running.read_text() == text and mode(paths.running) == 0o640
    apply._put_back(paths.running, b"x", private_files.write)
    assert mode(paths.running) == 0o640


def test_a_boot_and_a_restore_settle_what_is_on_disk(tmp_path):
    paths = apply.Paths(tmp_path)
    text = '[system]\nhostname = "fw"\n'
    toml = put(tmp_path, "etc/swirlgate/swirlgate.toml", text)
    apply.boot_state(paths, run=lambda argv: __import__("subprocess").CompletedProcess(argv, 0, "", ""), modules=[])
    assert mode(toml) == 0o640
    toml.chmod(0o644)
    backup.after_restore(tmp_path, ["var/lib/swirlgate/confirmed.toml"])
    assert mode(toml) == 0o640


def test_the_doctor_names_a_file_that_went_wide(tmp_path):
    toml = put(tmp_path, "etc/swirlgate/swirlgate.toml", bits=0o640)
    assert doctor.check_private_files(tmp_path).level == "ok"
    toml.chmod(0o644)
    c = doctor.check_private_files(tmp_path)
    assert c.level == "warn" and "/etc/swirlgate/swirlgate.toml" in c.detail


def test_the_package_and_the_installer_settle_instead_of_opening_the_config():
    for rel in ("packaging/debian/postinst", "installer/late.sh"):
        text = (REPO / rel).read_text()
        assert "-m swirlgate.private_files" in text, rel
        assert "chmod 644 /etc/swirlgate" not in text and "chmod 644 /target/etc/swirlgate" not in text, rel


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_validate_says_sudo_when_the_config_is_not_for_this_user(tmp_path, capsys):
    toml = put(tmp_path, "swirlgate.toml", bits=0o000)
    assert cli.main(["validate", str(toml)]) == 2
    assert "sudo" in capsys.readouterr().err


def test_no_rendered_file_but_the_doh_proxys_carries_an_address_of_the_config():
    """The rendered files stay readable for the daemons that run as users of their own; that is only right while none of
    them holds a feed's or a webhook's address."""
    text = (REPO / "examples/example.toml").read_text()
    cfg, errors = config.loads(text)
    assert not errors
    cfg.dns.feed = [config.Feed("ads", URL)]
    cfg.block_feeds = [config.BlockFeed("bad", URL)]
    cfg.notify = [config.Notify("hook", "webhook", url=URL)]
    files, _ = apply.render(cfg)
    assert files and [str(p) for p, t in files.items() if "UrlToken" in t] == []
    assert json.loads(next(t for p, t in files.items() if p.name == "blockfeed.json"))["feeds"]

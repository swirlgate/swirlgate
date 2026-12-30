"""The credential of a [[block_feed]]: the config key, the stored file, who is sent the header, and what never shows it."""
import base64
import http.server
import io
import json
import threading

import pytest

from swirlgate import apply, blockfeed, cli, config, source_secret
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

SECRET = "me:p@ss:w0rd-hush"
FEED = '\n[[block_feed]]\nname = "drop"\nurl = "{url}"\nevery = "1d"\n'


def loads(url="https://lists.example/d.txt", auth="basic"):
    return config.loads(EXAMPLE.read_text() + FEED.format(url=url) + (f'auth = "{auth}"\n' if auth else ""))


def cfg_of(**kw):
    cfg, errors = loads(**kw)
    assert errors == [], errors
    return cfg


def errors_of(**kw):
    return [str(e) for e in loads(**kw)[1]]


# --- the config ------------------------------------------------------------------------------------

@pytest.mark.parametrize("auth", ["basic", "bearer", None])
def test_auth_is_kept_by_a_round_trip(auth):
    cfg = cfg_of(auth=auth)
    assert cfg.block_feeds[0].auth == auth
    assert config.loads(config.dumps(cfg))[0].block_feeds == cfg.block_feeds


def test_an_unknown_auth_is_refused():
    assert any(e.startswith("block_feed[0].auth") for e in errors_of(auth="digest"))


def test_auth_with_a_user_in_the_url_names_both():
    [e] = [e for e in errors_of(url="https://me:hush@lists.example/d.txt") if e.startswith("block_feed[0].auth")]
    assert "auth" in e and "user name in url" in e and "hush" not in e


def test_auth_with_http_names_both():
    [e] = errors_of(url="http://192.168.50.9/d.txt")
    assert e.startswith("block_feed[0].auth") and "http:// url" in e
    assert errors_of(url="http://192.168.50.9/d.txt", auth=None) == []


# --- the file --------------------------------------------------------------------------------------

def test_the_file_its_mode_and_the_headers(tmp_path):
    p = source_secret.write(tmp_path, "block_feed", "drop", "basic", SECRET)
    assert p == tmp_path / "etc/swirlgate/sources/block_feed/drop.secret"
    assert p.stat().st_mode & 0o777 == 0o640 and p.parent.stat().st_mode & 0o007 == 0
    assert source_secret.authorization(tmp_path, "block_feed", "drop", "basic") == \
        "Basic " + base64.b64encode(SECRET.encode()).decode()
    source_secret.write(tmp_path, "block_feed", "drop", "bearer", "t0ken")
    assert source_secret.authorization(tmp_path, "block_feed", "drop", "bearer") == "Bearer t0ken"
    assert source_secret.authorization(tmp_path, "block_feed", "other", "bearer") is None


@pytest.mark.parametrize("auth, bad", [("basic", "hush"), ("basic", ":hush"), ("basic", "me:"), ("basic", "me:hu\rsh"),
                                       ("bearer", ""), ("bearer", "hu sh"), ("bearer", "hu\nsh")])
def test_a_credential_of_the_wrong_form_is_refused_without_repeating_it(tmp_path, auth, bad):
    with pytest.raises(source_secret.SecretError) as e:
        source_secret.write(tmp_path, "block_feed", "drop", auth, bad)
    assert "hu" not in str(e.value)
    assert not (tmp_path / "etc").exists()


@pytest.mark.parametrize("name", ["../x", "a/b", "", "UP", None])
def test_a_name_that_is_no_feed_name_makes_no_path(tmp_path, name):
    with pytest.raises(source_secret.SecretError):
        source_secret.path(tmp_path, "block_feed", name)


def test_only_an_applied_feed_with_auth_takes_one(tmp_path):
    with pytest.raises(source_secret.SecretError, match="no block feed"):
        source_secret.set_feed_secret(tmp_path, cfg_of(), "other", SECRET)
    with pytest.raises(source_secret.SecretError, match="no `auth`"):
        source_secret.set_feed_secret(tmp_path, cfg_of(auth=None), "drop", SECRET)
    source_secret.set_feed_secret(tmp_path, cfg_of(), "drop", SECRET)
    assert source_secret.stored_at(tmp_path, "block_feed", "drop") is not None


def test_a_confirm_removes_the_credential_of_a_feed_that_left(tmp_path):
    """A later feed of the same name may have another address."""
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    p = source_secret.write(tmp_path, "block_feed", "drop", "basic", SECRET)
    paths.running.write_text(config.dumps(cfg_of()))
    assert apply.prune_secrets(cfg_of(), paths) == [] and p.exists()
    paths.running.write_text(config.dumps(cfg_of(auth=None)))
    paths.pending.parent.mkdir(parents=True, exist_ok=True)
    paths.pending.write_text(config.dumps(cfg_of()))                # on trial again: it stays
    assert apply.prune_secrets(cfg_of(auth=None), paths) == [] and p.exists()
    paths.pending.unlink()
    rows = []
    assert len(apply.prune_secrets(cfg_of(auth=None), paths, lambda *a: rows.append(a))) == 1 and not p.exists()
    assert rows[0][0] == "block_feed.secret" and "hush" not in str(rows)


# --- the command -----------------------------------------------------------------------------------

@pytest.fixture
def shell(tmp_path, monkeypatch):
    """The command as root on a box whose root is tmp_path, with the credential on its input."""
    at = tmp_path / "swirlgate.toml"
    at.write_text(config.dumps(cfg_of()))
    monkeypatch.setattr(config, "DEFAULT_PATH", at)
    monkeypatch.setattr(cli, "_need_root", lambda cmd: True)
    real = source_secret.set_feed_secret
    monkeypatch.setattr(source_secret, "set_feed_secret", lambda root, *a: real(tmp_path, *a))

    def run(name, text):
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        return cli.main(["block-feed-secret", name])
    return run


def test_the_command_reads_stdin_and_never_repeats_it(shell, tmp_path, capsys):
    assert shell("drop", SECRET + "\n") == 0
    assert (tmp_path / "etc/swirlgate/sources/block_feed/drop.secret").read_text() == SECRET + "\n"
    assert shell("drop", "hush-without-a-user\n") == 2 and shell("nope", SECRET + "\n") == 2
    out = capsys.readouterr()
    assert "hush" not in out.out + out.err and "user:password" in out.err


# --- the fetch -------------------------------------------------------------------------------------

@pytest.fixture
def at(tmp_path):
    return {"cache": tmp_path / "cache", "state": tmp_path / "state.json", "root": tmp_path}


def test_without_a_credential_nothing_is_asked_and_with_one_it_is_due_at_once(tmp_path, at):
    asked = []

    def get(url, authorization=None):
        asked.append(authorization)
        return "203.0.113.0/24\n"
    st = blockfeed.update(cfg_of(), get, now=1000, **at)
    assert asked == [] and "block-feed-secret drop" in st["drop"]["error"]
    source_secret.write(tmp_path, "block_feed", "drop", "basic", SECRET)
    st = blockfeed.update(cfg_of(), get, now=1060, **at)
    assert len(asked) == 1 and asked[0].startswith("Basic ") and st["drop"]["error"] is None
    assert SECRET not in at["state"].read_text() and asked[0] not in at["state"].read_text()


def test_a_changed_credential_or_auth_is_tried_at_once_and_a_same_one_waits(tmp_path, at):
    import os
    asked = []
    get = lambda url, authorization=None: asked.append(authorization) or "203.0.113.0/24\n"  # noqa: E731
    p = source_secret.write(tmp_path, "block_feed", "drop", "bearer", "one")
    os.utime(p, (900, 900))
    blockfeed.update(cfg_of(auth="bearer"), get, now=1000, **at)
    blockfeed.update(cfg_of(auth="bearer"), get, now=1060, **at)
    assert asked == ["Bearer one"]
    p = source_secret.write(tmp_path, "block_feed", "drop", "bearer", "two")
    os.utime(p, (1090, 1090))
    blockfeed.update(cfg_of(auth="bearer"), get, now=1120, **at)
    blockfeed.update(cfg_of(auth="bearer"), get, now=1180, **at)
    assert asked == ["Bearer one", "Bearer two"]
    blockfeed.update(cfg_of(auth=None), get, now=1240, **at)       # the public list again: not due, nothing sent
    assert asked[2:] == []


def test_a_file_edited_by_hand_never_reaches_an_error_text(tmp_path, at):
    p = source_secret.write(tmp_path, "block_feed", "drop", "bearer", "one")
    p.write_text("hush\nhush\n")
    st = blockfeed.update(cfg_of(auth="bearer"), lambda *a: "", now=1000, **at)
    assert st["drop"]["error"] and "hush" not in json.dumps(st)


@pytest.fixture
def servers():
    """Two servers: `/list` wants the credential, `/here` redirects to it, `/away` to the other server. Each keeps the
    Authorization headers it was sent."""
    made = []

    def make(other=None):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                got = self.headers.get("Authorization")
                seen.append((self.path, got))
                to = {"/here": "/list", "/away": other and f"{other}/open"}.get(self.path)
                self.send_response(302 if to else 200 if got or self.path == "/open" else 401)
                if to:
                    self.send_header("Location", to)
                self.end_headers()
                if not to:
                    self.wfile.write(b"203.0.113.0/24\n")

            def log_message(self, *a):
                pass
        s = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        made.append(s)
        return f"http://127.0.0.1:{s.server_port}", seen
    yield make
    for s in made:
        s.shutdown()
        s.server_close()


def test_the_header_goes_to_the_feeds_server_and_to_no_other(servers):
    away, away_seen = servers()
    here, seen = servers(away)
    assert "203.0.113.0/24" in blockfeed.fetch(f"{here}/list", "Bearer t0ken")
    assert "203.0.113.0/24" in blockfeed.fetch(f"{here}/here", "Bearer t0ken")
    assert seen == [("/list", "Bearer t0ken"), ("/here", "Bearer t0ken"), ("/list", "Bearer t0ken")]
    assert "203.0.113.0/24" in blockfeed.fetch(f"{here}/away", "Bearer t0ken")
    assert away_seen == [("/open", None)]
    with pytest.raises(Exception, match="401"):
        blockfeed.fetch(f"{here}/list")

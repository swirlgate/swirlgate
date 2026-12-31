"""The console reads a configuration text into an object once and keeps the answer by the text itself. What a page
shows is what the two files say at that moment: an edit, an apply, a rollback or a refused form is seen by the very
next read, and no reader is ever handed an object another one may change."""
import builtins
import collections
import os
import tomllib
from concurrent.futures import ThreadPoolExecutor

import pytest

from swirlgate import baseline, config, mcp
from tests.web_util import env  # noqa: F401


@pytest.fixture
def parsed(monkeypatch):
    """How often each text was parsed."""
    seen = collections.Counter()
    real = config.loads

    def loads(text):
        seen[text] += 1
        return real(text)
    monkeypatch.setattr(config, "loads", loads)
    return seen


def rename(text: str, name: str) -> str:
    cfg, errors = config.loads(text)
    assert errors == []
    cfg.system.hostname = name
    return config.dumps(cfg)


# --- how often -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/ports", "/networks", "/firewall", "/dns", "/changes", "/multiwan",
                                  "/firewall/canary", "/traffic", "/devices", "/brain", "/welcome"])
def test_a_page_parses_each_text_at_most_once(env, parsed, monkeypatch, path):
    """Both files are new to the console here, and the request comes under the box's own name, so the Host check reads
    them too."""
    client, _, stage, _, running = env
    running.write_text(rename(running.read_text(), "edge-one"))
    stage.write_text(rename(running.read_text(), "edge-two"))
    monkeypatch.delenv("SWIRLGATE_CONSOLE_ANY_HOST")
    parsed.clear()
    r = client.get(path, headers={"host": "edge-two.local"})
    assert r.status_code == 200
    assert parsed and set(parsed.values()) == {1}
    parsed.clear()
    assert client.get(path, headers={"host": "edge-two.local"}).status_code == 200
    assert not parsed                                    # the same texts again: nothing to work out


def test_a_form_that_stages_a_change_parses_each_text_at_most_once(env, parsed):
    client, csrf, stage, _, running = env
    running.write_text(rename(running.read_text(), "edge-one"))
    parsed.clear()
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"}, follow_redirects=False)
    assert r.status_code == 303 and stage.has_changes()
    assert parsed and set(parsed.values()) == {1}


def test_a_tool_call_parses_the_running_configuration_once(env, parsed):
    _, _, stage, _, running = env
    running.write_text(rename(running.read_text(), "edge-one"))
    parsed.clear()
    ctx = mcp.Context(running_text=stage.running_text, priv=stage.priv, sys_root=stage.state, loads=stage.loads)
    assert [ctx.running().system.hostname for _ in range(3)] == ["edge-one"] * 3
    assert set(parsed.values()) == {1}


# --- never another configuration than the files' -------------------------------------------------------------------

def test_an_edit_is_seen_by_the_next_read_and_not_before(env):
    client, _, stage, _, _ = env
    cfg, _ = stage.load()
    before = cfg.system.hostname
    cfg.system.hostname = "edge-two"
    assert stage.load()[0].system.hostname == before     # changed in hand, not staged
    stage.save(cfg)
    assert stage.load()[0].system.hostname == "edge-two" and stage.has_changes()
    assert "edge-two" in client.get("/general").text
    cfg.system.hostname = "edge-three"                   # the object that was saved is still the editor's own
    assert stage.load()[0].system.hostname == "edge-two"


def test_what_a_refused_form_did_to_its_configuration_stays_in_that_request(env):
    client, csrf, stage, _, _ = env
    before = client.get("/ports").text
    r = client.post("/ports/vlans/add", data={"csrf": csrf, "name": "v77", "port": "nosuchport", "id": "77"},
                    follow_redirects=False)
    assert r.status_code == 400
    assert not stage.staged_path.exists() and all(v.name != "v77" for v in stage.load()[0].vlans)
    assert client.get("/ports").text == before


def test_two_readers_share_nothing(env):
    _, _, stage, _, running = env
    text = running.read_text() + '\n[suricata]\nenabled = true\ndisable = [2000001]\n[nosuchsection]\nx = 1\n'
    fresh, wrong = config.loads(text)
    assert wrong
    for _ in range(2):
        cfg, errors = stage.loads(text)
        assert cfg == fresh and errors == wrong and cfg.normalised == fresh.normalised and cfg.retired == fresh.retired
        cfg.networks[0].name = "other"
        cfg.networks[0].ports.append("other")
        cfg.zones.clear()
        cfg.extra["suricata"]["disable"].append(1)
        cfg.normalised.append("other")
        errors[0].path = "other"
        errors.clear()


def test_a_running_file_replaced_under_the_console_is_seen_at_once(env):
    """The replacement has the size and the time of the file it replaces: only the text tells them apart."""
    client, _, stage, _, running = env
    first = rename(running.read_text(), "edge-one")
    second = first.replace("edge-one", "edge-two")
    running.write_text(first)
    st = running.stat()

    def put(text):
        new = running.with_suffix(".new")
        new.write_text(text)
        os.utime(new, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(new, running)
        assert (running.stat().st_mtime_ns, running.stat().st_size) == (st.st_mtime_ns, st.st_size)

    for text, name in ((first, "edge-one"), (second, "edge-two"), (first, "edge-one")):      # an apply, then a rollback
        put(text)
        assert stage.load_running()[0].system.hostname == stage.load()[0].system.hostname == name
        assert name in client.get("/general").text
    stage.write_text(first)
    assert not stage.has_changes() and not stage.moved()
    put(second)
    assert stage.has_changes()
    stage.write_text(first.replace("edge-one", "edge-six"))
    assert stage.moved()                                 # the copy was started from the first one
    put(first)
    assert stage.has_changes() and not stage.moved()


def test_readers_and_an_editor_at_the_same_time(env):
    """Each reader changes what it was given; every one of them still reads one of the two texts whole."""
    _, _, stage, _, running = env
    texts = {name: rename(running.read_text(), name) for name in ("edge-one", "edge-two")}
    count = len(config.loads(running.read_text())[0].networks)

    def read(i):
        name = ("edge-one", "edge-two")[i % 2]
        cfg, errors = stage.loads(texts[name])
        ok = errors == [] and cfg.system.hostname == name and len(cfg.networks) == count
        cfg.system.hostname = "other"
        cfg.networks.pop()
        return ok
    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(read, range(200)))


# --- errors are part of the answer ---------------------------------------------------------------------------------

def test_a_file_that_is_not_toml_is_refused_every_time(env):
    _, _, stage, _, running = env
    good = running.read_text()
    running.write_text("[[port]\nnot toml")
    said = set()
    for _ in range(3):
        for read in (stage.load, stage.load_running):
            with pytest.raises(tomllib.TOMLDecodeError) as e:
                read()
            said.add(str(e.value))
    assert len(said) == 1
    running.write_text(good)
    assert stage.load()[1] == []


def test_a_file_with_errors_reports_them_every_time(env):
    client, _, stage, _, running = env
    stage.write_text(running.read_text() + "\n[nosuchsection]\nx = 1\n")
    for _ in range(3):
        assert [e.path for e in stage.load()[1]] == ["nosuchsection"]
        assert "nosuchsection" in client.get("/changes").text


def test_the_time_zone_is_judged_by_the_box_as_it_is_now(env, monkeypatch):
    """Whether a zone exists is a file of the box and not a word of the configuration: the same text is right or wrong
    with it."""
    _, _, stage, _, running = env
    cfg, _ = config.loads(running.read_text())
    cfg.system.timezone = "Europe/Berlin"
    text = config.dumps(cfg)
    for there in (True, False, False, True, True):
        monkeypatch.setattr(config, "zone_ok", lambda name, root=None, there=there: there)
        assert [e.path for e in stage.loads(text)[1]] == ([] if there else ["system.timezone"])


def test_parsing_looks_at_nothing_of_the_box_but_the_time_zone(env, monkeypatch):
    """The console keeps the answer by the text. A check that asked the box for anything else would be answered with
    what the box was like when the text was first read."""
    _, _, stage, _, running = env
    cfg, _ = config.loads(running.read_text())            # what it imports is imported now
    cfg.system.timezone = "Europe/Berlin"
    text = config.dumps(cfg)
    asked = []

    def watch(module, name):
        real = getattr(module, name)

        def looked(path, *a, **k):
            asked.append(str(path))
            return real(path, *a, **k)
        monkeypatch.setattr(module, name, looked)
    for module, name in ((os, "stat"), (os, "lstat"), (os, "listdir"), (os, "scandir"), (os, "open"), (builtins, "open")):
        watch(module, name)
    config.loads(text)
    monkeypatch.undo()
    assert set(asked) <= {"/usr/share/zoneinfo/Europe/Berlin"}


# --- the written form ----------------------------------------------------------------------------------------------

def test_the_written_form_is_the_one_of_the_text(env):
    _, _, stage, _, running = env
    text = running.read_text()
    for t in (text, "# a comment\n" + text, "[[port]\nnot toml", ""):
        assert stage.canonical(t) == stage.canonical(t) == baseline.canonical(t)

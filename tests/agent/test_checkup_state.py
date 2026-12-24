"""New versus known across runs, 'Resolved', the first run after pairing, the state file."""
import json
import stat

from test_checkup_rules import results
from swirlagent import checkup
from swirlagent.checkup import Checkup, Finding


def box(**changes):
    from agent_fakes import FakeTools
    return checkup.run(FakeTools(results(**changes)))


def reboot(d):
    d["reboot_required"] = True


def test_the_first_run_counts_everything_as_new(tmp_path):
    c = box(updates=reboot)
    d = checkup.compare(c, checkup.load_known(tmp_path / "checkup.json"))
    assert d.first and [f.code for f in d.new] == ["updates.reboot"] and d.resolved == []


def test_a_known_finding_is_not_new_and_a_new_one_is(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(box(updates=reboot), p)
    d = checkup.compare(box(updates=lambda x: x.update(reboot_required=True, pending=1, security=1)), checkup.load_known(p))
    assert not d.first and [f.code for f in d.new] == ["updates.security"] and d.resolved == []


def test_a_finding_that_got_worse_is_new_again(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(box(storage=lambda d: d["filesystems"][0].update(used_pct=88.0)), p)
    d = checkup.compare(box(storage=lambda d: d["filesystems"][0].update(used_pct=96.0)), checkup.load_known(p))
    assert [f.code for f in d.new] == ["storage./"] and d.new[0].severity == "urgent"
    d = checkup.compare(box(storage=lambda d: d["filesystems"][0].update(used_pct=86.0)),
                        checkup.load_known(p))                               # better: not new
    assert d.new == []


def test_what_disappeared_is_resolved_once(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(box(updates=reboot), p)
    d = checkup.compare(box(), checkup.load_known(p))
    assert d.resolved == ["A reboot is needed"] and d.new == []
    checkup.save_known(box(), p)
    assert checkup.compare(box(), checkup.load_known(p)).resolved == []


def test_a_missing_or_corrupt_state_file_is_a_first_run(tmp_path):
    p = tmp_path / "checkup.json"
    assert checkup.load_known(p) is None
    for text in ("", "{", "[]", '{"findings": 3}', '{"findings": {"a": {"severity": "loud", "title": "t"}}}',
                 '{"findings": {"a": "x"}}', '{"findings": {"a": {"severity": "warn", "title": 4}}}'):
        p.write_text(text)
        assert checkup.load_known(p) is None, text
    assert checkup.compare(box(updates=reboot), checkup.load_known(p)).first


def test_the_state_file_is_written_atomically_with_a_group_readable_mode(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(box(updates=reboot), p, now=1_795_000_000)
    data = json.loads(p.read_text())
    assert data["at"] == 1_795_000_000 and data["findings"]["updates.reboot"]["severity"] == "warn"
    assert stat.S_IMODE(p.stat().st_mode) == 0o640 and [f.name for f in tmp_path.iterdir()] == ["checkup.json"]
    assert "detail" not in p.read_text()             # only codes, severities and titles: no device text


def test_an_empty_run_is_remembered_as_empty(tmp_path):
    p = tmp_path / "checkup.json"
    checkup.save_known(Checkup([]), p)
    assert checkup.load_known(p) == {}
    assert not checkup.compare(Checkup([Finding("info", "x", "t")]), {}).first


# --- a source that could not be read keeps its findings ----------------------------------

def test_a_refused_read_keeps_the_last_findings_of_that_source_not_resolved_and_not_new_next_time(tmp_path):
    from agent_fakes import FakeTools
    from swirlagent.channel import ToolRefused
    p = tmp_path / "checkup.json"
    checkup.save_known(box(updates=reboot), p)
    refused = results(updates=reboot)
    refused["updates"] = ToolRefused("tool 'updates' needs the group 'health'")
    c = checkup.run(FakeTools(refused))
    assert c.unread == {"updates": "tool 'updates' needs the group 'health'"} and not c.nothing_read
    d = checkup.compare(c, checkup.load_known(p))
    assert d.resolved == [] and d.kept == ["A reboot is needed"]
    assert [f.code for f in d.new] == ["read.updates"]                  # the note that it could not read
    checkup.save_known(c, p, keep=checkup.kept(c, checkup.load_known(p)))
    assert "updates.reboot" in checkup.load_known(p)                    # remembered for the next run ...
    d = checkup.compare(box(updates=reboot), checkup.load_known(p))
    assert d.new == [] and "A reboot is needed" not in d.resolved      # ... so it is not news when read again


def test_every_read_refused_tells_nothing_and_keeps_the_file(tmp_path, monkeypatch):
    from agent_fakes import FakeTools
    from swirlagent.channel import ToolRefused
    p = tmp_path / "checkup.json"
    checkup.save_known(box(updates=reboot), p)
    before = p.read_text()
    offline = FakeTools({t: ToolRefused("the brain is offline") for t in checkup.TOOLS})
    c, d = checkup.cycle(offline, state_path=p)
    assert c.nothing_read and d.resolved == [] and d.new == [] and d.told is None
    assert [t for t, _ in offline.calls] == list(checkup.TOOLS)          # no report, no notify
    assert p.read_text() == before


def test_the_source_of_a_code():
    assert checkup.source_of("service.ssh") == "services" and checkup.source_of("storage./") == "storage"
    assert checkup.source_of("brain.sudo") is None and checkup.source_of("read.updates") is None
    assert set(checkup.PREFIX) == set(checkup.TOOLS)

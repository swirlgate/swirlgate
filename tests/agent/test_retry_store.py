"""The retry store: a refusal that replaces an entry of another target or kind says so; a ChannelDown at a
retry's due moment keeps the entry; a non-finite number in a stored book loses only that field, never the book.
Addresses and MACs are invented."""
from __future__ import annotations

import json

import pytest
from test_decision_table import MAC, NOW, SRC

from swirlagent import defense, incidents, reports
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.signals import Signal

LIMIT = ("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
         "the next is possible in 2 min")


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Refusing:
    def call(self, tool, args=None):
        raise ToolRefused(LIMIT)


def test_a_refusal_that_replaces_an_entry_of_another_target_says_so(quiet):
    d = defense.Defense()
    inc = incidents.Incident("20251118-001", SRC, NOW, NOW)
    d._execute(Refusing(), inc, defense.Decision(defense.Proposal("isolate_device", MAC, 30, "x")), NOW, by="model")
    other = "02:00:5e:00:53:99"
    d._execute(Refusing(), inc, defense.Decision(defense.Proposal("isolate_device", other, 30, "x")), NOW + 5,
               by="model")
    assert d.retries[inc.id]["target"] == other
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["replaced"]


def test_the_same_target_again_is_no_replacement(quiet):
    d = defense.Defense()
    inc = incidents.Incident("20251118-001", SRC, NOW, NOW)
    for k in range(2):
        d._execute(Refusing(), inc, defense.Decision(defense.Proposal("isolate_device", MAC, 30, "x")), NOW + k,
                   by="model")
    assert [e for e, k in quiet if e == "rule_retry_dropped"] == []


def test_a_channel_down_at_the_due_moment_keeps_the_retry(quiet):
    book = incidents.Book()
    [inc] = book.add([Signal("ids.severe", SRC, 5, {"sids": [1], "count": 3, "targets": ["192.168.10.131"]},
                             at=NOW)], NOW)
    d = defense.Defense()
    d.retries = book.retries
    d.retries[inc.id] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x", "by": "rule",
                         "at": NOW + 120, "tries": 1, "refused_at": NOW}

    class Down:
        def tools(self):
            return [{"name": "isolate_device"}, {"name": "actions"}]

        def call(self, tool, args=None):
            raise ChannelDown("the firewall is not answering")
    with pytest.raises(ChannelDown):
        d.retry_rules(Down(), book, NOW + 121)
    assert inc.id in d.retries                          # still there: the next round runs it

    class Up:
        def tools(self):
            return [{"name": "isolate_device"}, {"name": "actions"}]

        def call(self, tool, args=None):
            return {"live": [], "recent": []} if tool == "actions" else {"id": 9}
    d.retry_rules(Up(), book, NOW + 150)
    assert inc.id not in d.retries and any(a.get("id") == 9 for a in inc.acted)


def _saved(tmp_path, patch):
    b = incidents.Book()
    b.add([Signal("ids.severe", SRC, 5, {"sids": [1], "count": 3, "targets": ["192.168.10.131"]}, at=NOW)], NOW + 1)
    b.person_mode_at = NOW + 2
    b.retries["20251118-001"] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "r",
                                 "by": "model", "at": 1.0, "tries": 1, "refused_at": 1.0}
    data = b.as_dict()
    patch(data)
    path = tmp_path / "book.json"
    path.write_text(json.dumps(data))                   # (json writes NaN as a bare NaN, as Python reads it back)
    return incidents.Book.load(path)


def test_a_nan_tries_in_a_stored_retry_loses_only_that_entry(tmp_path):
    book = _saved(tmp_path, lambda d: d["retries"]["20251118-001"].__setitem__("tries", float("nan")))
    assert len(book.incidents) == 1 and book.person_mode_at == NOW + 2 and book.retries == {}


def test_a_nan_fw_offset_loses_only_that_field(tmp_path):
    book = _saved(tmp_path, lambda d: d.__setitem__("fw_offset", float("nan")))
    assert len(book.incidents) == 1 and book.person_mode_at == NOW + 2 and book.fw_offset is None


# --- the checkup's mode note, the owner's text vs the model's input -----------------------------------

def test_the_mode_note_quotes_for_the_owner_and_fences_for_the_model():
    from swirlagent import checkup
    [f] = checkup._mode({"mode": "defense", "since": "2026-12-02T09:00:00Z", "by": "brain:alpha-brain",
                         "reason": "20251202-004: rule: severe IDS alerts at a protected host"})
    assert "<untrusted>" not in f.detail and '"brain:alpha-brain"' in f.detail and 'why: "20251202-004' in f.detail
    c = checkup.Checkup([f])
    [m] = c.as_packet()["findings"]
    assert "<untrusted>brain:alpha-brain</untrusted>" in m["detail"] and "model_detail" not in m


def test_an_odd_doctor_check_name_is_quoted_for_the_owner_fenced_for_the_model():
    from swirlagent import checkup
    [f] = checkup._doctor({"checks": [{"level": "warn", "name": "Odd Name <x>", "detail": "d", "fix": ""}]})
    assert "<untrusted>" not in f.detail and "<untrusted>" in checkup.Checkup([f]).as_packet()["findings"][0]["detail"]

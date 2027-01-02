"""The evidence line when part of an incident's evidence is another device's (isolated) and part is newer: recorded at the
verdict, read by the triage, the digest and the incident report. Addresses and MACs are invented."""
import pytest
from pipeline_fakes import ANSWER, Chan, MS, Scripted

from swirlagent import defense, device, digest, incident_report, triage
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.168.10.50"
MAC_A, MAC_B = "02:00:5e:00:53:a1", "02:00:5e:00:53:b2"
SINCE = NOW + 100.0


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    for name in ("_NOTED", "_READ_AT", "_UNANSWERED", "_CONFLICT"):
        monkeypatch.setattr(device, name, {})


def mixed(old_at=NOW + 50.0, new_at=NOW + 300.0):
    book = Book()
    [i] = book.add([Signal("ids.severe", HOST, 5, {"sids": [2019232], "count": 3, "targets": ["192.168.10.70"]}, at=old_at),
                    Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": ["192.168.10.70"]}, at=new_at)],
                   NOW + 400)
    return book, i


def firewall():
    """A's isolation (action 7) flushed the address; B answers on it now (the neighbour table)."""
    return granted(Chan({"leases": {"leases": []},
                         "neighbours": {"neighbours": [{"address": HOST, "mac": MAC_B}],
                                        "isolated": {"action": 7, "mac": MAC_A, "since": SINCE, "until": SINCE + 900}},
                         "actions": {"live": [{"id": 7, "kind": "isolate_device", "target": MAC_A, "created_at": SINCE}]},
                         "isolate_device": {"id": 9}}))


def granted(ch):
    ch.listed = [{"name": n, "description": n, "schema": {"type": "object"}}
                 for n in ("leases", "neighbours", "actions", "isolate_device", "report", "notify", "mode_set")]
    return ch


def verdict_for(target):
    return {**ANSWER, "mode": "stay",
            "actions": [{"kind": "isolate_device", "target": target, "minutes": 30, "reason": "attacking"}]}


def test_a_verdict_on_a_mixed_incident_records_the_split_and_the_reports_read_it():
    book, i = mixed()
    ch = firewall()
    defense.Defense().act_on_verdict(ch, i, verdict_for(MAC_B), "defense", NOW + 410)
    assert i.split == {"mac": MAC_A, "action": 7, "since": SINCE, "now": MAC_B, "old": ["ids.severe"], "new": ["ids.spread"]}
    line = defense.evidence_of(i)
    assert MAC_A in line and "(ids.severe)" in line and "(ids.spread)" in line
    assert incident_report.packet(i, NOW + 500)["incident"]["evidence_of"] == line
    assert triage.packet(i, firewall(), "defense")["incident"]["evidence_of"] == line


def test_a_later_look_with_nothing_to_split_clears_it():
    book, i = mixed()
    defense.Defense().act_on_verdict(firewall(), i, verdict_for(MAC_B), "defense", NOW + 410)
    assert i.split is not None
    bare = granted(Chan({"leases": {"leases": []}, "neighbours": {"neighbours": [{"address": HOST, "mac": MAC_B}]},
                         "actions": {"live": []}, "isolate_device": {"id": 10}}))
    defense.Defense().act_on_verdict(bare, i, verdict_for(MAC_B), "defense", NOW + 420)
    assert i.split is None and defense.evidence_of(i) is None


def test_an_incident_all_of_whose_evidence_is_newer_has_no_split():
    book, i = mixed(NOW + 200.0, NOW + 300.0)
    defense.Defense().act_on_verdict(firewall(), i, verdict_for(MAC_B), "defense", NOW + 410)
    assert i.split is None


def test_a_verdict_with_no_isolate_asks_nothing_and_records_nothing():
    book, i = mixed()
    ch = firewall()
    defense.Defense().act_on_verdict(ch, i, {**ANSWER, "mode": "stay", "actions": []}, "defense", NOW + 410)
    assert i.split is None and "neighbours" not in ch.names()


def test_the_split_survives_a_restart_and_a_damaged_one_is_dropped(tmp_path):
    import json
    book, i = mixed()
    i.split = {"mac": MAC_A, "action": 7, "since": SINCE, "now": MAC_B, "old": ["ids.severe"], "new": ["ids.spread"]}
    path = tmp_path / "incidents.json"
    book.save(path)
    assert Book.load(path).incidents[i.id].split == i.split
    data = json.loads(path.read_text())
    for bad in ("x", {"mac": 5}, {"mac": MAC_A, "action": 0, "since": 1, "old": [], "new": []},
                {"mac": MAC_A, "action": 7, "since": "x", "old": [], "new": []}, None):
        data["incidents"][0]["split"] = bad
        path.write_text(json.dumps(data))
        assert Book.load(path).incidents[i.id].split is None, bad
    del data["incidents"][0]["split"]
    path.write_text(json.dumps(data))
    assert Book.load(path).incidents[i.id].split is None             # none kept


def test_the_triage_packet_carries_the_ruling_line_from_the_record():
    book, i = mixed(NOW + 50.0, NOW + 60.0)
    i.not_done = [{"kind": "isolate_device", "target": HOST, "minutes": 30, "why": "x",
                   "other": {"mac": MAC_A, "action": 7, "since": SINCE, "now": MAC_B}}]
    line = triage.packet(i, Chan({"leases": {"leases": []}, "actions": {"live": []}}), "defense")["incident"]["evidence_of"]
    assert "isolated by action 7" in line and "never name it as the sender" in line


def test_the_triage_packet_has_no_line_when_there_is_nothing_to_say():
    book, i = mixed()
    assert "evidence_of" not in triage.packet(i, Chan({"leases": {"leases": []}, "actions": {"live": []}}), "defense")["incident"]


def test_the_triage_prompt_says_how_to_read_the_line():
    from pathlib import Path
    text = (Path(triage.__file__).parent / "prompts" / "triage.md").read_text()
    assert "`evidence_of` (when present)" in text and "never the isolated device as the sender of the rest" in text


def test_the_digest_row_of_a_split_incident_carries_the_line(tmp_path):
    book, i = mixed()
    i.split = {"mac": MAC_A, "action": 7, "since": SINCE, "now": MAC_B, "old": ["ids.severe"], "new": ["ids.spread"]}
    i.verdict = {"verdict": "real", "severity": "warn"}
    [row] = digest.told_incidents(NOW + 500, book)
    assert row["evidence_of"] == defense.evidence_of(i)


def test_a_look_again_through_the_pipeline_shows_the_model_the_line():
    """The first look's verdict recorded the split; the second look's packet (what the model reads) has it."""
    seen = []

    class Reads(Scripted):
        def chat(self, messages, tools, **kw):
            seen.append(messages[1]["text"])
            return super().chat(messages, tools, **kw)

    book, i = mixed()
    i.split = {"mac": MAC_A, "action": 7, "since": SINCE, "now": MAC_B, "old": ["ids.severe"], "new": ["ids.spread"]}
    p = Pipeline(MS(Reads({**ANSWER, "mode": "stay", "actions": []}), True), book=book, save=False)
    ch = granted(Chan({"leases": {"leases": []}, "neighbours": {"neighbours": []}, "actions": {"live": []}}))
    p._one(ch, i, "monitoring", NOW + 410)
    assert seen and "Part of the evidence (ids.severe)" in seen[0]

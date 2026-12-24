"""A change on trial whose record cannot be read is not the same as no change on trial."""
import pytest

from swirlgate import apply, notify
from tests.test_apply import OTHER, FakeModule, Runner
from tests.test_confirmed_basis import make, unreadable

MODS = [FakeModule()]


@pytest.fixture(autouse=True)
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: out.append(a) or True)
    return out


def test_an_unreadable_trial_record_is_not_taken_for_no_trial(tmp_path, monkeypatch, sent):
    p = make(tmp_path, OTHER, history=[])             # edited in place and applied: /etc holds the trial text
    apply.apply(OTHER, p, Runner(), modules=MODS)
    assert not p.confirmed.exists()
    with monkeypatch.context() as m:
        unreadable(m, p.pending)
        with pytest.raises(apply.NothingProven):
            apply.rollback(p, Runner(), modules=MODS)
    assert not p.confirmed.exists() and apply.read_state(p)["state"] == "pending"
    assert p.running.read_text() == OTHER


def test_a_boot_does_not_adopt_a_trial_whose_record_cannot_be_read(tmp_path, monkeypatch, sent):
    p = make(tmp_path, OTHER, history=[])
    apply.apply(OTHER, p, Runner(), modules=MODS)
    with monkeypatch.context() as m:
        unreadable(m, p.pending)
        apply.boot_state(p, Runner(), MODS)
    assert not p.confirmed.exists() and apply.newest_history(p) is None
    assert apply.read_state(p)["state"] == "pending" and apply.read_state(p)["unsettled"]

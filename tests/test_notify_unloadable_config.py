"""The notification sender must still find its channels when the configuration in /etc does not load: the message
that says so is the one the owner most needs."""
import json
from pathlib import Path

from swirlgate import notify
from swirlgate.apply import Paths

CHAN_A = '[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "-100200300"\n'
CHAN_B = '[[notify]]\nname = "hook"\nkind = "webhook"\nurl = "https://hooks.example.net/h"\n'
BAD = '\n[system]\nflux_capacitor = true\n'            # a key this version does not know


def box(tmp_path: Path, etc: str, history: dict[str, str], used: str | None = None) -> Paths:
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(etc)
    p.history.mkdir(parents=True)
    for name, text in history.items():
        (p.history / name).write_text(text)
    if used is not None:
        p.state_file.write_text(json.dumps({"state": "idle", "boot_fallback": {"used": used}}))
    return p


def names(cfg):
    return sorted(c.name for c in cfg.notify)


def test_a_config_that_loads_is_used_as_it_is(tmp_path):
    box(tmp_path, CHAN_A, {"20251101-100000.toml": CHAN_B})
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["phone"] and source == "the configuration"


def test_the_fallback_the_box_runs_wins_over_the_file_in_etc(tmp_path):
    box(tmp_path, CHAN_A + CHAN_B + BAD,
        {"20251101-100000.toml": CHAN_B, "20251102-100000.toml": CHAN_A}, used="20251101-100000.toml")
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["hook"] and "20251101-100000.toml" in source


def test_without_a_record_the_newest_confirmed_entry_that_loads_is_used(tmp_path):
    box(tmp_path, CHAN_A + BAD,
        {"20251101-100000.toml": CHAN_B, "20251102-100000.toml": CHAN_A + BAD, "20251103-100000.toml": CHAN_A})
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["phone"] and "20251103-100000.toml" in source


def test_with_no_history_the_channels_are_read_from_the_file_one_by_one(tmp_path):
    broken = CHAN_A + CHAN_B + '[[notify]]\nname = "bad name!"\nkind = "telegram"\nchat = "x"\n' + BAD
    box(tmp_path, broken, {})
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["hook", "phone"] and "channels" in source


def test_a_channel_that_is_in_none_of_them_is_never_used(tmp_path):
    box(tmp_path, "[[notify]\nnot toml", {"20251101-100000.toml": BAD})
    cfg, source = notify.sender_config(tmp_path)
    assert cfg is None and "nothing" not in source and source


def test_a_file_that_is_not_toml_still_falls_back_to_the_history(tmp_path):
    box(tmp_path, "[[notify]\nnot toml", {"20251101-100000.toml": CHAN_B})
    assert names(notify.sender_config(tmp_path)[0]) == ["hook"]


def test_the_command_sends_with_the_fallback_channels_instead_of_refusing(tmp_path, monkeypatch, capsys):
    box(tmp_path, CHAN_A + BAD, {"20251101-100000.toml": CHAN_B})
    seen = []
    monkeypatch.setattr(notify, "sender_config", lambda root=Path("/"), _real=notify.sender_config: _real(tmp_path))
    monkeypatch.setattr(notify, "send", lambda cfg: seen.append(names(cfg)))
    assert notify.main(["send"]) == 0
    assert seen == [["hook"]] and "cannot be read" in capsys.readouterr().err


def test_the_command_sends_nothing_and_does_not_fail_when_there_is_nothing_to_send_with(tmp_path, monkeypatch, capsys):
    box(tmp_path, BAD, {})
    monkeypatch.setattr(notify, "sender_config", lambda root=Path("/"), _real=notify.sender_config: _real(tmp_path))
    monkeypatch.setattr(notify, "send", lambda cfg: (_ for _ in ()).throw(AssertionError("sent")))
    assert notify.main(["send"]) == 0
    assert "nothing sent" in capsys.readouterr().err


def test_a_missing_file_does_not_hide_the_channels_of_the_history(tmp_path):
    p = box(tmp_path, CHAN_A, {"20251101-100000.toml": CHAN_B})
    p.running.unlink()
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["hook"] and "20251101-100000.toml" in source


def test_an_empty_file_does_not_hide_the_channels_of_the_history(tmp_path):
    box(tmp_path, "  \n", {"20251101-100000.toml": CHAN_B})
    cfg, source = notify.sender_config(tmp_path)
    assert names(cfg) == ["hook"] and "20251101-100000.toml" in source


def test_a_box_that_never_had_a_configuration_has_no_channels_and_no_complaint(tmp_path):
    p = box(tmp_path, "", {})
    p.running.unlink()
    cfg, source = notify.sender_config(tmp_path)
    assert cfg is not None and names(cfg) == [] and source == "the configuration"

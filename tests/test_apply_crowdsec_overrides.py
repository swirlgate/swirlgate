"""With [crowdsec] off an apply removes the two `.local` overrides swirlgate wrote, and only those: a file an
owner wrote at the same path stays, and the journal says so."""

import pytest

from swirlgate import apply
from swirlgate.apply import Paths
from swirlgate.modules import crowdsec

FILES = (crowdsec.LOCAL, crowdsec.BOUNCER_LOCAL)


def put(paths, path, text):
    real = paths.real(path)
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text(text)
    return real


@pytest.mark.parametrize("path", FILES)
def test_an_owners_override_is_not_deleted(tmp_path, capsys, path):
    paths = Paths(tmp_path)
    real = put(paths, path, "api:\n  server:\n    listen_uri: 127.0.0.1:8081\n")
    changed, removed = apply.install({}, paths)
    assert real.read_text().startswith("api:") and removed == set()
    assert f"{path} was not written by swirlgate" in capsys.readouterr().err


@pytest.mark.parametrize("path", FILES)
def test_a_file_swirlgate_wrote_is_removed_when_crowdsec_goes(tmp_path, capsys, path):
    paths = Paths(tmp_path)
    real = put(paths, path, crowdsec.HEADER + "x: 1\n")
    _, removed = apply.install({}, paths)
    assert not real.exists() and removed == {path}
    assert "was not written by swirlgate" not in capsys.readouterr().err


def test_an_unreadable_override_is_left_alone(tmp_path):
    paths = Paths(tmp_path)
    real = put(paths, crowdsec.LOCAL, "")
    real.write_bytes(b"\xff\xfe not text")
    apply.install({}, paths)
    assert real.exists()


def test_a_rendered_override_is_still_written_over_the_one_it_replaces(tmp_path):
    paths = Paths(tmp_path)
    put(paths, crowdsec.LOCAL, crowdsec.HEADER + "old: 1\n")
    changed, _ = apply.install({crowdsec.LOCAL: crowdsec.HEADER + "new: 1\n"}, paths)
    assert changed == {crowdsec.LOCAL} and paths.real(crowdsec.LOCAL).read_text().endswith("new: 1\n")

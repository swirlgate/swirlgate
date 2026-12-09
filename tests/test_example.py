"""The example a stranger gets (examples/example.toml): it must stand on its own.

packaging/build-deb.sh installs it as /usr/share/doc/swirlgate/example.toml, so it is a config someone
really copies, not a sketch: it loads with no errors, every module renders it without an exception,
and it carries none of the values that belong to one person's network (the product rule: no one's
own addresses or names in examples, defaults or fixtures; the grep below runs as a test).
"""
import re
from pathlib import Path

import pytest

from swirlgate import apply, config

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "example.toml"

# Values that belong to one person's network.
HOME = re.compile(r"192\.168\.0\.|nas\.lan", re.I)


@pytest.fixture
def example() -> config.Config:
    cfg, errors = config.load(EXAMPLE)
    assert errors == []
    return cfg


def test_example_loads_with_no_errors():
    _, errors = config.load(EXAMPLE)
    assert errors == []


def test_example_renders_through_every_module(example):
    files, owner = apply.render(example)      # config.validate + every module's validate/render
    assert files
    assert {m.name for m in owner.values()} >= {"network", "firewall", "dhcp"}
    for path, text in files.items():
        assert text, f"{path} rendered empty"  # apply refuses an empty file, so render must not make one


def test_example_has_no_home_values():
    assert not HOME.search(EXAMPLE.read_text())

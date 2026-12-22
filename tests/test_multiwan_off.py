"""A box without a [multiwan] section renders exactly the files it rendered before the feature existed: one uplink,
and also several uplinks that were never told to balance."""
import json

import pytest

from tests import multiwan_off_cases as cases

EXPECTED = json.loads(cases.FIXTURE.read_text())


@pytest.fixture(scope="module")
def current():
    return cases.snapshot()


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_rendered_file_is_unchanged(current, name):
    assert current[name] == EXPECTED[name]


def test_the_fixture_covers_the_example_configs_and_two_uplink_boxes():
    assert {"reference", "example", "two-dhcp", "pppoe-and-dhcp", "static-and-dhcp"} <= set(EXPECTED)

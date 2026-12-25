"""What the console asks of a password: long enough, and not one or two characters repeated."""
import pytest

from swirlgate import passwords


@pytest.mark.parametrize("password", ["short", "a" * 9, ""])
def test_a_short_password_is_refused(password):
    assert passwords.check_strength(password) == "Use at least 10 characters."


@pytest.mark.parametrize("password", ["a" * 10, "1212121212", "abcabcabcabc", " " * 40])
def test_a_long_password_of_a_few_repeated_characters_is_refused(password):
    assert passwords.check_strength(password) == "Use at least 4 different characters."


@pytest.mark.parametrize("password", ["abcdabcdab", "correct horse battery", "0123456789", "ğüşiöçğüşiöç"])
def test_a_long_password_of_different_characters_is_accepted(password):
    assert passwords.check_strength(password) is None

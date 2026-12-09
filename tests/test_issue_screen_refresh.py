"""Pairing from scratch: the box's own screen (the console address, the console key a brain pairs with, the
setup code) is written again by a path unit when the running config is replaced or the setup code goes, so it never
shows a stale LAN port or a used setup code. postinst enables and starts the unit, a remove disables it."""
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_the_issue_path_unit_watches_the_config_and_the_setup_code():
    text = (REPO / "packaging/systemd/swirlgate-issue.path").read_text()
    assert "PathChanged=/etc/swirlgate/swirlgate.toml" in text
    assert "PathChanged=/var/lib/swirlgate/console/setup-code" in text
    assert "Unit=swirlgate-issue.service" in text and "WantedBy=multi-user.target" in text


def test_postinst_enables_and_starts_it_and_a_remove_disables_it():
    post = (REPO / "packaging/debian/postinst").read_text()
    assert "systemctl enable swirlgate-issue.path" in post and "systemctl start swirlgate-issue.path" in post
    assert "swirlgate-issue.path" in (REPO / "packaging/debian/prerm").read_text()


def test_the_setup_code_file_is_the_one_the_unit_watches():
    from swirlgate import setup_code
    assert setup_code.FILENAME == "setup-code"

"""Pairing from scratch: the box's own screen (the console address, the console key a brain pairs with, the
setup code) is written again by a path unit when the running config is replaced or the setup code goes, so it never
shows a stale LAN port or a used setup code. postinst enables and starts the unit, a remove disables it."""
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_the_issue_path_unit_watches_the_config_the_setup_code_and_the_state_file():
    text = (REPO / "packaging/systemd/swirlgate-issue.path").read_text()
    assert "PathChanged=/etc/swirlgate/swirlgate.toml" in text
    assert "PathChanged=/var/lib/swirlgate/console/setup-code" in text
    assert "PathChanged=/var/lib/swirlgate/state.json" in text
    assert "Unit=swirlgate-issue.service" in text and "WantedBy=multi-user.target" in text


def test_postinst_enables_and_starts_it_and_a_remove_disables_it():
    post = (REPO / "packaging/debian/postinst").read_text()
    assert "systemctl enable swirlgate-issue.path" in post and "systemctl start swirlgate-issue.path" in post
    assert "swirlgate-issue.path" in (REPO / "packaging/debian/prerm").read_text()


def test_the_setup_code_file_is_the_one_the_unit_watches():
    from swirlgate import setup_code
    assert setup_code.FILENAME == "setup-code"


def test_every_file_the_screen_reads_for_its_text_is_one_the_unit_watches():
    """The renderer reads the state file for the line about a boot that did not run the configuration."""
    script = (REPO / "packaging/lib/issue").read_text()
    path_unit = (REPO / "packaging/systemd/swirlgate-issue.path").read_text()
    state = "/var/lib/swirlgate/state.json"
    assert state in script and f"PathChanged={state}" in path_unit


def test_a_replaced_certificate_writes_the_screen_again():
    """The screen shows the certificate's fingerprint, which a person compares with the browser's."""
    from swirlgate import console_cert
    crt = console_cert.paths_of("/")[0]
    assert "$C/tls.crt -noout -fingerprint" in (REPO / "packaging/lib/issue").read_text()
    assert f"PathChanged={crt}\n" in (REPO / "packaging/systemd/swirlgate-issue.path").read_text()


def test_several_changes_in_a_row_do_not_stop_the_watching():
    """systemd counts the starts of the service and, past its limit, fails the path unit for good with it."""
    unit = (REPO / "packaging/systemd/swirlgate-issue.service").read_text()
    assert "StartLimitIntervalSec=0" in unit[:unit.index("[Service]")]

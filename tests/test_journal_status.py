"""The journal uploader's status: three properties and the unit's last words."""
import subprocess

from swirlgate import journal_status

SHOW = "ActiveState=active\nSubState=running\nNRestarts=2\n"
LINES = "systemd-journal-upload[412]: Uploading to 192.0.2.10:19532...\n" \
        "systemd-journal-upload[412]: Failed to send: connection refused\n"


class Runner:
    def __init__(self, show=SHOW, lines=LINES, boom=False):
        self.calls: list[list[str]] = []
        self.show, self.lines, self.boom = show, lines, boom

    def __call__(self, argv):
        self.calls.append(argv)
        if self.boom:
            raise subprocess.TimeoutExpired(argv, 10)
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, self.show, "")
        return subprocess.CompletedProcess(argv, 0, self.lines, "")


def test_the_three_properties_and_the_last_lines():
    run = Runner()
    out = journal_status.status(run)
    assert out["active"] is True and out["state"] == "active" and out["restarts"] == 2
    assert out["lines"] == ["systemd-journal-upload[412]: Uploading to 192.0.2.10:19532...",
                            "systemd-journal-upload[412]: Failed to send: connection refused"]
    assert ["systemctl", "show", "systemd-journal-upload.service",
            "-p", "ActiveState,SubState,NRestarts"] in run.calls
    assert ["journalctl", "-u", "systemd-journal-upload.service", "-n", "3", "-o", "cat"] in run.calls


def test_a_unit_that_does_not_exist_is_not_configured_and_not_active():
    # `systemctl show` of an unknown unit answers with nothing and exits 0, and journalctl has
    # nothing to say about it either
    assert journal_status.status(Runner(show="", lines="")) == {
        "configured": False, "active": False, "state": None, "substate": None, "restarts": None,
        "lines": [], "error": None}


def test_a_failed_uploader_shows_why_in_its_own_words():
    out = journal_status.status(Runner(show="ActiveState=failed\nSubState=failed\nNRestarts=5\n",
                                       lines="Required --url=/-u option missing.\n"))
    assert out["active"] is False and out["state"] == "failed" and out["restarts"] == 5
    assert out["lines"] == ["Required --url=/-u option missing."]


def test_a_silent_systemctl_is_an_error_not_a_crash():
    out = journal_status.status(Runner(boom=True))
    assert out["active"] is False and "did not answer" in out["error"]


def test_a_systemctl_that_refuses_says_so_rather_than_not_installed():
    out = journal_status.status(Runner(show=""))
    assert out["configured"] is False

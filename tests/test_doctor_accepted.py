"""Accepted warnings: a doctor warning the owner has read and decided to keep.

What is proved: which warning is "the same" (check name plus finding key), that only a warning can be accepted
(never a failure, an ok or a skipped check), that the level is never changed (so every reader that knows levels still
sees a warning) and the exit code is the warning's, that a changed finding is a warning again, that the list is
changed only through the root helper and the shell with an audit row each, that the Health page and `swirlgate
doctor` show the acceptance and who made it, and that what the brain reads still carries the warning."""
import json
import re
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from swirlgate import accepted, cli, db, doctor, priv, watch
from swirlgate.apply import Paths
from swirlgate.doctor import Check

SUDO = Check("sudo", "warn", "passwordless sudo: 90-dev: dev", "prefer sudo with a password", key="nopasswd:90-dev: dev")
LISTEN = Check("listen", "warn", "unexpected: tcp 0.0.0.0:8123 python3", "stop what you do not need",
               key="sockets:tcp 0.0.0.0:8123 python3")
SSHD = Check("sshd", "fail", "PasswordAuthentication yes", "turn it off")
OK = Check("sysctl", "ok", "all as shipped")
SKIPPED = Check("netflow", "skip", "needs root")
PLAIN = Check("timezone", "warn", "UTC — time rules and logs run on UTC", "set one")
CHECKS = [SUDO, LISTEN, SSHD, OK, SKIPPED, PLAIN]


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(accepted, "ROOT", tmp_path)
    return tmp_path


class Audit:
    def __init__(self):
        self.rows = []

    def __call__(self, action, detail):
        self.rows.append((action, detail))


def by_name(checks):
    return {c.name: c for c in checks}


# --- the same warning ------------------------------------------------------------------------------------------

def K(name):
    return doctor.finding(next((c for c in CHECKS if c.name == name), SUDO))


def test_the_finding_is_the_checks_own_key_else_a_digest_of_its_detail_and_never_its_fix():
    assert doctor.finding(SUDO) == "nopasswd:90-dev: dev"
    assert doctor.finding(replace(SUDO, fix="a better sentence")) == doctor.finding(SUDO)
    assert doctor.finding(replace(SUDO, detail="passwordless sudo, reworded: 90-dev: dev")) == doctor.finding(SUDO)
    a, b = doctor.finding(PLAIN), doctor.finding(replace(PLAIN, fix="another"))
    assert a == b and re.fullmatch(r"[0-9a-f]{16}", a)
    assert doctor.finding(replace(PLAIN, detail="Europe/Berlin but the clock says UTC")) != a


def test_the_real_checks_state_their_finding_not_their_wording(tmp_path):
    (tmp_path / "etc/sudoers.d").mkdir(parents=True)
    (tmp_path / "etc/sudoers").write_text("")
    (tmp_path / "etc/sudoers.d/90-dev").write_text("dev ALL=(ALL) NOPASSWD: ALL\n")
    one = doctor.check_sudo(tmp_path)
    (tmp_path / "etc/sudoers.d/91-ci").write_text("ci ALL=(ALL) NOPASSWD: ALL\n")
    two = doctor.check_sudo(tmp_path)
    assert one.level == two.level == "warn" and one.key and one.key != two.key      # a second rule is another finding
    assert doctor.finding(doctor.check_sudo(tmp_path)) == two.key


def test_the_listen_check_keys_on_the_unexpected_sockets(monkeypatch):
    def run(argv):
        return subprocess.CompletedProcess(argv, 0, f"tcp LISTEN 0 4096 0.0.0.0:{PORT[0]} 0.0.0.0:* users:((\"nc\",pid=7,fd=3))\n", "")
    PORT = [8123]
    one = doctor.check_listen(run, True)
    PORT[0] = 8124
    two = doctor.check_listen(run, True)
    assert one.level == two.level == "warn" and one.key != two.key and "8123" in one.key


# --- marking ---------------------------------------------------------------------------------------------------

def test_only_a_warning_on_the_list_is_marked_and_its_level_stays_a_warning(root):
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "dev box", "alex", now=1_800_000_000)
    marked = by_name(accepted.mark(CHECKS, accepted.load(root)))
    assert marked["sudo"].level == "warn" and marked["sudo"].accepted == {"by": "alex", "at": 1_800_000_000, "reason": "dev box"}
    assert all(marked[n].accepted is None for n in ("listen", "sshd", "sysctl", "netflow", "timezone"))
    assert all(marked[n].key for n in marked)                          # every check carries its finding key


def test_a_failure_is_never_marked_even_if_a_file_lists_it(root):
    accepted._save(root, {("sshd", doctor.finding(SSHD)): {"by": "x", "at": 1, "reason": "", "detail": ""}})
    marked = by_name(accepted.mark(CHECKS, accepted.load(root)))
    assert marked["sshd"].accepted is None and marked["sshd"].level == "fail"
    text, code = doctor.report(list(marked.values()))
    assert code == 1 and "FAIL  sshd" in text


def test_a_changed_finding_is_a_warning_again(root):
    accepted.accept(root, CHECKS, "listen", K("listen"), "", "alex")
    now = [c if c.name != "listen" else replace(c, detail="unexpected: tcp 0.0.0.0:9000 python3", key="sockets:tcp 0.0.0.0:9000 python3")
           for c in CHECKS]
    assert by_name(accepted.mark(now, accepted.load(root)))["listen"].accepted is None
    assert by_name(accepted.mark(CHECKS, accepted.load(root)))["listen"].accepted is not None   # the same finding: still accepted


def test_an_unreadable_or_malformed_list_accepts_nothing(root):
    p = accepted.path(root)
    p.parent.mkdir(parents=True)
    for text in ("", "not json", '{"accepted": 3}', '{"accepted": [{"check": "sudo"}]}', "[]"):
        p.write_text(text)
        assert accepted.load(root) == {}
    assert all(c.accepted is None for c in accepted.mark(CHECKS, accepted.load(root)))


def test_a_box_with_no_list_reads_exactly_as_before_plus_a_key(root):
    old = [{k: v for k, v in asdict(c).items() if k not in ("key", "accepted")} for c in CHECKS]
    new = [asdict(c) for c in accepted.mark(CHECKS, accepted.load(root))]
    assert [{k: v for k, v in c.items() if k not in ("key", "accepted")} for c in new] == old
    assert all(c["accepted"] is None for c in new)


# --- accept and withdraw ---------------------------------------------------------------------------------------

def test_accept_writes_who_when_and_why_and_one_audit_row(root):
    audit = Audit()
    out = accepted.accept(root, CHECKS, "sudo", doctor.finding(SUDO), "  a dev   box ", "alex", audit, now=1_800_000_000)
    assert out["check"] == "sudo" and out["reason"] == "a dev box"
    doc = json.loads(accepted.path(root).read_text())
    assert doc["accepted"] == [{"check": "sudo", "key": "nopasswd:90-dev: dev", "by": "alex", "at": 1_800_000_000,
                                "reason": "a dev box", "detail": SUDO.detail}]
    assert audit.rows == [("doctor.accept", "sudo: a dev box")]
    assert accepted.path(root).stat().st_mode & 0o007 == 0


@pytest.mark.parametrize("name, why", [("sshd", "never accepted"), ("sysctl", "no warning"), ("netflow", "no warning"),
                                       ("nothing", "no check named"), ("Bad Name", "not a check name")])
def test_only_a_warning_can_be_accepted(root, name, why):
    audit = Audit()
    with pytest.raises(accepted.AcceptError) as e:
        accepted.accept(root, CHECKS, name, K(name), "", "alex", audit)
    assert why in str(e.value) or "fails" in str(e.value)
    assert not accepted.path(root).exists() and audit.rows == []


def test_a_finding_that_moved_since_the_person_read_it_is_refused(root):
    with pytest.raises(accepted.AcceptError, match="look at it again"):
        accepted.accept(root, CHECKS, "sudo", "nopasswd:something-else", "", "alex")
    assert not accepted.path(root).exists()


def test_the_reason_is_plain_and_short(root):
    for bad in ("x" * 201, "bell\x07"):
        with pytest.raises(accepted.AcceptError):
            accepted.accept(root, CHECKS, "sudo", K("sudo"), bad, "alex")
    assert not accepted.path(root).exists()


def test_accepting_again_replaces_the_row_and_withdraw_takes_it_back_with_a_row(root):
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "first", "a", now=1)
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "second", "b", now=2)
    assert [(k, v["by"], v["reason"]) for k, v in accepted.load(root).items()] == [(("sudo", SUDO.key), "b", "second")]
    audit = Audit()
    assert accepted.withdraw(root, "sudo", "b", audit) == {"check": "sudo", "withdrawn": 1}
    assert accepted.load(root) == {} and audit.rows == [("doctor.withdraw", "sudo")]
    with pytest.raises(accepted.AcceptError, match="nothing is accepted"):
        accepted.withdraw(root, "sudo", "b", audit)
    assert len(audit.rows) == 1


# --- lapse (the hourly watch) ----------------------------------------------------------------------------------

def test_an_acceptance_whose_finding_is_gone_is_dropped_and_one_that_cannot_be_judged_stays(root):
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "", "o")
    accepted.accept(root, CHECKS, "listen", K("listen"), "", "o")
    accepted.accept(root, CHECKS, "timezone", K("timezone"), "", "o")
    audit = Audit()
    now = [replace(SUDO, level="ok", detail="no passwordless sudo", key=""),          # gone
           replace(LISTEN, detail="unexpected: tcp 0.0.0.0:9", key="sockets:tcp 0.0.0.0:9"),   # something else now
           replace(PLAIN, level="skip", detail="needs root")]                        # cannot be judged
    assert sorted(accepted.lapse(root, now, audit)) == ["listen", "sudo"]
    assert list(accepted.load(root)) == [("timezone", doctor.finding(PLAIN))]
    assert sorted(a for a, _ in audit.rows) == ["doctor.accept.lapsed", "doctor.accept.lapsed"]
    assert accepted.lapse(root, [], audit) == []                                      # a check missing from the run says nothing


def test_the_hourly_watch_drops_what_is_gone_and_still_tells_only_failures(root, tmp_path, monkeypatch):
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "", "o")
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)
    sent = []
    now = [replace(SUDO, level="ok", detail="no passwordless sudo", key="")]
    watch.watch(lambda: now, tmp_path / "watch.json", emit=lambda *a, **k: sent.append(a) or True, refill=lambda: [], root=root)
    assert accepted.load(root) == {} and sent == []
    # an accepted warning is not news, and a failure is still told
    accepted.accept(root, CHECKS, "sudo", K("sudo"), "", "o")
    sent.clear()
    watch.watch(lambda: [SUDO, replace(SSHD)], tmp_path / "watch.json", emit=lambda *a, **k: sent.append(a) or True,
                refill=lambda: [], root=root)
    assert len(sent) == 1 and "sshd" in sent[0][2] and accepted.load(root)


# --- the text and the exit code --------------------------------------------------------------------------------

def test_the_report_lists_an_accepted_warning_as_accepted_without_its_fix_and_exits_zero(root):
    accepted.accept(root, [SUDO, OK], "sudo", K("sudo"), "dev box", "alex", now=1_800_000_000)
    text, code = doctor.report(accepted.mark([SUDO, OK, PLAIN], accepted.load(root)))
    assert code == 0
    assert re.search(r"^ACCEPT sudo\s+passwordless sudo: 90-dev: dev$", text, re.M)
    assert "accepted by alex on 2027-01-15: dev box" in text and "swirlgate doctor withdraw sudo" in text
    assert "prefer sudo with a password" not in text                      # the advice is for a warning that is not accepted
    assert re.search(r"^WARN  timezone", text, re.M) and "→ set one" in text


def test_json_carries_the_key_and_the_acceptance_and_keeps_every_old_field(root):
    accepted.accept(root, [SUDO], "sudo", K("sudo"), "r", "alex", now=5)
    out = json.loads(doctor.report(accepted.mark([SUDO, SSHD], accepted.load(root)), as_json=True)[0])
    s = out[0]
    assert {"name", "level", "detail", "fix", "key", "accepted"} <= set(s)
    assert s["level"] == "warn" and s["accepted"] == {"by": "alex", "at": 5, "reason": "r"}
    assert out[1]["accepted"] is None and out[1]["level"] == "fail"


# --- the root helper's verbs -----------------------------------------------------------------------------------

@pytest.fixture
def helper(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "run_all", lambda *a, **k: list(CHECKS))
    rows = []
    monkeypatch.setattr(priv, "_audit", lambda action, detail, actor, limit=200: rows.append((actor, action, detail)) or True)
    paths = Paths(root=tmp_path)

    def call(verb, text="", *args):
        import contextlib
        import io
        from unittest import mock
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(text)), contextlib.redirect_stdout(out):
            code = priv.main([verb, *args], paths=paths)
        return code, json.loads(out.getvalue().strip().splitlines()[-1])
    return call, rows, tmp_path


def test_the_doctor_verb_marks_what_is_accepted_and_the_accept_verb_does_it(helper):
    call, rows, root = helper
    code, out = call("doctor-accept", json.dumps({"check": "sudo", "key": SUDO.key, "reason": "dev box", "actor": "eve"}))
    assert code == 0 and out["check"] == "sudo"
    assert rows == [("eve", "doctor.accept", "sudo: dev box")]
    code, out = call("doctor")
    sudo = by_name([Check(**{k: v for k, v in c.items()}) for c in out["checks"]])["sudo"]
    assert code == 0 and sudo.level == "warn" and sudo.accepted["by"] == "eve" and sudo.accepted["reason"] == "dev box"
    assert [c["accepted"] for c in out["checks"] if c["name"] == "listen"] == [None]


def test_the_helper_refuses_a_failure_a_stale_key_and_bad_input_and_changes_nothing(helper):
    call, rows, root = helper
    for body in ({"check": "sshd"}, {"check": "sudo", "key": "old"}, {"check": "nothing"}, {"check": "sysctl"}):
        code, out = call("doctor-accept", json.dumps({**body, "actor": "eve"}))
        assert code == 2 and "error" in out
    for text in ("", "not json", "[1]", json.dumps({"reason": "no check"})):
        assert call("doctor-accept", text)[0] == 2
    assert rows == [] and not accepted.path(root).exists()


def test_withdraw_through_the_helper_leaves_a_row_with_the_actor(helper):
    call, rows, root = helper
    call("doctor-accept", json.dumps({"check": "listen", "key": K("listen"), "actor": "eve"}))
    code, out = call("doctor-withdraw", json.dumps({"check": "listen", "actor": "adam"}))
    assert code == 0 and rows[-1] == ("adam", "doctor.withdraw", "listen")
    assert call("doctor-withdraw", json.dumps({"check": "listen", "actor": "adam"}))[0] == 2


# --- the shell -------------------------------------------------------------------------------------------------

@pytest.fixture
def shell(root, tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(doctor, "run_all", lambda *a, **k: list(CHECKS))
    return tmp_path / "state"


def audit_rows(state):
    c = db.connect(state)
    try:
        return [tuple(r) for r in c.execute("SELECT actor, action, detail FROM audit ORDER BY id")]
    finally:
        c.close()


def test_the_shell_accepts_lists_and_withdraws_with_an_audit_row_each(shell, capsys):
    assert cli.main(["doctor", "accept", "sudo", "--reason", "dev box"]) == 0
    assert "accepted sudo" in capsys.readouterr().out
    assert cli.main(["doctor"]) == 1                                      # sshd still fails: the exit code is the failure's
    out = capsys.readouterr().out
    assert re.search(r"^ACCEPT sudo", out, re.M) and "accepted by root" in out and "FAIL  sshd" in out
    assert cli.main(["doctor", "withdraw", "sudo"]) == 0
    capsys.readouterr()
    cli.main(["doctor"])
    assert re.search(r"^WARN  sudo", capsys.readouterr().out, re.M)
    assert audit_rows(shell) == [("root", "doctor.accept", "sudo: dev box"), ("root", "doctor.withdraw", "sudo")]


def test_the_shell_refuses_a_failure_and_says_so_without_a_row(shell, capsys):
    assert cli.main(["doctor", "accept", "sshd"]) == 2
    assert "never accepted" in capsys.readouterr().err
    assert cli.main(["doctor", "accept"]) == 2 and cli.main(["doctor", "--reason", "x"]) == 2
    with pytest.raises(SystemExit):                                       # a word that is not accept or withdraw
        cli.main(["doctor", "sudo"])
    assert audit_rows(shell) == []


def test_only_accepted_warnings_leave_the_exit_code_at_zero(shell, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "run_all", lambda *a, **k: [SUDO, OK])
    assert cli.main(["doctor"]) == 0
    assert cli.main(["doctor", "accept", "sudo"]) == 0 and cli.main(["doctor"]) == 0
    capsys.readouterr()
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["accepted"]["by"] == "root"


def test_doctor_accept_is_a_root_verb_and_prints_nothing_for_a_normal_user(root, monkeypatch, capsys):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert cli.main(["doctor", "accept", "sudo"]) == 2
    assert "needs root" in capsys.readouterr().err and not accepted.path(root).exists()


# --- what the brain reads --------------------------------------------------------------------------------------

def test_the_brain_still_reads_an_accepted_warning_as_a_warning(root):
    """The firewall's `doctor` answer keeps `level: warn` and only adds fields, so an agent that knows nothing of
    acceptance (and the checkup that reads `level`) sees what it always saw."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from swirlagent import checkup
    accepted.accept(root, [SUDO], "sudo", K("sudo"), "dev box", "alex")
    rows = [asdict(c) for c in accepted.mark([SUDO, SSHD], accepted.load(root))]
    found = checkup._doctor({"checks": rows})
    assert [(f.severity, f.code) for f in found] == [("warn", "doctor.sudo"), ("urgent", "doctor.sshd")]


# --- the Health page -------------------------------------------------------------------------------------------

from tests.web_util import env, viewer  # noqa: E402,F401


@pytest.fixture
def page(env, tmp_path, monkeypatch):
    """The console with the real helper behind the three doctor verbs and the fake one behind everything else."""
    import contextlib
    import io
    from unittest import mock
    client, csrf, stage, fake, _ = env
    monkeypatch.setattr(accepted, "ROOT", tmp_path)
    monkeypatch.setattr(doctor, "run_all", lambda *a, **k: list(CHECKS))
    rows = []
    monkeypatch.setattr(priv, "_audit", lambda action, detail, actor, limit=200: rows.append((actor, action, detail)) or True)

    def helper(verb, *args, input=None):
        if verb not in ("doctor", "doctor-accept", "doctor-withdraw"):
            return fake(verb, *args, input=input)
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(input or "")), contextlib.redirect_stdout(out):
            code = priv.main([verb, *args], paths=Paths(root=tmp_path))
        return code, json.loads(out.getvalue().strip().splitlines()[-1])
    stage.priv = helper
    return client, csrf, rows, tmp_path


def test_a_warning_offers_accept_and_nothing_else_does(page):
    client, csrf, rows, _ = page
    html = client.get("/health").text
    forms = re.findall(r'<form method="post" action="/security/accept".*?</form>', html, re.S)
    assert {re.search(r'name="check" value="([^"]+)"', f).group(1) for f in forms} == {"sudo", "listen", "timezone"}
    assert f'name="key" value="{SUDO.key}"' in html and "withdraw" not in html.replace("swirlgate doctor withdraw", "")


def test_accepting_marks_the_row_with_who_and_why_and_leaves_a_row(page):
    client, csrf, rows, _ = page
    r = client.post("/security/accept", data={"csrf": csrf, "check": "sudo", "key": SUDO.key, "reason": "dev box"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/health"
    html = client.get("/health").text
    assert "Accepted by admin on" in html and "dev box" in html and "It is a warning again if what the check finds changes." in html
    row = re.search(r'<tr id="check-sudo"><td>sudo</td>(.*?)</tr>', html, re.S).group(1)
    assert "Accepted</span>" in row and "Warning</span>" not in row and "prefer sudo with a password" not in row
    assert 'action="/security/withdraw"' in row and 'action="/security/accept"' not in row
    assert re.search(r'<tr id="check-listen"><td>listen</td>.*?Warning</span>', html, re.S)
    assert rows == [("admin", "doctor.accept", "sudo: dev box")]


def test_withdrawing_lists_it_as_a_warning_again(page):
    client, csrf, rows, _ = page
    client.post("/security/accept", data={"csrf": csrf, "check": "sudo", "key": SUDO.key})
    assert client.post("/security/withdraw", data={"csrf": csrf, "check": "sudo"}, follow_redirects=False).status_code == 303
    html = client.get("/health").text
    assert "Accepted by" not in html and rows[-1] == ("admin", "doctor.withdraw", "sudo")


@pytest.mark.parametrize("check, key, says", [("sshd", "", "never accepted"), ("sysctl", "", "no warning"),
                                              ("sudo", "nopasswd:other", "look at it again"), ("ghost", "", "no check named")])
def test_a_refusal_is_shown_and_nothing_is_written(page, check, key, says):
    client, csrf, rows, tmp = page
    r = client.post("/security/accept", data={"csrf": csrf, "check": check, "key": key})
    assert r.status_code == 400 and says in r.text
    assert '<a href="/health" class="active">' in r.text and 'name="back_to" value="/health"' in r.text
    assert rows == [] and not accepted.path(tmp).exists()


def test_a_viewer_cannot_accept_and_sees_the_state_without_buttons(viewer, page):
    client, csrf, stage = viewer
    assert "/security/accept" not in client.get("/health").text
    assert client.post("/security/accept", data={"csrf": csrf, "check": "sudo", "key": SUDO.key}).status_code in (302, 303, 401, 403)
    assert not accepted.path(page[3]).exists()


def test_accept_needs_the_csrf_token(page):
    client, csrf, rows, tmp = page
    assert client.post("/security/accept", data={"check": "sudo", "key": SUDO.key}).status_code in (400, 403)
    assert not accepted.path(tmp).exists()


def test_the_page_reads_in_turkish(page, tmp_path, monkeypatch):
    from swirlgate.web import app as web_app
    d = tmp_path / "locale" / "tr" / "LC_MESSAGES"
    d.mkdir(parents=True)
    root = Path(__file__).resolve().parents[1]
    r = subprocess.run([sys.executable, str(root / "tools/msgfmt.py"), str(root / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po"),
                        str(d / "swirlgate.mo")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    monkeypatch.setattr(web_app, "LOCALE_DIR", tmp_path / "locale")
    monkeypatch.setattr(web_app, "_catalogs", {})
    client, csrf, rows, _ = page
    client.post("/security/accept", data={"csrf": csrf, "check": "sudo", "key": SUDO.key, "reason": "dev"})
    client.post("/account/language", data={"csrf": csrf, "language": "tr"})
    html = client.get("/health").text
    assert ">Kabul edildi<" in html and "tarafından" in html and ">Geri çek<" in html and ">Kabul et<" in html


ESC = "\x1b[2J\x1b]0;owned\x07"


def test_an_acceptance_must_name_the_finding(helper):
    call, rows, root = helper
    code, out = call("doctor-accept", json.dumps({"check": "sudo", "actor": "eve"}))
    assert code == 2 and "names the finding" in out["error"]
    assert not accepted.path(root).exists() and rows == []


def test_the_actor_is_cut_to_printable_text_at_the_helper(helper):
    call, rows, root = helper
    code, out = call("doctor-accept", json.dumps({"check": "sudo", "key": K("sudo"), "actor": ESC + "eve\u202e\n" + "x" * 200}))
    assert code == 0
    by = accepted.load(root)[("sudo", K("sudo"))]["by"]
    assert by.isprintable() and "\x1b" not in by and len(by) <= 64 and by.startswith("[2J]0;owned")
    assert all(r[0].isprintable() and "\x1b" not in r[0] for r in rows)


def test_a_stored_row_with_escape_sequences_does_not_reach_the_terminal(root):
    accepted._save(root, {("sudo", K("sudo")): {"by": ESC + "eve", "at": 1, "reason": "why" + ESC, "detail": ""}})
    marked = accepted.mark(CHECKS, accepted.load(root))
    text, _ = doctor.report(marked)
    assert "\x1b" not in text and "\x07" not in text and "eve" in text

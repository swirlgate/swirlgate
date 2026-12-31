"""The verdict of the health checks at the top of the Overview, and what keeps the page from running them each time it
reloads itself."""
import dataclasses
import re
import threading

import pytest

from swirlgate.web import pages_health
from tests.web_util import env, viewer  # noqa: F401


def check(name, level, detail="", fix="", accepted=None):
    return {"name": name, "level": level, "detail": detail or f"{name} detail", "fix": fix, "key": f"k-{name}",
            "accepted": accepted}


OK = [check(f"ok-{i}", "ok") for i in range(4)]
SKIPPED = check("openvpn", "skip", "not configured")
WARNS = check("updates", "warn", "2 security updates pending", "install them on System → Updates")
ACCEPTED = check("sudo", "warn", "passwordless sudo: 90-dev", "ask for a password", {"by": "admin", "at": 1790000000, "reason": ""})
FAILS = check("sysctl", "fail", "2 settings overridden", "remove the override")


def top(client, path="/"):
    """What the Overview says between its heading and the refresh link: the verdict and nothing else."""
    body = client.get(path).text.split("<main>")[1]
    return body.split("</h1>")[1].split('<p class="small">')[0]


def words(html):
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def age(client, seconds):
    """Make the kept answer `seconds` older."""
    kept = client.app.state.checks
    kept._last = dataclasses.replace(kept._last, at=kept._last.at - seconds)


@pytest.fixture
def box(env):
    client, csrf, stage, priv, _ = env
    client.post("/welcome/skip", data={"csrf": csrf})          # the wizard's hint stands above the verdict

    def says(*checks):
        priv.doctor = {"checks": list(checks)}
        client.app.state.checks._last = None
        priv.calls.clear()
        return top(client)
    return client, priv, says


def test_all_ok_is_one_line_with_the_number_of_checks_that_looked(box):
    client, priv, says = box
    html = says(*OK, SKIPPED)
    assert words(html).endswith("4 checks, nothing to see to") and '<a href="/health">4 checks' in html
    assert "<li>" not in html and "banner pending" not in html and "ago" not in html


def test_a_warning_is_counted_and_listed_with_its_fix_and_a_link_to_its_row(box):
    client, priv, says = box
    html = says(*OK, SKIPPED, WARNS)
    assert "1 warning · 5 checks" in words(html) and "failure" not in html and "nothing to see to" not in html
    assert html.count("<li>") == 1 and "2 security updates pending" in html and "install them on System → Updates" in html
    assert '<a href="/health#check-updates"' in html and '<tr id="check-updates">' in client.get("/health").text


def test_an_accepted_warning_is_no_warning_and_is_said(box):
    client, priv, says = box
    html = says(*OK, ACCEPTED)
    assert "5 checks, nothing to see to · 1 accepted warning" in words(html) and "<li>" not in html
    html = says(*OK, ACCEPTED, WARNS)
    assert "1 warning · 6 checks · 1 accepted warning" in words(html)
    assert html.count("<li>") == 1 and "passwordless sudo" not in html


def test_a_failure_comes_before_the_warnings(box):
    client, priv, says = box
    html = says(*OK, WARNS, FAILS)
    assert "1 failure · 1 warning · 6 checks" in words(html)
    assert html.count("<li>") == 2 and html.index("2 settings overridden") < html.index("2 security updates pending")


def test_what_a_check_found_is_escaped(box):
    client, priv, says = box
    html = says(check("listen", "warn", "<b>x</b>", "<i>y</i>"))
    assert "<b>" not in html and "<i>" not in html and "&lt;b&gt;x" in html


def test_checks_that_could_not_run_are_no_verdict(box):
    client, priv, says = box
    says(*OK)
    priv.doctor_fail = True
    age(client, pages_health.WAIT_FROM + 1)
    html = top(client)
    assert "The checks could not run: the helper died" in html and "nothing to see to" not in html
    priv.doctor_fail = False
    assert "The checks could not run: the root helper did not answer" in says()      # an answer with no check in it


def test_the_page_does_not_run_the_checks_each_time(box):
    client, priv, says = box
    says(*OK)
    for _ in range(5):
        top(client, "/?auto=1")
    assert priv.calls.count("doctor") == 1
    client.get("/health")                       # opening Health does, and the Overview has that answer
    priv.doctor = {"checks": [FAILS]}
    client.get("/health")
    assert priv.calls.count("doctor") == 3
    assert "1 failure" in top(client) and priv.calls.count("doctor") == 3


def test_a_stale_answer_is_shown_with_its_age_while_one_new_run_is_made(box):
    client, priv, says = box
    says(*OK)
    kept, real, gate, asked = client.app.state.checks, client.app.state.staging.priv, threading.Event(), []

    def slow(verb, *args, input=None):
        if verb == "doctor":
            asked.append(verb)
            gate.wait(10)
        return real(verb, *args, input=input)
    client.app.state.staging.priv = slow
    age(client, 180)
    for _ in range(3):                          # the pages do not wait for the run, and do not start another
        assert re.search(r"4 checks, nothing to see to · checked 3m \d+s ago", words(top(client)))
    renewing = kept._renewing
    assert asked == ["doctor"] and renewing is not None
    gate.set()
    assert renewing.wait(10)
    assert "ago" not in top(client) and asked == ["doctor"]


def test_without_an_answer_yet_the_page_waits_a_moment_and_then_says_so(box, monkeypatch):
    client, priv, says = box
    monkeypatch.setattr(pages_health, "WAIT", 0.05)
    gate, real = threading.Event(), client.app.state.staging.priv
    client.app.state.staging.priv = lambda verb, *a, input=None: (gate.wait(10) if verb == "doctor" else None,
                                                                  real(verb, *a, input=input))[1]
    html = says(*OK)
    renewing = client.app.state.checks._renewing
    gate.set()
    assert "health checks</a> are running" in html and "nothing to see to" not in html
    assert renewing.wait(10) and "4 checks, nothing to see to" in top(client)


def test_a_run_that_started_earlier_does_not_replace_a_later_one(box):
    client, priv, says = box
    kept, real, started, gate = client.app.state.checks, client.app.state.staging.priv, threading.Event(), threading.Event()

    def held(verb, *args, input=None):
        started.set()
        gate.wait(10)
        return 0, {"checks": [FAILS]}
    client.app.state.staging.priv = held
    slow = threading.Thread(target=kept.run)
    slow.start()
    assert started.wait(10)
    client.app.state.staging.priv = real
    priv.doctor = {"checks": OK}
    kept.run()
    gate.set()
    slow.join(10)
    assert kept._last.checks == OK


def test_a_helper_call_that_raises_is_an_answer_too(box):
    client, priv, says = box

    def broken(*a, **k):
        raise RuntimeError("no socket")
    kept = client.app.state.checks
    kept._stage = type("Stage", (), {"priv": staticmethod(broken)})()
    kept._last = None
    assert "The checks could not run: no socket" in top(client)


def test_a_viewer_reads_the_verdict_and_health_without_the_forms(viewer):
    client, csrf, stage = viewer
    stage.priv.doctor = {"checks": [*OK, WARNS, ACCEPTED]}
    client.app.state.checks._last = None
    assert "1 warning · 6 checks · 1 accepted warning" in words(top(client))
    page = client.get("/health").text
    assert "2 security updates pending" in page and "/security/accept" not in page and "/security/withdraw" not in page



def test_the_running_console_keeps_the_database_open_for_readers_that_may_not_write(env):
    """The database is in WAL mode: a reader in a read-only sandbox (the root helper's) can open it only while a connection
    holds it open. The console holds one for as long as it runs, so such a reader does not depend on a request being
    under way; a read-only open works then with the directory made unwritable, which is what the sandbox is."""
    import sqlite3
    from fastapi.testclient import TestClient
    client, *_ = env
    state = client.app.state.state_dir
    with TestClient(client.app, base_url="https://swirlgate.test"):
        assert client.app.state.db_keeper.execute("SELECT 1").fetchone()[0] == 1
        assert (state / "swirlgate.db-shm").exists() and (state / "swirlgate.db-wal").exists()
        ro = sqlite3.connect(f"file:{state / 'swirlgate.db'}?mode=ro", uri=True)
        assert ro.execute("SELECT count(*) FROM users").fetchone()[0] >= 1
        ro.close()
    with pytest.raises(sqlite3.ProgrammingError):                  # closed with the console
        client.app.state.db_keeper.execute("SELECT 1")

"""The wait that grows after rounds of wrong passwords from one source address: the ladder, its reset, its isolation
between addresses, its persistence, its bound, IPv6 grouping, clock steps, and the shell's way to clear it."""
import pytest

from swirlgate import cli, db
from swirlgate.web.app import FAIL_LIMIT, create_app
from swirlgate.web.signin_wait import LADDER, MAX_ROWS, QUIET, Ladder, source_of
from tests.web_util import PASSWORD, env  # noqa: F401

from fastapi.testclient import TestClient  # noqa: E402


class Clock:
    """Wall and monotonic time that move together, and a wall clock that can be stepped on its own."""

    def __init__(self):
        self.wall, self.mono, self.boot = 1_800_000_000.0, 5_000.0, "boot-a"

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds

    def step_wall(self, seconds):
        self.wall += seconds


@pytest.fixture
def clock(env):
    client = env[0]
    c = Clock()
    ladder = client.app.state.signin_ladder
    ladder.clock, ladder.mono, ladder.boot = lambda: c.wall, lambda: c.mono, lambda: c.boot
    return c


def at(client, ip):
    """The same console, reached from another source address."""
    return TestClient(client.app, base_url="https://swirlgate.test", client=(ip, 40000))


def post(client, name="nobody", password="wrong password"):
    return client.post("/login", data={"username": name, "password": password}, follow_redirects=False)


def fill_round(client, name="nobody"):
    assert [post(client, name).status_code for _ in range(FAIL_LIMIT)] == [401] * FAIL_LIMIT


def test_the_ladder_step_by_step(env, clock):
    a = at(env[0], "192.0.2.10")
    for wait in LADDER + (LADDER[-1],):                           # the last rung repeats
        fill_round(a)
        r = post(a)
        assert r.status_code == 429
        assert r.headers["Retry-After"] == str(wait)
        assert f"Wait {wait // 60} min" in r.text
        clock.advance(wait - 1)
        assert post(a).status_code == 429                         # one second short: still refused
        clock.advance(2)


def test_a_wrong_try_inside_the_wait_does_not_lengthen_it(env, clock):
    a = at(env[0], "192.0.2.10")
    fill_round(a)
    clock.advance(30)
    assert post(a).status_code == 429
    assert post(a).headers["Retry-After"] == "30"
    clock.advance(30)
    assert post(a).status_code == 401


def test_the_first_burst_is_free_of_any_wait_and_a_success_clears_it(env, clock):
    a = at(env[0], "192.0.2.10")
    for _ in range(FAIL_LIMIT - 1):
        assert post(a, "admin").status_code == 401
    assert post(a, "admin", PASSWORD).status_code == 303
    a.cookies.clear()
    fill_round(a, "admin")                                        # a fresh burst: nothing was left over


def test_a_success_after_a_round_resets_the_ladder(env, clock):
    a = at(env[0], "192.0.2.10")
    fill_round(a, "admin")
    clock.advance(LADDER[0] + 1)
    assert post(a, "admin", PASSWORD).status_code == 303
    a.cookies.clear()
    fill_round(a, "admin")
    assert post(a, "admin").headers["Retry-After"] == str(LADDER[0])        # the first rung again, not the second


def test_a_success_for_another_name_does_not_reset_the_ladder(env, clock):
    client = env[0]
    client.post("/users", data={"csrf": env[1], "username": "eve", "password": PASSWORD, "role": "viewer"})
    a = at(client, "192.0.2.10")
    fill_round(a, "admin")
    clock.advance(LADDER[0] + 1)
    assert post(a, "eve", PASSWORD).status_code == 303
    a.cookies.clear()
    fill_round(a, "admin")
    assert post(a, "admin").headers["Retry-After"] == str(LADDER[1])


def test_the_ladder_starts_again_after_the_quiet_period(env, clock):
    a = at(env[0], "192.0.2.10")
    fill_round(a)
    clock.advance(LADDER[0] + 1)
    fill_round(a)
    assert post(a).headers["Retry-After"] == str(LADDER[1])
    clock.advance(QUIET + LADDER[1] + 1)
    fill_round(a)
    assert post(a).headers["Retry-After"] == str(LADDER[0])


def test_one_address_waiting_does_not_touch_another_nor_an_account(env, clock):
    client = env[0]
    a, b = at(client, "192.0.2.10"), at(client, "198.51.100.20")
    fill_round(a, "admin")                                        # A hammers the administrator's name
    assert post(a, "admin", PASSWORD).status_code == 429          # even the right password waits at A
    assert post(b, "admin", PASSWORD).status_code == 303          # the account is not locked: B signs in
    b.cookies.clear()
    assert post(b, "nobody").status_code == 401                   # and B's own tries still count from zero


def test_the_wait_survives_a_restart(env, clock):
    client = env[0]
    a = at(client, "192.0.2.10")
    fill_round(a)
    state = client.app.state.state_dir
    again = create_app(state, client.app.state.staging, sys_root=client.app.state.sys_root)
    again.state.signin_ladder.clock, again.state.signin_ladder.mono = lambda: clock.wall, lambda: clock.mono
    again.state.signin_ladder.boot = lambda: clock.boot
    r = post(TestClient(again, base_url="https://swirlgate.test", client=("192.0.2.10", 1)))
    assert r.status_code == 429 and r.headers["Retry-After"] == str(LADDER[0])


def test_the_table_stays_bounded_when_addresses_rotate(tmp_path):
    c = Clock()
    ladder = Ladder(tmp_path, lambda: c.wall, lambda: c.mono, lambda: c.boot)
    for i in range(MAX_ROWS + 50):
        ladder.round_filled(f"10.{i // 256}.{i % 256}.1", "login", {"x"})
        c.advance(1)
    conn = db.connect(tmp_path)
    assert conn.execute("SELECT COUNT(*) FROM signin_wait").fetchone()[0] == MAX_ROWS
    conn.close()
    c.advance(QUIET + 10)                                         # everything is quiet: the next write sweeps it
    ladder.round_filled("203.0.113.1", "login", {"x"})
    conn = db.connect(tmp_path)
    assert conn.execute("SELECT COUNT(*) FROM signin_wait").fetchone()[0] == 1
    conn.close()


def test_an_ipv6_prefix_is_one_source():
    assert source_of("2001:db8:1:2:aaaa::1") == source_of("2001:db8:1:2:bbbb::9") == "2001:db8:1:2::/64"
    assert source_of("2001:db8:1:3::1") != source_of("2001:db8:1:2::1")
    assert source_of("::ffff:192.0.2.7") == "192.0.2.7"
    assert source_of("192.0.2.7") == "192.0.2.7" and source_of("testclient") == "testclient"


def test_a_host_rotating_inside_its_prefix_gets_one_ladder(env, clock):
    client = env[0]
    for i in range(FAIL_LIMIT):
        assert post(at(client, f"2001:db8:5:6::{i + 1}")).status_code == 401
    assert post(at(client, "2001:db8:5:6:ffff::1")).status_code == 429
    assert post(at(client, "2001:db8:5:7::1")).status_code == 401


def test_a_clock_stepped_back_never_makes_an_absurd_wait(env, clock):
    a = at(env[0], "192.0.2.10")
    fill_round(a)
    clock.step_wall(-10 * 86400)                                  # same boot: the monotonic clock decides
    assert post(a).headers["Retry-After"] == str(LADDER[0])
    clock.boot = "boot-b"                                         # after a reboot only the wall clock is left
    r = post(a)
    assert r.status_code == 429 and int(r.headers["Retry-After"]) == LADDER[0]       # held at the wait's own length


def test_a_clock_stepped_forward_ends_the_wait_after_a_reboot_and_not_before(env, clock):
    a = at(env[0], "192.0.2.10")
    fill_round(a)
    clock.step_wall(3600)
    assert post(a).status_code == 429                             # same boot: the step changes nothing
    clock.boot = "boot-b"
    assert post(a).status_code == 401


def test_the_account_and_backup_forms_wait_too(env, clock):
    client, csrf = env[0], env[1]
    for _ in range(FAIL_LIMIT):
        client.post("/account/password", data={"csrf": csrf, "current_password": "guess",
                                               "new_password": "a fresh long pass1", "new_password2": "a fresh long pass1"})
    r = client.post("/account/password", data={"csrf": csrf, "current_password": PASSWORD,
                                               "new_password": "a fresh long pass1", "new_password2": "a fresh long pass1"})
    assert r.status_code == 429 and r.headers["Retry-After"] == str(LADDER[0])
    assert "Wait 1 min" in r.text


def test_the_journal_line_keeps_its_shape(env, clock, capfd):
    a = at(env[0], "192.0.2.10")
    fill_round(a, "admin")
    post(a, "admin")
    err = capfd.readouterr().err.splitlines()
    assert err[-1] == "login throttled src=192.0.2.10 user=admin"
    assert err[0] == "login failed src=192.0.2.10 user=admin"


def test_the_shell_lists_and_clears_a_waiting_address(env, clock, monkeypatch, capsys):
    client = env[0]
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(client.app.state.state_dir))
    a, b = at(client, "192.0.2.10"), at(client, "198.51.100.20")
    fill_round(a)
    fill_round(b)
    assert cli.main(["signin-wait"]) == 0
    out = capsys.readouterr().out
    assert "192.0.2.10  login  round 1" in out and "198.51.100.20" in out
    assert cli.main(["signin-wait", "clear", "192.0.2.10"]) == 0
    assert "1 entry cleared" in capsys.readouterr().out
    assert post(a).status_code == 401                             # no restart needed: A may try again
    assert post(b).status_code == 429                             # B was not touched
    assert cli.main(["signin-wait", "clear"]) == 0
    assert "1 entry cleared" in capsys.readouterr().out
    assert cli.main(["signin-wait"]) == 0
    assert "no address is waiting" in capsys.readouterr().out


def test_a_full_table_of_longer_waits_does_not_forget_the_source_that_just_filled_its_burst(tmp_path):
    c = Clock()
    ladder = Ladder(tmp_path, lambda: c.wall, lambda: c.mono, lambda: c.boot)
    for i in range(MAX_ROWS):                                     # every row on the second rung: 120 s
        for _ in range(2):
            ladder.round_filled(f"10.{i // 256}.{i % 256}.1", "login", {"x"})
    assert ladder.round_filled("203.0.113.9", "login", {"x"}) == 60
    assert ladder.remaining("203.0.113.9", "login") == 60
    conn = db.connect(tmp_path)
    assert conn.execute("SELECT COUNT(*) FROM signin_wait").fetchone()[0] == MAX_ROWS
    conn.close()

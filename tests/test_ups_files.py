"""NUT's own configuration directory of a service (swirlgate/ups_files.py): the rendered files with the password from
the unit's credentials, readable by the service alone."""
import pytest

from swirlgate import config, ups_files, ups_secret
from swirlgate.modules import ups


@pytest.fixture
def box(tmp_path):
    def make(text: str, **credentials: str):
        for path, content in ups.MODULE.render(config.loads(text)[0]).items():
            p = tmp_path / path.relative_to("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        for d in ("swirlgate-upsd", "swirlgate-upsmon", "credentials"):
            (tmp_path / "run" / d).mkdir(parents=True, exist_ok=True)
        for name, value in credentials.items():
            (tmp_path / "run/credentials" / name.replace("__", ".")).write_text(value + "\n")
        return tmp_path, tmp_path / "run/credentials"
    return make


USB = '[ups]\nenabled = true\ndriver = "usbhid-ups"\nshutdown_after = 5\n'
SERVER = '[ups]\nenabled = true\nserver = "192.0.2.10"\nuser = "monitor"\n'


def test_both_sides_on_the_box_get_the_same_password(box):
    root, cred = box(USB, monitor__secret="aB3_-x")                # upsd's unit loads the one file
    assert ups_files.build("upsd", root, cred) == ("", True)
    users = root / "run/swirlgate-upsd/upsd.users"
    assert "    password = aB3_-x\n" in users.read_text() and users.stat().st_mode & 0o777 == 0o600
    assert {p.name for p in users.parent.iterdir()} == {"ups.conf", "upsd.conf", "upsd.users"}
    (cred / "monitor.secret").rename(cred / "ups_monitor.secret")  # the monitor's unit loads the directory
    assert ups_files.build("upsmon", root, cred) == ("ups@127.0.0.1", True)
    assert " swirlgate aB3_-x primary\n" in (root / "run/swirlgate-upsmon/upsmon.conf").read_text()
    assert (root / "run/swirlgate-upsmon/upssched.conf").is_file()


def test_a_client_uses_the_servers_password_and_not_the_boxs_own(box):
    root, cred = box(SERVER, ups_monitor__secret="BoxesOwn7", ups_server__secret="Theirs$&9")
    assert ups_files.build("upsmon", root, cred) == ("ups@192.0.2.10", True)
    text = (root / "run/swirlgate-upsmon/upsmon.conf").read_text()
    assert " monitor Theirs$&9 secondary\n" in text and "BoxesOwn7" not in text


@pytest.mark.parametrize("stored", [None, "two words", 'x" primary'])
def test_without_a_usable_password_the_ups_is_watched_all_the_same(box, stored):
    root, cred = box(SERVER, **({"ups_server__secret": stored} if stored else {}))
    assert ups_files.build("upsmon", root, cred) == ("ups@192.0.2.10", False)
    text = (root / "run/swirlgate-upsmon/upsmon.conf").read_text()
    assert " monitor not-stored secondary\n" in text and ups.PASSWORD not in text


def test_a_file_of_the_last_start_does_not_stay(box):
    root, cred = box(USB, ups_monitor__secret="x")
    ups_files.build("upsmon", root, cred)
    (root / "run/swirlgate/ups/upssched.conf").unlink()            # shutdown_after was taken out
    ups_files.build("upsmon", root, cred)
    assert not (root / "run/swirlgate-upsmon/upssched.conf").exists()


def test_a_link_in_the_way_is_replaced_and_not_followed(box):
    root, cred = box(USB, ups_monitor__secret="x")
    other = root / "other"
    other.write_text("untouched")
    (root / "run/swirlgate-upsmon/upsmon.conf").symlink_to(other)
    ups_files.build("upsmon", root, cred)
    assert other.read_text() == "untouched" and not (root / "run/swirlgate-upsmon/upsmon.conf").is_symlink()


def test_the_monitor_waits_for_the_ups_but_not_for_ever():
    now = [0.0]

    def sleep(s):
        now[0] += s
    assert ups_files.wait("ups@x", ask=lambda t: "OL" if now[0] >= 4 else None, sleep=sleep, clock=lambda: now[0]) == "OL"
    assert now[0] == 4
    now[0] = 0
    assert not ups_files.wait("ups@x", ask=lambda t: None, sleep=sleep, clock=lambda: now[0])
    assert ups_files.WAIT_S <= now[0] < ups_files.WAIT_S + 2


def test_a_server_that_says_shut_down_on_mains_power_is_waited_for():
    now = [0.0]

    def sleep(s):
        now[0] += s

    def ask(t):
        return "FSD OL" if now[0] < 4 else "OL"
    assert ups_files.wait("ups@x", ask, sleep, lambda: now[0], primary=False) == "OL" and now[0] == 4
    now[0] = 0
    assert ups_files.wait("ups@x", ask, sleep, lambda: now[0]) == "FSD OL" and now[0] == 0     # its own UPS: as it is
    assert ups_files.wait("ups@x", lambda t: "FSD OL", sleep, lambda: now[0], primary=False) == "FSD OL"
    assert now[0] < ups_files.WAIT_S + 2


@pytest.mark.parametrize("primary, said, starts, left", [
    (False, "OL FSD", False, ["HELD"]), (False, None, False, ["COMMBAD"]),
    (False, "OB LB FSD", True, ["COMMOK"]), (False, "OB LB", True, ["COMMOK"]), (False, "OL", True, ["COMMOK", "ONLINE"]),
    (True, "OL FSD", True, ["COMMOK"]), (True, None, True, []),
])
def test_the_monitor_does_not_start_on_an_answer_that_would_switch_the_box_off_for_nothing(tmp_path, primary, said, starts, left):
    from swirlgate import ups_events
    state, events = tmp_path / "state", tmp_path / "events"
    state.mkdir()
    events.mkdir()
    assert (ups_files.start("ups@x", primary, said, state, events) == 0) is starts
    assert ups_events.take(events) == left
    ups_files.start("ups@x", primary, said, state, events)              # systemd's next try
    assert ups_events.take(events) == (left if starts else [])          # why it does not start is told once
    ups_files.start("ups@x", primary, "OL", state, events)
    assert ups_events.take(events) == ["COMMOK", "ONLINE"]
    ups_files.start("ups@x", primary, said, state, events)
    assert ups_events.take(events) == left


@pytest.mark.parametrize("said, left", [("OL CHRG", {"COMMOK", "ONLINE"}), ("OB LB", {"COMMOK"}), ("OL FSD", {"COMMOK"}),
                                        ("", {"COMMOK"})])
def test_the_start_leaves_what_the_monitor_does_not_say(tmp_path, said, left):
    from swirlgate import ups_events
    ups_files.leave_events(said, tmp_path)
    assert set(ups_events.take(tmp_path)) == left


@pytest.mark.parametrize("good", ["a", "Correct-Horse-9", "@password@", "$'&;|<>`!", "x" * 128])
def test_passwords_nut_can_carry(good):
    ups_secret.check(good)


@pytest.mark.parametrize("bad", ["", "Horse 9", 'Horse"9', "Horse\\9", "Horse#9", "Horse=9", "Horse\n9", "Horse9\n", "Hörse", "x" * 129])
def test_passwords_it_cannot(bad):
    with pytest.raises(ups_secret.SecretError) as e:
        ups_secret.check(bad)
    assert "rse" not in str(e.value)


def test_storing_and_removing(tmp_path):
    path = ups_secret.write(tmp_path, "Correct-Horse-9")
    assert path.read_text() == "Correct-Horse-9\n" and path.stat().st_mode & 0o777 == 0o600
    assert ups_secret.is_set(tmp_path) and ups_secret.remove(tmp_path) and not ups_secret.is_set(tmp_path)
    assert ups_secret.remove(tmp_path) is False

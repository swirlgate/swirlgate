"""The lease file's mappings as the console shows them, and the helper's two verbs."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, priv, privsock, upnp_mappings, verbs
from swirlgate.modules import upnp

NOW = 1_800_000_000
FUTURE = NOW + 3725


def sample(*lines: str) -> str:
    return "\n".join(lines) + "\n"


# --- the parser ----------------------------------------------------------------------------------

def test_a_mapping_has_its_ports_address_and_time_left():
    [m] = upnp_mappings.parse(sample(f"udp:27015:192.0.2.10:27015:{FUTURE}:Game console"), NOW)
    assert m == {"proto": "udp", "external": 27015, "address": "192.0.2.10", "internal": 27015, "left": 3725,
                 "description": "Game console"}


def test_a_mapping_that_does_not_expire_has_no_time_left():
    [m] = upnp_mappings.parse(sample("tcp:8080:192.0.2.10:80:0:web"), NOW)
    assert m["left"] is None


def test_a_mapping_past_its_time_is_not_listed():
    assert upnp_mappings.parse(sample(f"tcp:8080:192.0.2.10:80:{NOW - 1}:old", f"tcp:8081:192.0.2.10:80:{NOW}:now"), NOW) == []


def test_an_expiry_that_is_seconds_left_is_read_as_such():
    [m] = upnp_mappings.parse(sample("udp:5000:192.0.2.10:5000:600:remaining"), NOW)
    assert m["left"] == 600


def test_a_description_may_hold_colons():
    [m] = upnp_mappings.parse(sample(f"tcp:9000:192.0.2.10:9000:{FUTURE}:a:b:c"), NOW)
    assert m["description"] == "a:b:c"


def test_a_hostile_description_is_one_short_printable_line():
    nasty = "x\x1b[31m red \x07\u202e evil\nsecond line" + "A" * 500
    [m] = upnp_mappings.parse(sample(f"tcp:9000:192.0.2.10:9000:{FUTURE}:{nasty}"), NOW)
    d = m["description"]
    assert len(d) <= upnp_mappings.DESCRIPTION_MAX
    assert "\x1b" not in d and "\x07" not in d and "\u202e" not in d and "\n" not in d
    assert d.startswith("x[31m red")


def test_markup_in_a_description_is_left_as_text_for_the_template_to_escape():
    [m] = upnp_mappings.parse(sample(f"tcp:9000:192.0.2.10:9000:{FUTURE}:<script>alert(1)</script>"), NOW)
    assert m["description"] == "<script>alert(1)</script>"


@pytest.mark.parametrize("line", [
    "", "garbage", "icmp:1:192.0.2.1:1:0:x", "tcp:0:192.0.2.1:80:0:x", "tcp:70000:192.0.2.1:80:0:x",
    "tcp:80:192.0.2.1:0:0:x", "tcp:80:not-an-address:80:0:x", "tcp:80:2001:db8::1:80:0:x", "tcp:80:192.0.2.1:80:soon:x",
    "tcp:80:192.0.2.1:80:-5:x", "tcp:80:192.0.2.1:80", "tcp:١٢:192.0.2.1:80:0:x", "tcp:8 0:192.0.2.1:80:0:x",
    "tcp:80:192.0.2.1:80:0:" + "z" * 600,
])
def test_a_line_that_is_not_a_mapping_is_skipped(line):
    assert upnp_mappings.parse(sample(line, f"tcp:81:192.0.2.1:81:{FUTURE}:kept"), NOW)[-1]["external"] == 81 \
        and len(upnp_mappings.parse(sample(line, f"tcp:81:192.0.2.1:81:{FUTURE}:kept"), NOW)) == 1


def test_the_status_says_whether_the_engine_runs(tmp_path):
    leases = tmp_path / "leases"
    leases.write_text(sample(f"tcp:81:192.0.2.1:81:{FUTURE}:kept"))

    def run(active):
        return lambda argv: subprocess.CompletedProcess(argv, 0 if active else 3, "active\n" if active else "inactive\n", "")
    on = upnp_mappings.status(run(True), leases, NOW)
    assert on["running"] is True and len(on["mappings"]) == 1
    assert upnp_mappings.status(run(False), leases, NOW)["running"] is False
    assert upnp_mappings.status(run(True), tmp_path / "missing", NOW) == {"running": True, "mappings": []}


# --- remove --------------------------------------------------------------------------------------

class Fake:
    """systemctl as a script, the lease file as a file; a stop that the test makes fail answers 1."""

    def __init__(self, leases: Path, fail: str | None = None, on_stop=None):
        self.leases, self.fail, self.calls, self.on_stop = leases, fail, [], on_stop

    def __call__(self, argv):
        self.calls.append(argv)
        verb = argv[1]
        if self.on_stop and verb == "stop":
            self.on_stop()
        return subprocess.CompletedProcess(argv, 1 if verb == self.fail else 0, "", "boom" if verb == self.fail else "")


def leases_with(tmp_path, *lines):
    f = tmp_path / "miniupnpd.leases"
    f.write_text(sample(*lines))
    return f


def test_remove_stops_the_engine_edits_the_file_and_starts_it_again(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a", f"udp:27015:192.0.2.10:27015:{FUTURE}:b",
                    f"tcp:27016:192.0.2.11:27016:{FUTURE}:c")
    run = Fake(f)
    assert upnp_mappings.remove("tcp:27015", run, f) == {"ok": True}
    assert [c[1] for c in run.calls] == ["stop", "start"]
    assert all(c[2] == "swirlgate-upnp.service" for c in run.calls)
    # only that protocol's line of that external port goes: the udp one and the other port stay
    assert f.read_text() == sample(f"udp:27015:192.0.2.10:27015:{FUTURE}:b", f"tcp:27016:192.0.2.11:27016:{FUTURE}:c")


def test_remove_takes_the_file_as_the_engine_left_it_after_it_stopped(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a")
    # an engine that writes the file again as it exits, with a mapping made a moment ago
    run = Fake(f, on_stop=lambda: f.write_text(sample(f"tcp:27015:192.0.2.10:27015:{FUTURE}:a",
                                                      f"tcp:30000:192.0.2.12:30000:{FUTURE}:late")))
    assert upnp_mappings.remove("tcp:27015", run, f)["ok"]
    assert f.read_text() == sample(f"tcp:30000:192.0.2.12:30000:{FUTURE}:late")


def test_an_unknown_mapping_stops_nothing(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a")
    run = Fake(f)
    out = upnp_mappings.remove("udp:27015", run, f)
    assert out["ok"] is False and "no udp mapping" in out["error"]
    assert run.calls == []


def test_an_engine_that_will_not_stop_leaves_the_file_alone(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a")
    out = upnp_mappings.remove("tcp:27015", Fake(f, fail="stop"), f)
    assert out["ok"] is False and "could not stop" in out["error"]
    assert "27015" in f.read_text()


def test_an_engine_that_will_not_start_again_is_reported_and_the_mapping_is_gone(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a")
    out = upnp_mappings.remove("tcp:27015", Fake(f, fail="start"), f)
    assert out["ok"] is False and "did not start again" in out["error"]
    assert f.read_text() == ""


@pytest.mark.parametrize("arg", ["", "tcp", "tcp:", "tcp:0", "tcp:65536", "icmp:80", "tcp:80;ls", "tcp:80 ", "../x:80",
                                 "TCP:80", "tcp:٨٠", "tcp:080808"])
def test_a_malformed_argument_is_refused_before_anything_runs(arg, tmp_path):
    f = leases_with(tmp_path, f"tcp:80:192.0.2.10:80:{FUTURE}:a")
    run = Fake(f)
    with pytest.raises(upnp_mappings.BadMapping):
        upnp_mappings.remove(arg, run, f)
    assert run.calls == []


# --- the helper's verbs -------------------------------------------------------------------------

def test_the_verbs_are_in_the_table_the_right_way():
    assert verbs.VERBS["upnp-mappings"].read_only and verbs.VERBS["upnp-mappings"].console
    assert not verbs.VERBS["upnp-remove"].read_only and verbs.VERBS["upnp-remove"].console
    assert verbs.check_args(["upnp-remove", "tcp:80"]) is not None and verbs.check_args(["upnp-remove"]) is None
    assert "upnp-remove" in privsock.NAMED_VERBS and "upnp-mappings" in privsock.SIMPLE_VERBS


def run_priv(tmp_path, argv, capsys, leases_text=None, active=True, fail=None):
    paths = apply.Paths(root=tmp_path)
    lease = paths.real(upnp.LEASES)
    lease.parent.mkdir(parents=True, exist_ok=True)
    if leases_text is not None:
        lease.write_text(leases_text)

    def run(a):
        if a[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(a, 0 if active else 3, "active\n" if active else "inactive\n", "")
        return subprocess.CompletedProcess(a, 1 if fail == a[1] else 0, "", "")
    code = priv.main(argv, paths, run)
    return code, json.loads(capsys.readouterr().out), lease


def test_priv_lists_the_mappings(tmp_path, capsys):
    code, out, _ = run_priv(tmp_path, ["upnp-mappings"], capsys, sample("tcp:81:192.0.2.1:81:0:kept"))
    assert code == 0 and out["running"] is True and out["mappings"][0]["description"] == "kept"


def test_priv_removes_a_mapping(tmp_path, capsys):
    code, out, lease = run_priv(tmp_path, ["upnp-remove", "tcp:81"], capsys, sample("tcp:81:192.0.2.1:81:0:kept"))
    assert code == 0 and out == {"ok": True} and lease.read_text() == ""


def test_priv_refuses_a_bad_mapping_and_a_failed_removal_with_exit_2(tmp_path, capsys):
    code, out, _ = run_priv(tmp_path, ["upnp-remove", "tcp:0"], capsys, sample("tcp:81:192.0.2.1:81:0:kept"))
    assert code == 2 and "tcp:<port>" in out["error"]
    code, out, _ = run_priv(tmp_path, ["upnp-remove", "tcp:99"], capsys, sample("tcp:81:192.0.2.1:81:0:kept"))
    assert code == 2 and out["ok"] is False


def test_the_rewritten_lease_file_is_for_root_alone(tmp_path):
    f = leases_with(tmp_path, f"tcp:27015:192.0.2.10:27015:{FUTURE}:a", f"udp:27015:192.0.2.10:27015:{FUTURE}:b")
    assert upnp_mappings.remove("tcp:27015", Fake(f), f)["ok"]
    assert oct(f.stat().st_mode & 0o777) == "0o600"


def test_the_file_is_where_a_reboot_leaves_it():
    assert str(upnp.LEASES) == "/var/lib/swirlgate/upnp/miniupnpd.leases"


def test_an_entry_past_its_time_is_not_listed_but_one_with_time_left_is_after_a_restart(tmp_path):
    """What the page shows after a reboot is what the engine will re-add: the entries with time left."""
    f = leases_with(tmp_path, f"tcp:1:192.0.2.1:1:{NOW - 5}:old", f"tcp:2:192.0.2.1:2:{NOW + 500}:kept")
    got = upnp_mappings.status(lambda argv: subprocess.CompletedProcess(argv, 0, "active\n", ""), f, NOW)
    assert [m["external"] for m in got["mappings"]] == [2] and got["mappings"][0]["left"] == 500


def test_the_engines_capital_protocol_names_are_read_and_shown_small():
    """What miniupnpd writes on a box: `TCP:20050:…`, `UDP:…`."""
    got = upnp_mappings.parse(sample(f"TCP:20050:192.0.2.10:18080:{FUTURE}:libminiupnpc", f"UDP:20051:192.0.2.10:53:{FUTURE}:x"), NOW)
    assert [(m["proto"], m["external"]) for m in got] == [("tcp", 20050), ("udp", 20051)]
    assert upnp_mappings.parse(sample(f"Tcp:20050:192.0.2.10:18080:{FUTURE}:x"), NOW) == []


def test_remove_finds_a_line_the_engine_wrote_in_capitals(tmp_path):
    f = leases_with(tmp_path, f"TCP:20050:192.0.2.10:18080:{FUTURE}:a", f"UDP:20050:192.0.2.10:18080:{FUTURE}:b")
    run = Fake(f)
    assert upnp_mappings.remove("tcp:20050", run, f) == {"ok": True}
    assert f.read_text() == sample(f"UDP:20050:192.0.2.10:18080:{FUTURE}:b")


# --- the pppd hook: a session that comes up is a new device, and the engine wrote its mappings by the old index ----

def _ppp_hook(tmp_path, iface, conf):
    repo = Path(__file__).resolve().parent.parent
    run = tmp_path / "run/swirlgate"
    run.mkdir(parents=True, exist_ok=True)
    if conf is not None:
        (run / "miniupnpd.conf").write_text(conf)
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "systemctl").write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/calls\n')
    (fake / "systemctl").chmod(0o755)
    script = (repo / "packaging/ppp/swirlgate-upnp").read_text().replace("/run/swirlgate", str(run))
    subprocess.run(["sh", "-c", script], env={"PATH": f"{fake}:/usr/bin:/bin", "PPP_IFACE": iface}, check=True)
    calls = tmp_path / "calls"
    return calls.read_text().splitlines() if calls.exists() else []


def test_the_ppp_hook_restarts_the_engine_when_its_uplink_session_comes_up(tmp_path):
    conf = "ext_ifname=ppp-wan2\nlistening_ip=192.0.2.1/24\n"
    assert _ppp_hook(tmp_path, "ppp-wan2", conf) == ["--no-block restart swirlgate-upnp.service"]


def test_the_ppp_hook_leaves_the_engine_alone_for_another_session_or_without_upnp(tmp_path):
    assert _ppp_hook(tmp_path, "ppp-wan", "ext_ifname=ppp-wan2\n") == []
    assert _ppp_hook(tmp_path, "ppp-wan2", "ext_ifname=ppp-wan22\n") == []
    assert _ppp_hook(tmp_path, "ppp0", "ext_ifname=ppp0\n") == []
    (tmp_path / "run/swirlgate/miniupnpd.conf").unlink()
    assert _ppp_hook(tmp_path, "ppp-wan2", None) == []


def test_the_ppp_hook_is_installed_and_a_conffile():
    build = (Path(__file__).resolve().parent.parent / "packaging/build-deb.sh").read_text()
    assert build.count("ip-up.d/swirlgate-upnp") == 2

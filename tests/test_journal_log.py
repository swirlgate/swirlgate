"""Status → Logs: `swirlgate-priv journal BOOT PRIORITY SOURCE` — the journal as data, redacted."""
import json
import subprocess

from swirlgate import journal_log, priv, privsock, verbs
from swirlgate.apply import Paths
from tests.test_apply import Runner  # noqa: F401


def doc(msg="hello", pri="4", unit="swirlgate-web.service", pid="42", ts="1700000000123456", ident=None):
    d = {"__REALTIME_TIMESTAMP": ts, "MESSAGE": msg, "PRIORITY": pri, "_PID": pid}
    if unit:
        d["_SYSTEMD_UNIT"] = unit
    if ident:
        d["SYSLOG_IDENTIFIER"] = ident
    return json.dumps(d)


def runner(lines, boots="a\nb\n", seen=None):
    def run(cmd):
        if seen is not None:
            seen.append(cmd)
        if "--list-boots" in cmd:
            return subprocess.CompletedProcess(cmd, 0, boots, "")
        return subprocess.CompletedProcess(cmd, 0, "\n".join(lines), "")
    return run


def test_arguments_come_from_closed_lists():
    assert journal_log.main_args(["this", "warning", "swirlgate"]) == ("this", "warning", "swirlgate")
    assert journal_log.main_args(["previous", "all", "kernel"]) == ("previous", "all", "kernel")
    for bad in (["this", "warning"], ["-1", "warning", "all"], ["this", "debug", "all"],
                ["this", "warning", "sshd"], ["this", "warning", "all", "x"], ["0", "all", "all"], []):
        assert journal_log.main_args(bad) is None
    assert priv.main(["journal", "this", "warning", "rm"], Paths("/nonexistent"), Runner()) == 2
    assert priv.main(["journal", "this", "warning"], Paths("/nonexistent"), Runner()) == 2


def test_the_verb_is_read_only_and_the_socket_takes_three_arguments():
    assert "journal" in verbs.READ_ONLY_VERBS and verbs.VERBS["journal"].args == 3
    assert privsock.socket_for("journal") == privsock.SOCKET_RO
    argv, _ = privsock.check_request(json.dumps({"argv": ["journal", "previous", "info", "all"]}).encode(), True)
    assert argv[0] == "journal"
    for bad in (["journal"], ["journal", "this"], ["journal", "-1", "all", "all"]):
        try:
            privsock.check_request(json.dumps({"argv": bad}).encode(), True)
        except privsock.Refused:
            continue
        raise AssertionError(bad)
    assert "journal" not in privsock.NAMED_VERBS


def test_commands_for_each_selection():
    c = journal_log.command("this", "warning", "swirlgate")
    assert c[:4] == ["journalctl", "--no-pager", "-q", "-o"] and "json" in c and "-r" in c
    assert "--boot=0" in c and c[c.index("-p") + 1] == "warning" and c[c.index("-u") + 1] == "swirlgate-*"
    assert c[c.index("-n") + 1] == "2001"
    c = journal_log.command("previous", "all", "kernel")
    assert "--boot=-1" in c and "-p" not in c and "-k" in c and "-u" not in c
    c = journal_log.command("this", "info", "uplink")
    assert [c[i + 1] for i, a in enumerate(c) if a == "-u"] == ["swirlgate-pppoe.service", "swirlgate-pppoe@*.service"]
    assert c[c.index("-p") + 1] == "info"
    c = journal_log.command("this", "all", "all")
    assert "-u" not in c and "-k" not in c and "-p" not in c
    assert not any(a in ("sh", "-c") for a in c)


def test_entries_have_time_priority_unit_pid_message():
    out = journal_log.status(runner([doc("one"), doc("two", pri="3", unit=None, ident="kernel", pid=None)]))
    assert out["count"] == 2 and out["cut"] is False and out["available"] is True
    e = out["entries"][0]
    assert e["priority"] == "warning" and e["unit"] == "swirlgate-web.service" and e["pid"] == 42
    assert e["message"] == "one" and e["time"][:4] == "2023" and "T" in e["time"]
    assert out["entries"][1]["unit"] == "kernel" and out["entries"][1]["pid"] is None
    assert out["entries"][1]["priority"] == "err"
    assert "entries[].message" in out["untrusted"]


def test_binary_messages_control_characters_and_length():
    arr = json.dumps({"__REALTIME_TIMESTAMP": "1700000000000000", "PRIORITY": "6",
                      "MESSAGE": list("café ".encode()) + [0xff, 0xfe]})
    ctrl = doc("a\x1b[31mred\x00\x07\nnext\ttab‮x")
    long = doc("x" * 5000)
    out = journal_log.status(runner([arr, ctrl, long]))
    assert out["entries"][0]["message"] == "café ��"
    m = out["entries"][1]["message"]
    assert "\x1b" not in m and "\x00" not in m and "\x07" not in m and "‮" not in m and "\n" not in m
    assert m == "a[31mred next tabx"
    assert len(out["entries"][2]["message"]) == 2000
    assert journal_log.status(runner(["not json", "[1]", doc("ok")]))["count"] == 1


def test_cut_at_two_thousand_newest_first():
    lines = [doc(f"m{i}", ts=str(1700000000000000 - i * 1000000)) for i in range(2001)]
    out = journal_log.status(runner(lines))
    assert out["count"] == 2000 and out["cut"] is True and out["limit"] == 2000
    assert out["entries"][0]["message"] == "m0"
    assert journal_log.status(runner(lines[:2000]))["cut"] is False


def test_previous_boot_missing_says_so():
    seen = []
    out = journal_log.status(runner([doc()], boots="0 abc Thu\n", seen=seen), "previous")
    assert out["available"] is False and out["entries"] == [] and out["boot"] == "previous"
    assert not any("-o" in c for c in seen)                 # nothing else was asked
    out = journal_log.status(runner([doc()]), "previous")
    assert out["available"] is True and out["count"] == 1


def test_uplink_says_what_it_selects():
    out = journal_log.status(runner([doc()]), "this", "warning", "uplink")
    assert out["includes"] == ["swirlgate-pppoe"]
    assert "includes" not in journal_log.status(runner([doc()]))


def test_journalctl_failing_is_an_error_not_a_crash():
    bad = lambda c: subprocess.CompletedProcess(c, 1, "", "no")  # noqa: E731
    assert journal_log.status(bad)["error"]
    def boom(c):
        raise OSError("no journalctl")
    assert journal_log.status(boom)["error"]


def test_redaction_of_what_could_carry_a_secret():
    r = journal_log.redact
    for text in ('rcvd [PAP AuthReq id=0x1 user="u" password="p4ss"]', "sent [CHAP Response id=0x2 <abcdef>, name=\"u\"]",
                 "-----BEGIN PRIVATE KEY-----"):
        assert r(text) == "[hidden: authentication or key material]"
    assert "hunter2" not in r('password "hunter2"') and "hunter2" not in r("password=hunter2")
    assert "s3cr3t" not in r("token: s3cr3t") and "s3cr3t" not in r("psk=s3cr3t")
    assert "pw" not in r("fetch https://user:pw@example.net/x").replace("example", "")
    assert "abc" not in r("GET /hook?token=abc&x=1") and "x=1" in r("GET /hook?token=abc&x=1")
    assert "AAAAAAAAAAAAAAAAAAAAAAAA" not in r("POST /bot123456:AAAAAAAAAAAAAAAAAAAAAAAA/send")
    assert "abcdefgh12345" not in r("Authorization: Bearer abcdefgh12345")
    assert "eyJhbGciOiJI" not in r("jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abc")
    # ordinary lines stay as they are
    for plain in ("PPP session established", "link ppp-wan is up", "authentication failed for user x",
                  "DHCPACK(lan) 192.0.2.5 02:00:00:00:00:01 phone"):
        assert r(plain) == plain
    out = journal_log.status(runner([doc('password "hunter2"')]))
    assert "hunter2" not in json.dumps(out)


def test_secret_is_redacted_before_the_cut():
    out = journal_log.status(runner([doc("x" * 1995 + ' password="abcdefgh"')]))
    assert "abcd" not in out["entries"][0]["message"]


def test_priv_prints_json(tmp_path, capsys):
    seen = []
    assert priv.main(["journal", "this", "info", "kernel"], Paths(tmp_path), runner([doc()], seen=seen)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1 and out["source"] == "kernel" and "-k" in seen[0]


def test_text_for_the_download():
    out = journal_log.status(runner([doc("a b"), doc("c", unit=None, ident="kernel", pid=None)]))
    text = journal_log.to_text(out)
    lines = text.splitlines()
    assert lines[0].startswith("# swirlgate journal: boot=this priority=warning source=swirlgate entries=2")
    assert lines[1].endswith("swirlgate-web.service[42]: a b") and lines[2].endswith("kernel: c")

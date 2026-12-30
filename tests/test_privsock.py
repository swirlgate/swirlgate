"""The root helper's socket: who may ask, what may be asked, and what comes back."""
import json
import io
import os
import socket
import subprocess
import threading

import pytest

from swirlgate import verbs, priv, privsock

ME = os.getuid()


def call(request: bytes | dict, allowed=None, run=None, logs=None, read_only=None):
    """Serve one request over a socketpair (SO_PEERCRED on it is this process: uid ME). By default
    the helper that owns the verb answers: the read-only one for a read-only verb."""
    if read_only is None:
        argv = request.get("argv") if isinstance(request, dict) else None
        read_only = bool(argv) and isinstance(argv[0], str) and argv[0] in verbs.READ_ONLY_VERBS
    ran = []

    def fake_run(argv, **kw):
        ran.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, '{"ok": true}\n', "")
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with a, b:
        raw = request if isinstance(request, bytes) else json.dumps(request).encode() + b"\n"
        b.sendall(raw)
        b.shutdown(socket.SHUT_WR)
        code = privsock.serve(a, allowed={ME} if allowed is None else allowed, run=run or fake_run,
                              log=(logs.append if logs is not None else lambda s: None),
                              read_only=read_only)
        a.shutdown(socket.SHUT_WR)
        answer = json.loads(privsock._read_line(b, privsock.MAX_ANSWER))
    return code, answer, ran


def test_an_allowed_caller_gets_the_helpers_own_answer():
    code, answer, ran = call({"argv": ["state"]})
    assert code == 0 and answer == {"code": 0, "stdout": '{"ok": true}\n', "stderr": ""}
    assert ran[0][0] == ["/usr/sbin/swirlgate-priv", "state"]
    assert ran[0][1]["timeout"] == 120 and ran[0][1]["input"] == ""


def test_a_named_verb_passes_its_one_name_and_gets_the_long_timeout():
    _, _, ran = call({"argv": ["addon-install", "suricata"]})
    assert ran[0][0] == ["/usr/sbin/swirlgate-priv", "addon-install", "suricata"]
    assert ran[0][1]["timeout"] == 900


def test_input_reaches_stdin_and_never_the_log():
    logs = []
    _, _, ran = call({"argv": ["pppoe-password"], "input": "s3cret-pass\n"}, logs=logs)
    assert ran[0][1]["input"] == "s3cret-pass\n"
    assert logs and not any("s3cret" in line for line in logs)


def test_the_crowdsec_console_key_is_input_not_an_argument():
    logs = []
    _, _, ran = call({"argv": ["crowdsec-enroll"], "input": "Enr0llmentKey2026\n"}, logs=logs)
    assert ran[0][0] == ["/usr/sbin/swirlgate-priv", "crowdsec-enroll"]
    assert ran[0][1]["input"] == "Enr0llmentKey2026\n"
    assert logs and not any("Enr0llment" in line for line in logs)
    # the key never fits as an argument: the verb takes none
    code, answer, _ = call({"argv": ["crowdsec-enroll", "Enr0llmentKey2026"]})
    assert code == 2 and "no arguments" in answer["stderr"]


def test_a_stranger_is_refused_before_anything_is_read_or_run():
    code, answer, ran = call({"argv": ["state"]}, allowed={ME + 1})
    assert code == 2 and answer["code"] == 2 and answer["stderr"] == "not allowed" and not ran


@pytest.mark.parametrize("argv", [["boot"], ["addon-keys"], ["serve"], ["rm"], ["--help"]])
def test_root_only_and_unknown_verbs_are_refused(argv):
    code, answer, ran = call({"argv": argv})
    assert code == 2 and "not allowed here" in answer["stderr"] and not ran


@pytest.mark.parametrize("argv", [["state", "x"], ["addon-install"], ["addon-install", "a", "b"],
                                  ["addon-install", "-rf"], ["addon-install", ""],
                                  ["addon-install", "a\nb"], ["addon-install", "x" * 200]])
def test_wrong_arguments_are_refused(argv):
    code, answer, ran = call({"argv": argv})
    assert code == 2 and answer["stderr"].startswith("swirlgate-priv: refused") and not ran


@pytest.mark.parametrize("raw", [b"not json\n", b"[]\n", b'{"argv": "state"}\n', b'{"argv": []}\n',
                                 b'{"argv": ["state"], "env": {}}\n', b'{"argv": ["state"], "input": 1}\n',
                                 b"\xff\xfe\n", b""])
def test_malformed_requests_are_refused(raw):
    code, _, ran = call(raw)
    assert code == 2 and not ran


def test_an_oversized_request_is_refused():
    code, answer, ran = call({"argv": ["state"], "input": "x" * (privsock.MAX_REQUEST + 10)})
    assert code == 2 and "bytes" in answer["stderr"] and not ran


def test_a_helper_that_hangs_is_a_124_not_a_hang():
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    code, answer, _ = call({"argv": ["apply"]}, run=slow)
    assert code == 0 and answer["code"] == 124 and "within 120 s" in answer["stderr"]


def test_the_console_verbs_are_exactly_the_pinned_set():
    """The socket never widens what the console may ask for without this set changing too. Notes on
    the verbs that need one:
    - blockfeed-update starts a fetch, like blocklist-update;
    - the updates verbs read, refresh and start a unit;
    - the three OS-rollback verbs let an admin act; the helper checks the number and the name against
      snapper and the listing;
    - openvpn-profile is the one verb that hands a key to the console, for an admin's download of a
      client profile, its name checked against the running config;
    - ipsec-status reads a tunnel's state and traffic, never its key; ipsec-psk takes the tunnel's name
      on argv and its key on stdin, the way crowdsec-enroll takes the Console key."""
    assert privsock.CONSOLE_VERBS == {"doctor", "ipv6-status", "dns-queries", "journal", "counters", "blockfeed-status",
        "sources-status",                         # every downloaded source's last update and error (read only)
         "blockfeed-update", "snapshots-status",
        "ssh-failures",                           # inside sshd failures (a cursor; read only)
        "apply", "confirm", "rollback", "state", "addons", "suricata-alerts", "zeek-status",
        "suricata-window",                        # the brain's `alerts` (minutes, host; read only)
        "suricata-host",                          # `host_view`'s alerts (minutes, one address; read only)
        "zeek-conns",                             # `host_view`'s connections (one address, minutes; read only)
        "zeek-intel",                             # the Zeek page's matches per intel feed (counts, read only)
        "zeek-scans",                             # the brain's `scans` (the timer's 0640 file, read only)
        "crowdsec-status", "crowdsec-unban",      # the page's read and its one admin action
        "crowdsec-capi-check",                    # "check now", the same read with the CAPI cache skipped
        "crowdsec-enroll", "crowdsec-reload",     # the Console key crosses as input, never argv
        "updates-status", "updates-running", "updates-refresh", "updates-run", "reboot", "poweroff",
        "snapshots-rollback", "snapshots-rollback-cancel", "snapshots-drop-old-root",
        "openvpn-status", "openvpn-profile",      # the page's read and the admin's download
        "ups-status", "ups-secret",               # the UPS page's read, and the NUT server's password as input only
        "metrics-status",                         # the Prometheus exporters: units, listeners, last scrape (read-only)
        "ipsec-status", "ipsec-psk",              # the page's read, and the key as input only
        "notify-status", "notify-secret", "notify-test",   # the page's read, the secret as input only, a test message
        "doctor-accept", "doctor-withdraw",       # an accepted warning: one JSON object as input, the audit row is the helper's
        "secrets-sweep",                          # settles the secrets stored for records that never became real; no argument, no input
        "brain-alert-watch",                      # no argument: root reads the brain's switch itself
        "brain-model-key",                        # the model's API key, as input only
        "actions-status", "action-add", "action-extend", "action-release",   # timed actions (the helper validates again)
        "wg-status", "ntp-status", "doh-status", "unbound-status", "netflow-status", "journal-status",
        "multiwan-status",                         # the uplinks used together: each one's state (read-only)
        "upnp-mappings", "upnp-remove",            # the open port mappings (read-only), and the admin's removal of one
        "services-status",                         # the brain tools' `services`
        "neighbours",                              # the brain tools' `neighbours` (read-only)
        "neighbour-probe",                         # one ARP/NDP probe of an inside address (read-only)
        "ddns-status", "ddns-secret", "ddns-update",   # dynamic DNS: the page's read, the token as input only, update now
        "cert-status", "acme-secret", "cert-renew",   # the certificate page's read, the token as input only, renew now
        "backup-status", "backup-run",            # the page's read (state, removable disks), and the nightly unit started now
        "backup-download",                        # the console's backup download (admin, password again, audited)
        "blocklist-update", "pppoe-password", "pppoe-network-password", "pppoe-status", "addon-install", "addon-remove",
        "addon-data", "addon-remove-data"}                # the data an add-on's removal would delete; and the removal with it


def test_every_console_verb_is_one_the_helper_knows(capsys):
    # the helper's usage text (its docstring) names every verb it knows
    for verb in privsock.CONSOLE_VERBS:
        assert verb in priv.__doc__, verb


def test_request_end_to_end_over_a_real_socket(tmp_path):
    path = tmp_path / "priv.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(1)

    def one():
        conn, _ = srv.accept()
        with conn:
            privsock.serve(conn, allowed={ME}, log=lambda s: None,
                           run=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "out\n", "err\n"))
    t = threading.Thread(target=one)
    t.start()
    try:
        assert privsock.request(["confirm"], path=path) == (1, "out\n", "err\n")
    finally:
        t.join(5)
        srv.close()


def test_request_with_nobody_listening_says_so(tmp_path):
    code, out, err = privsock.request(["state"], path=tmp_path / "none.sock")
    assert code == 1 and out == "" and "not reachable" in err


def test_request_to_a_silent_helper_times_out(tmp_path):
    path = tmp_path / "priv.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(1)
    try:
        code, _, err = privsock.request(["state"], path=path, timeout=0.3)
        assert code == 124 and "no answer" in err
    finally:
        srv.close()


def test_swirlgate_priv_goes_through_the_socket(monkeypatch, capsys):
    from swirlgate import cli
    asked = []

    def fake(argv, input=""):
        asked.append((argv, input))
        return 3, "{}\n", "why\n"
    monkeypatch.setattr(privsock, "request", fake)
    assert cli.main(["priv", "addon-remove", "zeek"]) == 3
    assert asked == [(["addon-remove", "zeek"], cli._who() + "\n")]        # who asked, for the audit rows
    out = capsys.readouterr()
    assert out.out == "{}\n" and out.err == "why\n"


def test_swirlgate_priv_carries_the_console_key_on_stdin(monkeypatch, capsys):
    """`printf KEY | swirlgate priv crowdsec-enroll`: the key crosses as input, like the PPPoE
    password, and the helper's exit code (2 = refused) comes back as swirlgate's."""
    from swirlgate import cli
    asked = []

    def fake(argv, input=""):
        asked.append((argv, input))
        return 2, '{"error": "turn on [crowdsec] and apply first"}\n', ""
    monkeypatch.setattr(privsock, "request", fake)
    monkeypatch.setattr("sys.stdin", io.StringIO("Enr0llmentKey2026\n"))
    assert cli.main(["priv", "crowdsec-enroll"]) == 2
    assert asked == [(["crowdsec-enroll"], "Enr0llmentKey2026\n")]
    assert "crowdsec" in capsys.readouterr().out
    asked.clear()
    assert cli.main(["priv", "crowdsec-reload"]) == 2 and asked[0][1] == ""


def test_read_only_verbs_log_at_info_and_the_rest_at_notice():
    """The unit keeps notice and up (LogLevelMax=notice). The console's every-page reads are
    info and drop out; what changes the box, and every refusal, stays in the journal."""
    for verb, prio in (("state", "<6>"), ("addons", "<6>"), ("pppoe-status", "<6>"), ("counters", "<6>"),
                       ("apply", "<5>"), ("confirm", "<5>"), ("pppoe-password", "<5>"), ("reboot", "<5>")):
        logs = []
        call({"argv": [verb]}, logs=logs)
        assert logs == [f"{prio}uid {ME}: {verb}"], verb
    logs = []
    call({"argv": ["openvpn-profile", "alice"]}, logs=logs)          # a private key leaves: audited
    assert logs[0].startswith("<5>")
    logs = []
    call({"argv": ["no-such-verb"]}, logs=logs)
    assert logs[0].startswith("<4>refused")
    unit = (privsock.Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-priv@.service").read_text()
    assert "\nLogLevelMax=notice\n" in unit


def test_the_console_does_not_log_every_request():
    """Uvicorn's access log would write a journal line per request, and the Status page reloads every
    10 s; failed logins still go to the journal through app.log_login."""
    unit = (privsock.Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service").read_text()
    assert "--no-access-log" in unit


def test_each_verb_has_one_way_in():
    """The sandboxed helper runs only the read-only verbs, the full
    one only the others — a status read never runs unsandboxed because the console asked the other door."""
    code, answer, ran = call({"argv": ["state"]}, read_only=False)
    assert code == 2 and ran == [] and "not allowed here" in answer["stderr"]
    code, answer, ran = call({"argv": ["apply"]}, read_only=True)
    assert code == 2 and ran == [] and "not allowed here" in answer["stderr"]
    code, _, ran = call({"argv": ["zeek-status"]}, read_only=True)
    assert code == 0 and ran[0][0] == ["/usr/sbin/swirlgate-priv", "zeek-status"]


def test_request_picks_the_socket_by_verb():
    assert privsock.socket_for("suricata-alerts") == privsock.SOCKET_RO
    assert privsock.socket_for("dns-queries") == privsock.SOCKET_RO
    assert privsock.socket_for("apply") == privsock.SOCKET
    assert privsock.socket_for("openvpn-profile") == privsock.SOCKET


def add_request(**extra):
    return {"argv": ["action-add"], "input": json.dumps({"kind": "block_ip", "target": "203.0.113.9", **extra})}


def test_force_in_an_action_request_is_refused_from_the_console_user_and_accepted_from_root():
    logs = []
    code, answer, ran = call(add_request(force=True), allowed={ME}, logs=logs)           # ME is not uid 0 in the suite
    if ME == 0:
        assert code == 0 and ran
    else:
        assert code == 2 and "force is only accepted from root" in answer["stderr"] and ran == []
        assert any("force" in line for line in logs)


def test_an_action_request_without_force_goes_through_for_the_console_user():
    code, _, ran = call(add_request(), allowed={ME})
    assert code == 0 and ran and "force" not in json.loads(ran[0][1]["input"])
    code, _, ran = call(add_request(force=False), allowed={ME})
    assert code == 0 and ran


def test_force_for_root_is_served_as_root(monkeypatch):
    monkeypatch.setattr(privsock, "peer_uid", lambda conn: 0)
    code, _, ran = call(add_request(force=True), allowed={0})
    assert code == 0 and json.loads(ran[0][1]["input"])["force"] is True


def test_the_console_users_force_is_refused_whatever_else_the_request_holds(monkeypatch):
    monkeypatch.setattr(privsock, "peer_uid", lambda conn: 1001)
    for text in ('{"force": true}', '{"force": 1}', '{"force": "yes"}', '{"kind": "isolate_device", "force": true}'):
        code, answer, ran = call({"argv": ["action-add"], "input": text}, allowed={1001})
        assert code == 2 and ran == [], text

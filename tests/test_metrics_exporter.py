"""swirlgate's exporter: the text format, what may never be in it, the HTTP side, and the node exporter's start."""
import http.client
import json
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from swirlgate import metrics, metrics_snapshot
from tests.metrics_util import METRICS, SQM, cfg_of
from tests.test_metrics_snapshot import SECRETS, full_box

SAMPLE = re.compile(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)\Z')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|\\["\\n])*)"(?:,|\Z)')


def parse(text: str) -> dict[tuple[str, tuple], float]:
    """A strict reader of the text format 0.0.4: HELP and TYPE once and before the samples, a metric's lines together,
    legal names and escapes, no label set twice. Fails on anything else."""
    assert text.endswith("\n") and "\r" not in text
    out, seen, current, helped = {}, set(), None, None
    for line in text[:-1].split("\n"):
        if line.startswith("# HELP "):
            name = line.split(" ", 3)[2]
            assert name not in seen, f"{name} comes in two pieces"
            seen.add(name)
            helped = name
        elif line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ")
            assert name == helped and kind in ("gauge", "counter")
            assert (kind == "counter") == name.endswith("_total")
            current = name
        else:
            m = SAMPLE.match(line)
            assert m, line
            assert m[1] == current, f"{m[1]} without its own TYPE"
            labels, rest = [], m[2] or ""
            while rest:
                one = LABEL.match(rest)
                assert one, line
                labels.append((one[1], one[2]))
                rest = rest[one.end():]
            key = (m[1], tuple(labels))
            assert key not in out, f"{line}: twice"
            out[key] = float(m[3])
    return out


def snapshot(tmp_path, samples, at=1000.0):
    f = tmp_path / "snapshot.json"
    f.write_text(json.dumps({"at": at, "samples": samples}))
    return f


# --- the format

def test_a_full_box_is_legal_and_every_metric_is_there(tmp_path):
    root, run, now = full_box(tmp_path)
    several = metrics_snapshot.collect(root, run, now)
    f = snapshot(tmp_path, several)
    got = parse(metrics.page(f, 1010.0))
    assert {name for name, _ in got} == set(metrics.METRICS)
    assert got["swirlgate_snapshot_age_seconds", ()] == 10


def test_every_metric_is_named_and_described_by_the_rules():
    for name, (kind, labels, about) in metrics.METRICS.items():
        assert re.fullmatch(r"swirlgate_[a-z][a-z0-9_]*", name) and kind in ("gauge", "counter")
        assert about.endswith(".") and "\n" not in about
        assert set(labels) <= {"version", "uplink", "network", "direction", "addon", "unit", "check"}


def test_escaping_and_numbers():
    assert metrics.escape('a\\b"c\nd') == 'a\\\\b\\"c\\nd'
    assert [metrics.number(v) for v in (3, 3.0, 0.0042, 12345678901234)] == ["3", "3", "0.0042", "12345678901234"]


def test_a_label_set_appears_once():
    one = ("swirlgate_uplink_up", {"uplink": "wan"}, 1)
    assert metrics.exposition([one, one, ("swirlgate_uplink_up", {"uplink": "wan2"}, 0)]).count('uplink="wan"') == 1


# --- what may not leave the box

def test_nothing_of_a_device_a_person_or_a_secret_is_in_the_output(tmp_path):
    """The fixture's files hold leases with names, uplink addresses, a probe's target, doctor messages: none of it may
    be in the snapshot either, which any local user can read."""
    root, run, now = full_box(tmp_path)
    samples = metrics_snapshot.collect(root, run, now)
    text = metrics.page(snapshot(tmp_path, samples), 1000.0)
    for where in (json.dumps(samples), text):
        for secret in SECRETS:
            assert secret not in where, secret
        assert not re.search(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", where)
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", where)


@pytest.mark.parametrize("name,labels,value", [
    ("swirlgate_uplink_up", {"uplink": "02:00:00:00:00:07"}, 1), ("swirlgate_uplink_up", {"uplink": "192.0.2.7"}, 1),
    ("swirlgate_uplink_up", {"uplink": "wan", "mac": "x"}, 1), ("swirlgate_uplink_up", {}, 1),
    ("swirlgate_uplink_up", {"uplink": 'x"} 1\nevil 1'}, 1), ("swirlgate_uplink_up", {"uplink": None}, 1),
    ("swirlgate_not_listed", {}, 1), ("swirlgate_conntrack_entries", {}, float("nan")),
    ("swirlgate_conntrack_entries", {}, True), ("swirlgate_conntrack_entries", {}, "7"),
    ("swirlgate_conntrack_entries", [], 7), (["x"], {}, 7)])
def test_a_sample_the_list_does_not_describe_is_dropped(name, labels, value):
    assert metrics.exposition([(name, labels, value)]).strip() == ""


# --- age

def test_old_figures_are_left_out_and_the_age_says_so(tmp_path):
    f = snapshot(tmp_path, [["swirlgate_conntrack_entries", {}, 7]])
    got = parse(metrics.page(f, 1000.0 + metrics.STALE + 1))
    assert got["swirlgate_snapshot_fresh", ()] == 0 and got["swirlgate_snapshot_age_seconds", ()] == metrics.STALE + 1
    assert ("swirlgate_conntrack_entries", ()) not in got
    assert ("swirlgate_conntrack_entries", ()) in parse(metrics.page(f, 1000.0 + metrics.STALE))


@pytest.mark.parametrize("text", [None, "", "{", "[]", '{"at": 1}', '{"at": "x", "samples": []}', '{"at": 1, "samples": [1]}'])
def test_no_snapshot_or_a_broken_one_is_an_answer_and_not_an_error(tmp_path, text):
    f = tmp_path / "s.json"
    if text is not None:
        f.write_text(text)
    got = parse(metrics.page(f, 5.0))
    assert got["swirlgate_snapshot_fresh", ()] == 0 and len(got) == 2


# --- the server

@pytest.fixture
def server(tmp_path):
    class Handler(metrics.Handler):
        snapshot = snapshot(tmp_path, [["swirlgate_conntrack_entries", {}, 7]], at=metrics.uptime())
        last_scrape = tmp_path / "last-scrape"
    (sock,) = metrics.listeners(["127.0.0.1"], 0)
    slots = threading.BoundedSemaphore(2)
    s = metrics.Server(sock, slots, Handler)
    t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    yield s, sock.getsockname()[1], tmp_path / "last-scrape"
    s.shutdown()
    s.server_close()


def ask(port, method="GET", path="/metrics"):
    # The server gives a slot back when its thread ends, which is after the client has read the answer. A test that
    # asks again at once can find both slots still taken and is then hung up on, as the limit means it to be: that is
    # the earlier answer's thread, not a refusal of this request, so it is asked again.
    deadline = time.time() + 5
    while True:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            c.request(method, path)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read().decode()
        except ConnectionError:
            if time.time() > deadline:
                raise
            time.sleep(0.02)
        finally:
            c.close()


def test_a_scrape_is_answered_and_its_time_is_kept(server):
    _, port, last = server
    code, headers, body = ask(port)
    assert code == 200 and headers["Content-Type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert parse(body)["swirlgate_conntrack_entries", ()] == 7
    assert headers["Server"] == "swirlgate" and "Python" not in str(headers)
    deadline = time.time() + 5
    while not last.exists() and time.time() < deadline:
        time.sleep(0.02)
    assert last.read_bytes() == b""


def test_other_paths_and_methods_get_nothing(server):
    _, port, last = server
    assert ask(port, path="/")[0] == 200 and "swirlgate_" not in ask(port, path="/")[2]
    assert ask(port, path="/../etc/passwd")[0] == 404
    assert ask(port, "POST")[0] == 501 and ask(port, "HEAD")[2] == ""
    assert not last.exists()


def test_no_more_than_the_limit_are_answered_at_once_and_the_slots_come_back(server):
    s, port, _ = server
    held = [socket.create_connection(("127.0.0.1", port), timeout=10) for _ in range(2)]
    deadline = time.time() + 5
    while s.slots._value and time.time() < deadline:
        time.sleep(0.02)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as extra:
        assert extra.recv(1) == b""
    for h in held:
        h.close()
    while s.slots._value < 2 and time.time() < deadline + 5:
        time.sleep(0.02)
    assert ask(port)[0] == 200


def test_a_request_that_drips_in_is_cut(server, monkeypatch):
    monkeypatch.setattr(metrics, "REQUEST_SECONDS", 0.5)
    _, port, _ = server
    with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
        c.sendall(b"GET /metrics HTTP/1.0\r\n")
        began = time.time()
        for _ in range(20):
            time.sleep(0.1)
            try:
                c.sendall(b"X-A: b\r\n")
            except OSError:
                break
        else:
            assert c.recv(1) == b""
        assert time.time() - began < 5


@pytest.mark.parametrize("head", [
    b"GET /metrics HTTP/1.0\r\n" + b"X-A: " + b"a" * 20000 + b"\r\n", b"GET /" + b"a" * 20000,
    b"GET /metrics HTTP/1.0\r\n" + (b"X-A: " + b"a" * 1000 + b"\r\n") * 20,
], ids=["one header", "the request line", "many headers"])
def test_a_request_of_any_length_is_read_only_up_to_the_limit(server, head):
    """The end of the request is never sent: what closes the connection is its length and not the deadline."""
    _, port, _ = server
    with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
        began = time.time()
        got = b"nothing yet"
        try:
            c.sendall(head)
            got = c.recv(1)
        except ConnectionError:                         # closed with some of it unread
            got = b""
        assert got == b"" and time.time() - began < metrics.REQUEST_SECONDS / 2
    assert ask(port)[0] == 200


def test_a_collectors_request_is_well_below_the_limit(server):
    _, port, _ = server
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", "/metrics", headers={f"X-{i}": "a" * 1000 for i in range(12)})
    assert c.getresponse().status == 200


def test_an_address_that_is_on_no_interface_yet_can_be_listened_on():
    (s,) = metrics.listeners(["192.0.2.77"], 0)
    assert s.getsockname()[0] == "192.0.2.77"
    s.close()


def test_a_port_somebody_holds_is_named():
    (s,) = metrics.listeners(["127.0.0.1"], 0)
    port = s.getsockname()[1]
    with pytest.raises(OSError, match=f"127.0.0.1:{port}"):
        metrics.listeners(["127.0.0.1"], port)
    s.close()


# --- the node exporter

CHILD = """
import json, os, socket, sys
from pathlib import Path
from swirlgate import metrics
def execve(path, argv, env):
    names = [socket.socket(fileno=os.dup(fd)).getsockname()[0] for fd in (3, 4)]
    kept = [os.get_inheritable(fd) for fd in (3, 4)]
    json.dump([path, argv, env, names, kept, os.getpid()], sys.stdout)
    sys.stdout.flush()
metrics.node(Path(sys.argv[1]), execve)
"""


def test_the_node_exporter_is_given_sockets_and_a_short_list_of_collectors(tmp_path):
    """In a process of its own: the start moves the sockets to descriptors 3 and up, over whatever this one has there."""
    listen = tmp_path / "listen.json"
    listen.write_text(json.dumps({"addresses": ["127.0.0.1", "192.0.2.77"], "node_port": 0, "port": 0}))
    r = subprocess.run([sys.executable, "-c", CHILD, str(listen)], capture_output=True, text=True, check=True, timeout=60)
    path, argv, env, names, kept, child = json.loads(r.stdout)
    assert path == argv[0] == "/usr/bin/prometheus-node-exporter"
    assert names == ["127.0.0.1", "192.0.2.77"] and kept == [True, True]
    assert env["LISTEN_FDS"] == "2" and env["LISTEN_PID"] == str(child)
    assert "--web.systemd-socket" in argv and "--collector.disable-defaults" in argv
    on = {a.removeprefix("--collector.") for a in argv if re.fullmatch(r"--collector\.[a-z_]+", a)} - {"disable-defaults"}
    assert on == set(metrics.NODE_COLLECTORS)
    assert not on & {"textfile", "systemd", "arp", "wifi", "nfs", "nfsd", "dmi", "os", "conntrack", "processes"}
    assert not any("listen-address" in a for a in argv)


def test_the_node_exporter_sizes_no_directory_its_unit_hides():
    """Its list of mounts is the box's, but a size asked under a hidden path is that of what systemd put in its place."""
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-node-exporter.service").read_text()
    (rule,) = [a.split("=", 1)[1] for a in metrics.NODE_ARGS if a.startswith("--collector.filesystem.mount-points-exclude=")]
    hidden = re.search(r"^InaccessiblePaths=(.+)$", unit, re.M)[1].split() + ["/run/swirlgate", "/home", "/root"]
    for path in (p.lstrip("-") for p in hidden if not p.startswith("-/etc")):       # nothing is mounted below /etc
        assert re.search(rule, path) and re.search(rule, path + "/x"), path
    for path in ("/", "/boot/efi", "/var", "/var/lib", "/var/log", "/srv"):
        assert not re.search(rule, path), path


def test_what_the_exporter_reads_is_what_its_unit_leaves_it():
    """/run/swirlgate is hidden but for the one directory, and the other two are outside it."""
    from swirlgate.modules.metrics import DIR
    assert metrics.LISTEN.parent == DIR == Path("/run/swirlgate/metrics")
    for path in (metrics.SNAPSHOT, metrics.LAST_SCRAPE):
        assert not path.is_relative_to("/run/swirlgate") and not path.is_relative_to("/var/lib/swirlgate")
    child = ("import sys\nseen = []\nsys.addaudithook(lambda e, a: seen.append(str(a[0])) if e == 'open' else None)\n"
             "import swirlgate.metrics\nprint(*seen, sep='\\n')")
    read = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True, check=True, timeout=60).stdout
    assert "swirlgate" in read and not re.search(r"^/(etc|run|var/lib)/swirlgate", read, re.M)


def test_an_interface_named_after_its_mac_is_left_out():
    (rule,) = [a.split("=", 1)[1] for a in metrics.NODE_ARGS if a.startswith("--collector.netdev.device-exclude=")]
    for name in ("enx020000000077", "wlx0200000000ab", "wwx0200000000ff"):
        assert re.search(rule, name)
    for name in ("eth0", "lan1", "br-lan", "ppp-wan", "ifb-wan", "wg0", "enp1s0", "xfrm-office", "lan1.70"):
        assert not re.search(rule, name)


def test_the_command_line(capsys, tmp_path, monkeypatch):
    assert metrics.main([]) == 2 and metrics.main(["serve", "x"]) == 2
    monkeypatch.setitem(metrics.main.__globals__, "serve", lambda: (_ for _ in ()).throw(OSError(98, "in use")))
    assert metrics.main(["serve"]) == 1 and "in use" in capsys.readouterr().err


def test_the_config_of_a_full_box_is_one_the_module_accepts():
    from swirlgate.modules import metrics as module
    assert module.MODULE.validate(cfg_of(METRICS + SQM)) == []

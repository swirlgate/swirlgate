"""The DoH status helper: the query bytes, the answer check, and the unit state — no sockets."""
import struct
import subprocess

from swirlgate import doh_status


def test_query_is_one_a_record_for_the_name():
    q = doh_status.build_query("cloudflare.com", 0x1234)
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", q[:12])
    assert (rid, flags, qd, an, ns, ar) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert q[12:] == (b"\ncloudflare\x03com\x00" + struct.pack(">HH", 1, 1))


def reply(qid: int, rcode: int = 0, an: int = 1, qd: int = 1, response: bool = True) -> bytes:
    flags = (0x8180 if response else 0x0180) | rcode
    return struct.pack(">HHHHHH", qid, flags, qd, an, 0, 0) + b"\x00" * 20


def test_answered_reads_the_header():
    assert doh_status.answered(reply(0x4242), 0x4242)
    assert not doh_status.answered(reply(0x4242), 0x9999)                    # someone else's answer
    assert not doh_status.answered(reply(0x4242, rcode=2), 0x4242)           # SERVFAIL
    assert not doh_status.answered(reply(0x4242, an=0), 0x4242)              # an answer without one
    assert not doh_status.answered(reply(0x4242, response=False), 0x4242)    # a query, not a reply
    assert not doh_status.answered(b"short", 1)


class FakeSocket:
    """Stands in for the UDP socket: one canned reply, or one canned failure."""
    def __init__(self, data: bytes | None = None, error: Exception | None = None):
        self.data, self.error, self.sent, self.addr = data, error, None, None

    def __call__(self, family, kind):
        return self

    def settimeout(self, t):
        pass

    def connect(self, addr):
        self.addr = addr

    def send(self, data):
        self.sent = data
        if self.error:
            raise self.error

    def recvfrom(self, n):
        if self.error:
            raise self.error
        return self.data, self.addr

    def close(self):
        pass


def test_probe_asks_the_proxy_and_times_the_answer():
    s = FakeSocket(data=reply(0x1234))
    out = doh_status.probe(sock=s, qid=0x1234)
    assert out["answered"] is True and out["error"] is None
    assert isinstance(out["ms"], int) and out["ms"] >= 0
    assert s.addr == ("127.0.0.1", 5053)
    assert s.sent[:12] == doh_status.build_query(qid=0x1234)[:12]


def test_probe_only_counts_an_answer_to_its_own_query():
    out = doh_status.probe(sock=FakeSocket(data=reply(0x9999)), qid=0x1234)
    assert out["answered"] is False and out["ms"] is None and "not with an answer" in out["error"]
    ids = set()
    for _ in range(3):
        s = FakeSocket(data=reply(0))
        doh_status.probe(sock=s)                       # no qid given: a fresh random one each time
        ids.add(s.sent[:2])
    assert len(ids) == 3


def test_probe_reports_a_timeout():
    out = doh_status.probe(sock=FakeSocket(error=TimeoutError("timed out")))
    assert out["answered"] is False and out["ms"] is None and "timed out" in out["error"]


def test_probe_reports_a_refused_port_and_a_bad_answer():
    out = doh_status.probe(sock=FakeSocket(error=ConnectionRefusedError()))
    assert out["answered"] is False and out["error"]
    out = doh_status.probe(sock=FakeSocket(data=struct.pack(">HHHHHH", 1, 0x8183, 1, 0, 0, 0)), qid=1)
    assert out["answered"] is False and "not with an answer" in out["error"]


class Runner:
    def __init__(self, code: int = 0):
        self.code = code
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, "", "")


def test_status_says_the_unit_is_down_without_probing():
    probed = []
    out = doh_status.status(Runner(code=3), probe=lambda: probed.append(1) or {})
    assert out["active"] is False and out["answered"] is False and "not running" in out["error"]
    assert probed == []


def test_status_probes_when_the_unit_is_up():
    out = doh_status.status(Runner(code=0), probe=lambda: {"answered": True, "ms": 41, "error": None})
    assert out == {"active": True, "answered": True, "ms": 41, "error": None}

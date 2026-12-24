"""swirlgate's Prometheus exporter, and the start of Debian's node exporter beside it.

    python3 -m swirlgate.metrics serve      (what swirlgate-metrics.service runs)
    python3 -m swirlgate.metrics node       (what swirlgate-node-exporter.service runs: opens the sockets, then becomes
                                             /usr/bin/prometheus-node-exporter)

Which addresses and ports: /run/swirlgate/metrics/listen.json (swirlgate/modules/metrics.py renders it).

**serve** answers `GET /metrics` from a snapshot that a root job wrote (swirlgate/metrics_snapshot.py, every
`swirlgate-metrics-snapshot.timer`): numbers, and names the configuration gives. This process faces the network, so it
runs as a user made at each start that can read nothing of root's, and a scrape only turns one small file into text:
it runs no command and starts no doctor, however often it is asked. What the snapshot says is checked again here
against METRICS, the one list of what may leave the box, so a name or a label that is not in it is dropped.
A snapshot older than STALE is not served as if it were current: only its age and `swirlgate_snapshot_fresh 0` are.

**node** hands the node exporter listening sockets the way systemd's socket activation does (`--web.systemd-socket`,
LISTEN_FDS from descriptor 3). Its own `--web.listen-address` cannot bind an address that does not exist yet, and one of
a VLAN made by the same apply, or of a port without a cable at boot, does not. A socket with IP_FREEBIND can. The same
is done for the exporter here.
"""
from __future__ import annotations

import fcntl
import io
import json
import os
import re
import socket
import sys
import threading
import time
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn

from swirlgate import __version__
from swirlgate.modules.metrics import LISTEN, NODE_BIN

SNAPSHOT = Path("/run/swirlgate-metrics/snapshot.json")          # the snapshot job's RuntimeDirectory
LAST_SCRAPE = Path("/run/swirlgate-metrics-exporter/last-scrape")     # this process's own: its mtime is the time
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
STALE = 180                     # seconds: six runs of the job missed
SNAPSHOT_LIMIT = 1 << 20
MAX_CONNECTIONS = 16            # answered at once; one more is closed unanswered
REQUEST_SECONDS = 15            # the longest one connection may take, however slowly it sends
REQUEST_BYTES = 16 * 1024      # the longest request line and headers together; the standard library's own limit is 6 MB
IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)

# Everything this exporter can say: name -> (type, labels, help). The guide's table is checked against it.
METRICS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "swirlgate_build_info": ("gauge", ("version",), "The installed swirlgate version, as a label; the value is always 1."),
    "swirlgate_snapshot_fresh": ("gauge", (), "1 while the figures below are current, 0 when they are too old and left out."),
    "swirlgate_snapshot_age_seconds": ("gauge", (), "Seconds since the figures were collected on the box."),
    "swirlgate_uplink_up": ("gauge", ("uplink",), "1 while the uplink works: its probes are answered with several uplinks "
                                                  "in use, else its device is up."),
    "swirlgate_uplink_active": ("gauge", ("uplink",), "1 while the uplink takes new connections."),
    "swirlgate_uplink_share_ratio": ("gauge", ("uplink",), "The uplink's share of new connections, 0 to 1."),
    "swirlgate_uplink_probe_duration_seconds": ("gauge", ("uplink",), "Round trip of the last answered probe (several "
                                                                      "uplinks only)."),
    "swirlgate_uplink_probe_failed_rounds": ("gauge", ("uplink",), "Probe rounds in a row without an answer (several "
                                                                   "uplinks only)."),
    "swirlgate_cake_sent_bytes_total": ("counter", ("network", "direction"), "Bytes the shaper sent."),
    "swirlgate_cake_dropped_packets_total": ("counter", ("network", "direction"), "Packets the shaper dropped."),
    "swirlgate_cake_backlog_bytes": ("gauge", ("network", "direction"), "Bytes waiting in the shaper."),
    "swirlgate_cake_rate_bits_per_second": ("gauge", ("network", "direction"), "The configured rate of the shaper."),
    "swirlgate_conntrack_entries": ("gauge", (), "Connections the firewall tracks."),
    "swirlgate_conntrack_entries_limit": ("gauge", (), "The most connections the firewall can track."),
    "swirlgate_dhcp_leases": ("gauge", ("network",), "Current DHCP leases of the network, static ones included."),
    "swirlgate_dhcp_pool_addresses": ("gauge", ("network",), "Addresses in the network's DHCP pool."),
    "swirlgate_dhcp_pool_used_addresses": ("gauge", ("network",), "Addresses of the pool that are leased now."),
    "swirlgate_addon_unit_up": ("gauge", ("addon", "unit"), "1 while the service of an add-on that is switched on runs."),
    "swirlgate_doctor_check_status": ("gauge", ("check",), "Result of the check in the last hourly doctor run: 0 ok, "
                                                           "1 warn, 2 fail. A check that does not apply is left out."),
    "swirlgate_doctor_age_seconds": ("gauge", (), "Seconds since that doctor run."),
}
# Names from the configuration, unit and check names, a version: none has a colon, so no MAC and no IPv6 address fits.
LABEL_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~@-]{0,63}\Z")
IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}\Z")

Sample = tuple[str, dict[str, str], float]


def escape(value: str) -> str:
    """A label value as the text format wants it."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def accepted(name: object, labels: object, value: object) -> bool:
    """Is this a sample METRICS describes, with label values that can only be names?"""
    if not isinstance(name, str) or name not in METRICS or not isinstance(labels, dict):
        return False
    if set(labels) != set(METRICS[name][1]):
        return False
    if any(not isinstance(v, str) or not LABEL_VALUE.match(v) or IPV4.match(v) for v in labels.values()):
        return False
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1e300


def exposition(samples: Iterable[Sample]) -> str:
    """The text format, version 0.0.4: each metric's HELP and TYPE once, then its samples together, one per label
    set (a repeated one is dropped: Prometheus refuses the whole scrape for it)."""
    rows: dict[str, dict[str, str]] = {}
    for name, labels, value in samples:
        if accepted(name, labels, value):
            order = METRICS[name][1]
            text = "{" + ",".join(f'{k}="{escape(labels[k])}"' for k in order) + "}" if order else ""
            rows.setdefault(name, {}).setdefault(text, number(value))
    out = []
    for name, (kind, _, about) in METRICS.items():
        if name in rows:
            out += [f"# HELP {name} " + about.replace("\\", "\\\\").replace("\n", "\\n"), f"# TYPE {name} {kind}"]
            out += [f"{name}{labels} {value}" for labels, value in rows[name].items()]
    return "\n".join(out) + "\n"


def uptime() -> float:
    """Seconds since boot, sleep included: a clock that is set right after the boot does not make a snapshot old."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def page(path: Path = SNAPSHOT, now: float | None = None) -> str:
    """What a scrape is answered: the snapshot's samples, or only that there are none worth serving."""
    samples: list[Sample] = [("swirlgate_build_info", {"version": __version__}, 1)]
    age, found = None, []
    try:
        with path.open("rb") as f:
            doc = json.loads(f.read(SNAPSHOT_LIMIT))
        age = max(0.0, (uptime() if now is None else now) - float(doc["at"]))
        found = [(s[0], s[1], s[2]) for s in doc["samples"]]
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        age, found = None, []                           # not written yet, or not a snapshot
    fresh = age is not None and age <= STALE
    samples.append(("swirlgate_snapshot_fresh", {}, int(fresh)))
    if age is not None:
        samples.append(("swirlgate_snapshot_age_seconds", {}, round(age, 1)))
    return exposition(samples + (found if fresh else []))


class Request:
    """The request as BaseHTTPRequestHandler reads it, line by line, but no more than REQUEST_BYTES of it: all the
    connections there may be at once have to fit into the unit's MemoryMax=."""

    def __init__(self, raw: io.BufferedIOBase):
        self._raw, self._left = raw, REQUEST_BYTES

    def readline(self, size: int) -> bytes:
        line = self._raw.readline(min(size, self._left + 1))
        self._left -= len(line)
        if self._left < 0:
            raise ConnectionAbortedError("the request is too long")     # ends the connection, see handle_error
        return line

    def close(self) -> None:
        self._raw.close()


class Handler(BaseHTTPRequestHandler):
    """HTTP/1.0: one request, one answer, closed."""
    timeout = REQUEST_SECONDS
    snapshot = SNAPSHOT
    last_scrape: Path | None = LAST_SCRAPE

    def setup(self) -> None:
        super().setup()
        self.rfile = Request(self.rfile)
        # `timeout` starts again with every byte; this one does not
        self._deadline = threading.Timer(REQUEST_SECONDS, self._cut)
        self._deadline.daemon = True
        self._deadline.start()

    def _cut(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self) -> None:
        self._deadline.cancel()
        super().finish()

    def version_string(self) -> str:
        return "swirlgate"

    def log_message(self, format: str, *args: object) -> None:
        pass                                            # a line per scrape would fill the journal

    def _answer(self, code: int, text: str, kind: str = "text/plain; charset=utf-8") -> None:
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.close_connection = True
        self._answer(code, f"{int(code)}\n")

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/metrics":
            self._answer(200, page(self.snapshot), CONTENT_TYPE)
            self._note()
        elif path == "/":
            self._answer(200, "swirlgate exporter: the metrics are at /metrics\n")
        else:
            self._answer(404, "404: the metrics are at /metrics\n")

    do_HEAD = do_GET

    def _note(self) -> None:
        """The console shows when the last scrape was; who made it is not kept."""
        if self.last_scrape is None or self.command != "GET":
            return
        try:
            self.last_scrape.touch()
        except OSError:
            pass


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, sock: socket.socket, slots: threading.BoundedSemaphore, handler: type = Handler):
        super().__init__(sock.getsockname(), handler, bind_and_activate=False)
        self.socket.close()                             # the one HTTPServer made; ours is bound already
        self.socket = sock
        self.slots = slots

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:                           # no thread was started, so none gives the slot back
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address) -> None:
        pass                                            # a client that went away is not news


def listeners(addresses: list[str], port: int) -> list[socket.socket]:
    """One listening socket per address, whether or not the address is on an interface yet."""
    out: list[socket.socket] = []
    try:
        for a in addresses:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            out.append(s)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)
            s.bind((a, port))
            s.listen(64)
    except OSError as e:
        for s in out:
            s.close()
        raise OSError(e.errno, f"{a}:{port}: {e.strerror}") from None
    return out


def serve(listen: Path = LISTEN) -> int:
    doc = json.loads(listen.read_text())
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    servers = [Server(s, slots) for s in listeners(doc["addresses"], doc["port"])]
    if not servers:
        print(f"{listen} names no address", file=sys.stderr)
        return 1
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[0].serve_forever()                          # until systemd's SIGTERM ends the process
    return 0


# What the node exporter collects, and nothing else (`--collector.disable-defaults`): what a person looks at to size or
# watch a router. Left out of its default set on purpose: those that name devices or neighbours (arp), that describe
# the hardware or the system for somebody choosing an exploit (dmi, os, selinux), that read files other programs write
# (textfile), that repeat what the other exporter says (conntrack), and those for hardware a router does not have.
NODE_COLLECTORS = ("cpu", "diskstats", "filesystem", "hwmon", "loadavg", "meminfo", "netdev", "pressure", "stat", "uname",
                   "vmstat")
NODE_ARGS = (
    "--web.systemd-socket", "--web.disable-exporter-metrics", "--web.max-requests=4", "--log.level=warn",
    "--collector.disable-defaults", *(f"--collector.{c}" for c in NODE_COLLECTORS),
    # disks only: a network share's name says where the backups are, and asking a dead one hangs the scrape
    "--collector.filesystem.fs-types-include=^(btrfs|ext[234]|f2fs|vfat|xfs|zfs)$",
    # its own default list, and /home, /root and /var/lib/swirlgate: the unit's sandbox hides those, so their figures would
    # be another disk's
    "--collector.filesystem.mount-points-exclude=^/(dev|proc|run|sys|mnt|media|home|root|tmp|var/tmp|var/lib/swirlgate|var/lib/docker/.+"
    "|var/lib/containers/storage/.+)($|/)",
    # from /proc/net/dev: asking the kernel by netlink would need a kind of socket the unit does not allow
    "--no-collector.netdev.netlink",
    # Debian names a USB adapter or phone after its MAC (enx…, wlx…, wwx…); one that the configuration does not name keeps that
    "--collector.netdev.device-exclude=^[a-z]{2}x[0-9a-f]{12}$",
    # without udev's database the disk info has no serial number, model or WWN
    "--path.udev.data=/nonexistent",
)
FIRST_FD = 3                    # systemd's SD_LISTEN_FDS_START


def node(listen: Path = LISTEN, execve=os.execve, binary: Path = NODE_BIN) -> int:
    doc = json.loads(listen.read_text())
    socks = listeners(doc["addresses"], doc["node_port"])
    if not socks:
        print(f"{listen} names no address", file=sys.stderr)
        return 1
    # above every target first, so that no dup2 lands on a socket that has not been moved yet
    high = [fcntl.fcntl(s.fileno(), fcntl.F_DUPFD_CLOEXEC, FIRST_FD + len(socks)) for s in socks]
    for i, fd in enumerate(high):
        os.dup2(fd, FIRST_FD + i, inheritable=True)
    env = {"PATH": "/usr/bin:/bin", "LISTEN_PID": str(os.getpid()), "LISTEN_FDS": str(len(socks))}
    execve(str(binary), [str(binary), *NODE_ARGS], env)
    return 1                                            # only a test's execve returns


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    jobs = {"serve": serve, "node": node}
    if len(argv) != 1 or argv[0] not in jobs:
        print("usage: python3 -m swirlgate.metrics serve|node", file=sys.stderr)
        return 2
    try:
        return jobs[argv[0]]()
    except (OSError, ValueError, KeyError) as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

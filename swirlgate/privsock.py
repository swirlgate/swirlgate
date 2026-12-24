"""The console's way to root: a Unix socket in front of `swirlgate-priv`, instead of sudo.

Whatever sudo starts is a child of the console and inherits its systemd sandbox, so the console could
not have one (a read-only /etc would make every apply fail). Over this socket the root side is a
separate unit that systemd starts per connection (`swirlgate-priv.socket`, `Accept=yes`,
`swirlgate-priv@.service`), and the console can be locked down as far as it likes.

There are two such sockets. Most of what the console asks is a read of data an attacker on the wire can
shape (Suricata's eve.json, Zeek's and dnsmasq's logs, CrowdSec's decisions), parsed as root every 10 s by
the Status page. Those verbs (`read_only` in `swirlgate/verbs.py`) go to `/run/swirlgate-priv-ro.sock` →
`swirlgate-priv-ro@.service`: the same code, but the filesystem read-only (ProtectSystem=strict, a few
named state directories excepted), no privilege gain, no kernel tunables. Everything that changes the
box goes to the full helper, which refuses a read-only verb, so each verb has exactly one way in.
`request` picks the socket.

What crosses the socket is one JSON line each way:

    request   {"argv": ["apply"], "input": ""}          argv = [verb, its arguments ...]
    answer    {"code": 0, "stdout": "...", "stderr": "..."}

The root side checks three things before it runs anything, each on its own:

1. who is asking: `SO_PEERCRED` must say root or the `swirlgate` user. The socket file is already
   root:swirlgate 0660; this is the second lock, not the only one. `force` in an `action-add` request
   (past `[actions] protected`) is accepted from root only.
2. the verb: only CONSOLE_VERBS, the rows of `swirlgate/verbs.py` marked `console`.
3. the shape: exactly as many arguments as the verb has in the table (`args`), each short, printable and
   not an option; a request of at most MAX_REQUEST bytes.

Then it runs `/usr/sbin/swirlgate-priv <argv>` and answers its exit code and output. `swirlgate-priv`
itself still validates everything it is given: the socket replaces the door, not the checks behind it."""
from __future__ import annotations

import json
import os
import pwd
import socket
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from swirlgate import verbs

SOCKET = Path("/run/swirlgate-priv.sock")
SOCKET_RO = Path("/run/swirlgate-priv-ro.sock")
SWIRLGATE_PRIV = "/usr/sbin/swirlgate-priv"
CONSOLE_USER = "swirlgate"
MAX_REQUEST = 64 * 1024
MAX_ANSWER = 8 * 1024 * 1024
MAX_ARG = 128

# What the console may ask for, from the one verb table (swirlgate/verbs.py).
CONSOLE_VERBS = verbs.CONSOLE_VERBS
NAMED_VERBS = frozenset(n for n in CONSOLE_VERBS if verbs.VERBS[n].args == 1)
SIMPLE_VERBS = CONSOLE_VERBS - NAMED_VERBS
timeout_for = verbs.timeout_for
quiet = verbs.quiet


class Refused(Exception):
    """A request the root side will not run. The message goes back to the caller as stderr."""


def socket_for(verb: str) -> Path:
    return SOCKET_RO if verb in verbs.READ_ONLY_VERBS else SOCKET


def check_request(raw: bytes, read_only: bool = False) -> tuple[list[str], str]:
    """A request line → (argv, stdin text), or Refused with the reason. `read_only`: this is the
    sandboxed helper, which runs only the read-only verbs; the full one runs only the others."""
    if len(raw) > MAX_REQUEST:
        raise Refused(f"request over {MAX_REQUEST} bytes")
    try:
        req = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("request is not one JSON object") from None
    if not isinstance(req, dict) or set(req) - {"argv", "input"}:
        raise Refused("request must be {\"argv\": [...], \"input\": \"...\"}")
    argv, text = req.get("argv"), req.get("input", "")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Refused("argv must be a non-empty list of strings")
    if not isinstance(text, str):
        raise Refused("input must be a string")
    verb = argv[0]
    if verb not in CONSOLE_VERBS or (verb in verbs.READ_ONLY_VERBS) != read_only:
        raise Refused(f"verb not allowed here: {verb[:MAX_ARG]!r}")
    want = verbs.VERBS[verb].args
    if len(argv) != 1 + want:
        raise Refused(f"{verb} takes {'one NAME' if want == 1 else f'{want} arguments' if want else 'no arguments'}")
    for a in argv[1:]:
        if not a or len(a) > MAX_ARG or not a.isprintable() or a.startswith("-"):
            raise Refused("argument must be a short printable name")
    return argv, text


def peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def console_uid() -> int | None:
    try:
        return pwd.getpwnam(CONSOLE_USER).pw_uid
    except KeyError:
        return None


def _read_line(conn: socket.socket, limit: int) -> bytes:
    """Up to the first newline or EOF; one byte over the limit is enough to refuse."""
    buf = b""
    while b"\n" not in buf and len(buf) <= limit:
        chunk = conn.recv(65536)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\n", 1)[0] if b"\n" in buf else buf


def _answer(conn: socket.socket, code: int, stdout: str = "", stderr: str = "") -> None:
    doc = {"code": code, "stdout": stdout, "stderr": stderr}
    data = json.dumps(doc).encode() + b"\n"
    if len(data) > MAX_ANSWER:
        data = json.dumps({"code": 1, "stdout": "", "stderr": "answer too large"}).encode() + b"\n"
    try:
        conn.sendall(data)
    except OSError:
        pass                                # the caller gave up (its own timeout); nothing to tell


Run = Callable[..., subprocess.CompletedProcess]


def _asks_force(text: str) -> bool:
    """Whether an `action-add` request names `force`. It lifts the owner's protected list, which a person at a
    root shell may ask for (`swirlgate action block --force`); the console's user is never that person, whatever
    code runs as it."""
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    return isinstance(doc, dict) and "force" in doc and doc["force"] is not False


def serve(conn: socket.socket, allowed: set[int] | None = None, run: Run = subprocess.run,
          log: Callable[[str], None] = lambda s: print(s, file=sys.stderr), read_only: bool = False) -> int:
    """Answer one connection (the root side). Returns the exit code for the unit: 0 when the request
    was run (whatever the verb itself answered), 2 when it was refused."""
    if allowed is None:
        allowed = {0} | ({uid} if (uid := console_uid()) is not None else set())
    uid = peer_uid(conn)
    if uid not in allowed:
        log(f"<4>refused: uid {uid} may not use the root helper")
        _answer(conn, 2, stderr="not allowed")
        return 2
    try:
        argv, text = check_request(_read_line(conn, MAX_REQUEST), read_only)
    except Refused as e:
        log(f"<4>refused (uid {uid}): {e}")
        _answer(conn, 2, stderr=f"swirlgate-priv: refused: {e}")
        return 2
    if argv[0] == "action-add" and uid != 0 and _asks_force(text):
        log(f"<4>refused (uid {uid}): action-add with force is for root's command line only")
        _answer(conn, 2, stderr="swirlgate-priv: refused: force is only accepted from root (swirlgate action --force)")
        return 2
    # never the input: it can be a password. <N> is the journal priority (SyslogLevelPrefix).
    log(f"{'<6>' if quiet(argv[0]) else '<5>'}uid {uid}: {' '.join(argv)}")
    timeout = timeout_for(argv[0])
    try:
        r = run([SWIRLGATE_PRIV, *argv], input=text, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        _answer(conn, 124, stderr=f"swirlgate-priv {argv[0]} gave no answer within {timeout} s")
        return 0
    except OSError as e:
        _answer(conn, 1, stderr=f"swirlgate-priv could not start: {e}")
        return 0
    _answer(conn, r.returncode, r.stdout, r.stderr)
    return 0


def serve_stdin(read_only: bool = False) -> int:
    """`swirlgate-priv serve` (swirlgate-priv@.service) or `serve-ro` (swirlgate-priv-ro@.service), with
    the accepted connection on fd 0."""
    conn = socket.socket(fileno=os.dup(0))
    try:
        return serve(conn, read_only=read_only)
    finally:
        conn.close()


def request(argv: list[str], input: str = "", path: Path | None = None,
            timeout: float | None = None) -> tuple[int, str, str]:
    """The console's side: (exit code, stdout, stderr) of `swirlgate-priv <argv>` run as root. A helper
    that cannot be reached or does not answer in time gives a code and a reason, never an exception.
    The socket follows the verb (`socket_for`) unless `path` names one."""
    path = path if path is not None else socket_for(argv[0] if argv else "")
    limit = timeout if timeout is not None else timeout_for(argv[0] if argv else "") + 30
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(limit)
            s.connect(str(path))
            s.sendall(json.dumps({"argv": argv, "input": input}).encode() + b"\n")
            s.shutdown(socket.SHUT_WR)
            raw = _read_line(s, MAX_ANSWER)
    except TimeoutError:
        return 124, "", f"swirlgate-priv {argv[0] if argv else ''} gave no answer within {int(limit)} s"
    except OSError as e:
        return 1, "", f"the root helper is not reachable ({path}): {e.strerror or e}"
    try:
        doc = json.loads(raw)
        return int(doc["code"]), str(doc.get("stdout", "")), str(doc.get("stderr", ""))
    except (ValueError, KeyError, TypeError):
        return 1, "", "the root helper gave no answer" if not raw else "the root helper's answer is not JSON"

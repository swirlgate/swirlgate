"""What the PPPoE sessions' hooks noted, and everything the box does about it.

pppd parses what the far end of the line sends, as root, so its unit is a closed sandbox: no systemd, no `/etc`, no
`/run` but one directory (`DIR`). A hook leaves a note there and nothing else: `<ppp device>`, one `nameserver` line per
server the provider gave, for a session that is up; no file for one that is down. After that it makes `MARKER`.
swirlgate-uplink-dns.path starts swirlgate-uplink-dns.service, which runs this outside the sandbox:

- the servers go to dnsmasq (swirlgate/uplink_dns.py) and to /etc/resolv.conf (`resolver`);
- the [upnp] engine is restarted when the session it maps on has come up again: a session is a new device, and the
  engine wrote its mappings by the old device's index;
- chrony is told to look at its sources again (swirlgate-chrony-onoffline.service).

The notes are hostile input. Only a file named after a session swirlgate rendered (`rendered`) is opened, only as a plain
file of a few lines, and only addresses are taken from it. So whoever took pppd over can say that its session is up or
down and name its servers, which it negotiated in the first place, and no more.

The step makes the box match the notes as they are, however many changes there were. No change is lost: a path unit does
not see what happens while its service runs, but it looks whether `MARKER` exists each time the service has ended. So the
marker is taken away before the notes are read, and one made after that starts the step again."""
from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple

from swirlgate import fsio, netparse, safefs

DIR = Path("/run/swirlgate/uplink-dns")
MARKER = ".changed"
OPTIONS = Path("/run/swirlgate")                          # where modules/pppoe.py renders each session's options
SEEN = Path("/run/swirlgate/uplink-sessions.json")        # the sessions each service was last told of
UPNP_CONF = Path("/run/swirlgate/miniupnpd.conf")
RESOLV = Path("/etc/resolv.conf")
# The names and the "# PPP:" lines are those of the hooks in Debian's ppp package, which did this work before and do it
# again when swirlgate is removed: either side finishes what the other began.
KEPT = ".pppd-backup."
PPP_LINE = "# PPP: "
LIMIT = 4096                                              # bytes of one note
MAX_SERVERS = 2                                           # IPCP carries two
ROUNDS = 4

Run = Callable[[list[str]], int]


class Session(NamedTuple):
    servers: tuple[str, ...]
    made: str               # another value each time the hook writes the note: a session that came up again


def system_run(argv: list[str]) -> int:
    try:
        return subprocess.run(argv, check=False, capture_output=True, timeout=30).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def rendered(root: Path = Path("/")) -> list[str]:
    """The devices of the sessions swirlgate rendered, by the `ifname` line of their options."""
    out = []
    for f in sorted((root / OPTIONS.relative_to("/")).glob("pppoe*.options")):
        try:
            text = f.read_text()
        except OSError:
            continue
        out += re.findall(r"^ifname (ppp-[a-z0-9_]{1,11})$", text, re.M)[:1]
    return out


def _server(token: str) -> str | None:
    try:
        ip = netparse.parse_addr(token)
    except ValueError:
        return None
    if ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return None
    return str(ip)


def read(root: Path = Path("/")) -> tuple[dict[str, Session], list[str]]:
    """(the sessions that are up by device, what was ignored and why)."""
    sessions: dict[str, Session] = {}
    ignored: list[str] = []
    owners = frozenset({0, os.geteuid()})
    try:
        fd = safefs.open_dir(root / DIR.relative_to("/"), owners=owners)
    except FileNotFoundError:
        return sessions, ignored
    except OSError as e:
        return sessions, [e.strerror or str(e)]
    try:
        names = rendered(root)
        for name in names:
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                raw = safefs.read_bytes(fd, name, limit=LIMIT, owners=owners)
            except FileNotFoundError:
                continue
            except OSError as e:
                ignored.append(e.strerror if isinstance(e, safefs.Unsafe) else f"{name}: {e.strerror}")
                continue
            servers: list[str] = []
            wrong = False
            for line in raw.decode("ascii", "replace").splitlines():
                word, _, rest = line.partition(" ")
                server = _server(rest) if word == "nameserver" else None
                if server is None:
                    wrong = True
                elif server not in servers and len(servers) < MAX_SERVERS:
                    servers.append(server)
            if wrong:
                ignored.append(f"{name} has lines that name no server")
            sessions[name] = Session(tuple(servers), f"{st.st_ino}.{st.st_mtime_ns}")
        with contextlib.suppress(OSError), os.scandir(fd) as entries:
            if any(e.name not in names and not e.name.startswith(".") for e in entries):
                ignored.append("a file that is no session's")
    finally:
        os.close(fd)
    return sessions, ignored


def take_marker(root: Path) -> bool:
    """Take the marker away. False when it is still there, or may be: pppd owns the directory and can close it to a root
    without capabilities. systemd sees the marker all the same and starts the step again at once."""
    path = root / DIR.relative_to("/") / MARKER
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        with contextlib.suppress(OSError):
            path.rmdir()
            return True
    return False


def _marked(root: Path) -> bool:
    try:
        (root / DIR.relative_to("/") / MARKER).lstat()
    except FileNotFoundError:
        return False
    except OSError:
        pass
    return True


def _elsewhere(root: Path, run: Run) -> bool:
    """Does another program own /etc/resolv.conf? The same two Debian's hooks stand aside for."""
    return os.access(root / "sbin/resolvconf", os.X_OK) or \
        run(["systemctl", "is-active", "--quiet", "systemd-resolved.service"]) == 0


def _text(path: Path) -> str:
    try:
        return path.read_text(errors="surrogateescape")
    except FileNotFoundError:
        return ""


def _replace(path: Path, text: str) -> None:
    try:
        mode = path.stat().st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    fsio.atomic_write(path, text.encode(errors="surrogateescape"), mode=mode)


def _put_back(path: Path) -> None:
    """The file from before the session, when a session's servers are in it now."""
    kept = sorted(path.parent.glob(f"{path.name}{KEPT}ppp-*"), key=lambda p: p.lstat().st_ctime_ns)
    if kept and _text(path).startswith(PPP_LINE):
        os.replace(kept[-1], path)


def resolver(sessions: dict[str, Session], root: Path = Path("/"), run: Run = system_run) -> None:
    """/etc/resolv.conf: what the box's own lookups ask. The session's servers while it is up, the file from before when
    it is down; with several uplinks the box's own dnsmasq (multiwan.Resolver says why)."""
    from swirlgate import multiwan
    link = root / RESOLV.relative_to("/")
    path = Path(os.path.realpath(link))
    own = multiwan.Resolver(link, root / multiwan.RESOLV_KEEP.relative_to("/"), root / multiwan.DNSMASQ_CONF.relative_to("/"))
    if path.is_relative_to(root / "run"):                # another program's, and it makes it again
        return
    elsewhere = _elsewhere(root, run)
    if (root / multiwan.SETTINGS.relative_to("/")).exists() and own.dnsmasq.exists() and not link.is_symlink():
        if not elsewhere:
            _put_back(path)                              # so that what `own` keeps is the box's file, not a session's
        own.ensure()
        return
    if elsewhere:
        return
    device, servers = next(((d, s.servers) for d, s in sorted(sessions.items()) if s.servers), ("", ()))
    if not servers:
        _put_back(path)
        return
    if _text(path).startswith(multiwan.RESOLV_MARK):     # [multiwan] went and its cleanup has not run yet
        own.restore()
    now = _text(path)
    rest = [ln for ln in now.splitlines() if not re.match(r"nameserver\s|# PPP: ", ln)]
    want = "\n".join([PPP_LINE + "written by swirlgate: the DNS servers the PPPoE session was given",
                      *[f"nameserver {s}" for s in servers],
                      PPP_LINE + "end of the servers; the file from before comes back when the session ends", *rest]) + "\n"
    if now == want:
        return
    if not now.startswith(PPP_LINE):
        _replace(path.with_name(f"{path.name}{KEPT}{device}"), now)
    _replace(path, want)


def tell(sessions: dict[str, Session], root: Path = Path("/"), run: Run = system_run) -> bool:
    """The services that must hear of a session that came or went. What each was told is recorded once systemd took the
    request; False when it did not take one: that service is asked again by the next run."""
    path = root / SEEN.relative_to("/")
    try:
        told = json.loads(path.read_text())
        told = {who: dict(told[who]) for who in ("upnp", "chrony")}
    except (OSError, ValueError, KeyError, TypeError):
        told = {"upnp": {}, "chrony": {}}
    before = json.dumps(told)
    now = {device: s.made for device, s in sessions.items()}
    try:
        conf = (root / UPNP_CONF.relative_to("/")).read_text().splitlines()
    except OSError:
        conf = []
    maps_on = {d: made for d, made in now.items() if f"ext_ifname={d}" in conf}
    ok = True
    for who, unit, state, due in (
            ("upnp", "swirlgate-upnp.service", maps_on, any(told["upnp"].get(d) != made for d, made in maps_on.items())),
            ("chrony", "swirlgate-chrony-onoffline.service", now, told["chrony"] != now)):
        if due and run(["systemctl", "--no-block", "restart", unit]) != 0:
            print(f"{unit} could not be asked to start; it is asked again")
            ok = False
        else:
            told[who] = state
    if json.dumps(told) != before:
        try:
            fsio.atomic_write(path, json.dumps(told) + "\n")
        except OSError as e:                             # they were told: at worst they are told once more
            print(f"{SEEN} not written: {e}")
    return ok


@contextlib.contextmanager
def stop_noted() -> Iterator[Callable[[], bool]]:
    """While this holds, a SIGTERM ends nothing: it is noted, and what is given says whether one came. The files of a round
    belong together (/etc/resolv.conf and the copy kept of it, each made in a temporary file), and a process that ends
    between two of them leaves a half nobody finishes: nothing runs the step again once swirlgate is removed."""
    came: list[int] = []
    before = signal.signal(signal.SIGTERM, lambda number, frame: came.append(number))
    try:
        yield lambda: bool(came)
    finally:
        signal.signal(signal.SIGTERM, before)


def main(root: Path = Path("/"), run: Run = system_run, pause: Callable[[float], object] = time.sleep) -> int:
    with stop_noted() as stopped:
        return _rounds(root, run, pause, stopped)


def _rounds(root: Path, run: Run, pause: Callable[[float], object], stopped: Callable[[], bool]) -> int:
    from swirlgate import uplink_dns
    said: set[str] = set()

    def say(line: str) -> None:
        if line not in said:
            print(line)
            said.add(line)

    failed = False
    for _ in range(ROUNDS):
        gone = take_marker(root)
        before = uplink_dns.fingerprint(root)
        failed = False
        try:
            uplink_dns.step(root)
        except OSError as e:
            say(f"dnsmasq's servers left as they are: {e}")
            failed = True
        sessions, ignored = read(root)
        if ignored:
            say("PPPoE session notes ignored: " + "; ".join(ignored))
        try:
            resolver(sessions, root, run)
        except OSError as e:
            say(f"/etc/resolv.conf left as it is: {e}")
            # a file made read-only or immutable is its owner's choice, not a failure to try again after
            failed = failed or e.errno not in (errno.EPERM, errno.EACCES, errno.EROFS)
        failed = not tell(sessions, root, run) or failed
        # A marker made since the start of this round starts the step again by itself. Going round here instead, after a
        # pause, keeps a session that flaps (or a pppd that makes markers without end) from starting it many times a second.
        if gone and not failed and not _marked(root) and uplink_dns.fingerprint(root) == before:
            return 0
        if stopped():                                    # asked to end: this round is whole, and there is no next one
            break
        pause(1)
    # The marker is gone, so nothing would start the step again for what failed: the unit's Restart= does.
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

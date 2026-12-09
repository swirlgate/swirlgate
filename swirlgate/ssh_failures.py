"""Failed SSH logins on the box from inside addresses, for the brain's `login.failures` signal
(via `swirlgate-priv ssh-failures`, the cursor on stdin; root: the console cannot read the journal).

The cursor crosses as the request's input, as secrets do: the root helper's socket refuses every argument
that starts with `-` and limits an argument to 128 characters, and a real journal cursor (about 124
characters) grows with the journal's sequence number. An empty input is "no cursor yet".

CrowdSec never bans an inside address (its `swirlgate` allowlist holds the inside networks), so a
compromised device brute-forcing the box's own SSH would raise nothing: `login.failures` reads the
console's `login.fail` audit rows. This verb reads sshd's journal entries after the cursor the console
kept (the first time: the last LOOKBACK seconds), counts the failed attempts per source address, and
keeps only the inside networks of the running config; that filter runs while reading, before any cap, so
a flood from outside cannot push an inside source out of the answer. One attempt is one connection
(address and port): sshd writes several lines for one try ("Invalid user …", "Connection closed by invalid
user …"), and they count once.

Bounds: journalctl hands at most MAX_LINES lines, the oldest after the cursor (`--lines=+N`, systemd 254
and later; plain `-n N` gives the newest N, so in a flood an attacker's first tries would be skipped for
good); the next read goes on from where this one stopped, and `truncated` says this read did not reach the
newest line. At most MAX_SOURCES sources (most attempts first; `sources_truncated`). Nothing device-chosen
leaves: the user name an attacker types is not in the answer. A cursor the journal no longer knows
(vacuumed, or another machine's) is read by journalctl from the nearest entry it finds: the failures of
the last minutes may then be counted once more, never lost."""
from __future__ import annotations

import ipaddress
import re
import subprocess
from collections.abc import Callable

MAX_LINES = 100000             # sshd lines since the last read (`-o cat`: about 80 bytes each)
MAX_SOURCES = 50
LOOKBACK = 600                  # seconds read back the first time (no cursor yet)
CURSOR_RE = re.compile(r"[A-Za-z0-9=;_-]{1,400}")
_ADDR = r"(?P<addr>[0-9a-fA-F.:]{2,45}) port (?P<port>\d{1,5})"
FAIL_RES = (                    # anchored at both ends, greedy: a user name with " from <address> port …" in it
    re.compile(r"^Invalid user .* from " + _ADDR + r"$"),        # cannot put another address in front
    re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam|none|hostbased) for (?:invalid user )?"
               r".* from " + _ADDR + r" ssh2$"),
    re.compile(r"^(?:Connection closed by|Disconnected from) (?:invalid|authenticating) user .* " + _ADDR
               + r" \[preauth\]$"),
    re.compile(r"^error: maximum authentication attempts exceeded for (?:invalid user )?.* from " + _ADDR
               + r" ssh2 \[preauth\]$"),
)


def _inside(addr: str, nets: list) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


def inside_networks(cfg) -> list:
    """The networks behind this firewall (not an uplink: DHCP, PPPoE or a gateway), as mcp's `_inside_networks`."""
    out = []
    for n in cfg.networks:
        if n.proto in ("dhcp", "pppoe") or n.gateway:
            continue
        for addr in (n.address, n.address6):
            try:
                if addr:
                    out.append(ipaddress.ip_interface(addr).network)
            except ValueError:
                pass
    return out


def parse(lines: list[str], nets: list) -> dict:
    """sshd's messages → per inside source the failed attempts (distinct connections, by source port)."""
    per: dict[str, set[str]] = {}
    for msg in lines:
        for rx in FAIL_RES:
            m = rx.search(msg)
            if m is None:
                continue
            try:
                addr = str(ipaddress.ip_address(m["addr"]))
            except ValueError:
                break
            if _inside(addr, nets):
                per.setdefault(addr, set()).add(m["port"])
            break
    rows = sorted(({"address": a, "attempts": len(p)} for a, p in per.items()),
                  key=lambda r: (-r["attempts"], r["address"]))
    return {"sources": rows[:MAX_SOURCES], "sources_truncated": len(rows) > MAX_SOURCES}


def status(run: Callable[..., subprocess.CompletedProcess], cursor: str | None, nets: list) -> dict:
    """The failures after `cursor` (None: the last LOOKBACK seconds) and the cursor to start from next time
    (journalctl's `--show-cursor` line; the old one when nothing new was written)."""
    cmd = ["journalctl", "--no-pager", "-q", "-o", "cat", "--show-cursor",
           "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", f"--lines=+{MAX_LINES}"]
    cmd += [f"--after-cursor={cursor}"] if cursor else ["--since", f"-{LOOKBACK}s"]
    try:
        r = run(cmd)
    except (OSError, subprocess.SubprocessError):
        return {"error": "journalctl did not run"}
    if r.returncode != 0:
        return {"error": "journalctl failed"}
    lines = (r.stdout or "").splitlines()
    last = None
    if lines and lines[-1].startswith("-- cursor: "):
        last = lines.pop()[len("-- cursor: "):].strip()
    out = parse(lines, nets)
    return {**out, "cursor": last if last and CURSOR_RE.fullmatch(last) else cursor,
            "truncated": len(lines) >= MAX_LINES}


def main_input(text: str) -> str | None | bool:
    """`ssh-failures` with the cursor on stdin: one line, empty for "none yet". The cursor, None for
    none, False when it is not acceptable."""
    lines = text.splitlines()
    if len(lines) > 1:
        return False
    cursor = lines[0].strip() if lines else ""
    if not cursor:
        return None
    return cursor if CURSOR_RE.fullmatch(cursor) else False

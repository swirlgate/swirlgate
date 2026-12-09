"""The DNS queries dnsmasq logged (`[dns] log_queries = true`), for the console and the MCP
`dns_queries` tool (via `swirlgate-priv dns-queries`, root: the console cannot read the journal).

dnsmasq with log-queries=extra writes lines like
    1234 192.168.10.5/53001 query[AAAA] example.com from 192.168.10.5
We keep the client, the type and the name, count them per client, and keep the most asked names.
The names are whatever the devices asked for: untrusted text."""
from __future__ import annotations

import json
import re
import subprocess
from collections import Counter
from collections.abc import Callable

LINE_RE = re.compile(r"query\[(?P<type>[A-Z0-9]+)\] (?P<name>\S{1,253}) from (?P<client>[0-9a-fA-F.:]+)$")
MAX_LINES = 50000


def parse(lines: list[str], client: str | None = None, top: int = 20) -> dict:
    per: dict[str, Counter] = {}
    total = 0
    for line in lines:
        m = LINE_RE.search(line)
        if m is None or (client and m["client"] != client):
            continue
        total += 1
        per.setdefault(m["client"], Counter())[(m["name"].lower(), m["type"])] += 1
    clients = [{"client": c, "queries": sum(n.values()),
                "top": [{"name": name, "type": t, "count": k} for (name, t), k in n.most_common(top)]}
               for c, n in sorted(per.items(), key=lambda kv: -sum(kv[1].values()))]
    return {"queries": total, "clients": clients, "untrusted": ["clients[].top[].name"]}


def status(run: Callable[[list[str]], subprocess.CompletedProcess], minutes: int = 60,
           client: str | None = None) -> dict:
    cmd = ["journalctl", "--no-pager", "-q", "-o", "cat", "_SYSTEMD_UNIT=swirlgate-dnsmasq.service",
           "--since", f"-{int(minutes)}min", "-n", str(MAX_LINES)]
    try:
        r = run(cmd)
    except (OSError, subprocess.SubprocessError):
        return {"error": "journalctl did not run"}
    if r.returncode != 0:
        return {"error": "journalctl failed"}
    lines = r.stdout.splitlines()
    # journalctl hands the newest MAX_LINES only, and the client filter runs after it
    return {"minutes": minutes, **parse(lines, client), "truncated": len(lines) >= MAX_LINES}


def main_args(args: list[str]) -> tuple[int, str | None] | None:
    """`dns-queries [minutes] [client]` for swirlgate-priv: None when the arguments are not acceptable."""
    minutes, client = 60, None
    if args:
        if not args[0].isdigit() or not 1 <= int(args[0]) <= 1440:
            return None
        minutes = int(args[0])
    if len(args) > 1:
        if not re.fullmatch(r"[0-9a-fA-F.:]{2,45}", args[1]):
            return None
        client = args[1]
    if len(args) > 2:
        return None
    return minutes, client


if __name__ == "__main__":      # pragma: no cover
    print(json.dumps(parse(open(0).read().splitlines())))

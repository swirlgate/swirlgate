"""What the IPsec page and doctor show — read as root by `swirlgate-priv ipsec-status`.

Only names, booleans, states and byte counts cross to the console. The pre-shared key is never
read here: `psk` is whether /etc/swirlgate/ipsec/<name>.psk exists, nothing more. Two sources:

  - the running config's [[ipsec]] tunnels (what should exist),
  - `systemctl is-active strongswan.service` and `swanctl --list-sas --raw` (what is up).

`swanctl --list-sas --raw` prints vici's tree, one line per IKE SA (strongSwan 6.0.1):

    list-sa event {site-a {uniqueid=1 version=2 state=ESTABLISHED … established=30 …
        child-sas {site-a-1 {name=site-a state=INSTALLED … if-id-in=00000065 … bytes-in=252 …
        bytes-out=252 … install-time=30 local-ts=[192.0.2.0/24] remote-ts=[198.51.100.0/24]}}}}
    list-sas reply {}

The IKE SA's name is the tunnel's; `state=ESTABLISHED` is up, `CONNECTING` is still trading
messages. `established` is seconds since the IKE SA came up, turned into a timestamp here (the page
shows a time). The counters are the newest INSTALLED child SA's (the smallest `install-time`): a
rekey leaves the old one for a moment.
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from swirlgate import config
from swirlgate.modules import ipsec

UNIT = ipsec.SERVICE
_TOKEN = re.compile(r"\{|\}|[^\s{}=\[]+=\[[^\]]*\]|[^\s{}]+")


def _tree(line: str) -> dict:
    """One raw line → nested dicts: `name {` opens a section, `key=value` is a leaf."""
    root: dict = {}
    stack, pending = [root], None
    for tok in _TOKEN.findall(line):
        if tok == "{":
            child: dict = {}
            stack[-1][pending or ""] = child
            stack.append(child)
            pending = None
        elif tok == "}":
            if len(stack) > 1:
                stack.pop()
        elif "=" in tok:
            k, _, v = tok.partition("=")
            stack[-1][k] = v
        else:
            pending = tok
    return root


def sas(text: str, now: float | None = None) -> dict[str, dict]:
    """`swanctl --list-sas --raw` → tunnel name -> {state, established (epoch), rx, tx}."""
    now = time.time() if now is None else now
    out: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.startswith("list-sa event "):
            continue
        event = _tree(line).get("event", {})   # the last bare word before `{` names the section
        for name, ike in event.items():
            if not isinstance(ike, dict):
                continue
            state = {"ESTABLISHED": "up", "CONNECTING": "connecting"}.get(ike.get("state"), "down")
            up_for = _int(ike.get("established"))
            children = [c for c in (ike.get("child-sas") or {}).values()
                        if isinstance(c, dict) and c.get("state") == "INSTALLED"]
            newest = min(children, key=lambda c: _int(c.get("install-time")) or 0, default={})
            out[name] = {"state": state,
                         "established": int(now - up_for) if state == "up" and up_for is not None else None,
                         "rx": _int(newest.get("bytes-in")) or 0, "tx": _int(newest.get("bytes-out")) or 0}
    return out


def _int(text: str | None) -> int | None:
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def status(root: Path | str, running: Path, run) -> dict:
    root = Path(root)
    cfg, errors = config.load(running) if running.exists() else (None, ["no running config"])
    tunnels = cfg.ipsec if cfg is not None and not errors else []
    out: dict = {"configured": bool(tunnels), "running": False, "tunnels": []}
    if not tunnels:
        return out
    try:
        r = run(["systemctl", "is-active", UNIT])
        out["running"] = r.returncode == 0 and r.stdout.strip() == "active"
    except (FileNotFoundError, OSError):
        pass
    live: dict[str, dict] = {}
    try:
        r = run(["swanctl", "--list-sas", "--raw"])
        if r.returncode == 0:
            live = sas(r.stdout)
    except (FileNotFoundError, OSError):
        pass
    for t in tunnels:
        s = live.get(t.name, {})
        out["tunnels"].append({"name": t.name,
                               "psk": ipsec.psk_path(t.name, root).is_file(),   # the file, never its content
                               "state": s.get("state", "down"),
                               "established": s.get("established"),
                               "rx": s.get("rx", 0), "tx": s.get("tx", 0)})
    return out

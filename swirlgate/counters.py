"""Reading the traffic counters back (swirlgate-priv counters, root).

Two nft commands, both read-only:

    nft -j list counters table inet swirlgate      the named per-network counters
    nft -j list set inet swirlgate device_bytes    the dynamic per-MAC set, counters on its elements

`parse` turns their JSON (the documented `-j` shape, see libnftables-json(5)) into

    {"networks": {name: {"in": bytes, "out": bytes}},
     "devices": [{"mac": str, "bytes": int, "packets": int}]}

Nothing here invents a number: a name that is not one of ours, an element without a counter, a
command that answered nothing, all simply yield nothing. The figures are since the last apply:
`delete table` resets the counters every time the ruleset is loaded."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable

SET_NAME = "device_bytes"        # the set's name in the ruleset (modules/firewall.py)


def _objects(text: str) -> list[dict]:
    """The nftables array of one `nft -j` answer; [] when it is not JSON at all."""
    try:
        doc = json.loads(text or "")
    except ValueError:
        return []
    items = doc.get("nftables") if isinstance(doc, dict) else None
    return [o for o in items if isinstance(o, dict)] if isinstance(items, list) else []


def parse(counters_text: str, set_text: str) -> dict:
    networks: dict[str, dict[str, int]] = {}
    for obj in _objects(counters_text):
        c = obj.get("counter")
        if not isinstance(c, dict):
            continue
        name, direction = c.get("name"), None
        if c.get("table") != "swirlgate" or not isinstance(name, str) or not name.startswith("net_"):
            continue
        if name.endswith("_in"):
            direction = "in"
        elif name.endswith("_out"):
            direction = "out"
        else:
            continue
        net = name[len("net_"):-len("_" + direction)]
        if not net:
            continue
        b = c.get("bytes")
        networks.setdefault(net, {"in": 0, "out": 0})[direction] = b if isinstance(b, int) else 0
    devices: list[dict] = []
    for obj in _objects(set_text):
        s = obj.get("set")
        if not isinstance(s, dict) or s.get("table") != "swirlgate" or s.get("name") != SET_NAME:
            continue
        for entry in s.get("elem") or []:
            # an element with per-element state (our counter) is {"elem": {"val": mac, "counter": {…}}};
            # without state nft writes just the value.
            if isinstance(entry, dict) and isinstance(entry.get("elem"), dict):
                entry = entry["elem"]
            if not isinstance(entry, dict):
                continue
            mac, counter = entry.get("val"), entry.get("counter")
            if not isinstance(mac, str) or not isinstance(counter, dict):
                continue
            devices.append({"mac": mac.lower(),
                            "bytes": counter.get("bytes") if isinstance(counter.get("bytes"), int) else 0,
                            "packets": counter.get("packets") if isinstance(counter.get("packets"), int) else 0})
    return {"networks": networks, "devices": devices}


def status(run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    """Run both nft commands (as root) and parse them. A command that fails or is missing answers
    with nothing, which parses as nothing: an unloaded table reads as zero traffic, not an error."""
    def out(cmd: list[str]) -> str:
        try:
            r = run(cmd)
        except (OSError, subprocess.SubprocessError):
            return ""
        return r.stdout if r.returncode == 0 and isinstance(r.stdout, str) else ""
    return parse(out(["nft", "-j", "list", "counters", "table", "inet", "swirlgate"]),
                 out(["nft", "-j", "list", "set", "inet", "swirlgate", SET_NAME]))

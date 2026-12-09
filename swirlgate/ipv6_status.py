"""IPv6 as the kernel has it, for the console (via `swirlgate-priv ipv6-status`): the global and ULA
addresses per interface (`ip -j -6 addr show scope global`) and the IPv6 default route
(`ip -j -6 route show default`), reduced to fixed fields. A delegated prefix shows up as the
addresses networkd assigned from it on the inside networks.

The console itself cannot ask: its sandbox has no AF_NETLINK (swirlgate-web.service)."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable


def parse_addrs(text: str) -> dict[str, list[dict]]:
    try:
        links = json.loads(text or "[]")
    except ValueError:
        return {}
    out: dict[str, list[dict]] = {}
    for link in links if isinstance(links, list) else []:
        name = link.get("ifname")
        if not isinstance(name, str):
            continue
        for a in link.get("addr_info", []):
            if a.get("family") != "inet6" or not isinstance(a.get("local"), str):
                continue
            life = a.get("valid_life_time")
            out.setdefault(name, []).append({
                "address": f"{a['local']}/{a.get('prefixlen', '')}",
                "dynamic": bool(a.get("dynamic")),
                "valid": life if isinstance(life, int) and life < 4294967295 else None,
            })
    return out


def parse_default(text: str) -> dict | None:
    try:
        routes = json.loads(text or "[]")
    except ValueError:
        return None
    for r in routes if isinstance(routes, list) else []:
        if r.get("dst") == "default":
            return {"via": r.get("gateway"), "dev": r.get("dev"), "proto": r.get("protocol")}
    return None


def status(run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    def out(cmd: list[str]) -> str:
        try:
            r = run(cmd)
        except (OSError, subprocess.SubprocessError):
            return ""
        return r.stdout if r.returncode == 0 and isinstance(r.stdout, str) else ""
    return {"addresses": parse_addrs(out(["ip", "-j", "-6", "addr", "show", "scope", "global"])),
            "default": parse_default(out(["ip", "-j", "-6", "route", "show", "default"]))}

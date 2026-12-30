"""swirlgate's own units, and the add-ons' that are on, for the MCP `services` tool (via
`swirlgate-priv services-status`).

One `systemctl show` for a fixed list of unit names and, with several PPPoE uplinks, the session of each: the names of
the rendered options files, which hold nothing but a network name's letters, digits and `_`. A unit shows when it is loaded and either running, failed or enabled: a oneshot that ran
and finished is "inactive" and only listed when it is enabled. Times are seconds ago, computed from the
unit's monotonic activation time and the uptime, so no date is parsed.

A session of several counts as enabled (swirlgate-pppoe-sessions.service starts it at boot), so one that does not run is
listed like the single session of a box with one PPPoE uplink."""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate.modules import pppoe

Run = Callable[[list[str]], subprocess.CompletedProcess]

UNITS = (
    "swirlgate-web.service", "swirlgate-firewall.service", "swirlgate-dnsmasq.service",
    "swirlgate-doh.service", "swirlgate-mdns.service", "swirlgate-netflow.service", "swirlgate-upnp.service",
    "swirlgate-notify.service", "swirlgate-openvpn.service", "swirlgate-pppoe.service",
    "swirlgate-sqm.service", "swirlgate-uplink-dns.service", "swirlgate-uplink-dns-look.service", "swirlgate-watch.service",
    "swirlgate-brain-watch.service", "swirlgate-actions.service", "swirlgate-render.service",
    "swirlgate-backup.service", "swirlgate-blocklist.service", "swirlgate-blockfeed.service", "swirlgate-zeek-intel.service",
    "swirlgate-addon-summary.service", "swirlgate-addon-keys.service", "swirlgate-logtrim.service",
    "swirlgate-boot-state.service", "swirlgate-boot-mark.service", "swirlgate-cert.service", "swirlgate-canary.service",
    "swirlgate-multiwan.service", "swirlgate-ddns.service",
    "swirlgate-brain-model.service", "swirlgate-alert-stamp.service", "swirlgate-module-lock.service",
    # the add-ons
    "swirlgate-suricata.service", "swirlgate-suricata-update.service", "swirlgate-zeek.service",
    "swirlgate-unbound.service",
    "crowdsec.service", "crowdsec-firewall-bouncer.service",
    "swirlgate-ups-driver.service", "swirlgate-upsd.service", "swirlgate-upsmon.service",
    "swirlgate-node-exporter.service", "swirlgate-metrics.service", "swirlagent.service",
)
PROPS = "Id,LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,ActiveEnterTimestampMonotonic"
LIVE = frozenset({"active", "activating", "deactivating", "reloading", "failed"})


def sessions(root: Path) -> tuple[str, ...]:
    """The unit of each PPPoE session when the running config has several, by its rendered options file."""
    try:
        names = sorted(p.name for p in (root / pppoe.PATH.parent.relative_to("/")).iterdir())
    except OSError:
        return ()
    return tuple(f"swirlgate-pppoe@{m[1]}.service" for m in map(pppoe.SESSION_RE.fullmatch, names) if m)


def state_of(active: str, sub: str) -> str:
    """active / failed / restarting / inactive / activating / deactivating."""
    if sub == "auto-restart":
        return "restarting"
    return active or "unknown"


def parse(text: str, uptime: float | None, started: tuple[str, ...] = ()) -> list[dict]:
    """`started`: units something else starts at boot, enabled in all but systemd's word."""
    out = []
    for block in text.split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if props.get("LoadState") != "loaded" or not props.get("Id"):
            continue
        active, enabled = props.get("ActiveState", ""), props.get("UnitFileState") == "enabled" or props["Id"] in started
        if active not in LIVE and not enabled:
            continue
        mono = props.get("ActiveEnterTimestampMonotonic", "")
        since = None
        if mono.isdigit() and int(mono) > 0 and uptime is not None and active in ("active", "reloading"):
            since = max(0, int(uptime - int(mono) / 1e6))
        restarts = props.get("NRestarts", "")
        out.append({"unit": props["Id"], "state": state_of(active, props.get("SubState", "")),
                    "enabled": enabled, "since_s": since,
                    "result": props.get("Result") or None,
                    "restarts": int(restarts) if restarts.isdigit() else None})
    return out


def status(run: Run, root: Path = Path("/")) -> dict:
    try:
        uptime = float((root / "proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        uptime = None
    several = sessions(root)
    units = [u for name in UNITS for u in (several if several and name == pppoe.UNIT else (name,))]
    try:
        r = run(["systemctl", "show", *units, "-p", PROPS])
    except (OSError, subprocess.SubprocessError):
        return {"units": [], "error": "systemctl did not answer"}
    if r.returncode != 0:
        return {"units": [], "error": "systemctl did not answer"}
    return {"units": parse(r.stdout, uptime, several), "error": None}

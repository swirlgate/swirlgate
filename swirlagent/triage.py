"""Triage: one incident, one question to the model, one answer in a fixed shape.

`packet()` is what the model is shown: the incident's signals and their facts, the current mode, the timed actions
running now and, when the firewall lists `leases` for this brain and the host is an inside address or MAC, that
host's lease row (its host name is device-chosen text: wrapped as untrusted). `run()` is loop.run with task
`triage` (12 steps, 180 s, the model slot ahead of a waiting digest); the answer's shape is `loop.TRIAGE_SCHEMA`.
The proposed `actions` are parsed and stored with the verdict, never executed here. `Guard` allows at most 12
triage runs in any hour. With the owner's lists (calibration.Owner), the incident says `host_is` "this host is a
declared tester" (or "this host is protected") and lists `protected_targets`, the protected hosts its severe IDS
alerts or its scan (`zeek.scan`) were aimed at: the agent's words and addresses, from brain_config and the rules'
facts, never from a device. `evidence_of` is the agent's own ruling on whose the evidence is (defense.evidence_of), when it has
one: the same line the digest and the incident report read."""
from __future__ import annotations

from collections import deque

from . import calibration, loop
from .channel import ToolRefused

RUNS_PER_HOUR = 12


class Guard:
    """At most RUNS_PER_HOUR triage runs per rolling hour; `busy_notice` is true once per hour."""

    def __init__(self) -> None:
        self._runs: deque[float] = deque()
        self._notified: float | None = None

    def _trim(self, now: float) -> None:
        while self._runs and now - self._runs[0] >= 3600:
            self._runs.popleft()

    def allow(self, now: float) -> bool:
        """True (and the run is counted) when a triage may start now."""
        self._trim(now)
        if len(self._runs) >= RUNS_PER_HOUR:
            return False
        self._runs.append(now)
        return True

    def busy_notice(self, now: float) -> bool:
        """True the first time it is asked in an hour: the one notification that the brain is kept busy."""
        if self._notified is None or now - self._notified >= 3600:
            self._notified = now
            return True
        return False


def _listed(channel, tool: str) -> bool:
    return any(t.get("name") == tool for t in channel.tools())      # ChannelDown is no "not listed"


def raw_lease(channel, host: str) -> dict | None:
    """The host's lease row as the firewall gave it (not wrapped: for the agent's own comparisons only)."""
    if host == "box" or not _listed(channel, "leases"):
        return None
    try:
        out = channel.call("leases")
    except ToolRefused:
        return None
    return next((r for r in out.get("leases", []) if isinstance(r, dict)
                 and host.lower() in (str(r.get("ip", "")).lower(), str(r.get("mac", "")).lower())), None)


def same_client_line(same: dict) -> str:
    """The report's line for the fixed-rule note."""
    return (f"Note (a fixed rule, not a verdict): this lease's DHCP client id was seen on {same['other_macs']} other "
            f"MAC{'s' if same['other_macs'] != 1 else ''} in the last hour ({', '.join(same['macs'])}; incidents "
            f"{', '.join(same['incidents'])}). The id is chosen by the device: likely one device changing its MAC, "
            "not proof of it.")


def _lease_row(channel, host: str) -> dict | None:
    if host == "box" or not _listed(channel, "leases"):
        return None
    try:
        out = channel.call("leases")
    except ToolRefused:
        return None
    rows = [r for r in out.get("leases", []) if isinstance(r, dict)
            and host.lower() in (str(r.get("ip", "")).lower(), str(r.get("mac", "")).lower())]
    if not rows:
        return None
    return loop.wrap_untrusted({"leases": rows[:1], "untrusted": out.get("untrusted") or ["leases[].hostname"]})["leases"][0]


def lease_macs(channel) -> dict[str, str]:
    """Address -> MAC from `leases` when it is listed (a protected or tester MAC matched to an address)."""
    if not _listed(channel, "leases"):
        return {}
    try:
        out = channel.call("leases")
    except ToolRefused:
        return {}
    return {str(r.get("ip")): str(r.get("mac")).lower() for r in out.get("leases", [])
            if isinstance(r, dict) and r.get("ip") and r.get("mac")}


def _running_actions(channel) -> list[dict] | None:
    if not _listed(channel, "actions"):
        return None
    try:
        out = channel.call("actions")
    except ToolRefused:
        return None
    return [{k: a.get(k) for k in ("kind", "target", "seconds_left")} for a in out.get("live", []) if isinstance(a, dict)][:20]


def packet(incident, channel, mode: str, owner: calibration.Owner | None = None, ceiling: int | None = None,
           same: dict | None = None) -> dict:
    """Everything the model starts with. Signal facts are the rules' own (no device text outside a wrapper).
    `ceiling`: the firewall's `max_action_minutes`, so the model asks for what it may have."""
    owner = owner or calibration.NOBODY
    out = {"task": "triage", "mode": mode,
           "incident": {"id": incident.id, "host": incident.host, "score": incident.score,
                        "signals": [{"code": s.code, "weight": s.weight, "facts": s.facts} for s in incident.signals]}}
    if ceiling is not None:
        out["limits"] = {"max_action_minutes": ceiling}
    if same:
        # The agent's fact (MACs and incident ids it saw), never the device's client id text itself
        out["incident"]["same_dhcp_client_on_other_macs"] = {"count": same["other_macs"], "macs": same["macs"],
                                                             "incidents": same["incidents"]}
    lease = _lease_row(channel, incident.host)
    if lease is not None:
        out["lease"] = lease
    elif incident.host not in ("box", "noise"):
        # A static-address host has no lease, so the packet holds no MAC for it, and a model that names only the MACs it is
        # shown would propose nothing; the firewall's neighbour table ties it (when `neighbours` is granted, as in defense):
        # the same {"ip", "mac"} the rules use, one MAC only.
        from . import defense
        found = defense.neighbour_macs(channel, incident.host)
        if len(found) == 1:
            out["neighbour"] = {"ip": defense.norm_addr(incident.host), "mac": next(iter(found))}
    from .defense import evidence_of
    if (line := evidence_of(incident)) is not None:
        # Whose the evidence is, by the agent's own ruling (never a device's words): a look again at an incident whose
        # verdict was refused as another device's, or whose evidence is split between two
        out["incident"]["evidence_of"] = line
    spared = owner.spared(incident.host, lease) if incident.host != "box" else None
    if spared is not None:
        out["incident"]["host_is"] = calibration.note_of(spared)
    if owner.protected and incident.host != "box":
        hit = calibration.protected_targets(incident, owner, lease_macs(channel) if owner.protected.macs else None)
        if hit:
            out["incident"]["protected_targets"] = hit
    actions = _running_actions(channel)
    if actions is not None:
        out["running_actions"] = actions
    return out


def run(incident, channel, model, mode: str, owner: calibration.Owner | None = None,
        ceiling: int | None = None, same: dict | None = None, on_slot=None) -> loop.Outcome:
    return loop.run("triage", packet(incident, channel, mode, owner, ceiling, same), channel=channel, model=model,
                    on_slot=on_slot)

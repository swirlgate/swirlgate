"""Which device is on an address: the readers of the tie between an address and a MAC.

`address_mac` is the one ruling that ties an address to a MAC (the lease's, or the neighbour table's when there is no
lease; two different MACs are a conflict, so no MAC), `host_tie` the lease-like row built from it, `neighbour_macs` the
one read of the firewall's neighbour table. The dicts below are per process and shared by every incident: `_CONFLICT`
(an address whose lease and neighbour table disagree), `_NOTED` (the firewall's note of an isolation that flushed an
address), `_READ_AT` and `_UNANSWERED`. They live here and are rebound nowhere else: `defense` imports the readers, not
the dicts, so code or a test that wants to replace one sets it on this module.
"""
from __future__ import annotations

import ipaddress
import time

from . import log, triage
from .calibration import norm_mac
from .channel import ChannelDown, ToolRefused


def norm_addr(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def norm_target(value) -> str | None:
    """A MAC, an address or a closed path (`pair_ends`), normalised; anything else (a prefix, a name) is None."""
    return norm_mac(value) or norm_addr(value) or norm_pair(value)


def pair_ends(value) -> tuple[str, str] | None:
    """The (inside, outside) ends of a `block_pair` target in its one written form, the firewall's: `<inside>,<outside>`,
    an address, and an address or a prefix of the same family. None for anything else."""
    parts = value.split(",") if isinstance(value, str) else []
    if len(parts) != 2:
        return None
    try:
        inside, outside = ipaddress.ip_address(parts[0].strip()), ipaddress.ip_network(parts[1].strip(), strict=False)
    except ValueError:
        return None
    if inside.version != outside.version:
        return None
    return str(inside), str(outside.network_address if outside.prefixlen == outside.max_prefixlen else outside)


def norm_pair(value) -> str | None:
    ends = pair_ends(value)
    return ",".join(ends) if ends else None


def norm_as(kind: str, value) -> str | None:
    """`value` as a target of an action of this kind, normalised, or None when it cannot be one."""
    return {"isolate_device": norm_mac, "block_pair": norm_pair}.get(kind, norm_addr)(value)


def names_of(value) -> set[str]:
    """Every name a target stands for: itself, and of a closed path both of its ends."""
    return ({norm_target(value)} | set(pair_ends(value) or ())) - {None}


def shown(target: str) -> str:
    """A target in a sentence ("blocked traffic between A and B"): a MAC and an address as they are."""
    ends = pair_ends(target)
    return f"traffic between {ends[0]} and {ends[1]}" if ends else target


_UNANSWERED: dict[str, float] = {}      # address -> when the firewall's probe of it got no answer
UNANSWERED_S = 300
# address -> the running isolation whose start flushed its neighbour entry, as the firewall's `neighbours`
# answer names it ({"action", "mac", "since", "until"}); popped when absent
_NOTED: dict[str, dict] = {}
_READ_AT: dict[str, float] = {}         # address -> when (monotonic) its neighbour row was last read
NOTED_FRESH_S = 10                      # a read this recent is this look's (no second call)


def neighbour_macs(channel, host: str) -> set[str]:
    """The MACs the firewall's neighbour table maps to `host` (an address), when `neighbours` is listed. A firewall
    that supports it probes an inside address its table does not hold (one ARP/NDP request) and says so
    (`probed`); an address that did not answer is remembered for the message (`why_no_mac`)."""
    addr = norm_addr(host)
    if addr is None:
        return set()
    try:
        if not any(isinstance(t, dict) and t.get("name") == "neighbours" for t in channel.tools()):
            return set()
        out = channel.call("neighbours", {"address": addr})
    except ToolRefused as e:
        # A refusal is the firewall's answer (nobody is known on the address); a link that is down is no answer, and
        # ChannelDown goes to the round, so that "no device on the address" is never read from it.
        log.event("neighbour_lookup_failed", address=addr, why="refused", detail=" ".join(str(e).split())[:120])
        return set()
    rows = out.get("neighbours") if isinstance(out, dict) else None
    found = {m for m in (norm_mac(r.get("mac")) for r in rows or [] if isinstance(r, dict)
                         and norm_addr(r.get("address")) == addr) if m}
    if isinstance(out, dict) and out.get("probed") is True and not found:
        now = time.monotonic()
        for a in [a for a, t in _UNANSWERED.items() if now - t > UNANSWERED_S]:
            del _UNANSWERED[a]
        _UNANSWERED[addr] = now
    else:
        _UNANSWERED.pop(addr, None)
    _READ_AT[addr] = time.monotonic()
    noted = _noted_of(out.get("isolated") if isinstance(out, dict) else None)
    if noted is not None:
        _NOTED[addr] = noted
    else:
        _NOTED.pop(addr, None)                      # nothing noted
    return found


def _noted_of(v) -> dict | None:
    """The `isolated` field of a `neighbours` answer, checked (an id, a MAC, two times), or None."""
    if not isinstance(v, dict) or not isinstance(v.get("action"), int) or isinstance(v.get("action"), bool):
        return None
    mac = norm_mac(v.get("mac"))
    times = [v.get(k) for k in ("since", "until")]
    if mac is None or not all(isinstance(t, (int, float)) and not isinstance(t, bool) for t in times):
        return None
    return {"action": v["action"], "mac": mac, "since": float(times[0]), "until": float(times[1])}


def sees_now(channel) -> bool:
    """Can the brain read the neighbour table now (which device is on an address, not only whose lease it is)?"""
    return any(isinstance(t, dict) and t.get("name") == "neighbours" for t in _tools(channel))


def _tools(channel) -> list:
    try:
        return list(channel.tools())
    except ChannelDown:
        raise                               # no answer is not "nothing listed"
    except Exception:                      # noqa: BLE001 — a channel that cannot list: as if nothing is listed
        return []


def host_tie(channel, host: str) -> dict | None:
    """The host's lease row; when it has none with a MAC (a static address), a row of the same shape from the
    neighbour table ({"ip", "mac"}) when that table gives exactly one MAC for it. It ties the address to the MAC."""
    lease = triage._lease_row(channel, host)
    if isinstance(lease, dict) and norm_mac(lease.get("mac")):
        if not sees_now(channel):
            return lease
        mac, conflict = address_mac(lease, neighbour_macs(channel, host), host)
        # No MAC for acting, but the lease's MAC stays for the tester / protected check.
        if conflict is not None:
            return {"ip": norm_addr(host), "mac": None, "lease_mac": conflict[0], "conflict": conflict}
        if mac is not None and mac != norm_mac(lease.get("mac")):
            # The lease's device is isolated and another one is on its address now: that one is the tie, and the
            # lease's MAC stays beside it for the tester / protected check
            return {"ip": norm_addr(host), "mac": mac, "lease_mac": norm_mac(lease.get("mac"))}
        return lease
    found = neighbour_macs(channel, host)
    return {"ip": norm_addr(host), "mac": next(iter(found))} if len(found) == 1 else lease


_CONFLICT: dict[str, tuple[str, str]] = {}     # address -> (the lease's MAC, the MAC seen on it now)
LEASE_ISOLATED_FRESH_S = 60             # the firewall's note of an isolation counts for the tie this long after it was read


def _lease_isolated(addr: str | None, lease_mac: str) -> bool:
    """Did the firewall say, in a read of the neighbour table a moment ago, that a running isolation of the lease's own
    MAC flushed this address's entry?"""
    noted = _NOTED.get(addr) if addr else None
    return noted is not None and noted["mac"] == lease_mac and \
        time.monotonic() - _READ_AT.get(addr, float("-inf")) <= LEASE_ISOLATED_FRESH_S


def address_mac(lease: dict | None, neigh, host: str | None = None) -> tuple[str | None, tuple | None]:
    """THE one tie of an address to a MAC, for the rules, the verdict and the fallback: the lease's MAC, or the
    neighbour table's when there is no lease. When the two name different MACs (another device took the address, or
    the device changed its MAC), or when the table names the lease's MAC and another beside it (two devices answer for
    the address, and nothing the brain reads says which sent the evidence), there is no MAC: the paths take their no-MAC
    way (nothing isolated by itself, a person told, the address as `about`); never the neighbour's MAC by itself (a stale entry could name an innocent
    device. The one exception: the lease's MAC is itself isolated, and the firewall says that isolation flushed this
    address (`_NOTED`), while the table names exactly one other MAC: the device on the address now is that one, and its
    MAC is the answer (no conflict): the isolated device cannot be the sender. Returns (MAC or None, (lease MAC, seen
    MAC) or None)."""
    lease_mac = norm_mac(lease.get("mac")) if isinstance(lease, dict) else None
    seen = {norm_mac(m) for m in neigh or ()} - {None}
    addr = norm_addr(host) if host else None
    if lease_mac and seen and lease_mac not in seen:
        if len(seen) == 1 and _lease_isolated(addr, lease_mac):
            _CONFLICT.pop(addr, None)
            return next(iter(seen)), None
        # The lease's device answers for the address in no neighbour row: its MAC is not the one on the address,
        # whether one or several other devices answer for it.
        conflict = (lease_mac, ", ".join(sorted(seen)))
        if addr:
            _CONFLICT[addr] = conflict
        return None, conflict
    if lease_mac and len(seen) > 1:
        # The lease's device answers for the address, and so does another: the evidence could be either one's, and no
        # evidence the brain reads carries a MAC to tell them apart, so the lease's device is not acted on either.
        conflict = (lease_mac, ", ".join(sorted(seen)))
        if addr:
            _CONFLICT[addr] = conflict
        return None, conflict
    if addr and lease_mac and seen:
        _CONFLICT.pop(addr, None)                   # the two tables agree again
    if lease_mac:
        return lease_mac, None
    return (next(iter(seen)), None) if len(seen) == 1 else (None, None)


def listed_to_act(channel) -> set[str]:
    """What the firewall lists for this brain now: the one read of the tool list. A link that is down is not a tool that
    is not granted: ChannelDown propagates, so that nothing is concluded from it (no "not granted", no "not held",
    no "nothing to do") and the look is carried on when the link is back. An empty set is an answer."""
    return {t.get("name") for t in channel.tools() if isinstance(t, dict)}


NO_MAC_WHY = "its MAC is not known "          # a not-done entry for an address with no MAC
NO_MAC_THEN = "its MAC was not known when the brain tried"     # the re-offer, once the address is tied

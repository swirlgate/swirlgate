"""Who the owner protects and who may test.

`Owner` is brain_config's `actions` as the agent holds it: `[actions] protected` (addresses, prefixes, MACs) and
`[actions] testers` (addresses, MACs, prefixes of at most /24 or /120). It comes from the firewall, not from a
device, and it is only ever matched against: nothing here reaches a model as text. A tester's alerts are still
collected and reported; the agent never proposes, gates or falls back to an action against one. A protected host is
never a target either (the firewall refuses one anyway; the agent's check only spares it the refusal).

`brain` is the brain's own host as the firewall knows it (`[brain] address` and the MACs it holds for the
brain: the one it paired from, `[brain] wake_mac`). It is spared before anything else, and an incident whose host it
is and that holds an attack signal is most likely someone impersonating or framing the brain (pipeline.py)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

LIST_MAX = 64
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _mac(value) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip().lower().replace("-", ":")
    return s if _MAC_RE.match(s) else None


def _addr(value):
    try:
        return ipaddress.ip_address(value.strip()) if isinstance(value, str) else None
    except ValueError:
        return None


@dataclass(frozen=True)
class Entries:
    """One of the owner's lists, parsed: networks (an address is a /32 or /128) and MACs. Malformed items are dropped."""
    nets: tuple = ()
    macs: frozenset = field(default_factory=frozenset)

    @classmethod
    def parse(cls, raw) -> "Entries":
        nets, macs = [], set()
        for item in (raw if isinstance(raw, list) else [])[:LIST_MAX]:
            m = _mac(item)
            if m:
                macs.add(m)
                continue
            try:
                nets.append(ipaddress.ip_network(item.strip(), strict=False))
            except (ValueError, AttributeError):
                pass
        return cls(tuple(nets), frozenset(macs))

    def has(self, addr: str | None = None, mac: str | None = None) -> bool:
        """True when the address is in one of the networks or the MAC is listed."""
        a = _addr(addr)
        if a is not None and any(a.version == n.version and a in n for n in self.nets):
            return True
        return _mac(mac) is not None and _mac(mac) in self.macs

    def __bool__(self) -> bool:
        return bool(self.nets or self.macs)


@dataclass(frozen=True)
class Owner:
    protected: Entries = field(default_factory=Entries)
    testers: Entries = field(default_factory=Entries)
    brain: Entries = field(default_factory=Entries)             # the brain's own host (address, MACs)

    @classmethod
    def from_config(cls, raw) -> "Owner":
        """brain_config's `actions` ({"protected": [...], "testers": [...], "brain": [...]}); anything else is the
        empty Owner."""
        raw = raw if isinstance(raw, dict) else {}
        return cls(Entries.parse(raw.get("protected")), Entries.parse(raw.get("testers")), Entries.parse(raw.get("brain")))

    def needs_leases(self) -> bool:
        """A MAC on any list can only be matched to an address through the lease table."""
        return bool(self.protected.macs or self.testers.macs or self.brain.macs)

    def is_brain(self, addr: str | None = None, mac: str | None = None) -> bool:
        return self.brain.has(addr, mac)

    def is_tester(self, addr: str | None = None, mac: str | None = None) -> bool:
        return self.testers.has(addr, mac)

    def is_protected(self, addr: str | None = None, mac: str | None = None) -> bool:
        return self.protected.has(addr, mac)


    def spared(self, target, lease: dict | None = None) -> str | None:
        """Why the agent never acts against `target` (an address or a MAC), or None. `lease` (the host's lease row)
        ties the host's address to its MAC, so a list that names one of them covers the other."""
        a, mac = _addr(target), _mac(target)
        addr = str(a) if a is not None else None
        if self.is_brain(addr, mac):
            # The target itself only, never through the tie: a device that clones the brain's MAC must not
            # make its own address one the brain spares
            return BRAIN_WHY
        if isinstance(lease, dict):
            # A lease the neighbour table disputes still ties a listed tester's / protected
            # host's address (`lease_mac`, from defense.host_tie): their sparing is trusted
            la, lm = _addr(lease.get("ip")), _mac(lease.get("mac") or lease.get("lease_mac"))
            la = str(la) if la is not None else None
            if (addr is not None and addr == la) or (mac is not None and mac == lm):
                addr, mac = la, lm
        if self.is_tester(addr, mac):
            return TESTER_WHY
        if self.is_protected(addr, mac):
            return PROTECTED_WHY
        return None


TESTER_WHY = "a declared tester ([actions] testers): the brain reports it and never acts against it"
PROTECTED_WHY = "a protected host ([actions] protected): never a target"
TESTER_NOTE = "this host is a declared tester"
PROTECTED_NOTE = "this host is protected"
BRAIN_WHY = "the brain's own host: never a target"
BRAIN_NOTE = ("this host is the brain itself (the agent's own box): it is never a target, and attack traffic from its "
              "address most likely means another device is impersonating or framing it")


def note_of(why: str) -> str:
    """The packet's `host_is` for a reason `spared` gave."""
    return {TESTER_WHY: TESTER_NOTE, BRAIN_WHY: BRAIN_NOTE}.get(why, PROTECTED_NOTE)


def who_of(why: str) -> str:
    """A spared host in a sentence ("…, so the rule did not act")."""
    return {TESTER_WHY: "a declared tester", BRAIN_WHY: "the brain's own host"}.get(why, "a protected host")
NOBODY = Owner()
ATTACK_CODES = ("ids.severe", "zeek.scan")      # exploit or scan traffic at a host
# Signals that make a host the source of an attack, so that from the brain's own host they mean impersonation or
# framing. ids.spread and zeek.scan are keyed on the source; ids.severe only with `targets` (its rows had that host as
# their only source). ids.many, and ids.severe without targets, may name a victim (signals._keyed: an inside
# destination of a row with an outside source): the brain answered by a server whose reply trips a rule is no framing.
FRAMING_CODES = ("ids.spread", "zeek.scan")


def framing(incident) -> bool:
    """Has the incident a signal in which its host is the attack's source (FRAMING_CODES, or ids.severe with targets)?"""
    return any(s.host == incident.host and (s.code in FRAMING_CODES or (s.code == "ids.severe" and isinstance(s.facts, dict)
                                                                         and s.facts.get("targets")))
               for s in incident.signals)


def protected_targets(incident, owner: Owner, macs: dict | None = None) -> list[str]:
    """The protected addresses the incident's host sent severe IDS alerts or a scan at: the `targets` of its own
    `ids.severe` and `zeek.scan` signals (signals.py; a scan counts exactly like a severe alert), matched against
    the protected list; `macs` (address -> MAC, from the leases) covers a protected MAC. So does the firewall's own
    match (`protected_targets`, from its leases, reservations and neighbour table: a mode without `devices` has no
    leases to read, and a host protected by its MAC alone would never be matched there), but only with a protected
    list to match against: an empty one protects nothing."""
    out: list[str] = []
    if not owner.protected:
        return out
    for s in incident.signals:
        if s.code not in ATTACK_CODES or s.host != incident.host or not isinstance(s.facts, dict):
            continue
        flagged = s.facts.get("protected_targets") if isinstance(s.facts.get("protected_targets"), list) else []
        for t in s.facts.get("targets") or []:
            if isinstance(t, str) and t not in out and (owner.is_protected(t, (macs or {}).get(t)) or t in flagged):
                out.append(t)
    return out[:10]


def owner_of(model_state) -> Owner:
    """The Owner the model state holds (modelcfg.ModelState.owner), or the empty one."""
    o = getattr(model_state, "owner", None)
    return o if isinstance(o, Owner) else NOBODY

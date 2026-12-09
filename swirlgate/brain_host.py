"""The paired brain's own host: which address and which MACs are the brain's, so that no timed action, no
`[[quarantine]]` and no MAC block feed cuts it off.

An isolated or quarantined MAC also loses what the box sends towards it, so such an entry for the
brain's host silences the brain both ways. The address (`[brain] address`) is protected always
(actions.reserved_addresses). A MAC is the brain's only when it was learnt at a trusted moment or stated by the
owner, never because it answers for the brain's address now: on a `lan` link any inside host can put its own MAC
behind the brain's address in the neighbour table (ARP spoofing), and protecting "the MAC behind the address"
would protect the attacker. The brain's MACs are:

  paired     the neighbour entry for `[brain] address` on the brain's network at the moment a pairing succeeded
             (the console asks the root helper right after the one-time code was accepted), kept in the brain row
             and gone with an unpair
  wake_mac   `[brain] wake_mac`, which the owner gives as the brain box's network card
  the wire   on a direct link, every MAC the neighbour table holds on the link's device: nothing else is on that
             wire

`moved` is the signal of its own: the brain's address answering from a MAC that is none of these (doctor
`brain-host`). Nothing here trusts the neighbour table's text: neighbours.parse checks every field."""
from __future__ import annotations

import ipaddress
import sqlite3
import subprocess
from collections.abc import Callable, Iterable

from swirlgate import config, neighbours


def _mac(value) -> str | None:
    mac = str(value or "").strip().lower()
    return mac if config.MAC_RE.match(mac) and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00" else None


def paired_mac(conn: sqlite3.Connection) -> str | None:
    """The MAC recorded when the paired brain paired, or None (no brain, or paired before it was recorded, or not learnt)."""
    try:
        row = conn.execute("SELECT mac FROM brain WHERE id = 1").fetchone()
    except sqlite3.Error:
        return None
    return _mac(row[0]) if row is not None and row[0] else None


def record_mac(conn: sqlite3.Connection, mac: str | None) -> None:
    conn.execute("UPDATE brain SET mac = ? WHERE id = 1", (_mac(mac),))


def device(cfg: config.Config) -> str | None:
    """The kernel interface the brain's network lives on (a bridge for a network of several ports)."""
    net = cfg.network(cfg.brain.network) if cfg.brain is not None and isinstance(cfg.brain.network, str) else None
    return net.device if net is not None else None


def read_neighbours(run: Callable[..., subprocess.CompletedProcess]) -> list[dict]:
    """The neighbour table (neighbours.status), only the entries; nothing when `ip` does not answer."""
    return neighbours.status(run)["neighbours"]


def behind_address(cfg: config.Config, entries: Iterable[dict]) -> str | None:
    """The MAC the neighbour table holds now for `[brain] address` on the brain's network, or None."""
    if cfg.brain is None:
        return None
    dev = device(cfg)
    try:
        want = ipaddress.ip_address(cfg.brain.address)
    except ValueError:
        return None
    for e in entries:
        if isinstance(e, dict) and e.get("dev") == dev:
            try:
                if ipaddress.ip_address(str(e.get("address"))) == want:
                    return _mac(e.get("mac"))
            except ValueError:
                continue
    return None


def macs(cfg: config.Config, paired: str | None, entries: Iterable[dict] = ()) -> set[str]:
    """The MACs that are the brain's (the module's docstring). Empty without `[brain]`. `entries` (the neighbour
    table) matters only on a direct link."""
    b = cfg.brain
    if b is None:
        return set()
    out = {m for m in (_mac(paired), _mac(b.wake_mac)) if m}
    if b.link == "direct":
        dev = device(cfg)
        out |= {m for e in entries if isinstance(e, dict) and e.get("dev") == dev and (m := _mac(e.get("mac")))}
    return out


def moved(cfg: config.Config, paired: str | None, entries: Iterable[dict]) -> str | None:
    """The MAC behind the brain's address when it is not one of the brain's own (paired or wake_mac), or None. On a
    direct link that is a changed network card; on a `lan` link it may be someone impersonating the brain."""
    now = behind_address(cfg, list(entries))
    known = macs(cfg, paired)
    return now if now is not None and known and now not in known else None


# The MAC block feeds (swirlgate/blockfeed.py): what the rendered file carries, and what load leaves out.

def rendered(cfg: config.Config) -> dict | None:
    """What `/run/swirlgate/blockfeed.json` carries about the brain, for a load that has no config: the MACs the
    config names (wake_mac) and, on a direct link, the link's device. None without `[brain]`."""
    if cfg.brain is None:
        return None
    return {"macs": sorted(macs(cfg, None)), "direct": device(cfg) if cfg.brain.link == "direct" else None}


def stored_mac(state_dir) -> str | None:
    """paired_mac, read-only from the console's database in `state_dir` (root's loaders: nothing is created)."""
    path = state_dir / "swirlgate.db"
    if not path.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        return paired_mac(conn)
    finally:
        conn.close()


def feed_spared(info, paired: str | None, run: Callable[..., subprocess.CompletedProcess] | None = None) -> set[str]:
    """The MACs a MAC block feed must leave out: the rendered `info`'s, the paired one, and on a direct link what
    the neighbour table holds on that wire (`run` like subprocess.run)."""
    if not isinstance(info, dict):
        return set()
    out = {m for m in (_mac(x) for x in (info.get("macs") or []) if isinstance(x, str)) if m}
    if _mac(paired):
        out.add(_mac(paired))
    dev = info.get("direct")
    if isinstance(dev, str) and run is not None:
        try:
            entries = read_neighbours(lambda argv: run(argv, capture_output=True, text=True))
        except Exception:               # noqa: BLE001 — the loader goes on with what it has
            entries = []
        out |= {m for e in entries if e.get("dev") == dev and (m := _mac(e.get("mac")))}
    return out


# A new [[quarantine]] of the brain's own host, before a re-pair.

QUARANTINE_INSTEAD = ("quarantining it would cut the brain off in both directions (to take the brain out, switch it "
                      "offline or unpair it)")


def _table_of(priv: Callable) -> Callable[[], dict]:
    """A neighbour-table reader over the root helper (the console's sandbox has no netlink)."""
    def read() -> dict:
        try:
            code, out = priv("neighbours")
        except Exception:               # noqa: BLE001 — not read: the callers fail closed where it matters
            return {"error": "the root helper did not answer", "neighbours": []}
        if code or not isinstance(out, dict) or not isinstance(out.get("neighbours"), list):
            return {"error": "the root helper did not answer", "neighbours": []}
        return out
    return read


def _local_table() -> dict:
    return neighbours.status(lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=10))


def quarantine_errors(cfg: config.Config, paired: str | None, running: config.Config | None = None,
                      table: Callable[[], dict] | None = None) -> list[tuple[int, str]]:
    """(index, why) for each `[[quarantine]]` entry the running config does not have yet that is the brain's own host,
    judged as actions._refuse_brain_host judges an isolate: the paired MAC, `[brain] wake_mac`, on a direct link every
    MAC on that wire (a neighbour table that cannot be read refuses there: the wire is not known), and on a `lan` link
    with no brain MAC known the MAC behind the brain's address (attacker or not, until a re-pair). config.validate
    checks only the stored and the stated MAC, and a box upgraded without a re-pair has none stored: without this the
    console's quarantine form and `apply --window` could take the brain's MAC and cut the brain off until the
    rollback. Entries the running config has already are left alone: asked where a NEW config is accepted (the
    console's edit, `swirlgate validate`, apply), never at boot or on a rollback."""
    b = cfg.brain
    if b is None or not cfg.quarantine:
        return []
    old = {str(q.mac).lower() for q in running.quarantine} if running is not None else set()
    new = [(i, str(q.mac).lower()) for i, q in enumerate(cfg.quarantine) if str(q.mac).lower() not in old]
    if not new:
        return []
    unknown = b.link != "direct" and not macs(cfg, paired)
    entries: list[dict] = []
    readable = True
    if b.link == "direct" or unknown:
        t = (table or _local_table)()
        readable = not t.get("error")
        entries = [e for e in t.get("neighbours") or [] if isinstance(e, dict)]
    own = macs(cfg, paired, entries)
    behind = behind_address(cfg, entries) if unknown else None
    out = []
    for i, m in new:
        if m in own:
            out.append((i, f"is the paired brain's own host (its network card): {QUARANTINE_INSTEAD}"))
        elif behind is not None and m == behind:
            out.append((i, "answers for the brain's address, and the MAC the brain paired from is not recorded (pair it "
                           f"again, or set [brain] wake_mac): {QUARANTINE_INSTEAD}"))
        elif b.link == "direct" and not readable:
            out.append((i, "the neighbour table could not be read, so whether it is the brain's own host on its direct "
                           "link is not known: not accepted until it can be checked"))
    return out


def config_errors(cfg: config.Config, root=None, running: config.Config | None = None,
                  priv: Callable | None = None) -> list:
    """quarantine_errors as ConfigErrors, the paired MAC read from the console's database under `root`. `priv`: the
    console's root helper (its sandbox reads no neighbour table itself); without it the table is read here (root)."""
    from pathlib import Path

    from swirlgate import db
    if cfg.brain is None or not cfg.quarantine:
        return []
    root = Path("/") if root is None else Path(root)
    paired = stored_mac(db.state_dir() if root == Path("/") else root / "var/lib/swirlgate/console")
    return [config.ConfigError(f"quarantine[{i}].mac", why)
            for i, why in quarantine_errors(cfg, paired, running, _table_of(priv) if priv is not None else None)]


LEARN_SEEN = 4            # heartbeats that saw the same MAC for the brain's address before it is learnt
LEARN_SPAN_S = 60         # ... over at least this long (the agent beats every 15 s)
LEARN_GAP_S = 120         # a longer gap between two sightings starts the count again
LEARN_KEEP_S = 3600       # a MAC that answered for the address within this long keeps any other from being learnt
SEEN_KEY = "brain_mac_seen"
CONFLICT_KEY = "brain_mac_conflict"


def learn_on_direct_link(conn: sqlite3.Connection, cfg: config.Config, priv: Callable, *, peer: str | None = None,
                         before: list[dict] | None = None, now: float | None = None) -> str | None:
    """A brain paired before its MAC was recorded has none, and a box upgraded without a re-pair stays so.
    On a DIRECT link an authenticated contact records it: the wire is a cable from the box's port to the brain (the
    same trust `macs` already gives every MAC on that wire), so the neighbour entry for the brain's address there is
    the brain's card. Never on a `lan` link: any inside host can answer for the brain's address there (ARP spoofing),
    so learning it at an arbitrary moment could protect an impersonator; that case still needs a re-pair, an attended
    moment (doctor `brain-host` says so). Records only a MAC it found, once.

    A device spliced into that cable that answered ARP for the brain's address would otherwise get ITS MAC recorded at
    the first heartbeat. So only the neighbour entry of the authenticated connection's own source address (`peer`, which
    the console checked is `[brain] address`) counts, read before (`before`) and after the heartbeat: an entry that
    changed during the request, or is missing in either read, is not learnt; every heartbeat's entry is kept for
    LEARN_KEEP_S (settings `brain_mac_seen`), and a MAC is learnt only after LEARN_SEEN heartbeats over LEARN_SPAN_S
    saw it and no other MAC answered for the address, nor any other MAC is on the link's device, in that time. Two
    MACs are written to the audit once (`brain.mac`, "not learnt") and nothing is learnt: pair again. What remains:
    a device on the cable that answers for the address all the time, while the brain never does, looks like the
    brain from here; only physical access to that cable gives that position."""
    import json
    import time
    if cfg.brain is None or cfg.brain.link != "direct" or paired_mac(conn) is not None:
        return None
    if peer is not None:
        from swirlgate import brain
        if not brain.same_address(peer, cfg.brain.address):
            return None
    now = time.time() if now is None else now
    table = _table_of(priv)()
    if table.get("error"):
        return None
    entries = table["neighbours"]
    mac = behind_address(cfg, entries)
    dev = device(cfg)
    wire = {e.get("mac") for e in entries if isinstance(e, dict) and e.get("dev") == dev and _mac(e.get("mac"))}
    from swirlgate import db
    try:
        seen = json.loads(db.get_setting(conn, SEEN_KEY) or "{}")
    except ValueError:
        seen = {}
    seen = {m: v for m, v in (seen.items() if isinstance(seen, dict) else [])
            if _mac(m) and isinstance(v, list) and len(v) == 3 and all(isinstance(x, (int, float)) for x in v)
            and now - v[1] <= LEARN_KEEP_S}
    if mac is not None:
        first, last, count = seen.get(mac, [now, now, 0])
        if now - last > LEARN_GAP_S:        # the sightings that count are consecutive heartbeats
            first, count = now, 0
        seen[mac] = [first, now, count + 1]
    db.set_setting(conn, SEEN_KEY, json.dumps(seen, sort_keys=True) if seen else "")
    if mac is None or (before is not None and behind_address(cfg, before) != mac):
        return None                         # not there, or it changed while the heartbeat was answered
    others = (set(seen) | wire) - {mac}
    if others:
        told = ", ".join(sorted({mac} | others))
        if db.get_setting(conn, CONFLICT_KEY) != told:
            db.set_setting(conn, CONFLICT_KEY, told)
            from swirlgate import audit, brain
            row = brain.get(conn)
            audit.record(conn, f"brain:{row['name'] if row is not None else 'brain'}", "brain.mac",
                         f"not learnt: {told} answered on the direct link within the hour; pair the brain again")
        return None
    first, last, count = seen[mac]
    if count < LEARN_SEEN or last - first < LEARN_SPAN_S:
        return None
    record_mac(conn, mac)
    db.set_setting(conn, SEEN_KEY, "")
    db.set_setting(conn, CONFLICT_KEY, "")
    from swirlgate import audit, brain
    row = brain.get(conn)
    audit.record(conn, f"brain:{row['name'] if row is not None else 'brain'}", "brain.mac",
                 f"{mac} (learnt on the direct link after {count} heartbeats over {int(last - first)} s, no other MAC "
                 "seen there)")
    return mac

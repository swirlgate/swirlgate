"""Block feeds: named URLs of IP or MAC addresses, loaded into nft sets of `table inet swirlgate`
without an apply.

  update   fetch every enabled feed whose `every` has passed, keep a last-good cache, then load
  load     refill the sets from the caches in one nft transaction (apply runs this after `nft -f`,
           because replacing the table empties its sets)

Sets: block_v4 / block_v6 (interval sets, dropped both ways at the box, see modules/firewall.py) and
quarantine_feed (MACs, treated like [[quarantine]]; when the ruleset has `table bridge swirlgate`, its
own quarantine_feed is filled from the same list in the same transaction, so a listed device is cut off
between the box's bridged ports too). A feed that fails keeps its cache; one that was
never fetched contributes nothing. A feed whose url or kind was edited is fetched at the next run, whatever its
`every` says; its old cache stays in force until then. One with `auth` is asked for with its stored credential
(source_secret.py) and is not asked for without it. Parsing drops whatever could lock the box out or block its own
networks: loopback, link-local, multicast, unspecified, 0.0.0.0/8, and anything overlapping one of
swirlgate's own static networks."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, fsio, netparse, private_files, source_secret, urltext

STATE_DIR = Path("/var/lib/swirlgate/block-feed")
CACHE_DIR = STATE_DIR / "cache"
STATE = STATE_DIR / "state.json"
MAX_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 1_000_000
CHUNK = 5000
# One run starts no new download after this many seconds; what is left is due at the next run, a minute later. A server that
# takes the connection and says nothing costs a minute each, and systemd ends a run after TimeoutStartSec=.
BUDGET_S = 240
# The refill meets an apply that has written the new feed list and not loaded the ruleset with its sets yet: tried again.
LOAD_TRIES, LOAD_WAIT_S = 4, 5
FEED_NAME = config.FEED_NAME_RE
MAC_RE = re.compile(r"^([0-9a-f]{2})([:-][0-9a-f]{2}){5}\Z")
ZERO8 = ipaddress.ip_network("0.0.0.0/8")


def own_networks(cfg: config.Config) -> list:
    nets = [n.interface.network for n in cfg.networks if n.interface is not None]
    nets += [n.interface6.network for n in cfg.networks if n.interface6 is not None]
    for w in cfg.wireguard:
        nets.append(ipaddress.ip_interface(w.address).network)
        if w.address6:
            nets.append(ipaddress.ip_interface(w.address6).network)
    for t in cfg.ipsec:
        # Both ends of a tunnel: a drop feed must never cut it (its own traffic is inside these).
        for group in (t.local_subnets, t.remote_subnets):
            if isinstance(group, list):
                nets += [ipaddress.ip_network(s) for s in group if _is_net(s)]
    from swirlgate.modules import openvpn     # late: modules import config, blockfeed is imported early
    if (pool := openvpn.pool(cfg)) is not None:
        nets.append(pool)                     # a drop feed must never cut the VPN clients off
    return nets


def _is_net(value) -> bool:
    try:
        ipaddress.ip_network(value)
    except (ValueError, TypeError):
        return False
    return True


def acceptable(net, own: list) -> bool:
    """May this network go into a drop set? No for anything that could lock the box out or block its
    own traffic: loopback, link-local, multicast, unspecified, 0.0.0.0/8, the whole internet, and
    anything overlapping one of swirlgate's own networks."""
    a = net.network_address
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
                or (net.version == 4 and net.subnet_of(ZERO8)) or net.prefixlen == 0
                or any(net.version == o.version and net.overlaps(o) for o in own))


def parse_ip(text: str, own: list) -> tuple[set[str], set[str]]:
    v4, v6 = set(), set()
    for line in text.splitlines():
        token = re.split(r"[\s;#,]", line.strip(), maxsplit=1)[0]
        if not token:
            continue
        try:
            net = netparse.parse_net(token)      # no zone id, rebuilt from the numbers: a feed is remote data
        except ValueError:
            continue
        if acceptable(net, own):
            (v4 if net.version == 4 else v6).add(str(net))
        if len(v4) + len(v6) >= MAX_ENTRIES:
            break
    return v4, v6


def parse_mac(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        token = re.split(r"[\s;#,]", line.strip().lower(), maxsplit=1)[0]
        if MAC_RE.match(token):
            mac = token.replace("-", ":")
            if int(mac[:2], 16) & 1 == 0 and mac != "00:00:00:00:00:00":     # unicast only, and not zero
                out.add(mac)
        if len(out) >= MAX_ENTRIES:
            break
    return out


def fetch(url: str, authorization: str | None = None) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "swirlgate-blockfeed"})
    with source_secret.urlopen(req, authorization) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", "replace")


def _cache(cache: Path, name: str) -> Path:
    return cache / f"{name}.list"


def _read_cache(path: Path, kind: str, own: list) -> tuple[set[str], set[str], set[str]]:
    try:
        text = path.read_text()
    except OSError:
        return set(), set(), set()
    if kind == "mac":
        return set(), set(), parse_mac(text)       # re-parsed: a corrupt cache cannot inject nft text
    v4, v6 = parse_ip(text, own)
    return v4, v6, set()


def _write(path: Path, data) -> None:
    """Write atomically; `data` is text or bytes (the cached GeoIP file is a .gz)."""
    fsio.atomic_write(path, data, mode=0o644)


def read_state(state: Path = STATE) -> dict:
    try:
        data = json.loads(state.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


RENDERED = Path("/run/swirlgate/blockfeed.json")       # written by modules/firewall.py with the ruleset


def nft_script(feeds: list[dict], own: list, cache: Path = CACHE_DIR, geo: bool = False,
               geo_cache: Path = None, bridge: bool = False, netdev: bool = False) -> str:
    """The transaction that refills the sets from the caches of the rendered feeds (and, with `geo`,
    from the GeoIP country list). `bridge`: the ruleset has `table bridge swirlgate`, whose quarantine_feed gets
    the same MACs in this same transaction; `netdev` the same for `table netdev swirlgate`."""
    v4, v6, macs = set(), set(), set()
    for f in feeds:
        a, b, c = _read_cache(_cache(cache, f["name"]), f["kind"], own)
        v4 |= a; v6 |= b; macs |= c
    # Only the sets the ruleset declares: block_v4/v6 exist only with an enabled feed (firewall.py), so
    # flushing them on a geoip-only box would fail the whole transaction.
    lines = ["flush set inet swirlgate block_v4", "flush set inet swirlgate block_v6"] if feeds else []
    mac_feed = any(f["kind"] == "mac" for f in feeds)
    if mac_feed:
        lines.append("flush set inet swirlgate quarantine_feed")
        if bridge:
            lines.append("flush set bridge swirlgate quarantine_feed")
        if netdev:
            lines.append("flush set netdev swirlgate quarantine_feed")
    if geo:
        from swirlgate import geoip
        g4, g6 = geoip.read_list((geo_cache or geoip.CACHE_DIR) / geoip.LIST.name, own)
        lines += ["flush set inet swirlgate geo_v4", "flush set inet swirlgate geo_v6"]
    else:
        g4, g6 = set(), set()
    for name, items in (("block_v4", sorted(v4)), ("block_v6", sorted(v6)), ("quarantine_feed", sorted(macs)),
                        ("geo_v4", sorted(g4)), ("geo_v6", sorted(g6))):
        for i in range(0, len(items), CHUNK):
            lines.append(f"add element inet swirlgate {name} {{ {', '.join(items[i:i + CHUNK])} }}")
    for table in [t for t, on in (("bridge swirlgate", bridge), ("netdev swirlgate", netdev)) if on and mac_feed]:
        ms = sorted(macs)
        for i in range(0, len(ms), CHUNK):
            lines.append(f"add element {table} quarantine_feed {{ {', '.join(ms[i:i + CHUNK])} }}")
    return "\n".join(lines) + "\n"


class Unreadable(Exception):
    """The rendered feed list cannot be read: the sets are not refilled."""


def current_script(rendered: Path = RENDERED, cache: Path = CACHE_DIR, geo_cache: Path = None) -> str:
    """The refill transaction of the sets the rendered ruleset has ("" without a rendered file: no sets).
    Raises Unreadable. egress.reload puts it in the ruleset's own transaction."""
    try:
        data = json.loads(rendered.read_text())
        feeds = [f for f in data["feeds"] if FEED_NAME.match(f["name"]) and f["kind"] in ("ip", "mac")]
        own = [ipaddress.ip_network(n) for n in data["own"]]
        geo = bool(data.get("geoip"))
        bridge = data.get("bridge") is True
        netdev = data.get("netdev") is True
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Unreadable(str(e)) from None
    return nft_script(feeds, own, cache, geo, geo_cache, bridge, netdev)


def load(rendered: Path = RENDERED, run: Callable = subprocess.run, cache: Path = CACHE_DIR,
         geo_cache: Path = None) -> bool:
    """Refill the sets the running ruleset has. No rendered file = no sets: nothing to do."""
    try:
        script = current_script(rendered, cache, geo_cache)
    except Unreadable:
        return False
    if not script:
        return True
    r = run(["nft", "-f", "-"], input=script, text=True, capture_output=True)
    if r.returncode != 0:
        # apply's "reload failed" line shows our stderr: say what nft said, not nothing
        print((r.stderr or "nft -f failed").strip()[-400:], file=sys.stderr)
    return r.returncode == 0


def update(cfg: config.Config, get: Callable[..., str] = fetch, now: float | None = None,
           cache: Path = CACHE_DIR, state: Path = STATE, force: bool = False,
           clock: Callable[[], float] = time.monotonic, root: Path = Path("/")) -> dict:
    """Fetch the feeds that are due; returns the new state. The state is written before and after each download, so a run
    that is cut off neither loses what it fetched nor starts with the same silent server again at the next run."""
    now = time.time() if now is None else now
    began = clock()
    names = {f.name for f in cfg.block_feeds}
    st = {k: v for k, v in read_state(state).items() if k in names}

    def save() -> None:
        private_files.write_root(state, json.dumps(st))     # the feeds' addresses; the console asks the root helper
    own = own_networks(cfg)
    for f in cfg.block_feeds:
        if not f.enabled:
            continue
        rec = st.get(f.name, {}) if isinstance(st.get(f.name), dict) else {}
        source = {"url": f.url, "kind": f.kind}
        if any(rec.get(k, v) != v for k, v in source.items()):
            rec = {}          # another list under the same name: due now, and what the old one held says nothing about it
        rec.update(source)
        st[f.name] = rec
        authorization = None
        if f.auth is None:
            rec.pop("auth", None)
        else:
            if rec.get("auth") != f.auth:
                rec.pop("tried", None)                 # asked for in another way: due now
            rec["auth"] = f.auth
            stored = source_secret.stored_at(root, source_secret.BLOCK_FEED, f.name)
            if stored is not None and stored > rec.get("tried", stored):
                rec.pop("tried")                       # a new credential: whatever the old one gave, due now
            try:
                authorization = source_secret.authorization(root, source_secret.BLOCK_FEED, f.name, f.auth)
                problem = None if authorization else "no credential is stored"
            except source_secret.SecretError as e:
                problem = str(e)
            if problem is not None:
                rec["error"] = f"{problem}: sudo swirlgate block-feed-secret {f.name}"
                rec.pop("tried", None)                 # nothing was asked: due as soon as there is one
                continue
        due = force or "tried" not in rec or now - rec["tried"] >= (config.every_seconds(f.every) or 86400)
        if not due or clock() - began > BUDGET_S:
            continue
        rec["tried"], before = int(now), rec.get("error")
        rec["error"] = "the download did not end: the run was cut off"
        save()
        rec["error"] = before
        try:
            text = get(f.url) if authorization is None else get(f.url, authorization)
            if f.kind == "mac":
                entries = sorted(parse_mac(text))
            else:
                a, b = parse_ip(text, own)
                entries = sorted(a) + sorted(b)
            if not entries and rec.get("entries"):
                raise ValueError("the list came back empty; keeping the last good one")
            _write(_cache(cache, f.name), "\n".join(entries) + ("\n" if entries else ""))
            rec.update(ok=int(now), entries=len(entries), error=None)
        except Exception as e:                    # noqa: BLE001 — any failure keeps the cache
            rec["error"] = urltext.reason(e, f.url)[:200]
        save()
    save()
    return st


def load_settled(tries: int = LOAD_TRIES, wait: Callable[[float], object] = time.sleep) -> bool:
    """`load`, tried again while an apply or a rollback is between the feed list and the ruleset it belongs to. The unit
    must not end as failed for that: when the feeds are taken out next, no run comes that would clear it."""
    for left in reversed(range(tries)):
        if load():
            return True
        if left:
            wait(LOAD_WAIT_S)
    return False


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv not in (["update"], ["update", "--force"], ["load"]):
        print("usage: python3 -m swirlgate.blockfeed update [--force] | load", file=sys.stderr)
        return 2
    if argv[0] == "update":
        cfg, errors = config.load()
        if errors:
            print("config has errors; nothing fetched", file=sys.stderr)
            return 2
        began = time.monotonic()
        update(cfg, force="--force" in argv)
        if cfg.geoip is not None and time.monotonic() - began <= BUDGET_S:
            # The country file rides this timer too (its own `every` decides what downloads).
            from swirlgate import geoip
            geoip.update(cfg, force="--force" in argv)
    return 0 if (load_settled() if argv[0] == "update" else load()) else 1


if __name__ == "__main__":
    sys.exit(main())

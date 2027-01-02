"""DNS blocklists, built in (no add-on): what OpenWrt's adblock does, on swirlgate's own dnsmasq.

`[[dns.feed]]` entries are named https URLs of hosts-format, plain-domain or `||domain^` lists. A
daily job (swirlgate-blocklist.service, root) fetches them, merges, drops `[dns] allow` names (and their
subdomains) and names already covered by a listed parent, and writes
/var/lib/swirlgate/dns-block.d/blocklist.conf as `local=/name/` lines: dnsmasq answers NXDOMAIN for the name
and everything under it. The dhcp module adds `conf-dir=` for that directory when a feed is enabled.
The fetched text is untrusted: only well-formed hostnames survive parsing.
A feed whose url is `builtin:<name>` is a list that ships with the package (swirlgate/data/<name>.txt):
it is read from that file at every build, needs no network, and changes when the package does.

    python3 -m swirlgate.blocklist update     (what the timer runs)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, fsio, private_files, urltext

OUT_DIR = Path("/var/lib/swirlgate/dns-block.d")
OUT = OUT_DIR / "blocklist.conf"
STATE_DIR = Path("/var/lib/swirlgate/dns-block")          # never inside dns-block.d: dnsmasq reads all of it
CACHE_DIR = STATE_DIR / "cache"
STATE = STATE_DIR / "state.json"
POLICY_DIR = Path("/var/lib/swirlgate/dns-policy.d")      # <policy>/blocklist.conf, one dir per instance
DATA_DIR = Path(__file__).resolve().parent / "data"       # the lists that ship with the package
MAX_BYTES = 50 * 1024 * 1024
NAME_RE = config.BLOCK_NAME_RE
NEVER = config.NEVER_BLOCK
NOT_YET = "not fetched yet"      # a feed that joined the config since the last fetch: no failure (sources.py)

# Curated feeds the console offers as a starting point. Only lists in a format parse() handles
# (hosts, plain domains or ||domain^): no EasyList (rule-based) and no `*.` wildcard exports.
# HaGeZi's wildcard/multi-onlydomains.txt has one name per line and a name covers its subdomains, as
# dnsmasq's local=/name/ does; domainswild2 is OISD small's plain-name export (domainswild has `*.` lines).
PRESETS = {
    "hagezi-multi": ("HaGeZi Multi", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt"),
    "stevenblack": ("StevenBlack hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
    "oisd-small": ("OISD Small", "https://small.oisd.nl/domainswild2"),
    "1hosts-lite": ("1Hosts Lite", "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/hosts.txt"),
    # Ours, not a third party's: the names of the AI chat services, shipped in the package.
    "ai-services": ("Block AI services (best effort)", config.BUILTIN_PREFIX + "ai-services"),
}

# Addresses that now answer 404 because upstream moved the list (see the note above PRESETS).
# A box set up before the move still has the old url in its [[dns.feed]]; the entry points at the
# preset key that replaced it, so the failure can say what to use instead.
MOVED = {
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/multi.txt": "hagezi-multi",
    "https://adblock.oisd.nl/basic": "oisd-small",
}


def moved(url: str) -> tuple[str, str] | None:
    """(label, new url) of the preset that replaced a moved feed address, else None."""
    key = url.strip().rstrip("/")
    for old, preset in MOVED.items():
        if old.strip().rstrip("/") == key:
            return PRESETS[preset]
    return None


def is_builtin(url: str) -> bool:
    return url.startswith(config.BUILTIN_PREFIX)


def read_builtin(url: str, data_dir: Path | None = None) -> tuple[set[str], int]:
    """(names, modification time of the file) of a `builtin:<name>` list. The time is when the package
    put the file there, which is the truth about "last update" for a list that comes with it.
    Raises ValueError for a name config does not list and OSError when the file is missing."""
    name = url[len(config.BUILTIN_PREFIX):]
    if name not in config.BUILTIN_FEEDS:
        raise ValueError("not a built-in list")
    path = (data_dir or DATA_DIR) / f"{name}.txt"
    return parse(path.read_text()), int(path.stat().st_mtime)


def parse(text: str) -> set[str]:
    out = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        if line.startswith("||"):
            name = line[2:].split("^", 1)[0]
            if "$" in line or "/" in name or "*" in name:
                continue                       # an adblock rule with options or a path: not a DNS name
        else:
            parts = line.split()
            name = parts[1] if len(parts) >= 2 else parts[0]   # hosts format "0.0.0.0 name" or a bare name
        name = name.rstrip(".")
        if name in NEVER or not NAME_RE.match(name) or len(name) > 253:
            continue
        out.add(name)
    return out


def _covered(name: str, names: set[str]) -> bool:
    parts = name.split(".")
    return any(".".join(parts[i:]) in names for i in range(1, len(parts) - 1))


def build(lists: list[set[str]], allow: list[str]) -> str:
    names = set().union(*lists) if lists else set()
    allowed = set(allow)
    names = {n for n in names if n not in allowed and not _covered(n, allowed)}
    names = {n for n in names if not _covered(n, names)}
    lines = [f"local=/{n}/" for n in sorted(names)]
    return "# Generated by swirlgate from [[dns.feed]]. Rebuilt daily by swirlgate-blocklist.timer.\n" + \
        "\n".join(lines) + ("\n" if lines else "")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "swirlgate-blocklist"})
    with urllib.request.urlopen(req, timeout=60) as resp:      # noqa: S310 (https URLs from the config)
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", "replace")


def _cache_file(cache: Path, name: str) -> Path:
    return cache / f"{name}.names"


def _read_cache(path: Path) -> set[str]:
    try:
        text = path.read_text()
    except OSError:
        return set()
    return {line for line in text.splitlines() if NAME_RE.match(line)}   # a corrupt cache cannot inject lines


def _write_cache(path: Path, names: set[str], url: str) -> None:
    private_files.write_root(path, f"# {url}\n" + "\n".join(sorted(names)) + ("\n" if names else ""))


def _cache_url(path: Path) -> str | None:
    """The address a cache was fetched from, its first line; None for a cache without one (written before the line
    existed). A feed keeps its name, and so its cache, when its address is edited."""
    try:
        with path.open() as f:
            first = f.readline()
    except (OSError, UnicodeDecodeError):
        return None
    return first[2:].strip() if first.startswith("# ") else None


def _plausible(parsed: set[str], cached: set[str], cache_url: str | None, url: str) -> bool:
    """Whether a fetched list may replace the cache: not an empty one, and not one under half the size of what the same
    address gave before (an error page, a cut download). A list from another address is not measured against it."""
    same = cache_url is None or cache_url == url
    return bool(parsed) and not (same and cached and len(parsed) * 2 < len(cached))


def _write_state(state: Path, data: dict) -> None:
    private_files.write(state, json.dumps(data))     # the console shows it without the root helper


def read_state(root: Path = Path("/")) -> dict:
    """What the last build looked like; {} when there was none."""
    try:
        data = json.loads((root / str(STATE).lstrip("/")).read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def update(cfg: config.Config, out: Path = OUT, get: Callable[[str], str] = fetch,
           log: Callable[[str], None] = lambda m: print(m, file=sys.stderr),
           cache: Path = CACHE_DIR, fetch: bool = True, state: Path = STATE) -> bool:
    """Rebuild the file. Returns True if it changed. A feed that fails — the fetch raises, the
    result is empty, or it is under half of what the same address gave before (a 200 OK error page parses to nothing) —
    joins the build from its cache; one with no cache at all is skipped, its error going into
    `state` (its names were never in the list, so skipping unblocks nothing). It aborts and keeps
    the old file only when that file may already hold the feed's names: the record of the last
    build is missing or damaged (blocklist.conf exists, no readable state.json), or a feed the last
    build recorded but whose cache is gone now. `fetch=False` rebuilds from the caches alone, without any network: the
    apply path uses it when the allow list changes. `state` records per feed what happened
    (success, cache, error); it is written even when the build aborts, so the console can show
    why. The lines for `log` go to the journal: they name a feed by its name, never by its address.
    """
    feeds = cfg.dns.feed
    enabled = [f for f in feeds if f.enabled]
    for path in (cache.glob("*.names") if cache.is_dir() else []):
        if path.stem not in {f.name for f in feeds}:
            path.unlink()                        # a feed that is gone from the config
    if not enabled:
        if out.exists():
            out.unlink()
            return True
        return False
    # Keep what the previous build recorded for feeds this run does not (yet) touch: an aborted
    # rebuild must not erase the picture of the list that is still in effect.
    try:
        prev = json.loads(state.read_text())
    except (OSError, ValueError):
        prev = {}
    if not isinstance(prev, dict):                   # a hand-edited state.json cannot crash the timer
        prev = {}
    seen = {n: r for n, r in (prev.get("feeds") or {}).items() if isinstance(r, dict)}
    prev_recs = dict(seen)
    prev_urls = {r["url"] for r in prev_recs.values() if r.get("entries") and r.get("url")}
    lists = []
    for feed in enabled:
        if not config.FEED_NAME_RE.match(feed.name):     # a name is also a cache file name
            log(f"blocklist: '{feed.name}': not a feed name; skipping")
            continue
        if is_builtin(feed.url):
            try:
                names, stamp = read_builtin(feed.url)
            except (OSError, ValueError) as e:       # a damaged install: this feed has no names to give
                seen[feed.name] = {"url": feed.url, "fetched_at": None, "entries": 0, "error": str(e),
                                   "from_cache": False, "builtin": True}
                log(f"blocklist: feed '{feed.name}': {e}; skipping this feed")
                continue
            seen[feed.name] = {"url": feed.url, "fetched_at": stamp, "entries": len(names), "error": None,
                               "from_cache": False, "builtin": True}
            lists.append(names)
            continue
        cf = _cache_file(cache, feed.name)
        cached = _read_cache(cf)
        cache_url = _cache_url(cf)
        if cached and cache_url is None and (known := prev_recs.get(feed.name, {}).get("url")):
            # the last build's record still knows the address, and this build overwrites it: kept in the cache, whose
            # time (the page's "last update") stays
            at = cf.stat()
            _write_cache(cf, cached, known)
            os.utime(cf, ns=(at.st_atime_ns, at.st_mtime_ns))
            cache_url = known
        names = None
        error = None
        if fetch:
            try:
                parsed = parse(get(feed.url))
            except Exception as e:              # noqa: BLE001 — a dead feed must not stop the others
                error = urltext.reason(e, feed.url)
                if (mv := moved(feed.url)):      # a 404 on an address we know moved: say what to use
                    error += f"; this address moved upstream — use {mv[0]}: {mv[1]}"
                log(f"blocklist: feed '{feed.name}': {error}")
            else:
                if not _plausible(parsed, cached, cache_url, feed.url):
                    error = f"implausible result ({len(parsed)} names)"
                    log(f"blocklist: feed '{feed.name}': {error}")
                else:
                    names = parsed
                    _write_cache(cf, parsed, feed.url)
                    seen[feed.name] = {"url": feed.url, "fetched_at": int(time.time()),
                                       "entries": len(names), "error": None, "from_cache": False}
        if names is None:
            if not cached:
                why = NOT_YET if not fetch else "no cache to fall back on"
                seen[feed.name] = {"url": feed.url, "fetched_at": None, "entries": 0,
                                   "error": error or why, "from_cache": False}
                if out.exists() and (not prev or prev_recs.get(feed.name, {}).get("entries")
                                     or feed.url in prev_urls):
                    # the file in effect may hold this feed's names: no record of the last build
                    # says what is in it, or a feed that contributed some before and lost its cache (a rename keeps the
                    # url and loses the old cache). Rebuilding would drop those names.
                    _write_state(state, {"built_at": prev.get("built_at"), "entries": prev.get("entries"),
                                         "feeds": seen})
                    log(f"blocklist: feed '{feed.name}': {why}; keeping the previous list")
                    return False
                log(f"blocklist: feed '{feed.name}': {why}; skipping this feed")
                continue
            names = cached
            try:
                fetched_at = int(cf.stat().st_mtime)
            except OSError:
                fetched_at = None
            seen[feed.name] = {"url": feed.url, "fetched_at": fetched_at, "entries": len(names),
                               "error": error, "from_cache": True}
            log(f"blocklist: feed '{feed.name}': using the cached {len(names)} names")
        lists.append(names)
    text = build(lists, cfg.dns.allow)
    changed = not (out.exists() and out.read_text() == text)
    if changed:
        fsio.atomic_write(out, text, mode=0o644)
    if fetch or changed:                         # an unchanged offline rebuild moves no timestamps
        # a finished build prunes: a deleted feed's record must not sit on forever and make the
        # abort rule freeze the build if its url ever comes back under a new name
        _write_state(state, {"built_at": int(time.time()), "entries": text.count(chr(10)) - 1,
                             "feeds": {n: r for n, r in seen.items() if n in {f.name for f in feeds}}})
    log(f"blocklist: {text.count(chr(10)) - 1} entries written")
    return changed


def policies(cfg: config.Config, out_dir: Path = POLICY_DIR, cache: Path = CACHE_DIR,
             get: Callable[[str], str] = fetch, fetch: bool = True,
             log: Callable[[str], None] = lambda m: print(m, file=sys.stderr)) -> list[str]:
    """One block list per [[dns.policy]], from its feeds' caches (the same per-feed cache as the
    default list). A selected feed that is not `enabled` is fetched here (`update` only fetches the
    enabled ones); an enabled one is read from the cache `update` just refreshed. Directories of
    policies that are gone are emptied. Returns the names of the policies whose list changed."""
    changed = []
    wanted = {d.name for d in cfg.dns.policy}
    if out_dir.is_dir():
        for d in out_dir.iterdir():
            if d.is_dir() and d.name not in wanted:
                for f in d.iterdir():
                    f.unlink()
                d.rmdir()
    feeds = {f.name: f for f in cfg.dns.feed}
    for pol in cfg.dns.policy:
        lists = []
        for name in pol.feeds:
            feed = feeds.get(name)
            if feed is None or not config.FEED_NAME_RE.match(name):
                continue
            if is_builtin(feed.url):
                try:
                    lists.append(read_builtin(feed.url)[0])
                except (OSError, ValueError) as e:
                    log(f"blocklist: policy {pol.name}: feed '{feed.name}': {e}")
                continue
            cf = _cache_file(cache, name)
            if fetch and not feed.enabled:
                try:
                    parsed = parse(get(feed.url))
                    cached = _read_cache(cf)
                    if _plausible(parsed, cached, _cache_url(cf), feed.url):
                        _write_cache(cf, parsed, feed.url)
                except Exception as e:              # noqa: BLE001 — the cache stays in use
                    why = urltext.reason(e, feed.url)
                    if (mv := moved(feed.url)):    # a 404 on an address we know moved: say what to use
                        why += f"; this address moved upstream — use {mv[0]}: {mv[1]}"
                    log(f"blocklist: policy {pol.name}: feed '{feed.name}': {why}")
            lists.append(_read_cache(cf))
        if pol.block:                      # the policy's own names go through the same build: `allow` wins here too
            lists.append(set(pol.block))
        text = build(lists, cfg.dns.allow).replace("[[dns.feed]]", f"[[dns.policy]] {pol.name}", 1)
        out = out_dir / pol.name / "blocklist.conf"
        if out.exists() and out.read_text() == text:
            continue
        fsio.atomic_write(out, text, mode=0o644)
        changed.append(pol.name)
    return changed


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["update"]:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    cfg, errors = config.load()
    if errors:
        print("blocklist: the running config is invalid", file=sys.stderr)
        return 2
    if update(cfg):
        subprocess.run(["systemctl", "try-restart", "swirlgate-dnsmasq.service"], check=False)
    for name in policies(cfg):
        subprocess.run(["systemctl", "try-restart", f"swirlgate-dnsmasq-policy@{name}.service"], check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Country blocking with the free, keyless DB-IP Lite country database.

`[geoip] countries = ["XX", "YY"]` drops traffic from (and with direction = "both" also to) those
countries at the box. The database is downloaded on an interval like a [[block_feed]] and loaded into
the nft sets `geo_v4` / `geo_v6` without an apply: this module is one more cached source on
blockfeed's machinery, not a second engine. swirlgate never ships the database: DB-IP Lite is CC BY
4.0 and we download it (docs/guides/geoip.md).

The country list here is ISO 3166-1 alpha-2, the codes the config accepts. DB-IP Lite uses those same
codes, plus the unofficial "XK" for Kosovo, which is not ISO and so cannot be named in the config."""
from __future__ import annotations

import gzip
import io
import ipaddress
import json
import os
import subprocess
import time
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from swirlgate import blockfeed, config, netparse

# ISO 3166-1 alpha-2, the 249 codes on the published list (user-assigned QM-QZ, the XX/ZZ placeholders
# and the private-use AA/QZ/X* codes are not here).
_CODES = """
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
DE DJ DK DM DO DZ
EC EE EG EH ER ES ET
FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
HK HM HN HR HT HU
ID IE IL IM IN IO IQ IR IS IT
JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ
LA LB LC LI LK LR LS LT LU LV LY
MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ
OM
PA PE PF PG PH PK PL PM PN PR PS PT PW PY
QA
RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
UA UG UM US UY UZ
VA VC VE VG VI VN VU
WF WS
YE YT
ZA ZM ZW
"""

COUNTRIES = frozenset(_CODES.split())


# Fetching the database: one more cached source on blockfeed's machinery.
#
#   update   download the DB-IP Lite country file when `every` has passed, keep the .gz and the rows
#            of the configured countries as the last-good list, then load
#   load     refill geo_v4 / geo_v6 from that list in one nft transaction
#
# A failed download keeps both caches, and a config change re-filters the cached .gz: a country added
# to the list takes effect from the last file that actually arrived. The rows are kept as CIDRs, so
# the list is what the sets are filled from; the same own-network / special-range filter as the block
# feeds applies to it (a country database contains everything, including the box's own networks).

STATE_DIR = blockfeed.STATE_DIR.parent / "geoip"
CACHE_DIR = STATE_DIR / "cache"
STATE = STATE_DIR / "state.json"
FILE = CACHE_DIR / "dbip-country-lite.csv.gz"     # the full file, size-capped, kept for re-filtering
LIST = CACHE_DIR / "countries.list"               # the last-good list: one CIDR per line
BASE = "https://download.db-ip.com/free/dbip-country-lite"
MAX_BYTES = 40 * 1024 * 1024                      # the .gz as it arrives (the CSV inside is ~9x that)
MAX_ROWS = 20_000_000                             # rows read before the file is refused
NAME = "geoip"                                    # the key this source holds in state.json


def urls(now: float | None = None) -> list[str]:
    """This month's file, then the two before it: DB-IP republishes the file on the 1st, and a box that
    checks in the first hours of a month can find nothing under the new name yet.

    `SWIRLGATE_GEOIP_URL` replaces the whole list, so a test suite can point at a local CSV instead of
    the real feed (same shape as SWIRLGATE_STATE_DIR in db.py; nothing in a normal install ever sets it)."""
    override = os.environ.get("SWIRLGATE_GEOIP_URL")
    if override:
        return [override]
    t = time.gmtime(now)
    out = []
    for back in (0, 1, 2):
        y, m = t.tm_year, t.tm_mon - back
        while m < 1:
            y, m = y - 1, m + 12
        out.append(f"{BASE}-{y:04d}-{m:02d}.csv.gz")
    return out


def fetch(url: str, open: Callable = urllib.request.urlopen) -> bytes:
    """The .gz, refused when it is bigger than MAX_BYTES (the cap is on what arrives, not on what
    comes out of it: the uncompressed file is several times larger)."""
    req = urllib.request.Request(url, headers={"User-Agent": "swirlgate-geoip"})
    with open(req, timeout=120) as resp:        # noqa: S310 (the URL is built here, not from the config)
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    return data


def wanted(text: str | Iterable[str], countries: set[str], own: list) -> tuple[set[str], set[str]]:
    """The rows of `countries`, as CIDRs: `ipaddress.summarize_address_range` turns a start/end pair
    into the smallest set of prefixes that covers it (DB-IP's ranges are rarely a prefix themselves).
    Anything that could lock the box out is dropped, exactly as for a block feed. `text` is the CSV
    or an iterator over its lines (`rows()`, so the decompressed file is never held whole). Stops at
    blockfeed.MAX_ENTRIES prefixes, the most the load path reads back, so the count reported is the
    count loaded."""
    v4, v6 = set(), set()
    lines = text.splitlines() if isinstance(text, str) else text
    for i, line in enumerate(lines):
        if i >= MAX_ROWS:
            raise ValueError(f"more than {MAX_ROWS} rows")
        parts = line.split(",")
        if len(parts) != 3 or parts[2].strip().upper() not in countries:
            continue
        try:
            first, last = (netparse.parse_addr(p) for p in parts[:2])      # no zone id, rebuilt from the numbers
        except ValueError:
            continue
        if first.version != last.version or first > last:
            continue
        for net in ipaddress.summarize_address_range(first, last):
            if blockfeed.acceptable(net, own):
                (v4 if net.version == 4 else v6).add(str(net))
                if len(v4) + len(v6) >= blockfeed.MAX_ENTRIES:
                    return v4, v6
    return v4, v6


def rows(gz: bytes) -> Iterator[str]:
    """The CSV lines inside the .gz, one at a time (the uncompressed file is several hundred MB of
    text; a router does not hold that), decoded leniently (the file is plain ASCII; a stray byte is
    no reason to lose a whole month's data)."""
    with gzip.open(io.BytesIO(gz), "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            yield line.rstrip("\r\n")


def read_list(path: Path = LIST, own: list | None = None) -> tuple[set[str], set[str]]:
    """The last-good list, re-checked against `own` (a network added to the config since the download
    must not stay in a drop set)."""
    try:
        text = path.read_text()
    except OSError:
        return set(), set()
    return blockfeed.parse_ip(text, own or [])


def _entries(path: Path, own: list) -> int:
    a, b = read_list(path, own)
    return len(a) + len(b)


def _items(text: str | Iterable[str], cfg: config.Config, own: list) -> list[str]:
    v4, v6 = wanted(text, set(cfg.geoip.countries), own)
    return sorted(v4) + sorted(v6)


def update(cfg: config.Config, get: Callable[[str], bytes] = fetch, now: float | None = None,
           cache: Path = CACHE_DIR, state: Path = STATE, force: bool = False) -> dict:
    """Download the file when `every` has passed (or `force`); returns the new state.

    A `[geoip]` whose country list changed since the last download is re-filtered from the cached
    file first, so the sets are right even if the download below fails; the download schedule is not
    reset by that."""
    now = time.time() if now is None else now
    st = blockfeed.read_state(state)
    rec = st.get(NAME) if isinstance(st.get(NAME), dict) else {}
    st[NAME] = rec
    own = blockfeed.own_networks(cfg)
    want = sorted(cfg.geoip.countries)
    every = config.every_seconds(cfg.geoip.every) or 604800
    changed = rec.get("countries") != want
    due = force or changed or "tried" not in rec or now - rec["tried"] >= every
    if not due:
        return st
    gz_path, list_path = cache / FILE.name, cache / LIST.name
    if changed and gz_path.exists():
        try:
            items = _items(rows(gz_path.read_bytes()), cfg, own)
            blockfeed._write(list_path, "\n".join(items) + ("\n" if items else ""))
            rec.update(entries=len(items), error=None, countries=want)
        except (OSError, EOFError, ValueError):
            pass                                   # a corrupt cache: the download below replaces it
    if force or "tried" not in rec or now - rec["tried"] >= every or not (changed and gz_path.exists()):
        rec["tried"] = int(now)
        rec["countries"] = want
        try:
            errors = []
            for url in urls(now):                  # this month, then the two before it
                try:
                    gz = get(url)
                    if len(gz) > MAX_BYTES:
                        raise ValueError(f"larger than {MAX_BYTES} bytes")
                except Exception as e:             # noqa: BLE001 — a month not published yet falls back
                    errors.append(f"{url.rsplit('/', 1)[-1]}: {e}")
                    continue
                items = _items(rows(gz), cfg, own)
                if not items and _entries(list_path, own):
                    raise ValueError("no rows for those countries; keeping the last good list")
                blockfeed._write(gz_path, gz)
                blockfeed._write(list_path, "\n".join(items) + ("\n" if items else ""))
                rec.update(ok=int(now), entries=len(items), error=None, source=url)
                break
            else:
                raise ValueError("; ".join(errors)[:200])
        except Exception as e:                     # noqa: BLE001 — any failure keeps both caches
            rec["error"] = str(e)[:200]
    blockfeed._write(state, json.dumps(st))
    return st


def load(rendered: Path = blockfeed.RENDERED, cache: Path = CACHE_DIR, run: Callable = subprocess.run) -> bool:
    """Refill the country sets from the cache, through blockfeed's path (the rendered file says
    whether the running ruleset has the sets at all). The block-feed caches stay where they are."""
    return blockfeed.load(rendered, run=run, geo_cache=cache)

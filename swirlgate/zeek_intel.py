"""Threat-intel feeds for Zeek ([[zeek.intel]]): fetched on a timer, turned into the files Zeek's intel framework reads.

  python3 -m swirlgate.zeek_intel      fetch every feed whose `every` has passed (swirlgate-zeek-intel.timer, each minute)

A feed is a text in one of two formats, told apart by its content. With a `#fields` line that names `indicator` and
`indicator_type` it is Zeek's own intel format, tabs between the columns; any other text is one indicator a line, whose type is
read from its shape. Either way a feed is a stranger's text: of a line only the indicator and its type are used, both
checked and the indicator written anew, and a line that holds none is counted and dropped. The source Zeek reports is
the feed's name in the configuration.

/var/lib/swirlgate/zeek-intel/<name>.dat is what Zeek reads (swirlgate/modules/zeek.py names the files to it). Zeek
reads a replaced file again by itself, and what it reads it adds: an indicator that left the feed goes only when a line
says `meta.remove`. So a new file also lists what the one before it held and it does not, and is written once more
without those lines when Zeek has had time to read them. A feed that fails keeps its last good file."""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

from swirlgate import blockfeed, config, fsio, netparse, private_files, source_secret, urltext
from swirlgate.modules import zeek
from swirlgate.modules.zeek import INTEL_DIR

STATE = INTEL_DIR / "state.json"
MAX_BYTES = 20 * 1024 * 1024
# A tenth of a block feed's. nftables keeps an address in a few bytes; Zeek keeps each indicator with its metadata in
# script tables, in the manager and once more in the worker of every network.
MAX_ENTRIES = 100_000
MAX_INDICATOR = 2048
SETTLE_S = 600               # how long the lines that remove an indicator stay in the file

ADDR, SUBNET, DOMAIN, URL, FILE_HASH = "Intel::ADDR", "Intel::SUBNET", "Intel::DOMAIN", "Intel::URL", "Intel::FILE_HASH"
Row = tuple[str, str]        # indicator, type
FIELDS = "#fields\tindicator\tindicator_type\tmeta.source\tmeta.do_notice\tmeta.remove\n"

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})")
_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")
# Printable ASCII without the backslash: Zeek's reader takes `\x..` for a byte.
_URL = re.compile(r"(?:https?://)?(?P<host>[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::(?P<port>[0-9]{1,5}))?(?P<rest>[/?][!-\[\]-~]*)?")
_EMAIL = re.compile(r"[a-z0-9.!$%&'*+/=?^_`{|}~-]{1,64}@(?P<domain>[a-z0-9._-]+)")
_COMMENT = ("#", ";", "//")


def _address(text: str, own: list) -> Row | None:
    """An address or a network. None also for one that matches the box's own traffic (blockfeed.acceptable): a list of
    reserved ranges would raise a notice for every connection of every device."""
    try:
        net = netparse.parse_net(text, unmap=True)
    except ValueError:
        return None
    if not blockfeed.acceptable(net, own):
        return None
    return netparse.net_text(net), ADDR if net.prefixlen == net.max_prefixlen else SUBNET


def _domain(text: str) -> str | None:
    text = text.removesuffix(".")
    return text if len(text) <= 253 and _DOMAIN.fullmatch(text) else None


def _url(text: str) -> str | None:
    """A URL as Zeek builds the ones it compares with: no scheme, no port when it is 80, no fragment, at least `/`."""
    m = _URL.fullmatch(text.partition("#")[0])
    if m is None or (m["port"] and not 1 <= int(m["port"]) <= 65535):
        return None
    host = m["host"]
    if _domain(host) is None:
        try:
            a = netparse.parse_addr(host.strip("[]"))
        except ValueError:
            return None
        if (a.version == 6) != host.startswith("["):
            return None
        host = f"[{a}]" if a.version == 6 else str(a)
    port = f":{int(m['port'])}" if m["port"] and int(m["port"]) != 80 else ""
    rest = m["rest"] or "/"
    return f"{host}{port}{rest if rest.startswith('/') else '/' + rest}"


def _email(text: str) -> str | None:
    m = _EMAIL.fullmatch(text)
    return text if m and _domain(m["domain"]) else None


def _matching(pattern: str) -> Callable[[str], str | None]:
    return lambda text: text if re.fullmatch(pattern, text) else None


# What a feed in Zeek's format may name besides addresses. Its other types (a file name, a user name, a program) are free
# text, which has no shape to check.
_TYPED: dict[str, Callable[[str], str | None]] = {
    DOMAIN: _domain, URL: _url, FILE_HASH: _matching(_HASH.pattern), "Intel::CERT_HASH": _matching(r"[0-9a-f]{40}"),
    "Intel::PUBKEY_HASH": _matching(r"[0-9a-f]{2}(?::[0-9a-f]{2}){15}"), "Intel::EMAIL": _email}


def _typed(indicator: str, kind: str, own: list) -> Row | None:
    """A row of a feed in Zeek's format, None when the indicator is not what its type says."""
    if kind in (ADDR, SUBNET):
        row = _address(indicator, own)
        return row if row is not None and (kind == SUBNET or row[1] == ADDR) else None
    check = _TYPED.get(kind)
    value = check(indicator) if check is not None else None
    return None if value is None else (value, kind)


def _guessed(line: str, own: list) -> Row | None:
    """The indicator a line starts with. What follows it (after a space, or `;`, `#`, `,`) is the feed's remark."""
    word = line.split(maxsplit=1)[0]
    head = re.split(r"[;#,]", word, maxsplit=1)[0]
    if netparse.is_plain(head) and (row := _address(head, own)) is not None:
        return row
    if _HASH.fullmatch(head):
        return head, FILE_HASH
    try:                                        # 192.0.2.0/99 and a refused network have a URL's shape too
        netparse.parse_addr(head.partition("/")[0])
        if "://" not in word and re.fullmatch(r"[^/]+/[0-9.]*", head):
            return None
    except ValueError:
        pass
    if "/" in word and (url := _url(word)) is not None:       # the whole word: `;` and `,` belong to a URL
        return url, URL
    name = _domain(head)
    return None if name is None else (name, DOMAIN)


def _columns(line: str) -> tuple[int, int] | None:
    names = line.split("\t")[1:] if line.startswith("#fields\t") else []
    return (names.index("indicator"), names.index("indicator_type")) if {"indicator", "indicator_type"} <= set(names) else None


def convert(text: str, own: list) -> tuple[set[Row], int]:
    """The indicators of a feed's text, and how many lines held none. ValueError for more than MAX_ENTRIES: a list cut
    short would look like a whole one."""
    rows: set[Row] = set()
    dropped, columns = 0, None
    for line in text.removeprefix("\ufeff").split("\n"):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if line.startswith("#") and (found := _columns(line)) is not None:
            columns = found
            continue
        if line.lstrip().startswith(_COMMENT):
            continue
        row = None
        if columns is not None:
            cells = line.split("\t")
            if len(cells) > max(columns) and len(cells[columns[0]]) <= MAX_INDICATOR:
                row = _typed(cells[columns[0]].lower(), cells[columns[1]], own)
        elif len(line) <= 2 * MAX_INDICATOR:
            row = _guessed(line.lower(), own)          # Zeek compares without case
        if row is None or len(row[0]) > MAX_INDICATOR:
            dropped += 1
            continue
        rows.add(row)
        if len(rows) > MAX_ENTRIES:
            raise ValueError(f"more than {MAX_ENTRIES} indicators")
    return rows, dropped


def render(name: str, rows: set[Row], removed: set[Row] = frozenset()) -> str:
    """The file Zeek reads: every indicator with a notice asked for, and the ones to take out."""
    return FIELDS + "".join(f"{indicator}\t{kind}\t{name}\t{flags}\n"
                            for part, flags in ((rows, "T\tF"), (removed, "F\tT")) for indicator, kind in sorted(part))


def fetch(url: str, authorization: str | None = None) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "swirlgate-zeek-intel"})
    with source_secret.urlopen(req, authorization) as resp:
        if not resp.geturl().startswith("https://"):
            raise ValueError("the server redirects to an address that is not https://")
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", "replace")


def _held(path: Path) -> set[Row]:
    """The indicators of a file `render` wrote, without the ones it takes out."""
    try:
        lines = path.read_text().splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        return set()
    return {(c[0], c[1]) for c in (line.split("\t") for line in lines) if len(c) == 5 and c[4] == "F"}


def _write(path: Path, text: str) -> None:
    fsio.atomic_write(path, text, mode=0o644)          # Zeek's own user reads it; a rename, so never half a list


def _tidy(directory: Path, names: set[str]) -> None:
    """Remove the files of feeds that left the configuration: a later feed of the same name must not start with them."""
    for p in directory.iterdir() if directory.is_dir() else ():
        if (p.suffix == ".dat" and p.stem not in names) or not names:
            p.unlink(missing_ok=True)


def update(cfg: config.Config, get: Callable[..., str] = fetch, now: float | None = None, root: Path = Path("/"),
           clock: Callable[[], float] = time.monotonic) -> dict:
    """Fetch the feeds that are due; returns the new state. Written before and after each download, as the block feeds'."""
    now = time.time() if now is None else now
    began = clock()
    directory, state = root / INTEL_DIR.relative_to("/"), root / STATE.relative_to("/")
    feeds = config.zeek_intel(cfg)
    names = {f.name for f in feeds}
    _tidy(directory, names)
    if not feeds:
        return {}
    st = {k: v for k, v in blockfeed.read_state(state).items() if k in names and isinstance(v, dict)}

    def save() -> None:
        private_files.write_root(state, json.dumps(st))
    own = blockfeed.own_networks(cfg)
    own_text = sorted(str(n) for n in own)
    for f in feeds:
        path = directory / f"{f.name}.dat"
        rec = st.get(f.name, {})
        if rec.get("url", f.url) != f.url:
            rec = {}                                   # another list under the same name: due now
        rec["url"] = f.url
        st[f.name] = rec
        if rec.get("ok") and not path.exists():
            rec = st[f.name] = {"url": f.url}          # the file is lost
        if rec.get("removed") and now - rec.get("wrote", 0) >= SETTLE_S:
            _write(path, render(f.name, _held(path)))
            rec["removed"] = 0
        if rec.get("own", own_text) != own_text:
            rec.pop("tried", None)                     # the list was checked against other networks: due now
        rec["own"] = own_text
        may, authorization = source_secret.for_fetch(root, source_secret.ZEEK_INTEL, f, rec)
        due = "tried" not in rec or now - rec["tried"] >= (config.every_seconds(f.every) or 86400)
        if not may or not due or clock() - began > blockfeed.BUDGET_S:
            continue
        rec["tried"], before = int(now), rec.get("error")
        rec["error"] = "the download did not end: the run was cut off"
        save()
        rec["error"] = before
        try:
            text = get(f.url) if authorization is None else get(f.url, authorization)
            rows, dropped = convert(text, own)
            if not rows and dropped:
                raise ValueError(f"none of its {dropped} lines is an indicator")
            if not rows and rec.get("entries"):
                raise ValueError("the list came back empty; keeping the last good one")
            held = _held(path)
            if rows != held or not path.exists():
                _write(path, render(f.name, rows, held - rows))
                rec.update(removed=len(held - rows), wrote=int(now))
            rec.update(ok=int(now), entries=len(rows), dropped=dropped, error=None)
        except Exception as e:                    # noqa: BLE001 — any failure keeps the last good file
            rec["error"] = urltext.reason(e, f.url)[:200]
        save()
    save()
    return st


def main(argv: list[str] | None = None) -> int:
    if sys.argv[1:] if argv is None else argv:
        print("usage: python3 -m swirlgate.zeek_intel", file=sys.stderr)
        return 2
    cfg, errors = config.load()
    if errors or zeek.MODULE.validate(cfg):            # a file edited by hand was never through apply
        print("config has errors; nothing fetched", file=sys.stderr)
        return 2
    update(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())

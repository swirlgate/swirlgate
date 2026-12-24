"""Bring the running CrowdSec in line with what swirlgate rendered.

Run as root by the crowdsec module's reload: `python3 -m swirlgate.crowdsec_sync [--engine] [--bouncer]`
(`--engine`: crowdsec's own files changed, restart the engine; `--bouncer`: the bouncer's did). Everything
goes through `run(argv)`, so the order is tested without root, systemd or CrowdSec. `--hub [--no-reload]`
does only the stock-whitelist step below, for the hub timer's and the engine's drop-ins; `--bouncer-key`
does only the bouncer's registration (`ensure_bouncer`, then a bouncer restart when it made a key and the
section is on), for the add-on's install step, the package upgrade and every Apply that leaves [crowdsec] on
but changes no CrowdSec file. A full sync runs that step too, before the bouncer is started or restarted.

`console_management` is enforced by the bouncer's `origins` filter (modules/crowdsec.py, bouncer_text):
CrowdSec 1.8 made `cscli console enable|disable console_management` a no-op. When the bouncer's file
changed, its sets are emptied and it is restarted: its start is a full pull, and a ban from an origin it
no longer takes must not stay behind.

While `[canary] wan_tcp_ports` is set ("decoy" in the state file), its parsers and scenario are linked into
/etc/crowdsec and the allowlist also holds what the uplinks learnt by themselves (their addresses, gateways and DNS
servers), read at each sync and at each `--bouncer-key`, so at every Apply. The allowlist comes first: without it
nothing is linked.

Behaviour that shapes this:
- the bouncer never recovers a table that vanished under it: when this load creates the table, the
  bouncer is restarted (its start is a full resync of every decision);
- the vendor units stay enabled (their postinst re-enables them anyway); the
  `ConditionPathExists=/run/swirlgate/crowdsec/on` drop-ins decide whether they run;
- the allow list is CrowdSec's centralized allowlist `swirlgate` (it also keeps community entries out),
  reconciled here: missing values added, values swirlgate no longer renders removed.

The hub's stock parser `crowdsecurity/whitelists` (every RFC1918/ULA/loopback address) is kept out. With
the WAN on a private network (double NAT), a port scan from it would be parsed and then whitelisted, so
CrowdSec would see nothing; the allowlist already keeps the inside out of bans. The hub brings the parser
back whenever a collection that carries it is installed or upgraded (`crowdsecurity/linux`, by the vendor
postinst and by `crowdsec-hubupdate.timer`), so it is removed at every place that can bring it back:
`crowdsec-setup`, every Apply (`sync`), after every hub timer run and before every engine start (`--hub`,
from the drop-ins). Loopback stays allowed: the console's log names 127.0.0.1 for a login through an SSH
tunnel, so `127.0.0.0/8` and `::1` are always in the `swirlgate` allowlist."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from swirlgate import canary
from swirlgate.addons import crowdsec_status

DIR = Path("/run/swirlgate/crowdsec")
MARKER = DIR / "on"
TABLE_FILE = DIR / "table.nft"
STATE = DIR / "state.json"          # {"allow": [...], "community": "share|receive|off", "decoy": true when set}
CAPI_CREDENTIALS = Path("/etc/crowdsec/online_api_credentials.yaml")
ENGINE = "crowdsec.service"
BOUNCER = "crowdsec-firewall-bouncer.service"
BOUNCER_NAME = "swirlgate-firewall-bouncer"       # how the bouncer is known to the local API
BOUNCER_YAML = Path("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")    # the vendor's file: holds the key
TABLE = ["inet", "swirlgate_crowdsec"]
ALLOWLIST = "swirlgate"
STOCK_WHITELIST = "crowdsecurity/whitelists"      # every private address; kept out
LOOPBACK = ("127.0.0.0/8", "::1")                  # the narrow part of it that stays allowed
SHARE = Path("/usr/share/swirlgate/crowdsec")      # swirlgate's own parsers and scenarios
ETC = Path("/etc/crowdsec")
# (file under SHARE, its link under ETC): what the internet side's decoy ports need
CANARY_ITEMS = (("parsers/swirlgate-canary.yaml", "parsers/s01-parse/swirlgate-canary.yaml"),
                ("parsers/swirlgate-canary-whitelist.yaml", "parsers/s02-enrich/swirlgate-canary-whitelist.yaml"),
                ("scenarios/swirlgate-wan-canary.yaml", "scenarios/swirlgate-wan-canary.yaml"))

Run = Callable[[list[str]], subprocess.CompletedProcess]

# What the local API hands out is a long token of base64 or URL-safe characters. Anything else in the
# file's `api_key:` (nothing, the vendor's `${API_KEY}`, a hint in angle brackets) is a placeholder.
KEY_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
KEY_LINE_RE = re.compile(r"^api_key:[ \t]*(.*?)[ \t]*$", re.M)


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True)


def _ok(run: Run, argv: list[str]) -> bool:
    try:
        return run(argv).returncode == 0
    except FileNotFoundError:
        return False


def allowlist_values(text: str) -> set[str]:
    """`cscli allowlists inspect swirlgate -o json` → the values in it. Tolerates the shapes cscli has
    used (a top-level `items` list, or the list itself) and items as strings or {"value": …}."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return set()
    if isinstance(data, dict):
        data = data.get("items") or data.get("Items") or []
    out = set()
    for item in data if isinstance(data, list) else []:
        if isinstance(item, str):
            out.add(item)
        elif isinstance(item, dict):
            v = item.get("value") or item.get("Value")
            if isinstance(v, str):
                out.add(v)
    return out


def installed_parsers(text: str) -> set[str]:
    """`cscli parsers list -o json` → the installed parsers' names. Tolerates `{"parsers": [...]}` and
    the list itself, items as strings or {"name": …}."""
    try:
        data = json.loads(text or "null")
    except ValueError:
        return set()
    if isinstance(data, dict):
        data = data.get("parsers") or data.get("Parsers") or []
    out = set()
    for item in data if isinstance(data, list) else []:
        name = item if isinstance(item, str) else (item.get("name") or item.get("Name")) if isinstance(item, dict) else None
        if isinstance(name, str):
            out.add(name)
    return out


# A unit `systemctl is-active` names in one of these is up or on its way up. `is-active` exits 0 only
# for active and reloading; an engine still starting (Type=notify, `activating`) exits 3, and a sync that
# read that as "not running" would restart it again: one more Central API login per Apply during a slow start.
STARTING = ("activating",)


def _engine_up(run: Run) -> bool:
    """crowdsec.service is running, reloading or still starting: nothing for a sync to restart."""
    try:
        r = run(["systemctl", "is-active", ENGINE])
    except FileNotFoundError:
        return False
    return r.returncode == 0 or (r.stdout or "").strip() in STARTING


def keep_out_stock_whitelist(run: Run = _run) -> tuple[bool, list[str]]:
    """Remove `crowdsecurity/whitelists` when the hub has it installed. Returns (removed, problems).

    Hub-only work (files under /etc/crowdsec), so it needs no local API. `--force`: the parser belongs to
    the `crowdsecurity/linux` collection, and without it cscli only warns and keeps it."""
    try:
        r = run(["cscli", "parsers", "list", "-o", "json"])
    except FileNotFoundError:
        return False, []
    if r.returncode != 0:
        return False, [f"could not list CrowdSec's parsers, so {STOCK_WHITELIST} may still be whitelisting "
                       "every private address"]
    if STOCK_WHITELIST not in installed_parsers(r.stdout):
        return False, []
    if not _ok(run, ["cscli", "--error", "parsers", "remove", "--force", STOCK_WHITELIST]):
        return False, [f"could not remove the hub parser {STOCK_WHITELIST}: it still whitelists every private "
                       "address (a WAN on a private network is never banned)"]
    return True, []


def hub(run: Run = _run, reload: bool = True) -> list[str]:
    """`--hub`: the drop-ins' hook, after the hub timer's upgrade (`reload`: the engine already loaded what
    the upgrade brought, so it reloads once more when the parser had to go) and before an engine start
    (`--no-reload`: the engine is not running yet, it reads what is there)."""
    removed, problems = keep_out_stock_whitelist(run)
    if removed and reload and _ok(run, ["systemctl", "is-active", "--quiet", ENGINE]):
        if not _ok(run, ["systemctl", "reload", ENGINE]):
            problems.append("crowdsec.service did not reload (journalctl -u crowdsec)")
    return problems


def file_key(path: Path) -> str | None:
    """The bouncer file's `api_key:` when it is a real key; None for a missing file, no such line, an empty
    value or a placeholder. Quotes around the value are not part of it."""
    try:
        text = path.read_text()
    except (OSError, UnicodeDecodeError):
        return None
    m = KEY_LINE_RE.search(text)
    value = m.group(1).strip("\"'") if m else ""
    return value if KEY_RE.fullmatch(value) else None


def bouncer_names(run: Run) -> list[str] | None:
    """The names of the bouncers the local API knows; None when cscli did not answer. (`cscli bouncers`
    reads the engine's database, so it answers whether or not the engine runs.)"""
    try:
        r = run(["cscli", "bouncers", "list", "-o", "json"])
    except FileNotFoundError:
        return None
    if r.returncode != 0:
        return None
    return [b["name"] for b in crowdsec_status.bouncers(crowdsec_status._json(r.stdout))]


def registered(run: Run) -> bool | None:
    """Whether the local API knows a bouncer named BOUNCER_NAME; None when cscli did not answer."""
    names = bouncer_names(run)
    return None if names is None else BOUNCER_NAME in names


def _write_key(path: Path, key: str) -> None:
    """Put `key` in the file's `api_key:` line (appended when there is none), keeping owner and mode; the
    file is replaced whole, so a reader never sees half of it."""
    text = path.read_text()
    line = f"api_key: {key}"
    new = KEY_LINE_RE.sub(lambda _m: line, text, count=1) if KEY_LINE_RE.search(text) else \
        text + ("" if text.endswith("\n") or not text else "\n") + line + "\n"
    st = path.stat()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".bouncer-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(new)
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def ensure_bouncer(run: Run = _run, path: Path = BOUNCER_YAML, section_on: bool = True) -> tuple[bool, str | None]:
    """Make sure the firewall bouncer is registered with the local API and its file holds the key.
    Returns (the file was rewritten, a problem or None).

    A file with a real key is left alone when the bouncer works or may work: its unit is active, or the API
    lists our name, or it lists another bouncer (the vendor's own postinst registers one by itself under a
    name of its own) while `section_on` is false and nothing runs the bouncer yet to prove the key wrong. So
    a healthy box is never changed: no second registration, no new key on every Apply. It is made again when
    the file has no real key, or has one that no registration backs while the section is on and the unit is
    not running (the unit loops on "access forbidden"). A name the API lists whose key the file does not hold
    is deleted and added under the same name (a key is shown once, so it cannot be read back). The key goes
    from cscli's output into the file and nowhere else: not into an argument, a log or a message."""
    if not path.is_file():
        return False, f"{path} does not exist: the firewall bouncer package is not installed"
    real_key = file_key(path) is not None
    if real_key and _ok(run, ["systemctl", "is-active", "--quiet", BOUNCER]):
        return False, None
    names = bouncer_names(run)
    if names is None:
        return False, "could not read the CrowdSec bouncer list (cscli bouncers list); the bouncer was not started"
    known = BOUNCER_NAME in names
    if real_key and (known or (names and not section_on)):
        return False, None
    if known and not _ok(run, ["cscli", "--error", "bouncers", "delete", BOUNCER_NAME]):
        return False, "could not replace the stale firewall bouncer registration; the bouncer was not started"
    try:
        r = run(["cscli", "--error", "bouncers", "add", BOUNCER_NAME, "-o", "raw"])
    except FileNotFoundError:
        return False, "cscli is not installed"
    key = (r.stdout or "").strip()
    if r.returncode != 0 or not KEY_RE.fullmatch(key):
        return False, "registering the firewall bouncer with the CrowdSec local API failed; the bouncer was not started"
    try:
        _write_key(path, key)
    except OSError as e:
        return False, f"could not write the firewall bouncer's key to {path}: {e.strerror or 'error'}"
    return True, None


def allow_then_link(run: Run, state: dict, share: Path | None = None, etc: Path | None = None,
                    cache: Path | str = crowdsec_status.CAPI_CACHE) -> list[str]:
    """The allowlist, and only when it holds what it should the decoy ports' scenario: that one bans on a single
    packet, which can be forged, so it never goes live before the addresses it must not ban are listed. The engine is
    restarted when something was linked."""
    problems = reconcile_allowlist(run, state)
    if not state.get("decoy"):
        return problems
    if problems:
        if not all((((etc or ETC) / link).is_symlink()) for _, link in CANARY_ITEMS):
            problems.append("the decoy ports towards the internet ban nothing yet: that waits for the allowlist, and "
                            "the next apply tries again")
        return problems
    linked, problems = canary_items(True, share, etc)
    if linked:
        if not _ok(run, ["systemctl", "restart", ENGINE]):
            problems.append("crowdsec.service did not start (journalctl -u crowdsec)")
        crowdsec_status.clear_cache(cache)
    return problems


def canary_items(wanted: bool, share: Path | None = None, etc: Path | None = None) -> tuple[bool, list[str]]:
    """Link swirlgate's decoy parsers and scenario into CrowdSec, or take the links out. Returns (something
    changed, so the engine must read its files again; problems)."""
    share, etc = share or SHARE, etc or ETC
    changed, problems = False, []
    for source, link in CANARY_ITEMS:
        source, link = share / source, etc / link
        try:
            if not wanted:
                if link.is_symlink():
                    link.unlink()
                    changed = True
            elif not source.is_file():
                problems.append(f"{source} is missing: a decoy port tried from the internet bans nothing")
            elif not (link.is_symlink() and os.readlink(link) == str(source)):
                link.parent.mkdir(parents=True, exist_ok=True)
                link.unlink(missing_ok=True)
                link.symlink_to(source)
                changed = True
        except OSError as e:
            problems.append(f"could not {'link' if wanted else 'remove'} {link}: {e.strerror or 'error'}")
    return changed, problems


def reconcile_allowlist(run: Run, state: dict) -> list[str]:
    """CrowdSec's allowlist `swirlgate` holds what the state file says, loopback and, with decoy ports on the
    internet side, what the uplinks learnt."""
    want = set(state.get("allow", [])) | set(LOOPBACK)
    if state.get("decoy"):
        want |= set(canary.learnt_addresses(run))
    r = run(["cscli", "allowlists", "inspect", ALLOWLIST, "-o", "json"])
    if r.returncode != 0:
        if not _ok(run, ["cscli", "--error", "allowlists", "create", ALLOWLIST, "-d", "managed by swirlgate"]):
            return ["could not create the CrowdSec allowlist 'swirlgate'"]
        have: set[str] = set()
    else:
        have = allowlist_values(r.stdout)
    problems = []
    if want - have and not _ok(run, ["cscli", "--error", "allowlists", "add", ALLOWLIST, *sorted(want - have)]):
        problems.append("adding to the CrowdSec allowlist failed")
    if have - want and not _ok(run, ["cscli", "--error", "allowlists", "remove", ALLOWLIST, *sorted(have - want)]):
        problems.append("removing from the CrowdSec allowlist failed")
    return problems


def sync(run: Run = _run, engine_changed: bool = False, bouncer_changed: bool = False, marker: Path = MARKER, state_file: Path = STATE,
         credentials: Path = CAPI_CREDENTIALS, cache: Path | str = crowdsec_status.CAPI_CACHE,
         bouncer_yaml: Path = BOUNCER_YAML, share: Path | None = None, etc: Path | None = None) -> list[str]:
    """Returns the problems, one line each; an empty list is success.

    `cache` is the file the status page's kept capi/console answer lives in: an Apply that restarts
    the engine (or takes the section away) forgets it, so the page shows the state after the change
    instead of the one from before it."""
    problems: list[str] = []
    if not marker.exists():
        # the section is gone: no engine, no bouncer, no table (stopping the bouncer flushes its sets)
        for unit in (BOUNCER, ENGINE):
            _ok(run, ["systemctl", "stop", unit])
        if _ok(run, ["nft", "list", "table", *TABLE]):
            if not _ok(run, ["nft", "delete", "table", *TABLE]):
                problems.append("could not delete the nftables table inet swirlgate_crowdsec")
        problems += canary_items(False, share, etc)[1]
        crowdsec_status.clear_cache(cache)
        return problems

    state = json.loads(state_file.read_text())
    if state.get("community", "off") != "off":
        registered = credentials.is_file() and credentials.stat().st_size > 0
        if not registered and not _ok(run, ["cscli", "--error", "capi", "register"]):
            problems.append("Central API registration failed (no network?); the community list stays off "
                            "until the next apply")

    existed = _ok(run, ["nft", "list", "table", *TABLE])
    if not _ok(run, ["nft", "-f", str(TABLE_FILE)]):
        problems.append("loading the nftables table inet swirlgate_crowdsec failed")
        return problems

    removed, hub_problems = keep_out_stock_whitelist(run)
    problems += hub_problems
    engine_changed = engine_changed or removed     # the running engine still has the parser loaded
    if not state.get("decoy"):
        unlinked, item_problems = canary_items(False, share, etc)
        problems += item_problems
        engine_changed = engine_changed or unlinked

    # The engine restarts only for a reason: a file it reads changed in content (apply's install
    # compares before and after, so `--engine` means exactly that), the stock parser just went, or it is
    # not running at all. A restart is a Central API login, and the Central API counts them per address.
    if engine_changed or not _engine_up(run):
        if not _ok(run, ["systemctl", "restart", ENGINE]):
            problems.append("crowdsec.service did not start (journalctl -u crowdsec)")
        crowdsec_status.clear_cache(cache)     # the page must show the state after the change
    # The bouncer is never started with a placeholder key: it would loop on "access forbidden" while the
    # unit looks alive. A key that had to be made again is a changed file as far as the restart goes.
    key_made, key_problem = ensure_bouncer(run, bouncer_yaml)
    if key_problem:
        problems.append(key_problem)
    else:
        bouncer_changed = bouncer_changed or key_made
        if bouncer_changed and existed:
            # What the old filter let in goes; the restart pulls back what the new one takes.
            for s in ("ban_v4", "ban_v6"):
                _ok(run, ["nft", "flush", "set", *TABLE, s])
        if bouncer_changed or not existed or not _ok(run, ["systemctl", "is-active", "--quiet", BOUNCER]):
            if not _ok(run, ["systemctl", "restart", BOUNCER]):
                problems.append("the firewall bouncer did not start (journalctl -u crowdsec-firewall-bouncer)")

    problems += allow_then_link(run, state, share, etc, cache)
    return problems


def _read_state(path: Path | None = None) -> dict:
    try:
        d = json.loads((path or STATE).read_text())
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def main(argv: list[str] | None = None) -> int:
    """A tool that is not there (the add-on's package was removed, or never installed) is one plain line and a
    failure status, never a traceback in apply's output."""
    try:
        return _main(argv)
    except FileNotFoundError as e:
        if e.filename in ("cscli", "crowdsec", "crowdsec-firewall-bouncer"):
            print("the CrowdSec add-on is not installed: install it with `sudo swirlgate priv addon-install "
                  "crowdsec`, then apply again", file=sys.stderr)
        else:
            print(f"{e.filename or 'a program'} is not installed", file=sys.stderr)
        return 1


def _main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--hub" in args:
        problems = hub(reload="--no-reload" not in args)
        for p in problems:
            print(p, file=sys.stderr)
        return 1 if problems else 0
    if "--bouncer-key" in args:
        made, problem = ensure_bouncer(_run, BOUNCER_YAML, MARKER.exists())
        if problem:
            print(problem, file=sys.stderr)
            return 1
        # an Apply that changes no CrowdSec file still finds the uplinks' gateways and resolvers as they are now, and
        # links the scenario when an earlier one could not
        if MARKER.exists() and (state := _read_state()).get("decoy"):
            for p in allow_then_link(_run, state):
                print(p, file=sys.stderr)
        # A bouncer that is running (or looping on a refused key) takes the new key at a restart; with the
        # section off nothing runs it, and the install step leaves it to the first Apply.
        if made and MARKER.exists() and not _ok(_run, ["systemctl", "restart", BOUNCER]):
            print("the firewall bouncer did not start (journalctl -u crowdsec-firewall-bouncer)", file=sys.stderr)
            return 1
        return 0
    problems = sync(engine_changed="--engine" in args, bouncer_changed="--bouncer" in args)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

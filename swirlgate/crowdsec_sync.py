"""Bring the running CrowdSec in line with what swirlgate rendered.

Run as root by the crowdsec module's reload: `python3 -m swirlgate.crowdsec_sync [--engine] [--bouncer]`
(`--engine`: crowdsec's own files changed, restart the engine; `--bouncer`: the bouncer's did). Everything
goes through `run(argv)`, so the order is tested without root, systemd or CrowdSec. `--hub [--no-reload]`
does only the stock-whitelist step below, for the hub timer's and the engine's drop-ins.

`console_management` is enforced by the bouncer's `origins` filter (modules/crowdsec.py, bouncer_text):
CrowdSec 1.8 made `cscli console enable|disable console_management` a no-op. When the bouncer's file
changed, its sets are emptied and it is restarted: its start is a full pull, and a ban from an origin it
no longer takes must not stay behind.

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
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from swirlgate.addons import crowdsec_status

DIR = Path("/run/swirlgate/crowdsec")
MARKER = DIR / "on"
TABLE_FILE = DIR / "table.nft"
STATE = DIR / "state.json"          # {"allow": [...], "community": "share|receive|off"}
CAPI_CREDENTIALS = Path("/etc/crowdsec/online_api_credentials.yaml")
ENGINE = "crowdsec.service"
BOUNCER = "crowdsec-firewall-bouncer.service"
TABLE = ["inet", "swirlgate_crowdsec"]
ALLOWLIST = "swirlgate"
STOCK_WHITELIST = "crowdsecurity/whitelists"      # every private address; kept out
LOOPBACK = ("127.0.0.0/8", "::1")                  # the narrow part of it that stays allowed

Run = Callable[[list[str]], subprocess.CompletedProcess]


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


def sync(run: Run = _run, engine_changed: bool = False, bouncer_changed: bool = False, marker: Path = MARKER, state_file: Path = STATE,
         credentials: Path = CAPI_CREDENTIALS, cache: Path | str = crowdsec_status.CAPI_CACHE) -> list[str]:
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

    # The engine restarts only for a reason: a file it reads changed in content (apply's install
    # compares before and after, so `--engine` means exactly that), the stock parser just went, or it is
    # not running at all. A restart is a Central API login, and the Central API counts them per address.
    if engine_changed or not _engine_up(run):
        if not _ok(run, ["systemctl", "restart", ENGINE]):
            problems.append("crowdsec.service did not start (journalctl -u crowdsec)")
        crowdsec_status.clear_cache(cache)     # the page must show the state after the change
    if bouncer_changed and existed:
        # What the old filter let in goes; the restart pulls back what the new one takes.
        for s in ("ban_v4", "ban_v6"):
            _ok(run, ["nft", "flush", "set", *TABLE, s])
    if bouncer_changed or not existed or not _ok(run, ["systemctl", "is-active", "--quiet", BOUNCER]):
        if not _ok(run, ["systemctl", "restart", BOUNCER]):
            problems.append("the firewall bouncer did not start (journalctl -u crowdsec-firewall-bouncer)")

    want = set(state.get("allow", [])) | set(LOOPBACK)
    r = run(["cscli", "allowlists", "inspect", ALLOWLIST, "-o", "json"])
    if r.returncode != 0:
        if not _ok(run, ["cscli", "--error", "allowlists", "create", ALLOWLIST, "-d", "managed by swirlgate"]):
            problems.append("could not create the CrowdSec allowlist 'swirlgate'")
            return problems
        have: set[str] = set()
    else:
        have = allowlist_values(r.stdout)
    if want - have and not _ok(run, ["cscli", "--error", "allowlists", "add", ALLOWLIST, *sorted(want - have)]):
        problems.append("adding to the CrowdSec allowlist failed")
    if have - want and not _ok(run, ["cscli", "--error", "allowlists", "remove", ALLOWLIST, *sorted(have - want)]):
        problems.append("removing from the CrowdSec allowlist failed")
    return problems


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--hub" in args:
        problems = hub(reload="--no-reload" not in args)
        for p in problems:
            print(p, file=sys.stderr)
        return 1 if problems else 0
    problems = sync(engine_changed="--engine" in args, bouncer_changed="--bouncer" in args)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

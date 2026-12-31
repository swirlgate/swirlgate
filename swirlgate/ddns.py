"""Dynamic DNS: keep one public name pointed at the uplink's own IPv4 address.

`[ddns]` is rendered by modules/ddns.py into /run/swirlgate/ddns.json (provider, name, zone, the uplink's device;
nothing secret). The API token is /etc/swirlgate/ddns.secret, root-only; the unit gets a copy through systemd's
credentials (swirlgate/ddns_secret.py).

`python3 -m swirlgate.ddns update` (swirlgate-ddns.service) reads the address on the uplink's device, locally:
no "what is my address" service is ever asked. An address that is private, shared (carrier-grade NAT), loopback
or link-local is never published: the state records why and nothing is sent. Otherwise the provider's record is
read and, only when it differs, written; other records are never touched.

When the work is done is decided from the state file (/var/lib/swirlgate/ddns/state.json), so the unit may run
as often as it likes (a timer, and a path unit that fires when the uplink's address changes) and calls the
provider only when the address changed since the last good update, when the last attempt failed (not within
RETRY_AFTER of it), or when the last good check of the provider is older than RECHECK_AFTER. A marker file
(FORCE) makes the next run ask the provider regardless: the console's "Update now" sets it.

The client takes a `transport(method, url, headers, body, timeout)` returning (status, body bytes); tests pass a
fake, the unit passes urllib. A request is tried twice at most (a timeout, a refused connection or a 5xx), and no
message carries the token."""
from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, ddns_secret, fsio

SETTINGS = Path("/run/swirlgate/ddns.json")
STATE_DIR = Path("/var/lib/swirlgate/ddns")
STATE = STATE_DIR / "state.json"
FORCE = STATE_DIR / "force"
UNIT = "swirlgate-ddns.service"

RECHECK_AFTER = 6 * 3600       # seconds: how long a good answer from the provider is trusted without asking again
RETRY_AFTER = 60               # seconds: a failed attempt is not repeated sooner (path events can come in bursts)
TIMEOUT = 10                   # seconds, per request
TTL = 120                      # seconds, of a record this module creates
ERROR_MAX = 300

Transport = Callable[[str, str, dict, bytes | None, float], tuple[int, bytes]]
Run = Callable[[list[str]], subprocess.CompletedProcess]

# Addresses that cannot be reached from the internet, or are not the box's own public address.
NOT_PUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"))


class DdnsError(Exception):
    """Something the updater refuses or could not do; the message is for the admin and never holds the token."""


def public_problem(address: str) -> str | None:
    """Why this IPv4 address cannot be published, or None when it can."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return "not an IPv4 address"
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return f"{address} is a shared (carrier-grade NAT) address: the uplink has no public address of its own"
    if any(ip in n for n in NOT_PUBLIC):
        return f"{address} is not a public address: the uplink has no public address of its own"
    return None


# ---- the uplink's address ------------------------------------------------------------------------------------------

def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=10)


def uplink_address(device: str, run: Run = _run) -> str | None:
    """The IPv4 address on `device` (a public one when there are several), read from the kernel; None when the
    device is missing or has none."""
    try:
        r = run(["ip", "-j", "-4", "addr", "show", "dev", device, "scope", "global"])
        rows = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else []
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    found = [a.get("local") for row in rows if isinstance(row, dict) for a in row.get("addr_info", [])
             if isinstance(a, dict) and a.get("family") == "inet" and isinstance(a.get("local"), str)]
    found = [a for a in found if public_problem(a) is None] + [a for a in found if public_problem(a) is not None]
    return found[0] if found else None


# ---- the provider --------------------------------------------------------------------------------------------------

def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310 (https URLs built below)
            return r.status, r.read(1 << 20)
    except urllib.error.HTTPError as e:
        return e.code, e.read(1 << 20)


class Cloudflare:
    """Cloudflare's API v4 with a scoped token (Zone → Zone → Read and Zone → DNS → Edit for the zone)."""
    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, token: str, transport: Transport = urllib_transport, timeout: float = TIMEOUT):
        self._token, self._transport, self._timeout = token, transport, timeout

    def _clean(self, text: str) -> str:
        text = text.replace(self._token, "***") if self._token else text
        return "".join(c if c.isprintable() else " " for c in text)[:ERROR_MAX]

    def call(self, method: str, path: str, query: dict | None = None, body: dict | None = None):
        url = self.API + path + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json",
                   "User-Agent": "swirlgate-ddns"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        last = "no answer"
        for attempt in (1, 2):                  # one bounded retry, for a failure that may be momentary
            try:
                status, raw = self._transport(method, url, headers, data, self._timeout)
            except (OSError, TimeoutError) as e:
                last = f"the request to Cloudflare failed ({type(e).__name__})"
                continue
            if status in (401, 403):
                raise DdnsError(f"Cloudflare refused the token (HTTP {status}): it needs Zone → Zone → Read and "
                                "Zone → DNS → Edit for this zone")
            if status >= 500 or status == 429:
                last = f"Cloudflare answered HTTP {status}"
                continue
            try:
                doc = json.loads(raw)
            except ValueError:
                raise DdnsError(f"Cloudflare's answer was not JSON (HTTP {status})") from None
            if not isinstance(doc, dict) or not doc.get("success") or status >= 400:
                errs = doc.get("errors") if isinstance(doc, dict) else None
                why = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errs if isinstance(e, dict)) if errs else ""
                raise DdnsError(self._clean(f"Cloudflare refused the request (HTTP {status})" + (f": {why}" if why else "")))
            return doc.get("result")
        raise DdnsError(last)

    def zone_id(self, name: str, zone: str | None) -> tuple[str, str]:
        """(zone id, zone name): the configured zone, or the longest suffix of `name` the token's account holds."""
        labels = name.split(".")
        candidates = [zone] if zone else [".".join(labels[i:]) for i in range(len(labels) - 1)]
        for cand in candidates:
            found = self.call("GET", "/zones", {"name": cand, "status": "active"})
            if isinstance(found, list) and found and isinstance(found[0], dict) and isinstance(found[0].get("id"), str):
                return found[0]["id"], cand
        raise DdnsError(f"Cloudflare has no zone for {zone or name} that this token can see")

    def sync(self, name: str, zone: str | None, address: str) -> str:
        """Make `name`'s A record `address`: "unchanged", "updated" or "created". Only that record is touched."""
        zid, _ = self.zone_id(name, zone)
        recs = self.call("GET", f"/zones/{zid}/dns_records", {"type": "A", "name": name})
        recs = [r for r in recs or [] if isinstance(r, dict)]
        if len(recs) > 1:
            raise DdnsError(f"{name} has {len(recs)} A records: swirlgate does not guess which one to change")
        if not recs:
            self.call("POST", f"/zones/{zid}/dns_records",
                      body={"type": "A", "name": name, "content": address, "ttl": TTL, "proxied": False})
            return "created"
        if recs[0].get("content") == address:
            return "unchanged"
        # PATCH: the record's own proxied flag and TTL stay as they are
        self.call("PATCH", f"/zones/{zid}/dns_records/{recs[0].get('id')}", body={"content": address})
        return "updated"


PROVIDERS: dict[str, Callable[..., Cloudflare]] = {"cloudflare": Cloudflare}
assert set(PROVIDERS) == set(config.DDNS_PROVIDERS), "every provider in the config has a client"


# ---- state ---------------------------------------------------------------------------------------------------------

def read_state(path: Path = STATE) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(state: dict, path: Path = STATE) -> None:
    fsio.atomic_write(path, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o664)


def read_settings(path: Path = SETTINGS) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    ok = isinstance(data, dict) and all(isinstance(data.get(k), str) for k in ("provider", "name", "device"))
    return data if ok and data["provider"] in PROVIDERS else None


def due(state: dict, address: str, now: float, forced: bool) -> bool:
    """Whether the provider has to be asked: a new address, a retry of a failure, the slow recheck, or a request."""
    if forced:
        return True
    if state.get("ok") is False:
        return now - float(state.get("attempt_at") or 0) >= RETRY_AFTER
    return state.get("address") != address or now - float(state.get("checked_at") or 0) >= RECHECK_AFTER


def update(settings: dict, token: str | None, address: str | None, state: dict, now: float, forced: bool = False,
           transport: Transport = urllib_transport) -> dict:
    """One run: the new state (the old one when nothing was due). Never raises for a provider or address problem:
    those are recorded for the console and doctor."""
    base = {k: v for k, v in state.items() if k in ("address", "checked_at", "action")}
    new = {**base, "name": settings["name"], "provider": settings["provider"], "attempt_at": int(now)}
    if address is None:
        return {**new, "ok": False, "error": f"the uplink ({settings['device']}) has no IPv4 address", "local": None}
    new["local"] = address
    problem = public_problem(address)
    if problem:
        return {**new, "ok": False, "error": problem, "private": True}
    # A failure that never reached the provider (the uplink had no address, or a private one) holds nothing back:
    # a redial takes the address away for a moment, and the run that finds it again is judged as after a good one.
    local_failure = state.get("ok") is False and (state.get("local") is None or bool(state.get("private")))
    if not due({**state, "ok": True} if local_failure else state, address, now, forced):
        if local_failure:
            return {**new, "ok": True, "error": None,
                    **({"changed_at": state["changed_at"]} if "changed_at" in state else {})}
        return state
    if token is None:
        return {**new, "ok": False, "error": "no API token is stored (Network → Names → Dynamic DNS)"}
    try:
        action = PROVIDERS[settings["provider"]](token, transport).sync(settings["name"], settings.get("zone"), address)
    except DdnsError as e:
        return {**new, "ok": False, "error": str(e)}
    return {**new, "ok": True, "error": None, "address": address, "checked_at": int(now), "action": action,
            **({"changed_at": int(now)} if action != "unchanged" else
               ({"changed_at": state["changed_at"]} if "changed_at" in state else {}))}


def status(root: Path | str = "/", run: Run = _run, now: float | None = None) -> dict:
    """What the console and doctor show: the applied settings, the state, whether a token is stored, and the address on
    the uplink now. `enabled` is false when no [ddns] is applied."""
    root = Path(root)
    settings = read_settings(root / str(SETTINGS).lstrip("/"))
    state = read_state(root / str(STATE).lstrip("/"))
    if settings and (state.get("name"), state.get("provider")) != (settings["name"], settings["provider"]):
        state = {}                         # what an earlier name left behind says nothing about this one
    out = {"enabled": settings is not None, "secret_set": ddns_secret.is_set(root), "state": state,
           "name": settings["name"] if settings else None, "provider": settings["provider"] if settings else None,
           "local": None, "problem": None}
    if settings:
        out["local"] = uplink_address(settings["device"], run)
        out["problem"] = public_problem(out["local"]) if out["local"] else None
    return out


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["update"]:
        print("usage: python3 -m swirlgate.ddns update", file=sys.stderr)
        return 2
    settings = read_settings()
    if settings is None:
        print("no dynamic DNS is configured; nothing to do")
        return 0
    forced = FORCE.exists()
    now = time.time()
    state = read_state()
    new = update(settings, ddns_secret.read_token("/"), uplink_address(settings["device"]), state, now, forced)
    if new is not state:
        write_state(new)
    if forced:
        FORCE.unlink(missing_ok=True)
    if new is not state and new.get("ok") is False:
        print(new.get("error") or "the update failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

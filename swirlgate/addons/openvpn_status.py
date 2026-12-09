"""What the OpenVPN page and doctor show — read as root by `swirlgate-priv openvpn-status`.

Only names, dates, addresses and byte counts cross to the console; never a key, a certificate or the
CA. Three sources:

  - the running config's [openvpn] clients (what should exist),
  - openssl's index.txt under /etc/swirlgate/openvpn (what was issued, revoked, until when),
  - the server's status file (/run/swirlgate-openvpn/status, `status-version 2`): who is connected.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

from swirlgate import config
from swirlgate.modules import openvpn, openvpn_pki

UNIT = openvpn.UNIT


def expiry(text: str) -> str | None:
    """openssl's YYMMDDHHMMSSZ (or YYYYMMDDHHMMSSZ) → ISO date, None if it does not parse."""
    for fmt in ("%y%m%d%H%M%SZ", "%Y%m%d%H%M%SZ"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc).date().isoformat()
        except ValueError:
            continue
    return None


def connected(text: str) -> list[dict]:
    """CLIENT_LIST rows of a version-2 status file, keyed by its own HEADER line (columns moved
    between OpenVPN versions)."""
    cols: list[str] = []
    out = []
    for line in text.splitlines():
        f = line.split(",")
        if f[:2] == ["HEADER", "CLIENT_LIST"]:
            cols = f[2:]
        elif f[0] == "CLIENT_LIST" and cols:
            row = dict(zip(cols, f[1:]))

            def num(key: str) -> int:
                try:
                    return int(row.get(key, "0"))
                except ValueError:
                    return 0
            out.append({"name": row.get("Common Name", ""), "real": row.get("Real Address", ""),
                        "virtual": row.get("Virtual Address", ""), "since": num("Connected Since (time_t)"),
                        "rx": num("Bytes Received"), "tx": num("Bytes Sent")})
    return out


def _trial_clients(root: Path) -> set[str]:
    """The clients of the change on trial, if one is waiting for confirmation (empty otherwise)."""
    from swirlgate.apply import Paths
    pending = Paths(root=root).pending
    try:
        cfg, errors = config.load(pending) if pending.exists() else (None, ["none"])
    except OSError:
        return set()
    st = openvpn.settings(cfg) if cfg is not None and not errors else None
    return set(st.clients) if st is not None else set()


def status(root: Path | str, running: Path, run) -> dict:
    root = Path(root)
    cfg, errors = config.load(running) if running.exists() else (None, ["no running config"])
    st = openvpn.settings(cfg) if cfg is not None and not errors else None
    out: dict = {"configured": st is not None, "running": False, "clients": [], "connected": [],
                 "server_expires": None, "ca_expires": None}
    if st is None:
        return out
    try:
        r = run(["systemctl", "is-active", UNIT])
        out["running"] = r.returncode == 0 and r.stdout.strip() == "active"
    except (FileNotFoundError, OSError):
        pass
    rows = openvpn_pki.index_rows(openvpn_pki.pki_dir(root))
    latest: dict[str, tuple[str, str]] = {}
    for s, exp, _serial, cn in rows:              # the last line for a CN is its newest certificate
        latest[cn] = (s, exp)
    if openvpn.SERVER_CN in latest:
        out["server_expires"] = expiry(latest[openvpn.SERVER_CN][1])
    ca = openvpn_pki.pki_dir(root) / "ca.crt"
    if ca.exists():
        r = run(["openssl", "x509", "-noout", "-enddate", "-in", str(ca)])
        if r.returncode == 0 and "=" in r.stdout:
            try:
                when = dt.datetime.strptime(r.stdout.split("=", 1)[1].strip(), "%b %d %H:%M:%S %Y %Z")
                out["ca_expires"] = when.date().isoformat()
            except ValueError:
                pass
    for name in st.clients:
        s, exp = latest.get(name, ("", ""))
        state = "issued" if s == "V" else "pending"   # a revoked name back in the list: next apply
        out["clients"].append({"name": name, "state": state, "expires": expiry(exp) if s == "V" else None})
    # A change on trial issues the certificates of the clients it adds; they are not "removed"
    trial = _trial_clients(root)
    for cn, (s, exp) in latest.items():
        if cn not in st.clients and cn != openvpn.SERVER_CN and s in ("V", "R"):
            if s == "V" and cn in trial:
                continue
            # V here = not in the confirmed config: shut out by the allow-list, revoked at the next confirm
            out["clients"].append({"name": cn, "state": "revoked" if s == "R" else "revoking", "expires": None})
    try:
        out["connected"] = connected((root / openvpn.STATUS.lstrip("/")).read_text())
    except OSError:
        pass
    return out

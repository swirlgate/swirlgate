"""The console's certificate: what is served, where it comes from, and keeping it fresh.

The console (uvicorn, which also answers the MCP endpoint) loads exactly two files at start:
/var/lib/swirlgate/console/tls.crt and tls.key, owned by the `swirlgate` user. Every mode ends up writing
them, so the unit file never changes and a failure anywhere leaves the previous pair in place.

  self-signed   the pair made at install time. The first time another mode replaces it, it is kept as
                selfsigned.crt/.key beside, and switching back restores it.
  acme          certbot (Debian's package and its DNS plugin) signs a CSR made from the console's **own,
                unchanged private key** (`certbot certonly --csr`), proved by DNS-01 with the API token in
                /etc/swirlgate/acme.secret. The certificate is renewed here, 30 days before it ends, with a
                new CSR from the same key: a brain pins that key (swirlagent/channel.py), so neither a
                renewal nor a switch between modes may change it. (`certbot renew` keeps no renewal config
                for --csr, and `--reuse-key` reuses certbot's own key, not the console's.)
  file          a certificate and key the admin keeps wherever they like.

The applied `[console]` reaches this code as /run/swirlgate/console-tls.json (modules/console_tls.py); no
file means self-signed. `renew` (the daily swirlgate-cert.timer, the console's "Renew now", and an apply
that changed the section) gets the certificate if it is missing, renews it when fewer than 30 days are
left, and `deploy`s the result: the pair is checked to belong together, compared with what is served, and
only a different one is written. The console picks it up by a restart a few seconds later; its sessions
are rows in its SQLite database, so nobody is signed out.

Everything takes a `root` prefix and a `run` callable, like swirlgate/apply.py, so tests use a temp tree."""
from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import acme_secret, config, fsio

Run = Callable[[list[str]], subprocess.CompletedProcess]

SETTINGS = Path("/run/swirlgate/console-tls.json")
CONSOLE_DIR = "var/lib/swirlgate/console"
STATE = "var/lib/swirlgate/console-cert.json"
LOCK = "var/lib/swirlgate/console-cert.lock"
ACME_DIR = "var/lib/swirlgate/acme"          # root only: the CSR and what certbot signed for it
RENEW_DAYS = 30                              # a certificate with fewer days left is renewed
PRIV = "/usr/sbin/swirlgate-priv"
UNIT = "swirlgate-cert.service"
WEB_UNIT = "swirlgate-web.service"
WEB_RESTART_UNIT = "swirlgate-web-cert-reload"
WEB_RESTART_AFTER = 3             # seconds: the verb that asked for the restart has answered by then
DAYS_WARN = 14                    # doctor: a certificate that ends sooner than this is a standing fault


class CertError(Exception):
    """Something this module refuses or could not do; the message is for the admin."""


def _p(root: Path | str, rel: str) -> Path:
    return Path(root) / rel



def settings(root: Path | str = "/") -> dict | None:
    """The applied [console] as modules/console_tls.py rendered it, or None: self-signed."""
    try:
        data = json.loads(_p(root, str(SETTINGS).lstrip("/")).read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("tls") in ("acme", "file") else None


def paths_of(root: Path | str = "/") -> tuple[Path, Path]:
    d = _p(root, CONSOLE_DIR)
    return d / "tls.crt", d / "tls.key"


def _selfsigned_of(root: Path | str) -> tuple[Path, Path]:
    d = _p(root, CONSOLE_DIR)
    return d / "selfsigned.crt", d / "selfsigned.key"



def _epoch(text: str) -> int | None:
    """openssl's `notAfter=Feb  3 12:00:00 2027 GMT`."""
    try:
        return int(datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y GMT")
                   .replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def cert_info(path: Path, run: Run, now: float | None = None) -> dict | None:
    """Issuer, subject, the names it is valid for and when it ends, from the first certificate in a PEM
    file (`openssl x509`); None when the file is missing or not a certificate."""
    try:
        r = run(["openssl", "x509", "-in", str(path), "-noout", "-issuer", "-subject", "-enddate",
                 "-ext", "subjectAltName"])
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    info: dict = {"issuer": "", "subject": "", "names": [], "not_after": None}
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("issuer="):
            info["issuer"] = line[7:].strip()
        elif line.startswith("subject="):
            info["subject"] = line[8:].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = _epoch(line[9:])
        elif "DNS:" in line:
            info["names"] += [x.strip()[4:] for x in line.split(",") if x.strip().startswith("DNS:")]
    info["self_signed"] = info["issuer"] == info["subject"] and bool(info["issuer"])
    t = time.time() if now is None else now
    info["days_left"] = None if info["not_after"] is None else int((info["not_after"] - t) // 86400)
    return info


def name_matches(name: str, names: list[str]) -> bool:
    """Is `name` one the certificate is valid for (a `*.example.net` entry covers one label)?"""
    name = name.lower()
    for n in (x.lower() for x in names):
        if n == name or (n.startswith("*.") and "." in name and name.split(".", 1)[1] == n[2:]):
            return True
    return False


def check_pair(cert: Path, key: Path) -> str | None:
    """None when the two files are a certificate and the key that belongs to it; else what is wrong.
    A file this process may not read is not judged (the console's own staging runs unprivileged)."""
    try:
        for label, f in (("certificate", cert), ("key", key)):
            if not f.exists():
                return f"the {label} file {f} does not exist"
    except PermissionError:
        return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
    except PermissionError:
        return None
    except (ssl.SSLError, OSError, ValueError) as e:
        return f"{cert} and {key} are not a matching certificate and key ({getattr(e, 'reason', None) or e})"
    return None



def missing_packages(run: Run, provider: str) -> list[str]:
    """Debian packages certbot needs for this provider that are not installed."""
    want = ["certbot", config.ACME_PROVIDERS[provider].package]
    missing = []
    for pkg in want:
        try:
            r = run(["dpkg-query", "-W", "-f=${Status}", pkg])
            ok = r.returncode == 0 and r.stdout.strip().endswith("installed") and "not-installed" not in r.stdout
        except (OSError, subprocess.SubprocessError):
            ok = False
        if not ok:
            missing.append(pkg)
    return missing



def read_state(root: Path | str) -> dict:
    try:
        data = json.loads(_p(root, STATE).read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _record(root: Path | str, **fields) -> dict:
    state = read_state(root) | {"at": int(time.time())} | fields
    if state.get("ok"):
        state["ok_at"] = state["at"]
    fsio.atomic_write(_p(root, STATE), json.dumps(state, sort_keys=True), mode=0o644)
    return state


def status(root: Path | str, run: Run, now: float | None = None) -> dict:
    """Everything the console's Certificate page and the doctor show. Never the token."""
    st = settings(root)
    crt, _ = paths_of(root)
    mode = st["tls"] if st else "self-signed"
    out: dict = {"mode": mode, "name": (st or {}).get("name"), "provider": (st or {}).get("provider"),
                 "staging": bool((st or {}).get("staging")), "secret_set": acme_secret.is_set(root),
                 "secret_provider": acme_secret.provider_of(root), "cert": cert_info(crt, run, now),
                 "last": read_state(root) or None, "missing": []}
    if mode == "acme":
        out["missing"] = missing_packages(run, st["provider"])
    if mode == "file":
        out["own_key"] = _same_public_key(Path(root) / str(st["key"]).lstrip("/"), console_key(root), run)
    return out


def _same_public_key(a: Path, b: Path, run: Run) -> bool | None:
    """Do two private-key files hold the same key? None when that cannot be told (a file missing)."""
    pubs = []
    for f in (a, b):
        try:
            r = run(["openssl", "pkey", "-in", str(f), "-pubout"])
        except (OSError, subprocess.SubprocessError):
            return None
        if r.returncode != 0 or not r.stdout:
            return None
        pubs.append(r.stdout)
    return pubs[0] == pubs[1]



def _own(tmp: Path) -> None:
    """The console runs as `swirlgate`: the pair must be its own, and 0600 for the key."""
    if os.geteuid() == 0:
        try:
            shutil.chown(tmp, user="swirlgate", group="swirlgate")
        except (LookupError, OSError):
            pass


def console_key(root: Path | str) -> Path:
    """The console's own private key, the one it was installed with: the saved install-time key once another
    mode has replaced the pair, else the one being served. It is never replaced by anything certbot makes."""
    ss_crt, ss_key = _selfsigned_of(root)
    return ss_key if ss_key.exists() and ss_crt.exists() else paths_of(root)[1]


def _source(root: Path | str, st: dict | None) -> tuple[Path, Path] | None:
    if st is None:
        crt, key = _selfsigned_of(root)
        return (crt, key) if crt.exists() and key.exists() else None
    if st["tls"] == "file":
        return Path(root) / str(st["cert"]).lstrip("/"), Path(root) / str(st["key"]).lstrip("/")
    return _p(root, ACME_DIR) / "fullchain.pem", console_key(root)


def deploy(root: Path | str, run: Run, st: dict | None = None) -> dict:
    """Put the certificate of the applied mode in front of the console when it differs from what is
    served. {"changed": bool, "error": str | None}. A pair that does not check out is left where it is."""
    st = settings(root) if st is None else st
    src = _source(root, st)
    if src is None:
        return {"changed": False, "error": None}      # self-signed and nothing was ever replaced; or no cert yet
    cert, key = src
    if st is not None and not cert.exists() and st["tls"] == "acme":
        return {"changed": False, "error": None}      # not issued yet
    problem = check_pair(cert, key)
    if problem:
        return {"changed": False, "error": problem}
    try:
        new_crt, new_key = cert.read_bytes(), key.read_bytes()
    except OSError as e:
        return {"changed": False, "error": f"cannot read the certificate: {e.strerror or e}"}
    tls_crt, tls_key = paths_of(root)
    try:
        if tls_crt.read_bytes() == new_crt and tls_key.read_bytes() == new_key:
            return {"changed": False, "error": None}
    except OSError:
        pass
    try:
        key_changed = tls_key.exists() and tls_key.read_bytes() != new_key
        ss_crt, ss_key = _selfsigned_of(root)
        if st is not None and not ss_crt.exists() and tls_crt.exists() and tls_key.exists():
            # the install-time pair, kept once so that switching back needs no new key
            fsio.atomic_write(ss_key, tls_key.read_bytes(), mode=0o600, prepare=_own)
            fsio.atomic_write(ss_crt, tls_crt.read_bytes(), mode=0o644, prepare=_own)
        fsio.atomic_write(tls_key, new_key, mode=0o600, prepare=_own)
        fsio.atomic_write(tls_crt, new_crt, mode=0o644, prepare=_own)
    except OSError as e:
        return {"changed": False, "error": f"cannot write the console's certificate: {e.strerror or e}"}
    if key_changed:
        _record(root, key_changed_at=int(time.time()))    # a paired brain pins the key: doctor says so if it goes quiet
    schedule_web_restart(run)
    return {"changed": True, "error": None}


def schedule_web_restart(run: Run) -> None:
    """The console reads its certificate at start only. A restart keeps every session (they are rows in
    its SQLite database); it is delayed a few seconds so that the request that asked for it (an apply, the
    Renew button) has its answer first. A restart already queued is as good as a second one."""
    try:
        run(["systemd-run", "--quiet", "--collect", f"--on-active={WEB_RESTART_AFTER}",
             f"--unit={WEB_RESTART_UNIT}", "systemctl", "restart", WEB_UNIT])
    except (OSError, subprocess.SubprocessError):
        pass



def _redact(text: str, root: Path | str) -> str:
    token = acme_secret.read_token(root)
    if token:
        text = text.replace(token, "***")
    return text


def _tail(r: subprocess.CompletedProcess, root: Path | str) -> str:
    text = _redact((r.stderr or r.stdout or "").strip(), root)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return " ".join(lines[-4:])[-400:] or f"exit code {r.returncode}"


def _issue_args(st: dict, root: Path | str, csr: Path, out: Path) -> list[str]:
    """`certbot certonly --csr`: the domain comes from the CSR, and the three output paths are ours (certbot
    keeps no lineage for a CSR, so there are no renewal hooks either: this module renews)."""
    p = config.ACME_PROVIDERS[st["provider"]]
    argv = ["certbot", "certonly", "--non-interactive", "--agree-tos", "--csr", str(csr),
            "--fullchain-path", str(out / "fullchain.pem"), "--cert-path", str(out / "cert.pem"),
            "--chain-path", str(out / "chain.pem"),
            f"--{p.flag}", f"--{p.flag}-credentials", str(_p(root, acme_secret.SECRET)),
            f"--{p.flag}-propagation-seconds", str(p.propagation)]
    argv += ["--email", st["email"], "--no-eff-email"] if st.get("email") else ["--register-unsafely-without-email"]
    if st.get("staging"):
        argv.append("--staging")
    return argv


def _wanted(st: dict) -> dict:
    return {"name": st["name"], "provider": st["provider"], "staging": bool(st.get("staging"))}


def renew(root: Path | str, run: Run) -> dict:
    """The one thing the timer, the Renew button and an apply all do. {"ok", "action", "error", ...}:
    action is "issued", "renewed", "current" (nothing was due), "deployed" (a certificate someone else
    renewed is now served), "none" (self-signed) or "failed"."""
    try:
        with fsio.locked(_p(root, LOCK), wait=False):
            return _renew(root, run)
    except fsio.Busy:
        return {"ok": False, "action": "failed", "error": "a renewal is already running; try again in a minute"}


def _fail(root: Path | str, error: str, st: dict | None) -> dict:
    _record(root, ok=False, action="failed", error=error[:500], mode=(st or {}).get("tls", "self-signed"))
    return {"ok": False, "action": "failed", "error": error}


def _renew(root: Path | str, run: Run) -> dict:
    st = settings(root)
    if st is None:
        res = deploy(root, run, None)       # a way back from acme/file: the install-time pair
        if res["error"]:
            return _fail(root, res["error"], None)
        return {"ok": True, "action": "none", "error": None}
    if st["tls"] == "file":
        res = deploy(root, run, st)
        if res["error"]:
            return _fail(root, res["error"], st)
        _record(root, ok=True, action="deployed" if res["changed"] else "current", error=None, mode="file")
        return {"ok": True, "action": "deployed" if res["changed"] else "current", "error": None}
    missing = missing_packages(run, st["provider"])
    if missing:
        return _fail(root, "install " + " ".join(missing) + " (apt install " + " ".join(missing) + ")", st)
    if not acme_secret.is_set(root):
        return _fail(root, "the DNS API token is not set: store it first (System -> Certificate)", st)
    if acme_secret.provider_of(root) != st["provider"]:
        return _fail(root, "the stored token is for another provider than "
                                     f"{st['provider']}: store the token again", st)
    key = console_key(root)
    out = _p(root, ACME_DIR)
    fullchain = out / "fullchain.pem"
    if not key.exists():
        return _fail(root, f"the console's private key {key} is missing", st)
    have = (read_state(root).get("issued_for") == _wanted(st) and fullchain.exists()
            and check_pair(fullchain, key) is None)          # for this name and CA, and made for this very key
    info = cert_info(fullchain, run) if have else None
    action = "current"
    if not have or info is None or info["days_left"] is None or info["days_left"] < RENEW_DAYS:
        action = "renewed" if have else "issued"
        out.mkdir(parents=True, exist_ok=True)
        out.chmod(0o700)
        csr = out / "console.csr"
        try:
            r = run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={st['name']}",
                     "-addext", f"subjectAltName=DNS:{st['name']}", "-out", str(csr)])
            if r.returncode != 0:
                return _fail(root, "cannot make the certificate request: " + _tail(r, root), st)
            # certbot refuses to write over an output path that exists (FileExistsError, certbot 4.0):
            # each request gets an empty directory of its own, and only a certificate that came back
            # moves into place. A failed try leaves what the box had untouched.
            new = Path(tempfile.mkdtemp(prefix="request-", dir=out))
            got = False
            try:
                r = run(_issue_args(st, root, csr, new))
                got = r.returncode == 0 and (new / "fullchain.pem").exists()
                if got:
                    for name in ("fullchain.pem", "cert.pem", "chain.pem"):
                        if (new / name).exists():
                            os.replace(new / name, out / name)
            finally:
                shutil.rmtree(new, ignore_errors=True)
        except subprocess.TimeoutExpired:
            return _fail(root, "certbot did not finish in time (is the DNS provider slow?); try again", st)
        except OSError as e:
            return _fail(root, f"cannot run certbot: {e.strerror or e}", st)
        if r.returncode != 0:
            return _fail(root, _tail(r, root), st)
        if not got:
            return _fail(root, "certbot finished but left no certificate", st)
    res = deploy(root, run, st)
    if res["error"]:
        return _fail(root, res["error"], st)
    if action == "current" and res["changed"]:
        action = "deployed"                 # a certificate kept here that the console was not serving yet
    _record(root, ok=True, action=action, error=None, mode="acme", issued_for=_wanted(st))
    return {"ok": True, "action": action, "error": None}

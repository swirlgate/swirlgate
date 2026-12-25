"""The console's certificate: what is served, where it comes from, and keeping it fresh.

The console (uvicorn, which also answers the MCP endpoint) loads exactly two files at start:
/var/lib/swirlgate/console/tls.crt and tls.key, owned by the `swirlgate` user. Every mode ends up writing
them, so the unit file never changes and a failure anywhere leaves the previous pair in place.

  self-signed   the pair made at install time. The first time another mode replaces it, it is kept as
                selfsigned.crt/.key in a directory only root can write (KEEP_DIR), and switching back restores it.
                Its certificate names the box: the host name and the addresses the applied config gives it
                (/run/swirlgate/console-names.json), so that a client that trusts it can check the address it
                connects to. When those change it is made again from the same key (name_selfsigned).
  acme          certbot (Debian's package and its DNS plugin) signs a CSR made from the console's **own,
                unchanged private key** (`certbot certonly --csr`), proved by DNS-01 with the API token in
                /etc/swirlgate/acme.secret. The certificate is renewed here, 30 days before it ends, with a
                new CSR from the same key: a brain pins that key (swirlagent/channel.py), so neither a
                renewal nor a switch between modes may change it. (`certbot renew` keeps no renewal config
                for --csr, and `--reuse-key` reuses certbot's own key, not the console's.)
  file          a certificate and key the admin keeps wherever they like.

The applied `[console]` reaches this code as /run/swirlgate/console-tls.json (modules/console_tls.py); no
file means self-signed. `renew` (the daily swirlgate-cert.timer, the console's "Renew now", and an apply
that changed the section or the box's names) gets the certificate if it is missing, renews it when fewer than 30 days are
left, and `deploy`s the result: the pair is checked to belong together, compared with what is served, and
only a different one is written. The console picks it up by a restart a few seconds later; its sessions
are rows in its SQLite database, so nobody is signed out.

The console's own directory is writable by the console's user, so root treats everything in it as hostile input
(swirlgate/safefs.py): files there are read without following links and only if they are plain files, and a new pair
is written to a file made exclusively in that same directory and renamed over the name (one directory, so the rename
also works where the sandbox of the unit that runs `ensure` makes each writable path a mount of its own). What root trusts to restore from lives in KEEP_DIR.

Everything takes a `root` prefix and a `run` callable, like swirlgate/apply.py, so tests use a temp tree."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import shutil
import ssl
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import acme_secret, config, fsio, safefs

Run = Callable[[list[str]], subprocess.CompletedProcess]

SETTINGS = Path("/run/swirlgate/console-tls.json")
NAMES = Path("/run/swirlgate/console-names.json")   # the host name and addresses a self-signed certificate is to name
MAX_ADDRESSES = 64                # of them at most: every client reads the whole certificate at every connection
CONSOLE_DIR = "var/lib/swirlgate/console"
STATE = "var/lib/swirlgate/console-cert.json"
LOCK = "var/lib/swirlgate/console-cert.lock"
KEEP_DIR = "var/lib/swirlgate/console-keys"  # root only: the install-time pair that root restores from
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


def wanted_names(root: Path | str = "/") -> dict | None:
    """{"host", "addresses"} a self-signed certificate is to name, as modules/console_tls.py rendered them; the box's
    own host name when the config sets none. None when the file is missing or is not what is rendered."""
    try:
        data = json.loads(_p(root, str(NAMES).lstrip("/")).read_text())
        host, addresses = data["host"], [ipaddress.ip_address(a) for a in data["addresses"]]
    except (OSError, ValueError, TypeError, KeyError):
        return None
    if host is None:
        host = socket.gethostname()
    if not isinstance(host, str) or not host:
        return None
    return {"host": host, "addresses": list(dict.fromkeys(addresses))[:MAX_ADDRESSES]}


def paths_of(root: Path | str = "/") -> tuple[Path, Path]:
    d = _p(root, CONSOLE_DIR)
    return d / "tls.crt", d / "tls.key"


def _selfsigned_of(root: Path | str) -> tuple[Path, Path]:
    d = _p(root, KEEP_DIR)
    return d / "selfsigned.crt", d / "selfsigned.key"


def _epoch(text: str) -> int | None:
    """openssl's `notAfter=Feb  3 12:00:00 2027 GMT`."""
    try:
        return int(datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y GMT")
                   .replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def cert_info(path: Path, run: Run, now: float | None = None) -> dict | None:
    """Issuer, subject, the names and addresses it is valid for, whether it may sign others and when it ends, from the
    first certificate in a PEM file (`openssl x509`); None when the file is missing or not a certificate. An address is
    given in its usual short form (openssl spells an IPv6 one out in full)."""
    try:
        r = run(["openssl", "x509", "-in", str(path), "-noout", "-issuer", "-subject", "-enddate",
                 "-ext", "subjectAltName,basicConstraints"])
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    info: dict = {"issuer": "", "subject": "", "names": [], "addresses": [], "ca": False, "not_after": None}
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("issuer="):
            info["issuer"] = line[7:].strip()
        elif line.startswith("subject="):
            info["subject"] = line[8:].strip()
        elif line.startswith("notAfter="):
            info["not_after"] = _epoch(line[9:])
        elif line.startswith("CA:TRUE"):
            info["ca"] = True
        else:
            for entry in (x.strip() for x in line.split(",")):
                if entry.startswith("DNS:"):
                    info["names"].append(entry[4:])
                elif entry.startswith("IP Address:"):
                    with contextlib.suppress(ValueError):
                        info["addresses"].append(str(ipaddress.ip_address(entry[11:])))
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
        own = console_key(root)
        out["own_key"] = (_same_public_key(Path(root) / str(st["key"]).lstrip("/"), own, run)
                          if safefs.is_plain(own) else None)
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
    mode has replaced the pair. It is never replaced by anything certbot makes. Before a pair is saved it is the
    served key, a file the console's user controls: callers that act on it (deploy, renew) save the pair first."""
    ss_crt, ss_key = _selfsigned_of(root)
    return ss_key if ss_key.exists() and ss_crt.exists() else paths_of(root)[1]


class _Dirs:
    """The two directories every step works in, opened once: the console's (shared with its user) and the
    root-only one that keeps the install-time pair. Every later step names files relative to these descriptors."""

    def __init__(self, root: Path | str):
        cdir = _p(root, CONSOLE_DIR)
        cdir.mkdir(parents=True, exist_ok=True)
        _own(cdir)
        self.console_path, self.keep_path = cdir, _p(root, KEEP_DIR)
        self.keep = safefs.open_root_dir(self.keep_path)
        try:
            self.console = safefs.open_dir(cdir)
        except BaseException:
            os.close(self.keep)
            raise

    def close(self) -> None:
        os.close(self.keep)
        os.close(self.console)

    def __enter__(self) -> "_Dirs":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def served(self, name: str) -> bytes | None:
        """A file of the console's directory, or None when it is missing or not a plain file."""
        try:
            return safefs.read_bytes(self.console, name)
        except (OSError, safefs.Unsafe):
            return None

    def kept(self, name: str) -> bytes | None:
        try:
            return safefs.read_bytes(self.keep, name, owners=frozenset({os.geteuid()}))
        except (OSError, safefs.Unsafe):
            return None

    def serve(self, name: str, data: bytes, mode: int) -> None:
        safefs.install(self.console, name, data, mode, safefs.service_ids())

    def keep_file(self, name: str, data: bytes, mode: int) -> None:
        safefs.install(self.keep, name, data, mode)


@contextlib.contextmanager
def _scratch(d: _Dirs) -> Iterator[str]:
    """A private (0700, root) directory for a tool that wants file names: inside the root-only directory when that is
    writable, else the process's own temporary directory (a read-only view of the root-only directory must not stop
    the console from getting a certificate). Removed afterwards."""
    try:
        tmp = tempfile.mkdtemp(prefix="new-", dir=d.keep_path)
    except OSError:
        tmp = tempfile.mkdtemp(prefix="new-")
    try:
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _pair_problem(crt: bytes, key: bytes, where: str) -> str | None:
    """None when the bytes are a certificate and the key that belongs to it; else what is wrong. No file on any
    disk: the libraries take memory files."""
    try:
        with safefs.memory_file(crt) as c, safefs.memory_file(key) as k:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(c, k)
    except (ssl.SSLError, OSError, ValueError) as e:
        return f"{where} are not a matching certificate and key ({getattr(e, 'reason', None) or e})"
    return None


def _kept_pair(d: _Dirs) -> tuple[bytes, bytes] | None:
    """The saved install-time pair when both files are there and match, else None."""
    crt, key = d.kept("selfsigned.crt"), d.kept("selfsigned.key")
    if crt is None or key is None or _pair_problem(crt, key, "selfsigned") is not None:
        return None
    return crt, key


def _cn_of(subject: str) -> str:
    m = re.search(r"CN\s*=\s*([^,/]+)", subject)
    return m.group(1).strip() if m else ""


def _migrate(d: _Dirs, run: Run, host: str | None = None) -> None:
    """Earlier versions kept the install-time pair in the console's own directory, where its user can replace it.
    It moves to the root-only directory when it is what it claims to be: plain files with one name each, a matching
    pair, a self-signed certificate for this box's own name. Anything else stays where it is and is not used (the
    console then gets a new pair if it ever needs one restored)."""
    if _kept_pair(d) is not None:
        return
    crt, key = d.served("selfsigned.crt"), d.served("selfsigned.key")
    if crt is None or key is None or _pair_problem(crt, key, "selfsigned") is not None:
        return
    judge = f"judge-{os.urandom(6).hex()}.crt"
    d.keep_file(judge, crt, 0o600)
    try:
        info = cert_info(d.keep_path / judge, run)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(judge, dir_fd=d.keep)
    name = (host or socket.gethostname()).lower()
    if (info is None or not info["self_signed"]
            or not (name_matches(name, info["names"]) or _cn_of(info["subject"]).lower() == name)):
        return
    d.keep_file("selfsigned.key", key, 0o600)
    d.keep_file("selfsigned.crt", crt, 0o644)
    for n in ("selfsigned.key", "selfsigned.crt"):
        with contextlib.suppress(OSError):
            os.unlink(n, dir_fd=d.console)


def _save_installed(d: _Dirs) -> None:
    """The first time another mode replaces the pair that is served, that pair is kept (root-only) so that switching
    back needs no new key. Only a pair that matches is kept."""
    if _kept_pair(d) is not None:
        return
    crt, key = d.served("tls.crt"), d.served("tls.key")
    if crt is None or key is None or _pair_problem(crt, key, "tls") is not None:
        return
    d.keep_file("selfsigned.key", key, 0o600)
    d.keep_file("selfsigned.crt", crt, 0o644)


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
    try:
        with _Dirs(root) as d:
            return _deploy(root, run, st, d)
    except OSError as e:
        return {"changed": False, "error": f"cannot write the console's certificate: {e.strerror or e}"}


def _deploy(root: Path | str, run: Run, st: dict | None, d: _Dirs) -> dict:
    _migrate(d, run)
    if st is not None:
        _save_installed(d)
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
    have_crt, have_key = d.served("tls.crt"), d.served("tls.key")
    if have_crt == new_crt and have_key == new_key:
        return {"changed": False, "error": None}
    key_changed = have_key is not None and have_key != new_key
    try:
        d.serve("tls.key", new_key, 0o600)
        d.serve("tls.crt", new_crt, 0o644)
    except OSError as e:
        return {"changed": False, "error": f"cannot write the console's certificate: {e.strerror or e}"}
    if key_changed:
        _record(root, key_changed_at=int(time.time()))    # a paired brain pins the key: doctor says so if it goes quiet
    schedule_web_restart(run)
    return {"changed": True, "error": None}


def _names_right(info: dict, want: dict) -> bool:
    """Is this a server's certificate for exactly the wanted names? The order of the addresses does not count."""
    return (not info["ca"] and [n.lower() for n in info["names"]] == [want["host"].lower()]
            and {ipaddress.ip_address(a) for a in info["addresses"]} == set(want["addresses"]))


def name_selfsigned(root: Path | str, run: Run) -> dict:
    """Make the served self-signed certificate again, from its own key, when it does not name what the applied config
    calls the box, or when it may sign other certificates. {"changed": bool, "error": str | None}.

    Nothing happens when the names are not known, when the served files are not a matching pair (`ensure` repairs
    those) or when the certificate is not self-signed. The key is never replaced: a paired brain pins it."""
    want = wanted_names(root)
    if want is None:
        return {"changed": False, "error": None}
    try:
        with _Dirs(root) as d:
            return _name_selfsigned(root, run, want, d)
    except subprocess.TimeoutExpired:
        return {"changed": False, "error": "cannot make a certificate: openssl did not finish in time"}
    except OSError as e:
        return {"changed": False, "error": f"cannot write the console's certificate: {e.strerror or e}"}


def _name_selfsigned(root: Path | str, run: Run, want: dict, d: _Dirs) -> dict:
    crt, key = d.served("tls.crt"), d.served("tls.key")
    if crt is None or key is None or _pair_problem(crt, key, "tls") is not None:
        return {"changed": False, "error": None}
    with _scratch(d) as tmp:
        # what is judged and what openssl signs with are root's copies: the console's user can swap its own files
        have, own, new = Path(tmp) / "have.pem", Path(tmp) / "key.pem", Path(tmp) / "new.pem"
        have.write_bytes(crt)
        info = cert_info(have, run)
        if info is None or not info["self_signed"] or _names_right(info, want):
            return {"changed": False, "error": None}
        own.touch(mode=0o600)
        own.write_bytes(key)
        names = ",".join([f"DNS:{want['host']}", *(f"IP:{a}" for a in want["addresses"])])
        r = run(["openssl", "req", "-x509", "-new", "-key", str(own), "-days", "3650", "-subj", f"/CN={want['host']}",
                 "-addext", f"subjectAltName={names}", *SELF_SIGNED_EXT, "-out", str(new)])
        if r.returncode != 0:
            return {"changed": False, "error": "cannot make a certificate: " + _tail(r, root)}
        new_crt = new.read_bytes()
        info = cert_info(new, run)
    # A certificate that still did not say what is wanted would be made again, and the console restarted, every day.
    if info is None or not _names_right(info, want) or _pair_problem(new_crt, key, "the new files") is not None:
        return {"changed": False, "error": "cannot make a certificate: the one openssl made does not hold the names of the box"}
    # The saved pair first: deploy() serves it whenever the two differ, so the other way round a failure in between
    # would have the next run put the old names back.
    kept = _kept_pair(d)
    if kept is not None and kept[1] == key:
        d.keep_file("selfsigned.crt", new_crt, 0o644)
    d.serve("tls.crt", new_crt, 0o644)
    schedule_web_restart(run)
    return {"changed": True, "error": None}


def schedule_web_restart(run: Run) -> None:
    """The console reads its certificate at start only. A restart keeps every session (they are rows in
    its SQLite database); it is delayed a few seconds so that the request that asked for it (an apply, the
    Renew button) has its answer first. A restart that is queued and still waiting is as good as a second one.
    One that is running is not: the console may have read the pair from before this one was written, and systemd
    refuses a second unit of the same name until the first is gone. So when the name is taken and its timer is
    not waiting, the restart is queued under a name of its own."""
    def queue(unit: str) -> bool:
        # AccuracySec: a timer fires within a minute of its time unless told otherwise, so "in three seconds" was
        # anything up to a minute, with the console serving the certificate from before all that time
        r = run(["systemd-run", "--quiet", "--collect", f"--on-active={WEB_RESTART_AFTER}",
                 "--timer-property=AccuracySec=100ms", f"--unit={unit}", "systemctl", "restart", WEB_UNIT])
        return getattr(r, "returncode", 0) == 0
    try:
        if queue(WEB_RESTART_UNIT):
            return
        waiting = run(["systemctl", "is-active", "--quiet", f"{WEB_RESTART_UNIT}.timer"])
        if getattr(waiting, "returncode", 1) != 0:
            queue(f"{WEB_RESTART_UNIT}-{os.getpid()}-{time.monotonic_ns()}")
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
    renewed is now served), "renamed" (the self-signed certificate was made again for the box's names of now),
    "none" (self-signed, nothing to do) or "failed"."""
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
        named = name_selfsigned(root, run)
        if named["error"]:
            return _fail(root, named["error"], None)
        if named["changed"]:
            _record(root, ok=True, action="renamed", error=None, mode="self-signed")
            return {"ok": True, "action": "renamed", "error": None}
        last = read_state(root)
        if last.get("ok") is False and last.get("mode") == "self-signed":
            _record(root, ok=True, action="none", error=None)       # what failed the last time is in order now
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
    try:
        with _Dirs(root) as d:
            _migrate(d, run)
            _save_installed(d)
    except OSError as e:
        return _fail(root, f"cannot prepare the console's key: {e.strerror or e}", st)
    key = console_key(root)
    out = _p(root, ACME_DIR)
    fullchain = out / "fullchain.pem"
    if not key.exists() or not safefs.is_plain(key):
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


REMADE = "regenerated_at"           # state key: when ensure() made the pair again, and (below) how and whether the key is new
REMADE_KEY = "regenerated_key"
REMADE_HOW = "regenerated_how"
REMADE_WHY = "regenerated_why"
PAIR_AGAIN = ("a paired brain pins the console's old key and will refuse this one: pair it again "
              "(`sudo swirlgate brain unpair` here, then `sudo swirlagent unpair` and `sudo swirlagent pair` on the brain)")


ENSURE_FAILED = "ensure_failed"     # state key: {"at", "error"} while the last `ensure` could not make a usable pair


def served_problem(root: Path | str) -> str | None:
    """Why the console could not start on the files it is given right now (read the way `ensure` reads them), or
    None. Also None on a box that has no console directory at all."""
    if not _p(root, CONSOLE_DIR).is_dir():
        return None
    try:
        d = safefs.open_dir(_p(root, CONSOLE_DIR))
    except OSError as e:
        return f"{_p(root, CONSOLE_DIR)} cannot be used: {e.strerror or e}"
    try:
        crt_p, key_p = paths_of(root)
        try:
            crt, key = safefs.read_bytes(d, "tls.crt"), safefs.read_bytes(d, "tls.key")
        except (OSError, safefs.Unsafe):
            return f"{crt_p} or {key_p} does not exist or is not a plain file"
        return _pair_problem(crt, key, f"{crt_p} and {key_p}")
    finally:
        os.close(d)


def _note_failure(root: Path | str, error: str | None) -> None:
    """Remember (or forget, with None) that `ensure` could not make a pair, for the doctor."""
    try:
        state = read_state(root)
        if error is None:
            if ENSURE_FAILED not in state:
                return
            state.pop(ENSURE_FAILED)
        else:
            state[ENSURE_FAILED] = {"at": int(time.time()), "error": error[:500]}
        fsio.atomic_write(_p(root, STATE), json.dumps(state, sort_keys=True), mode=0o644)
    except OSError:
        pass


# A self-signed pair is a server's certificate and nothing more: whoever trusts it to reach the console does not
# thereby trust its key to sign certificates for other names. packaging/debian/postinst makes the first pair the same way.
SELF_SIGNED_EXT = ("-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
                   "-addext", "extendedKeyUsage=serverAuth")


def ensure(root: Path | str, run: Run, host: str | None = None, now: float | None = None) -> dict:
    """Make sure the console has a certificate and key to start with, run before every start of the console.

    Nothing happens while the two files are a matching pair, whoever made them (the install, Let's Encrypt, a file
    of the admin's). When they are not (both gone, one gone, a link or other special file, or a pair that does not
    match) the console could not start and nothing else would make them again: the install-time pair that deploy()
    keeps comes back when it is intact (the same key, so a paired brain still trusts it), else a new self-signed pair
    is made the way the install makes it. {"made": None | "restored" | "new", "key_changed": bool, "why": str | None}.

    This runs as root against a directory the console's user can write: the files there are read without following
    links, and the new pair is written in a root-only directory and renamed into place."""
    with _Dirs(root) as d:
        crt_p, key_p = paths_of(root)
        crt, key = d.served("tls.crt"), d.served("tls.key")
        if crt is None:
            why = f"the certificate file {crt_p} does not exist or is not a plain file"
        elif key is None:
            why = f"the key file {key_p} does not exist or is not a plain file"
        else:
            why = _pair_problem(crt, key, f"{crt_p} and {key_p}")
        if why is None:
            return {"made": None, "key_changed": False, "why": None}
        t = int(time.time() if now is None else now)
        with contextlib.suppress(OSError):
            _migrate(d, run, host)          # the saved pair may sit where this process cannot write; it can still be read
        kept = _kept_pair(d)
        if kept is not None:
            new_crt, new_key = kept
            how = "restored"
        else:
            name = host or socket.gethostname()
            with _scratch(d) as tmp:
                r = run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                         "-days", "3650", "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                         *SELF_SIGNED_EXT,
                         "-keyout", f"{tmp}/k.pem", "-out", f"{tmp}/c.pem"])
                if r.returncode != 0:
                    raise CertError("cannot make a certificate: " + ((r.stderr or r.stdout or "").strip()[-200:] or "openssl failed"))
                new_crt, new_key, how = Path(f"{tmp}/c.pem").read_bytes(), Path(f"{tmp}/k.pem").read_bytes(), "new"
        d.serve("tls.key", new_key, 0o600)
        d.serve("tls.crt", new_crt, 0o644)
    key_changed = how == "new"
    fields = {REMADE: t, REMADE_HOW: how, REMADE_WHY: why, REMADE_KEY: key_changed}
    if key_changed:
        fields["key_changed_at"] = t
    try:
        fsio.atomic_write(_p(root, STATE), json.dumps(read_state(root) | fields, sort_keys=True), mode=0o644)
    except OSError:
        pass
    return {"made": how, "key_changed": key_changed, "why": why}


def main(argv: list[str] | None = None) -> int:
    """`python3 -m swirlgate.console_cert ensure`: what the console unit runs, as root, before it starts. It never
    stops the console from starting: a failure is printed and the exit status stays 0."""
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["ensure"]:
        print("usage: python3 -m swirlgate.console_cert ensure", file=sys.stderr)
        return 2
    run: Run = lambda a: subprocess.run(a, capture_output=True, text=True, timeout=60)
    try:
        out = ensure("/", run)
    except (CertError, OSError, subprocess.SubprocessError) as e:
        print(f"swirlgate: the console's certificate files are missing or unusable and could not be made again: {e}",
              file=sys.stderr)
        _note_failure("/", str(e))
        return 0
    _note_failure("/", None)
    if out["made"] == "new":
        print(f"swirlgate: the console's certificate files were unusable ({out['why']}); a new self-signed "
              f"certificate and key were made. Browsers will ask to trust it again, and {PAIR_AGAIN}.")
    elif out["made"] == "restored":
        print(f"swirlgate: the console's certificate files were unusable ({out['why']}); the self-signed pair made "
              "at install, which has the same key, is served again until the configured certificate is deployed "
              "(sudo swirlgate-priv cert-renew).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

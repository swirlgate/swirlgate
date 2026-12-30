"""Install, remove and inspect add-ons (root helper side).

Every step goes through `run(argv)` so the logic is tested without root, apt or the network.
"""
from __future__ import annotations

import errno
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from swirlgate import fsio, safefs
from swirlgate.addons import REGISTRY, Addon, Source, ai, marker

Run = Callable[[list[str]], subprocess.CompletedProcess]
# A click in the console while apt-daily or unattended-upgrades runs must not fail on the lock. apt waits
# for dpkg's frontend lock itself (DPkg::Lock::Timeout: install, remove), but not for the package lists'
# lock `apt-get update` takes, nor for the archives' lock an install's download takes (they fail at once),
# so `_apt` retries a call that failed on those two. 120 s each: the wait for dpkg's lock is inside the one
# `apt-get install`, which apply.system_run caps at 380 s, so the install itself keeps most of that; the
# waits stay inside the helper's 900 s for the verb (verbs.py).
DPKG_LOCK_WAIT_S = 120
LISTS_LOCK_WAIT_S = 120             # the retries of one call, lists or archives lock
LISTS_LOCK_POLL_S = 5
DPKG_LOCK_TEXT = "Unable to acquire the dpkg frontend lock"      # apt already waited DPKG_LOCK_WAIT_S for this one
APT = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-q", "-y", "-o", f"DPkg::Lock::Timeout={DPKG_LOCK_WAIT_S}"]
LOCK_TEXT = ("Could not get lock", "Unable to lock directory", "Unable to acquire the dpkg frontend lock")
_sleep = time.sleep


class AddonError(Exception):
    pass


def get(name: str) -> Addon:
    try:
        return REGISTRY[name]
    except KeyError:
        raise AddonError(f"no add-on named {name!r}") from None


def _lock_held(r: subprocess.CompletedProcess) -> bool:
    return r.returncode != 0 and any(t in f"{r.stdout or ''}\n{r.stderr or ''}" for t in LOCK_TEXT)


def _locked(what: str, waited: int) -> AddonError:
    return AddonError(f"{what} failed: another apt run (the daily package update, unattended-upgrades, or someone "
                      f"at the console) held apt's lock for more than {waited} s. Try again when it has finished "
                      "(Updates shows whether apt is busy)")


def _apt(run: Run, argv: list[str], what: str) -> subprocess.CompletedProcess:
    """One apt-get call, tried again every LISTS_LOCK_POLL_S for up to LISTS_LOCK_WAIT_S while it fails on the lists'
    or the archives' lock (apt does not wait for those); dpkg's lock it waited for itself. A lock still held is named."""
    waited = 0
    while True:
        try:
            r = run(argv)
        except FileNotFoundError:
            raise AddonError(f"{what} failed: {argv[0]} is not installed") from None
        if not _lock_held(r):
            return r
        text = f"{r.stdout or ''}\n{r.stderr or ''}"
        if DPKG_LOCK_TEXT in text:
            raise _locked(what, DPKG_LOCK_WAIT_S)
        if waited >= LISTS_LOCK_WAIT_S:
            raise _locked(what, waited)
        _sleep(LISTS_LOCK_POLL_S)
        waited += LISTS_LOCK_POLL_S


# What a failed step shows of the output of apt and of the package's own scripts: the last lines, because the reason
# (a package's post-install step, a download refused) comes just before apt's one-line summary. The text reaches the
# console, so it is bounded and has no control characters.
TAIL_LINES = 12
TAIL_LINE_CHARS = 300
TAIL_BYTES = 2000


def output_tail(r: subprocess.CompletedProcess) -> str:
    """The last lines apt and dpkg (or any step) printed: stdout, then stderr (apt's own `E:` lines), blank lines
    dropped, each line cleaned of control characters and of what could be a secret (journal_log) and cut at
    TAIL_LINE_CHARS, at most TAIL_LINES lines and TAIL_BYTES bytes, the end kept."""
    from swirlgate import journal_log
    raw = f"{r.stdout or ''}\n{r.stderr or ''}"
    lines = []
    for line in raw.splitlines():
        line = journal_log.clean(journal_log.redact(line), TAIL_LINE_CHARS).strip()
        if line:
            lines.append(line)
    text = "\n".join(lines[-TAIL_LINES:])
    if len(text.encode()) > TAIL_BYTES:
        text = text.encode()[-TAIL_BYTES:].decode(errors="ignore")
        text = text[text.find("\n") + 1:] if "\n" in text else text
    return text


def unfinished_note(run: Run) -> str:
    """When a step failed: what dpkg has left unfinished (a package whose post-install step failed stays
    half-configured, and every later apt run fails on it) and the command that finishes it, the doctor's `packages`
    check and the Updates page saying the same. Empty when nothing is, or it cannot be read."""
    from swirlgate import updates
    try:
        stuck = updates.read_unfinished(run)
    except (OSError, RuntimeError, subprocess.SubprocessError, AddonError):
        return ""
    if not stuck:
        return ""
    return f"dpkg has not finished: {updates.describe_unfinished(stuck)}. Finish it with: {updates.FINISH_CMD}"


# A package's own post-install step that asked a vendor's hub or content network for its lists and was refused
# (CrowdSec's hub answers 403 to a line for a while). Matched on one line that names both, so an unrelated 403
# elsewhere in the output is not taken for it.
HUB_REFUSED = re.compile(r"(?i)(?:\bhub\b|crowdsec\.net)[^\n]*\b403\b|\b403\b[^\n]*(?:\bhub\b|crowdsec\.net)")


def known_cause(r: subprocess.CompletedProcess) -> str:
    """One sentence for a failure whose cause is known and not obvious from the last lines, with what to do; empty
    when the output says nothing recognised. Fixed text: nothing of the output is copied into it."""
    from swirlgate import updates
    if HUB_REFUSED.search(f"{r.stdout or ''}\n{r.stderr or ''}"):
        return ("CrowdSec's hub refused this line (HTTP 403). This passes by itself: wait a while, then install "
                f"again or run {updates.FINISH_CMD}.")
    return ""


def _failed(run: Run, r: subprocess.CompletedProcess, what: str, dpkg: bool) -> AddonError:
    tail = output_tail(r)
    out = f"{what} failed:{chr(10) if chr(10) in tail else ' '}{tail}".rstrip()
    cause = known_cause(r)
    if cause:
        out += f"\n{cause}"
    note = unfinished_note(run) if dpkg else ""
    return AddonError(f"{out}\n{note}" if note else out)


def _must(run: Run, argv: list[str], what: str, dpkg: bool = False) -> subprocess.CompletedProcess:
    """`dpkg`: the step may leave a package unfinished (any apt-get run does; so does a script run after one)."""
    is_apt = argv[:len(APT)] == APT
    r = _apt(run, argv, what) if is_apt else _plain(run, argv, what)
    if r.returncode != 0:
        raise _failed(run, r, what, dpkg or is_apt)
    return r


def _plain(run: Run, argv: list[str], what: str) -> subprocess.CompletedProcess:
    try:
        return run(argv)
    except FileNotFoundError:
        raise AddonError(f"{what} failed: {argv[0]} is not installed") from None


def _update(run: Run) -> subprocess.CompletedProcess:
    """`apt-get update`, waiting up to LISTS_LOCK_WAIT_S for another run's lock on the package lists."""
    return _apt(run, APT + ["update"], "apt-get update")


def fingerprints(run: Run, key_file: Path) -> list[str]:
    r = _must(run, ["gpg", "--batch", "--with-colons", "--show-keys", str(key_file)], "reading the repository key")
    return [line.split(":")[9] for line in r.stdout.splitlines() if line.startswith("fpr:")]


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as resp:      # noqa: S310 (fixed https URLs from the manifest)
        return resp.read()


def add_source(src: Source, run: Run, root: Path = Path("/"), fetch_key: Callable[[str], bytes] = fetch) -> None:
    """Pin the key by fingerprint, write a deb822 source that trusts only that key, and an apt
    preference that lets the repo supply only the add-on's packages."""
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "key.asc"
        try:
            raw.write_bytes(fetch_key(src.key_url))
        except OSError as e:                     # URLError, timeouts, DNS: all OSError
            raise AddonError(f"downloading the {src.name} repository key failed: {e}") from None
        found = fingerprints(run, raw)
        if src.key_fingerprint not in found:
            raise AddonError(f"repository key fingerprint mismatch for {src.name}: got {', '.join(found) or 'none'}")
        keyring = root / f"usr/share/keyrings/swirlgate-{src.name}.gpg"
        keyring.parent.mkdir(parents=True, exist_ok=True)
        _must(run, ["gpg", "--batch", "--yes", "--dearmor", "-o", str(keyring), str(raw)], "storing the key")
    lines = ["Types: deb", f"URIs: {src.uri}", f"Suites: {src.suite}"]
    if src.components:
        lines.append(f"Components: {' '.join(src.components)}")
    lines.append(f"Signed-By: /usr/share/keyrings/swirlgate-{src.name}.gpg")
    sources = root / f"etc/apt/sources.list.d/swirlgate-{src.name}.sources"
    sources.parent.mkdir(parents=True, exist_ok=True)
    sources.write_text("# Added by swirlgate for an add-on. Remove the add-on in the console to drop it.\n"
                       + "\n".join(lines) + "\n")


def refresh_keys(run: Run, root: Path = Path("/"), fetch_key: Callable[[str], bytes] = fetch,
                 log: Callable[[str], None] = lambda m: None) -> list[str]:
    """Re-download the key of every installed add-on's vendor source and rewrite its keyring if the
    fingerprint is unchanged (vendors extend expiry in place). A changed fingerprint is an error and
    the old keyring stays: apt will then refuse the repo, which is the safe failure."""
    refreshed, failed = [], []
    for a in REGISTRY.values():
        if a.builtin or not a.source or not (root / f"etc/apt/sources.list.d/swirlgate-{a.source.name}.sources").exists():
            continue
        try:
            add_source(a.source, run, root, fetch_key)
            refreshed.append(a.name)
        except (AddonError, OSError) as e:
            failed.append(f"{a.name}: {e}")
            log(f"{a.name}: {e}")
    if failed:
        raise AddonError("; ".join(failed))
    return refreshed


def pin(addon: Addon, root: Path = Path("/")) -> None:
    host = urlsplit(addon.source.uri).hostname
    pref = root / f"etc/apt/preferences.d/swirlgate-{addon.source.name}"
    pref.parent.mkdir(parents=True, exist_ok=True)
    pref.write_text(
        "# Added by swirlgate: this repository may supply only the add-on's own packages.\n"
        f"Package: *\nPin: origin \"{host}\"\nPin-Priority: -1\n\n"
        f"Package: {' '.join(addon.packages)}\nPin: origin \"{host}\"\nPin-Priority: 500\n")


NFS_IN_USE = ("this box mounts an NFS share by itself, now or by a line in /etc/fstab, and without these packages it could "
              "not. Unmount the share and take the line out first, then remove the add-on")
RPCBIND_IN_USE = ("rpcbind is on this box already and is enabled or running: the add-on would mask it, and an NFS version 3 "
                  "mount or an NFS server of your own needs it. If nothing here does, run systemctl disable --now "
                  "rpcbind.socket rpcbind.service, then install the add-on")


def _nfs_in_use(root: Path) -> str | None:
    """nfs-common may have been here before the add-on, for a mount of the owner's. The nightly backup's own mount is
    never seen here: it is in the namespace of its unit."""
    for table in ("proc/mounts", "etc/fstab"):
        try:
            lines = (root / table).read_text(errors="replace").splitlines()
        except OSError:
            continue
        if any(len(f) > 2 and not f[0].startswith("#") and f[2] in ("nfs", "nfs4") for f in (line.split() for line in lines)):
            return NFS_IN_USE
    return None


def rpcbind_open(run: Run) -> bool:
    """Is rpcbind enabled or running? It would listen on port 111. The doctor asks this too."""
    for unit in ("rpcbind.socket", "rpcbind.service"):
        if (run(["systemctl", "is-enabled", unit]).stdout or "").strip() in ("enabled", "enabled-runtime") \
                or (run(["systemctl", "is-active", unit]).stdout or "").strip() == "active":
            return True
    return False


# What keeps an add-on from being removed or installed: a function that gives the reason, or None.
REFUSE_REMOVE: dict[str, Callable[[Path], str | None]] = {"ai": ai.refuse_remove, "nfs-client": _nfs_in_use}
REFUSE_INSTALL: dict[str, Callable[[Run], str | None]] = {"nfs-client": lambda run: RPCBIND_IN_USE if rpcbind_open(run) else None}


def _install_builtin(a: Addon, run: Run, root: Path) -> dict:
    """A built-in add-on: its code is in swirlgate already, so installing is the marker and nothing else."""
    m = marker(a.name, root)
    m.parent.mkdir(parents=True, exist_ok=True)
    m.parent.chmod(0o755)
    m.write_text("installed from the Add-ons page; remove it there\n")
    m.chmod(0o644)
    return status(a.name, run, root)


def _remove_builtin(a: Addon, run: Run, root: Path) -> dict:
    marker(a.name, root).unlink(missing_ok=True)
    return status(a.name, run, root)


def _missing_needs(a: Addon, run: Run, root: Path) -> str | None:
    """Why the add-on cannot be installed yet: another one it needs is not there. Both are named."""
    missing = [REGISTRY[n].title for n in a.needs if not status(n, run, root)["installed"]]
    if not missing:
        return None
    return (f"the {a.title} add-on needs the {', '.join(missing)} add-on, which is not installed: install "
            f"{', '.join(missing)} on the Add-ons page first")


def _needed_by(a: Addon, run: Run, root: Path) -> str | None:
    """Why the add-on cannot be removed yet: an installed one needs it. Both are named."""
    users = [b.title for b in REGISTRY.values() if a.name in b.needs and status(b.name, run, root)["installed"]]
    if not users:
        return None
    return f"the {a.title} add-on is needed by the {', '.join(users)} add-on: remove {', '.join(users)} first"


FIREWALL = "swirlgate"
WHERE_FROM = ("it comes from the package source this box takes swirlgate from, http://apt.swirlgate.org unless you use "
              "another (docs: OS updates)")


def _offers(run: Run, package: str) -> list[tuple[str, str]]:
    """(version, source) for every package source that offers `package`, from `apt-cache madison`. A version that is
    only installed (from a file) is in no source, so it is not listed."""
    r = run(["env", "LC_ALL=C", "apt-cache", "madison", package])
    if r.returncode != 0:
        raise _failed(run, r, "apt-cache madison", False)
    out = []
    for line in (r.stdout or "").splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) == 3 and cells[0] == package and not cells[2].endswith(" Sources"):
            out.append((cells[1], cells[2]))
    return out


def _check_own_source(a: Addon, run: Run) -> None:
    """Refuse a package of swirlgate's own unless every source that offers it offers swirlgate too, so that apt's
    candidate comes from there: a package of the same name must not come from anywhere else."""
    trusted = {source for _, source in _offers(run, FIREWALL)}
    for pkg in a.packages:
        found = _offers(run, pkg)
        if not any(source in trusted for _, source in found):
            raise AddonError(f"this box takes swirlgate from no package source that offers {pkg}, so the {a.title} "
                             f"add-on cannot be installed: {WHERE_FROM}. A box installed from a .deb file has no such source until you add it")
        foreign = sorted({source for _, source in found if source not in trusted})
        if foreign:
            raise AddonError(f"{pkg} is also offered by a source that does not offer swirlgate "
                             f"({', '.join(foreign)}): take that source out first, {WHERE_FROM}")


def _install_own(a: Addon, run: Run) -> str | None:
    """apt for a package of swirlgate's own. Returns a warning (another source failed to refresh) or None."""
    from swirlgate.updates import update_outcome
    warning = None
    r = _update(run)
    if r.returncode != 0:
        usable, failed = update_outcome(r)
        if not usable:
            raise _failed(run, r, "apt-get update", False)
        warning = f"apt-get update: a package source failed (the others were fetched): {failed[-400:]}"
    _check_own_source(a, run)
    _must(run, APT + ["install", "--no-install-recommends", *a.packages], "apt-get install")
    return warning


BRAIN_UNIT = "swirlagent.service"
NO_BRAIN_SECTION = ("the running configuration has no [brain] section, and without it the firewall refuses the agent: stage "
                    "the brain's settings on Brain → Permissions, apply and confirm, then switch it on")


def _dpkg_state(run: Run, package: str) -> str:
    """dpkg's word for the package, "" when it knows none of that name."""
    r = run(["dpkg-query", "-W", "-f=${db:Status-Status}", package])
    return (r.stdout or "").split(" ")[0].strip() if r.returncode == 0 else ""


def _known(run: Run, package: str) -> bool:
    """Is there anything of the package to remove or purge?"""
    return _dpkg_state(run, package) not in ("", "not-installed")


def _on_disk(run: Run, package: str) -> bool:
    """Does dpkg have files of the package here, finished or not?"""
    return _dpkg_state(run, package) not in ("", "not-installed", "config-files")


def _pairing(make: bool, root: Path, actor: str) -> None:
    """Make or end the agent's pairing (swirlgate/brain_local.py). The error names no token: neither function's does."""
    from swirlgate import brain_local, db
    state = ai._state(root)
    what = "the pairing could not be " + ("made" if make else "ended")
    try:
        if not (state / "swirlgate.db").is_file():     # the console makes its database, as its own user
            if make:
                raise AddonError(f"{what}: the console has no database yet; start it (systemctl start swirlgate-web), then try again")
            brain_local.remove_token(root)
            return
        conn = db.connect(state)
        try:
            (brain_local.make_pairing if make else brain_local.drop_pairing)(root, conn, actor=actor)
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as e:
        raise AddonError(f"{what} ({type(e).__name__}: {e})") from None


def _alert_watch(run: Run, root: Path) -> None:
    """The unit that notices severe alerts for the brain runs for one that is online, and a pairing begins online. A
    failure is said and costs the switch nothing: the brain looks at its ordinary interval without the unit."""
    from swirlgate import alert_stamp
    why = alert_stamp.follow(run, root)
    if why:
        print(f"swirlgate: the brain's watch for severe alerts: {why}", file=sys.stderr)


def _end_pairing(run: Run, root: Path, actor: str) -> None:
    _pairing(False, root, actor)
    _alert_watch(run, root)


# Held while the brain is switched on or off. In /run itself, which only root can write.
BRAIN_LOCK = "run/swirlgate-brain-switch.lock"


def _brain_is_on(a: Addon, run: Run, root: Path) -> bool:
    """Is every part of a switched-on brain in place: the package, a pairing both sides know, the service enabled and
    running? Whether the console hears it is not asked: that is the watch's and the doctor's."""
    from swirlgate import brain_local, db
    if not status(a.name, run, root)["installed"]:
        return False
    for ask, want in (("is-enabled", "enabled"), ("is-active", "active")):
        if (run(["systemctl", ask, BRAIN_UNIT]).stdout or "").strip() != want:
            return False
    state = ai._state(root)
    if not (state / "swirlgate.db").is_file():
        return False
    try:
        conn = db.connect(state)
        try:
            return brain_local.whole(root, conn)
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return False


def _switch_brain_on(a: Addon, run: Run, root: Path, actor: str) -> dict:
    """Switch the brain on: its package, its pairing with the console, its service. A step that fails undoes the
    ones before it, and the error names it. A package that was installed before this run stays: only what this run did
    is undone. From the pairing on a failure ends with the agent stopped and unpaired, also when it ran before: its old
    token may be dead by then.

    A brain that is on stays as it is. The button pressed twice sends two requests, and a second pairing would kill the
    token of the agent the first has just started: the console would refuse that agent and warn of it."""
    if not ai._brain_section(root):
        raise AddonError(NO_BRAIN_SECTION)
    if _brain_is_on(a, run, root):
        return status(a.name, run, root)
    had_package = status(a.name, run, root)["installed"]
    undo: list[tuple[str, Callable[[], object]]] = []
    step = "installing the package"
    try:
        if not had_package:
            undo.append(("removing the package", lambda: _must(run, APT + ["remove", *a.packages], "apt-get remove")))
        try:
            warning = _install_own(a, run)
        except AddonError:
            if not any(_on_disk(run, p) for p in a.packages):
                undo.clear()                     # refused before apt unpacked anything: nothing to take off
            raise
        step = "pairing the agent with the console"
        undo.append(("ending the pairing", lambda: _end_pairing(run, root, actor)))
        undo.append(("stopping the agent", lambda: run(["systemctl", "disable", "--now", BRAIN_UNIT])))
        # One that runs holds the token this pairing replaces, and would be refused with it until its restart below
        run(["systemctl", "stop", BRAIN_UNIT])
        _pairing(True, root, actor)
        step = "starting the agent"
        _must(run, ["systemctl", "daemon-reload"], "systemctl daemon-reload")
        _must(run, ["systemctl", "enable", BRAIN_UNIT], f"enabling {BRAIN_UNIT}")
        # An agent systemd gave up on is started again: its count of failed starts would refuse the start
        run(["systemctl", "reset-failed", BRAIN_UNIT])
        _must(run, ["systemctl", "restart", BRAIN_UNIT], f"starting {BRAIN_UNIT}")
    except AddonError as e:
        left = []
        for what, back in reversed(undo):
            try:
                back()
            except AddonError as why:
                left.append(f"{what} failed too: {why}")
        raise AddonError("\n".join([f"the brain was not switched on: {step} failed. {e}", *left])) from None
    _alert_watch(run, root)
    return status(a.name, run, root) | ({"warning": warning} if warning else {})


def restart_brain(run: Run) -> bool:
    """A running agent starts again with the secrets that are stored now: systemd reads them when the unit starts. One
    that does not run stays as it is. False when a running one was not restarted."""
    try:
        if (run(["systemctl", "is-active", BRAIN_UNIT]).stdout or "").strip() != "active":
            return True                      # asked first: a unit that is not on the box is an error to try-restart
        return run(["systemctl", "try-restart", BRAIN_UNIT]).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def install(name: str, run: Run, root: Path = Path("/"), fetch_key: Callable[[str], bytes] = fetch,
            actor: str = "root") -> dict:
    """`actor`: who asked, for what the brain's pairing writes down."""
    a = get(name)
    lacks = _missing_needs(a, run, root)
    if lacks:
        raise AddonError(lacks)
    if name == "brain":
        with fsio.locked(root / BRAIN_LOCK):
            return _switch_brain_on(a, run, root, actor)
    if a.builtin:
        return _install_builtin(a, run, root)
    why = REFUSE_INSTALL[name](run) if name in REFUSE_INSTALL else None
    if why:
        raise AddonError(why)
    warning = _install_packages(a, run, root, fetch_key)
    out = status(name, run, root)
    if warning:
        out["warning"] = warning
    return out


def _install_packages(a: Addon, run: Run, root: Path, fetch_key: Callable[[str], bytes]) -> str | None:
    for unit in a.mask:
        # Before install: the package's postinst must not start its own default instance.
        _must(run, ["systemctl", "mask", unit], f"masking {unit}")
    if a.source:
        add_source(a.source, run, root, fetch_key)
        pin(a, root)
    # Another source's failure (exit 100, an expired Release file) must not stop this install:
    # what this add-on needs was fetched or apt-get install says it was not
    warning = None
    r = _update(run)
    if r.returncode != 0:
        from swirlgate.updates import update_outcome
        usable, failed = update_outcome(r)
        own = a.source.uri.split("://", 1)[-1].split("/", 1)[0] if a.source else None
        if not usable or (own and own in failed):     # its own source failing would install a stale version
            raise AddonError(_failed(run, r, "apt-get update", False))
        warning = f"apt-get update: a package source failed (the others were fetched): {failed[-400:]}"
    if a.debconf:
        with tempfile.NamedTemporaryFile("w", suffix=".debconf", delete=False) as f:
            f.write("\n".join(a.debconf) + "\n")
        try:
            _must(run, ["debconf-set-selections", f.name], "debconf-set-selections")
        finally:
            Path(f.name).unlink(missing_ok=True)
    _must(run, APT + ["install", "--no-install-recommends", *a.packages], "apt-get install")
    for argv in a.after_install:
        _must(run, list(argv), " ".join(argv), dpkg=True)
    for u in a.units:
        # Enabled for boot, not started: it runs once a config switches it on (Condition* in the unit).
        _must(run, ["systemctl", "enable", u], f"enabling {u}")
    for t in a.timers:
        _must(run, ["systemctl", "enable", "--now", t], f"enabling {t}")
    return warning


# What "also delete its data" may never touch, whatever a manifest says: swirlgate's own state (the console's
# accounts and audit, the config history) and the system's own trees.
NEVER_DELETED = ("/var/lib/swirlgate", "/usr", "/boot", "/home", "/root", "/proc", "/sys", "/dev", "/run", "/bin",
                 "/sbin", "/lib")
# Directories that hold other software's data too: a manifest naming one of them as its own is wrong.
SHARED_DIRS = ("/var/lib", "/var/log", "/var/cache", "/var/spool", "/var/tmp", "/etc/systemd", "/etc/apt",
               "/etc/default", "/etc/ssh", "/etc/network", "/etc/dpkg", "/etc/nftables.d", "/etc/swirlgate/sources")
MAX_LEFT_REPORTED = 20


def _data_paths(a: Addon) -> list[str]:
    """The add-on's `keeps`, each checked again before anything is deleted: absolute, normalised, at least two
    levels deep, never swirlgate's own state, never above the directory swirlgate keeps its files in. A manifest
    that fails this is a bug in the registry, and nothing is deleted for it."""
    out = []
    for k in a.keeps:
        parts = k.split("/")
        shallow = len(parts) < 3 or parts[0] != "" or any(p in ("", ".", "..") for p in parts[1:])
        if shallow or k == "/etc/swirlgate" or k in SHARED_DIRS or any(k == n or k.startswith(n + "/") for n in NEVER_DELETED):
            raise AddonError(f"the data path {k!r} of the {a.name} add-on is not one swirlgate deletes")
        out.append(k)
    return out


def data_paths_present(a: Addon, root: Path = Path("/")) -> list[str]:
    """Which of the add-on's data paths exist on the box (a symbolic link counts: it is named, and left alone)."""
    return [k for k in a.keeps if os.path.lexists(root / k.lstrip("/"))]


def _named_in(name: str, data: dict) -> bool:
    """Does this configuration (the parsed TOML, no validation) still ask for the add-on? The same rules as
    `needs.wanted`: Suricata, Zeek, the UPS, Unbound and the metrics exporters when switched on, CrowdSec and OpenVPN when
    the section is there, IPsec with a tunnel, the NFS client with a backup to an NFS share. Never the brain: nothing
    is rendered from its data, and [brain] is valid without its agent."""
    if name == "brain":
        return False
    if name == "nfs-client":
        backup = data.get("backup")
        return isinstance(backup, dict) and backup.get("target") == "nfs"
    section = data.get(name)
    if name == "ipsec":
        return bool(section)
    if not isinstance(section, dict):
        return False
    return bool(section.get("enabled")) if name in ("suricata", "zeek", "ups", "unbound", "metrics") else True


def data_blocked(name: str, running: Path, staged: Path, *others: tuple[str, Path]) -> str | None:
    """Why the data of this add-on may not be deleted now, or None. While any configuration that is, or can become or
    return to being, the running one still names the add-on, its keys and databases are what that configuration
    renders from: the running one, the one on trial (a confirm then renders against whatever is left), the staged one,
    and each of `others` (labelled paths: the configuration a rollback or a boot fallback would run). Take the section
    out and apply first. A configuration that cannot be read is a refusal too, because it may name the add-on."""
    section = {"ipsec": "[[ipsec]]", "nfs-client": '[backup] target = "nfs"'}.get(name, f"[{name}]")
    for label, path in (("running", running), ("staged", staged), *others):
        try:
            text = path.read_text()
        except FileNotFoundError:
            continue
        except OSError:
            return f"the {label} configuration could not be read, so it is not known whether it still uses {name}"
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return f"the {label} configuration could not be parsed, so it is not known whether it still uses {name}"
        if _named_in(name, data):
            return (f"the {label} configuration still has {section}: take it out (or switch it off), apply and "
                    "confirm, then delete the data")
    return None


def removal_blocked(name: str, running: Path, *others: tuple[str, Path]) -> str | None:
    """Why this add-on may not be removed now, or None. Only Unbound: while it is on it is the one upstream of the box's
    DNS, so without it no device would resolve a name. The other add-ons can go at any time, and the configuration that
    still names one is refused at the next apply. `others`: labelled paths, as in `data_blocked`. A file that cannot
    be read or parsed holds nothing back here: nothing is lost that installing the add-on again does not bring back."""
    if name != "unbound":
        return None
    for label, path in (("running", running), *others):
        try:
            data = tomllib.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if _named_in(name, data):
            return (f"the {label} configuration resolves every name with Unbound ([unbound] enabled = true): switch it "
                    "off on the DNS page, apply and confirm, then remove the add-on")
    return None


def data_plan(name: str, root: Path, running: Path, staged: Path, *others: tuple[str, Path]) -> dict:
    """What deleting an add-on's data would do now: the paths that exist, and why it is refused, if it is."""
    a = get(name)
    if a.builtin or not a.keeps:
        return {"name": name, "paths": [], "blocked": f"the {a.title} add-on has no data of its own to delete"}
    blocked = data_blocked(name, running, staged, *others) or (REFUSE_REMOVE[name](root) if name in REFUSE_REMOVE else None)
    return {"name": name, "paths": data_paths_present(a, root), "blocked": blocked}


def _dev_of(st: os.stat_result) -> int:
    return st.st_dev


def _fail(left: list[dict], path: str, why: str) -> bool:
    left.append({"path": path, "why": why})
    return False


def _remove_at(dir_fd: int, name: str, shown: str, parent_dev: int, left: list[dict]) -> bool:
    """Delete `name` under the open directory `dir_fd`, never following a symbolic link (a link is removed as
    itself) and never entering a directory on another device (a mount point is named and left). True when it is
    gone."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError as e:
        return _fail(left, shown, e.strerror or "cannot be read")
    if not stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(name, dir_fd=dir_fd)
            return True
        except OSError as e:
            return _fail(left, shown, e.strerror or "cannot be deleted")
    if _dev_of(st) != parent_dev:
        return _fail(left, shown, "is a mount point: left alone")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as e:
        return _fail(left, shown, e.strerror or "cannot be opened")
    try:
        gone = True
        for entry in os.listdir(fd):
            gone = _remove_at(fd, entry, f"{shown}/{entry}", _dev_of(st), left) and gone
    except OSError as e:
        gone = _fail(left, shown, e.strerror or "cannot be listed")
    finally:
        os.close(fd)
    if gone:
        try:
            os.rmdir(name, dir_fd=dir_fd)
        except OSError as e:
            return _fail(left, shown, e.strerror or "cannot be deleted")
    return gone


def _open_parent(root: Path, rel: str) -> int:
    """The directory that holds `rel`, opened one component at a time without following a link, so that a link
    in the way (a directory replaced by a symbolic link) is an error, not a way out of the tree."""
    return safefs.descend(root, rel.split("/")[:-1])


def delete_data(a: Addon, root: Path = Path("/")) -> tuple[list[str], list[dict]]:
    """Delete the add-on's data paths (its `keeps`, and only those) under `root`. Returns the paths that are gone
    and, for what could not be deleted, {path, why}: the rest is still deleted. A path that is a symbolic link, one
    below a link, or a mount point is named and left alone."""
    deleted, left = [], []
    for keep in _data_paths(a):
        rel = keep.lstrip("/")
        if not os.path.lexists(root / rel):
            continue
        try:
            parent = _open_parent(root, rel)
        except OSError as e:
            why = ("a directory above it is a symbolic link: left alone"
                   if e.errno in (errno.ELOOP, errno.ENOTDIR) else (e.strerror or "cannot be opened"))
            _fail(left, keep, why)
            continue
        try:
            name = rel.rsplit("/", 1)[-1]
            try:
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                _fail(left, keep, "is a symbolic link: left alone")
            elif _remove_at(parent, name, keep, _dev_of(os.fstat(parent)), left):
                deleted.append(keep)
        finally:
            os.close(parent)
    return deleted, left


def remove(name: str, run: Run, root: Path = Path("/"), delete: bool = False, actor: str = "root") -> dict:
    """Take an add-on's packages off the box and leave it as it was before the install, except for what the owner
    may want: `apt remove`, not purge, so its settings, keys, rules and logs stay (`keeps`, and the answer says which
    of them exist). Units swirlgate masked for the install are unmasked again, and units of the package that would
    stay failed without it are cleared. Packages that came with it stay until `apt autoremove`, which would also
    take what nobody asked about: the owner runs it.

    `delete`: the owner chose to delete the add-on's data too. The packages are then purged (dpkg forgets their
    configuration files, so a later install writes them again) and the manifest's data paths are deleted; what
    cannot be deleted is named in `left` and the removal stands."""
    if name == "brain":
        with fsio.locked(root / BRAIN_LOCK):
            return _remove(name, run, root, delete, actor)
    return _remove(name, run, root, delete, actor)


def _remove(name: str, run: Run, root: Path, delete: bool, actor: str) -> dict:
    a = get(name)
    if a.builtin and delete:
        raise AddonError(f"the {a.title} add-on has no data of its own to delete")
    why = _needed_by(a, run, root) or (REFUSE_REMOVE[name](root) if name in REFUSE_REMOVE else None)
    if why:
        raise AddonError(why)
    if a.builtin:
        return _remove_builtin(a, run, root)
    existed: list[str] = []
    if delete:
        _data_paths(a)                     # a manifest the helper would not delete from stops before apt runs
        existed = data_paths_present(a, root)     # before the purge, which removes some of them itself
    for unit in (*a.timers, *a.units, *a.package_units):
        run(["systemctl", "disable", "--now", unit])
    if name == "brain":
        # Before the package goes: from here on the token is dead, also when apt then fails.
        try:
            _end_pairing(run, root, actor)
        except AddonError as e:
            raise AddonError(f"the agent is stopped, but {e}; its package was not removed") from None
    verb = "purge" if delete else "remove"
    # The pairing can be here without the package (a restored backup, a package taken off by hand). apt fails on a
    # name no source offers and dpkg does not know, and there is nothing for it to do.
    if name != "brain" or any(_known(run, p) for p in a.packages):
        _must(run, APT + [verb, *a.packages], f"apt-get {verb}")
    if a.source:
        for p in (f"etc/apt/sources.list.d/swirlgate-{a.source.name}.sources",
                  f"etc/apt/preferences.d/swirlgate-{a.source.name}",
                  f"usr/share/keyrings/swirlgate-{a.source.name}.gpg"):
            (root / p).unlink(missing_ok=True)
    # After the packages are gone: the install masked Debian's own unit so that it would never run with Debian's
    # config, and a mask left behind would keep a later install of the same package from starting it.
    problems = []
    for unit in a.mask:
        r = run(["systemctl", "unmask", unit])
        if r.returncode != 0:
            problems.append(f"unmasking {unit} failed: {(r.stderr or r.stdout).strip()[-200:]}")
    if a.timers or a.units or a.package_units:          # without a name it would clear every failed unit of the box
        run(["systemctl", "reset-failed", *a.timers, *a.units, *a.package_units])
    out = status(name, run, root)
    if delete:
        _, left = delete_data(a, root)
        # What the owner was told would go and is gone, whoever removed it: dpkg's purge takes the paths its own
        # package owns before delete_data runs.
        out["deleted"] = [k for k in existed if not os.path.lexists(root / k.lstrip("/"))]
        out["left"] = left[:MAX_LEFT_REPORTED]
        if len(left) > MAX_LEFT_REPORTED:
            out["left_more"] = len(left) - MAX_LEFT_REPORTED
    out["kept"] = data_paths_present(a, root)
    if problems:
        out["warning"] = "; ".join(problems)
    return out


def status(name: str, run: Run, root: Path = Path("/")) -> dict:
    return _status_of(get(name), run, root)


def _status_of(a: Addon, run: Run, root: Path) -> dict:
    if a.builtin:                                  # no packages: the marker is the whole answer
        return {"name": a.name, "installed": marker(a.name, root).is_file(), "versions": {}}
    versions = {}
    for pkg in a.packages:
        r = run(["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", pkg])
        state, _, version = r.stdout.strip().partition(" ")
        versions[pkg] = version if r.returncode == 0 and state == "installed" else None
    return {"name": a.name, "installed": all(versions.values()), "versions": versions}

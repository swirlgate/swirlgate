"""Install, remove and inspect add-ons (root helper side).

Every step goes through `run(argv)` so the logic is tested without root, apt or the network.
"""
from __future__ import annotations

import subprocess
import tempfile
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from swirlgate.addons import BRAIN_PROXY, REGISTRY, Addon, Source, ai, marker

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


def _must(run: Run, argv: list[str], what: str) -> subprocess.CompletedProcess:
    r = _apt(run, argv, what) if argv[:len(APT)] == APT else _plain(run, argv, what)
    if r.returncode != 0:
        raise AddonError(f"{what} failed: {(r.stderr or r.stdout).strip()[-800:]}")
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
    lines = [f"Types: deb", f"URIs: {src.uri}", f"Suites: {src.suite}"]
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


# What keeps a built-in add-on from being removed (a function of the root: the reason, or None)
REFUSE_REMOVE: dict[str, Callable[[Path], str | None]] = {"ai": ai.refuse_remove}


def _install_builtin(a: Addon, run: Run, root: Path) -> dict:
    """A built-in add-on: its code is in swirlgate already, so installing is the marker and nothing else."""
    m = marker(a.name, root)
    m.parent.mkdir(parents=True, exist_ok=True)
    m.parent.chmod(0o755)
    m.write_text("installed from the Add-ons page; remove it there\n")
    m.chmod(0o644)
    return status(a.name, run, root)


def _remove_builtin(a: Addon, run: Run, root: Path) -> dict:
    why = REFUSE_REMOVE[a.name](root) if a.name in REFUSE_REMOVE else None
    if why:
        raise AddonError(why)
    marker(a.name, root).unlink(missing_ok=True)
    return status(a.name, run, root)


def install(name: str, run: Run, root: Path = Path("/"), fetch_key: Callable[[str], bytes] = fetch) -> dict:
    a = get(name)
    if a.builtin:
        return _install_builtin(a, run, root)
    warning = _install_packages(a, run, root, fetch_key)
    out = status(name, run, root)
    if warning:
        out["warning"] = warning
    return out


def install_brain_proxy(run: Run, root: Path = Path("/")) -> dict:
    """Squid for the direct-link brain's update proxy (`swirlgate-priv brain-proxy-install`, no argument):
    the manifest's path exactly — squid.service masked first, then apt — and the unit enabled. Started by the
    next apply (or now, when a rendered config is already waiting for squid)."""
    a = BRAIN_PROXY
    # An administrator's own squid on this box: masking its unit would stop it at the next boot. Refused, not masked.
    if (root / "usr/sbin/squid").exists():
        enabled = (run(["systemctl", "is-enabled", "squid.service"]).stdout or "").strip()
        active = (run(["systemctl", "is-active", "squid.service"]).stdout or "").strip()
        if enabled not in ("masked", "masked-runtime", "disabled", "not-found", "") or active == "active":
            raise AddonError("squid is already installed and its own squid.service is enabled or running: the "
                             "brain's update proxy would mask it. Stop and disable it first if this box's squid "
                             "is not yours to keep (systemctl disable --now squid)")
    warning = _install_packages(a, run, root, fetch)
    _drop_dead_apparmor_line(root)
    # A config applied before squid was here has its file in /run already: start the proxy now (its conditions
    # make this a no-op without one). Not a refusal when it fails: squid is installed either way, and the
    # doctor's brain-updates says why the unit is down (the link's address absent while its cable is out).
    r = run(["systemctl", "restart", *a.units])
    out = _status_of(a, run, root)
    if r.returncode != 0:
        out["warning"] = f"squid is installed, but the update proxy did not start: {(r.stderr or r.stdout).strip()[-400:]}"
    if warning:
        out["warning"] = "; ".join(x for x in (out.get("warning"), warning) if x)
    return out


SQUID_APPARMOR_LOCAL = Path("etc/apparmor.d/local/usr.sbin.squid")
DEAD_APPARMOR_LINES = ("# swirlgate: the brain's update proxy reads its rendered config", "/run/swirlgate/brain-proxy.conf r,")


def _drop_dead_apparmor_line(root: Path) -> None:
    """An earlier version wrote a line into squid's AppArmor include in case Debian's profile attached. It
    never does: Debian ships it disabled (/etc/apparmor.d/disable/usr.sbin.squid), and it names /usr/sbin/squid
    while the program is squid-gnutls behind the alternatives link, so squid runs unconfined. The proxy is
    confined by its unit's sandbox (packaging/systemd/swirlgate-brain-proxy.service). Take our own two
    lines out again; nothing else."""
    local = root / SQUID_APPARMOR_LOCAL
    try:
        text = local.read_text()
    except OSError:
        return
    kept = [line for line in text.splitlines() if line not in DEAD_APPARMOR_LINES]
    if len(kept) != len(text.splitlines()):
        try:
            local.write_text("\n".join(kept) + ("\n" if kept else ""))
        except OSError:
            pass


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
            raise AddonError(f"apt-get update failed: {(r.stderr or r.stdout).strip()[-800:]}")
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
        _must(run, list(argv), " ".join(argv))
    for u in a.units:
        # Enabled for boot, not started: it runs once a config switches it on (Condition* in the unit).
        _must(run, ["systemctl", "enable", u], f"enabling {u}")
    for t in a.timers:
        _must(run, ["systemctl", "enable", "--now", t], f"enabling {t}")
    return warning


def remove(name: str, run: Run, root: Path = Path("/")) -> dict:
    a = get(name)
    if a.builtin:
        return _remove_builtin(a, run, root)
    for unit in (*a.timers, *a.units):
        run(["systemctl", "disable", "--now", unit])
    _must(run, APT + ["remove", *a.packages], "apt-get remove")
    if a.source:
        for p in (f"etc/apt/sources.list.d/swirlgate-{a.source.name}.sources",
                  f"etc/apt/preferences.d/swirlgate-{a.source.name}",
                  f"usr/share/keyrings/swirlgate-{a.source.name}.gpg"):
            (root / p).unlink(missing_ok=True)
    return status(name, run, root)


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

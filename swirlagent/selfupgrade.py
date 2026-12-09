"""New `swirlagent` versions install by themselves, through unattended-upgrades.

unattended-upgrades installs only from the origins it is told about; Debian's and Ubuntu's defaults name the
distribution's own security archive. swirlagent comes from somewhere else (the project's repository,
http://apt.swirlgate.org, or a deployer's own registry, `tools/publish-deb.sh`), which is not known for sure when
the package is built, so it is read on the box from `apt-cache policy swirlagent` and that source's `release` line
(o=, a=, n=) and `origin` (the site) in `apt-cache policy`. It becomes one `Unattended-Upgrade::Origins-Pattern`
entry in /etc/apt/apt.conf.d/52swirlagent-unattended-upgrades (root 0644).

**Which source**: among the sources that offer any swirlagent version (never /var/lib/dpkg/status), the one apt
would take a newer version from: the highest pin priority, then the highest version on offer (apt lists the
version table highest first, so the first source seen at that priority). Not the candidate's source: an agent
installed from a file that is newer than the registry has no source for its candidate, and the registry that offers
older versions is still where the next one comes from. One entry only: a second origin would widen what
unattended-upgrades installs (every package of that suite).

  - No source offers swirlagent at all (only /var/lib/dpkg/status): no file; the agent doctor says new versions need a
    hand install.
  - That source is the distribution's own archive (o=Debian or o=Ubuntu): no file. An entry for it would turn on every
    update of that suite, not just the security ones the distribution's own policy installs.
  - A value that is not plain text (a comma, a quote, a backslash, a control character), or no site: no file.
Never `Package-Whitelist`: it is global and would stop the OS's security updates.

Written by `swirlagent apply-apt`, by the package's postinst and after every `apt update` (also one that exited
non-zero because a single source failed; `/etc/apt/apt.conf.d/51swirlagent-origin`: the registry catching up is only
known after an update), each as `swirlagent apply-apt --origin-only` where it is not the whole apply-apt."""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable

from . import paths

PACKAGE = "swirlagent"
PROJECT_REPO = "apt.swirlgate.org"   # the documented source (http://, suite stable, component main)
DISTRIBUTIONS = ("debian", "ubuntu")
_VALUE_RE = re.compile(r"^[A-Za-z0-9._~+:/@ -]{1,128}$")
_VERSION_RE = re.compile(r"^\s*(?:\*\*\*)?\s+(\S+)\s+(-?\d+)\s*$")
_SOURCE_RE = re.compile(r"^\s+(-?\d+)\s+(\S.*\S)\s*$")
HEADER = ("// written by swirlagent: new swirlagent versions install by themselves from the source that offers them "
          "(docs/guides/brain.md)\n")


def _policy(*args: str) -> str | None:
    env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    try:        # by its path, as apt's update hook may hand its commands little environment
        p = subprocess.run(["/usr/bin/apt-cache", "policy", *args], capture_output=True, text=True, timeout=60, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def offers(text: str) -> list[tuple[str, int, str]]:
    """`apt-cache policy swirlagent`'s version table: (version, pin priority, source) for every source that offers a
    version, in apt's order (highest version first). /var/lib/dpkg/status is never a source."""
    out, version = [], None
    for line in text.splitlines():
        if line.strip().startswith(("Installed:", "Candidate:")):
            continue
        m = _VERSION_RE.match(line)
        if m:
            version = m.group(1)
            continue
        s = _SOURCE_RE.match(line)
        if s and version is not None and s.group(2) != "/var/lib/dpkg/status":
            out.append((version, int(s.group(1)), s.group(2)))
    return out


def _field(text: str, name: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(name + ":"):
            v = s.split(":", 1)[1].strip()
            return None if v in ("", "(none)") else v
    return None


def installed(text: str) -> str | None:
    return _field(text, "Installed")


def candidate(text: str) -> str | None:
    return _field(text, "Candidate")


def chosen(text: str) -> tuple[str, str] | None:
    """(the source swirlagent's next version comes from, the highest version it offers now), or None: the highest
    pin priority among the sources that offer any version, then the first of them in apt's order."""
    found = offers(text)
    if not found:
        return None
    top = max(p for _, p, _ in found)
    version, _, source = next(o for o in found if o[1] == top)
    return source, version


def package_files(text: str) -> dict[str, dict]:
    """`apt-cache policy`'s Package files: {source as written: {"release": {key: value}, "site": host or None}}."""
    out: dict[str, dict] = {}
    current = None
    for line in text.splitlines():
        if not line.startswith(" ") and line.strip():
            current = None                  # "Package files:", "Pinned packages:"
            continue
        s = _SOURCE_RE.match(line)
        if s and not line.lstrip().startswith(("release ", "origin ")):
            current = s.group(2)
            out[current] = {"release": {}, "site": None}
            continue
        body = line.strip()
        if current is None:
            continue
        if body.startswith("release "):
            for part in body[len("release "):].split(","):
                k, eq, v = part.partition("=")
                if eq:
                    out[current]["release"][k.strip()] = v.strip()
        elif body.startswith("origin "):
            out[current]["site"] = body[len("origin "):].strip() or None
    return out


def pattern(pkg_policy: str, all_policy: str) -> str | None:
    """The Origins-Pattern entry for the source swirlagent's next version comes from, or None (the module's docstring)."""
    pick = chosen(pkg_policy)
    if pick is None:
        return None
    files = package_files(all_policy)
    info = files.get(pick[0])
    if info is None:
        return None
    rel, site = info["release"], info["site"]
    if rel.get("o", "").lower() in DISTRIBUTIONS:
        return None
    keys = []
    if rel.get("o"):
        keys.append(("origin", rel["o"]))
    if rel.get("n"):
        keys.append(("codename", rel["n"]))
    elif rel.get("a"):
        keys.append(("archive", rel["a"]))
    if site:
        keys.append(("site", site))
    # the site is required: without it any other source claiming the same Origin and suite would be trusted too
    if site is None or not any(k in ("codename", "archive") for k, _ in keys):
        return None
    if not all(_VALUE_RE.match(v) for _, v in keys):
        return None
    return ",".join(f"{k}={v}" for k, v in keys)


def source_scheme(pkg_policy: str) -> str | None:
    """`http` or `https`: how the source swirlagent's next version comes from is reached (None: neither, or no
    source). On a direct link it decides which list of the firewall's update proxy must name the source's host: the
    documented source, http://apt.swirlgate.org (PROJECT_REPO), is in the firewall's default update_hosts (plain
    HTTP, its packages are signed), so it needs nothing there; the same host by https:// needs update_https_hosts."""
    pick = chosen(pkg_policy)
    scheme = pick[0].split("://", 1)[0].lower() if pick and "://" in pick[0] else None
    return scheme if scheme in ("http", "https") else None


def render(entry: str, scheme: str | None = None) -> str:
    note = f"// scheme: {scheme}\n" if scheme in ("http", "https") else ""
    return HEADER + note + 'Unattended-Upgrade::Origins-Pattern {\n' + f'        "{entry}";\n' + '};\n'


class PolicyFailed(Exception):
    """apt-cache policy did not answer: nothing is known, so nothing is changed."""


def derive(policy: Callable[..., str | None] | None = None) -> tuple[str | None, str | None]:
    """(the entry or None when no usable source offers swirlagent, its source's scheme). PolicyFailed when apt-cache
    could not be asked."""
    policy = policy or _policy
    pkg = policy(PACKAGE)
    allp = policy()
    if pkg is None or allp is None:
        raise PolicyFailed("apt-cache policy failed")
    return pattern(pkg, allp), source_scheme(pkg)


def apply(write, policy: Callable[..., str | None] | None = None) -> str:
    """Write or remove 52swirlagent-unattended-upgrades (root). Returns "written", "removed", "unchanged" or "failed"
    (apt-cache could not be asked: a transient failure must not turn self-upgrade off)."""
    target = paths.apt_origin_file()
    try:
        entry, scheme = derive(policy)
    except PolicyFailed:
        return "failed"
    if entry is None:
        try:
            target.unlink()
        except FileNotFoundError:
            return "unchanged"
        return "removed"
    text = render(entry, scheme)
    try:
        if target.read_text() == text:
            return "unchanged"
    except OSError:
        pass
    write(target, text)
    return "written"


def scheme_of_file() -> str | None:
    """For the doctor: `http` or `https`, as written beside the entry; None without the file or the note."""
    try:
        text = paths.apt_origin_file().read_text()
    except OSError:
        return None
    m = re.search(r"^// scheme: (https?)$", text, re.M)
    return m.group(1) if m else None


def site_of_file() -> str | None:
    """For the doctor: the site (or origin) the written entry names, None without the file."""
    try:
        text = paths.apt_origin_file().read_text()
    except OSError:
        return None
    m = re.search(r'"([^"]*)"', text)
    if not m:
        return None
    parts = dict(p.split("=", 1) for p in m.group(1).split(",") if "=" in p)
    return parts.get("site") or parts.get("origin")

"""Which add-ons a configuration needs, and which of them the box lacks.

A section that belongs to an add-on (`[suricata]`, `[zeek]`, `[crowdsec]`, `[openvpn]`, `[ups]`, `[unbound]`, `[metrics]`,
`[brain]`, the brain's update proxy; `[backup] target = "nfs"` asks for the NFS client) is accepted by the schema
whether or not the add-on is there. Apply would then fail on the
first one missing, then on the next. This module answers for all of them at once, with the command that
installs each, so `swirlgate validate`, the apply's own check and the console's staging all say the same
complete thing. Where a section is tolerated without its add-on on purpose (a switched-off one renders
nothing), it is not asked.

Asked where a NEW configuration is accepted, never at boot, rollback or reactivate (see `ai.config_errors`).
"""
from __future__ import annotations

from pathlib import Path

# A file the add-on's package puts on the box: its presence is "installed" for a validation, which must not
# run dpkg (the console's sandbox cannot). The AI add-on's marker and squid have their own checks below.
PROBES = {
    "suricata": "usr/bin/suricata",
    "zeek": "opt/zeek/bin/zeekctl",
    "crowdsec": "usr/bin/cscli",
    "openvpn": "usr/sbin/openvpn",
    "ups": "usr/lib/nut/upsd",
    "unbound": "usr/sbin/unbound",
    "metrics": "usr/bin/prometheus-node-exporter",
    "nfs-client": "usr/sbin/mount.nfs",
}

TITLES = {"suricata": "Suricata", "zeek": "Zeek", "crowdsec": "CrowdSec", "openvpn": "OpenVPN", "ups": "UPS",
          "unbound": "Unbound", "metrics": "Prometheus metrics", "nfs-client": "NFS client"}


def install_command(name: str) -> str:
    return f"sudo swirlgate priv addon-install {name}"


DPKG_STATUS = "var/lib/dpkg/status"


def unfinished(name: str, root: Path | str = Path("/")) -> list[str]:
    """The add-on's packages that dpkg lists in a state other than installed (half-configured: a post-install step
    failed; unpacked; and the like), read from dpkg's status file, never by running dpkg. A package that is not
    listed is not "unfinished": the probe file decides for it. An unreadable file says nothing."""
    from swirlgate.addons import REGISTRY
    packages = set(REGISTRY[name].packages)
    out, pkg = [], None
    try:
        text = (Path(root) / DPKG_STATUS).read_text(errors="replace")
    except OSError:
        return []
    for line in text.splitlines():
        if line.startswith("Package: "):
            pkg = line[9:].strip()
        elif line.startswith("Status: ") and pkg in packages:
            want, _, state = line[8:].strip().rpartition(" ")
            # "install ok half-configured"; a removed package ("deinstall ok config-files") has no file left
            if want.startswith("install") and state != "installed":
                out.append(pkg)
    return out


def installed(name: str, root: Path | str = Path("/")) -> bool:
    """Is the add-on `name` on the box at `root`, and are its packages finished? (tests replace this, as they do
    `squid_installed`). A package whose post-install step failed leaves its files in place, so the file alone would
    call it installed while its service cannot be started and every later apt run fails."""
    return (Path(root) / PROBES[name]).exists() and not unfinished(name, root)


def _on(cfg, key: str, needs_enabled: bool) -> bool:
    s = cfg.extra.get(key)
    if not isinstance(s, dict):
        return False
    return bool(s.get("enabled")) if needs_enabled else True


def wanted(cfg) -> list[tuple[str, str]]:
    """(add-on, the config key that asks for it), in the order an administrator installs them."""
    out = []
    if _on(cfg, "suricata", True):
        out.append(("suricata", "suricata"))
    if _on(cfg, "zeek", True):
        out.append(("zeek", "zeek"))
    if _on(cfg, "crowdsec", False):
        out.append(("crowdsec", "crowdsec"))
    if _on(cfg, "openvpn", False):
        out.append(("openvpn", "openvpn"))
    if cfg.backup is not None and cfg.backup.target == "nfs":
        out.append(("nfs-client", "backup.target"))
    if _on(cfg, "ups", True):
        out.append(("ups", "ups"))
    if _on(cfg, "unbound", True):
        out.append(("unbound", "unbound"))
    if _on(cfg, "metrics", True):
        out.append(("metrics", "metrics"))
    return out


def errors(cfg, root: Path | str = Path("/"), running=None) -> list:
    """One ConfigError per add-on the configuration needs and the box lacks, each with its install command.

    `running` (the configuration in effect) exempts what it already asks for and lacks: a box whose Zeek was
    removed after it was applied must still take an unrelated change, and the doctor says what is missing
    there. That holds only for a configuration that differs from the running one. The running file itself (what a
    restore puts on a new box) is judged in full: nothing is being changed, so there is nothing to let through,
    and the question is whether the box can run it. Suricata, OpenVPN, Unbound and the metrics exporters are not
    exempted: apply refuses those on every run anyway."""
    from swirlgate.addons import ai
    from swirlgate.config import ConfigError
    from swirlgate.modules import brain_proxy
    from swirlgate.updates import FINISH_CMD
    out = []
    if cfg.brain is not None and not ai.installed(root):
        out.append(ConfigError("brain", ai.NEEDS_ADDON))
    # a configuration equal to the running one is not "another change": every missing add-on is named
    had = {a for a, _ in wanted(running)} if running is not None and cfg != running else set()
    for addon, key in wanted(cfg):
        if installed(addon, root):
            continue
        if addon in had and addon in ("zeek", "crowdsec"):
            continue
        stuck = unfinished(addon, root)
        if stuck:
            out.append(ConfigError(key, f"needs the {TITLES[addon]} add-on, whose package {', '.join(stuck)} is not "
                                        f"fully installed (its post-install step failed): run {FINISH_CMD}"))
            continue
        out.append(ConfigError(key, f"needs the {TITLES[addon]} add-on, which is not installed: "
                                    f"run {install_command(addon)}"))
    if brain_proxy.enabled(cfg) and not brain_proxy.squid_installed(root) \
            and not (running is not None and brain_proxy.enabled(running)):
        out.append(ConfigError("brain.updates", ai.NEEDS_PROXY))
    return out

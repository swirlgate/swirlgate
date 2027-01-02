"""swirlgate doctor: is this box still hardened the way swirlgate ships it?

Every check reads the running system (through a `root` prefix, so tests use a fake tree) and gives
one line: ok, warn or fail, what it saw, and the fix. Nothing here changes anything. Run it as root:
`sshd -T` and the socket owners need it; without root those checks say so instead of guessing.

fail = a hardening the package installs is not in effect (someone changed it, or it never applied).
warn = something swirlgate cannot fix by itself (firmware Secure Boot, a reboot the owner must choose,
       a passwordless sudo rule an admin added, a port nobody expected).
"""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from swirlgate import (addon_summary, config, module_lock, mounts, ppp_files, private_files, safefs, snapshots, status, sysinfo,
                       updates)
from swirlgate.modules import suricata

SYSCTL_FILE = "usr/lib/sysctl.d/90-swirlgate.conf"
MODPROBE_FILES = ("etc/modprobe.d/swirlgate.conf", "usr/lib/modprobe.d/swirlgate.conf")   # the first there counts
SSHD_DROPIN = "etc/ssh/sshd_config.d/10-swirlgate.conf"
CONFIG_FILE = "etc/swirlgate/swirlgate.toml"
PMACCTD = "usr/sbin/pmacctd"
NETFLOW_UNIT = "swirlgate-netflow.service"
ZEEKCTL = "opt/zeek/bin/zeekctl"      # the Zeek add-on is installed (what swirlgate-zeek.service also asks)
SECURE_BOOT_VAR = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

# What sshd -T must say (lower-case keys and values, as sshd prints them).
SSHD_WANT = {
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "permitemptypasswords": "no",
    "permitrootlogin": "no",
    "x11forwarding": "no",
    "allowtcpforwarding": "no",
    "permittunnel": "no",
    "debianbanner": "no",
}

# Listening sockets a swirlgate box is expected to have: (protocol, port) -> process names allowed.
# A UDP socket with no process is the kernel's own (WireGuard), allowed on any port.
EXPECTED_LISTEN = {
    ("tcp", 22): {"sshd"},
    ("tcp", config.CONSOLE_PORT): {"python3"},
    ("tcp", 53): {"dnsmasq"},
    ("udp", 53): {"dnsmasq"},
    ("udp", 67): {"dnsmasq"},
    ("udp", 68): {"systemd-network"},          # networkd's DHCP client (ss shows the 15-char comm)
    ("udp", 123): {"chronyd"},
    ("udp", 323): {"chronyd"},
    ("tcp", 5053): {"dnscrypt-proxy"},
    ("udp", 5053): {"dnscrypt-proxy"},
    ("udp", 546): {"systemd-network"},         # networkd's DHCPv6 client on a dhcpv6 uplink
    ("udp", 5353): {"avahi-daemon"},           # the [mdns] reflector (avahi is only a Suggests)
    ("udp", 1900): {"miniupnpd"},              # the [upnp] engine: discovery,
    ("tcp", 5000): {"miniupnpd"},              # its description and control port,
    ("udp", 5351): {"miniupnpd"},              # and NAT-PMP / PCP
    ("tcp", 8080): {"crowdsec"},               # CrowdSec's local API (loopback unless [crowdsec] remote)
    ("tcp", 6060): {"crowdsec"},               # its Prometheus metrics, loopback
    # one dnsmasq per [[dns.policy]], on 5301 + its index (at most 8)
    **{(proto, port): {"dnsmasq"} for proto in ("tcp", "udp") for port in range(5301, 5309)},
}

# Local sockets of an add-on's program that are expected on loopback only, on any other address they still warn.
# CrowdSec's newer releases open 6092 for themselves next to the API (8080) and the metrics (6060).
EXPECTED_LOOPBACK = {("tcp", 6092): {"crowdsec"}, ("tcp", 3493): {"upsd"},      # 3493: [ups], NUT's server
                     ("tcp", 5335): {"unbound"}, ("udp", 5335): {"unbound"}}   # the resolver behind dnsmasq ([unbound])

# The two Prometheus exporters, on the addresses [metrics] gives them only: anywhere else they still warn.
METRICS_LISTEN = frozenset({(9100, "prometheus-node"), (10099, "python3")})      # ss shows 15 characters of a name

# The ports dnsmasq itself serves on this box (DNS, DHCP, DHCPv6, one more instance per DNS policy). Any other
# unconnected UDP socket of dnsmasq in the ephemeral range is the source port of a query it forwarded and waits on.
DNSMASQ_PORTS = frozenset({port for (_, port), procs in EXPECTED_LISTEN.items() if "dnsmasq" in procs} | {547})
PORT_RANGE_FILE = "proc/sys/net/ipv4/ip_local_port_range"

Run = Callable[[list[str]], subprocess.CompletedProcess]


# Capability numbers (capabilities(7)) of the ones the table below allows, and the names a finding is told in.
CAP_NAMES = ("chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
             "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
             "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
             "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
             "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
             "checkpoint_restore")


def _caps(*names: str) -> int:
    return sum(1 << CAP_NAMES.index(n) for n in names)


_PPPD = (False, _caps("net_admin", "net_raw"))
_DNSMASQ = (False, _caps("net_bind_service", "net_admin", "net_raw", "setuid", "setgid"))

# The units that read what the network sends, and the most their running process may hold:
# (may it be uid 0, the widest capability bounding set). A name with "*" stands for every running instance.
SANDBOXED_UNITS: dict[str, tuple[bool, int]] = {
    "swirlgate-pppoe.service": _PPPD,
    "swirlgate-pppoe@*.service": _PPPD,
    "swirlgate-dnsmasq.service": _DNSMASQ,
    "swirlgate-dnsmasq-policy@*.service": _DNSMASQ,
    "swirlgate-netflow.service": (False, _caps("net_raw")),
    "swirlgate-mdns.service": (False, _caps("chown", "setgid", "setuid", "sys_chroot")),
    "crowdsec.service": (True, _caps("dac_read_search")),
    "crowdsec-firewall-bouncer.service": (True, _caps("net_admin")),
    "swirlgate-suricata.service": (False, _caps("net_admin", "net_raw")),
    "swirlgate-node-exporter.service": (False, 0),
    "swirlgate-metrics.service": (False, 0),
    "swirlgate-zeek.service": (False, _caps("net_raw")),
    "swirlgate-ups-driver.service": (False, 0),
    "swirlgate-upsd.service": (False, 0),
    "swirlgate-upsmon.service": (False, 0),
    "swirlgate-unbound.service": (False, 0),
    "swirlgate-alert-stamp.service": (False, 0),
    # the brain's agent: it reads text an attacker chooses and acts on a model's answer
    "swirlagent.service": (False, 0),
}
# zeekctl leaves a whole cluster behind and systemd names none of it the main process: every process is read.
EVERY_PROCESS = frozenset({"swirlgate-zeek.service"})

# The short jobs that read what the add-ons or the network wrote, as (may it be root, the widest bounding set). They are
# over before anyone looks, so what is read is the unit as systemd has it loaded, drop-ins included. A template is asked
# for under a made-up instance. The two units that prepare the add-ons' directories are full root on purpose: not here.
SANDBOXED_JOBS: dict[str, tuple[bool, int]] = {
    "swirlgate-logtrim.service": (True, _caps("dac_override", "sys_ptrace")),
    "swirlgate-addon-summary.service": (True, _caps("dac_read_search", "chown")),
    "swirlgate-priv-ro@doctor.service": (True, _caps("dac_read_search", "net_admin", "sys_admin", "sys_ptrace", "setuid",
                                                     "setgid", "setpcap", "kill")),
    "swirlgate-suricata-update.service": (False, 0),
    "swirlgate-backup.service": (True, _caps("dac_override", "fowner", "chown")),        # and see _backup_limits
    "swirlgate-ups-event.service": (False, 0),
    "swirlgate-ups-shutdown.service": (True, _caps("dac_override", "sys_boot")),
    "swirlgate-metrics-snapshot.service": (True, 0),
}
# Jobs that run as the console's user, whom the root helper answers, and must not reach it.
KEPT_FROM_THE_HELPER = frozenset({"swirlgate-ups-event.service"})
HELPER_SOCKETS = ("/run/swirlgate-priv.sock", "/run/swirlgate-priv-ro.sock")


@dataclass(frozen=True)
class Check:
    name: str
    level: str          # "ok" | "warn" | "fail" | "skip"
    detail: str
    fix: str = ""
    # What the check found, as a short stable string: the same finding gives the same key whatever the wording.
    # A check that does not say (empty) is identified by its detail text; see `finding`.
    key: str = ""
    # Set by swirlgate.accepted.mark for a warning the owner has accepted: {"by", "at", "reason"}. The level stays
    # "warn", so a reader that only knows levels sees what it always saw.
    accepted: dict | None = None


def finding(c: Check) -> str:
    """The identity of what `c` found, for accepting a warning: the check's own key when it states one (the sudoers
    entries, the unexpected sockets), else a digest of its detail. Never the fix, which is advice and may be
    reworded; never anything that is not part of the finding."""
    return c.key or hashlib.sha256(c.detail.encode()).hexdigest()[:16]


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except (OSError, UnicodeDecodeError):
        return None


def _run(run: Run, argv: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return run(argv)
    except (OSError, subprocess.SubprocessError):
        return None


def parse_sysctl(text: str) -> dict[str, str]:
    """key = value lines of a sysctl.d file; comments and blanks skipped, '-' prefix dropped."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip().lstrip("-")] = " ".join(value.split())
    return out


# The keys whose other value is a use of the box, not a drift: (what the override allows, who needs that). Overriding one
# is a warning the owner can accept; every other key is a failure.
OWNERS_SYSCTL = {
    "kernel.io_uring_disabled": ("programs may use io_uring, which their system call filters do not see",
                                 "a database, a virtual machine"),
    "kernel.unprivileged_userns_clone": ("programs that are not root may make user namespaces", "rootless containers"),
}


def check_sysctl(root: Path) -> Check:
    text = _read(root / SYSCTL_FILE)
    if text is None:
        return Check("sysctl", "fail", f"/{SYSCTL_FILE} is missing", "reinstall the swirlgate package")
    want = parse_sysctl(text)
    wrong, chosen, absent = {}, {}, []
    for key, value in sorted(want.items()):
        seen = _read(root / "proc/sys" / key.replace(".", "/"))
        if seen is None:
            absent.append(key)          # a key this kernel does not have (yama off, no IPv6)
            continue
        if " ".join(seen.split()) != value:
            (chosen if key in OWNERS_SYSCTL else wrong)[key] = f"{key}={' '.join(seen.split())} (want {value})"
    if wrong:
        return Check("sysctl", "fail", "; ".join([*wrong.values(), *chosen.values()]),
                     "sysctl --system, then look for an override in /etc/sysctl.d/")
    if chosen:
        return Check("sysctl", "warn", "; ".join(f"{what}: {OWNERS_SYSCTL[k][0]}" for k, what in chosen.items()),
                     f"if a program here needs it ({'; '.join(OWNERS_SYSCTL[k][1] for k in chosen)}), accept this warning; "
                     "else take the override out of /etc/sysctl.d/, then: sudo sysctl --system", key="sysctl:" + ",".join(chosen))
    return Check("sysctl", "ok", f"{len(want) - len(absent)} kernel and network settings in effect"
                 + (f"; not available on this kernel: {', '.join(absent)}" if absent else ""))


def check_mounts(root: Path) -> Check:
    """Do the directories that hold data only refuse to run what is written there? Read from /proc/mounts, so a line
    an owner edited in fstab and a unit that is masked both show. A warning: either may be what the owner wants."""
    lacks = mounts.missing(root)
    if lacks is None:
        return Check("mounts", "skip", "none of the mounts swirlgate sets options for is on this box")
    if not lacks:
        return Check("mounts", "ok", f"nothing can be run from swirlgate's data mounts ({','.join(mounts.OPTIONS)})")
    fixes = []
    now = mounts.mounted(root)
    for mp, opts in lacks.items():
        remount = "sudo " + " ".join(mounts.remount_argv(mp, now[mp][1]))
        if mp in mounts.SUBVOLUMES:
            fixes.append(f"add {','.join(opts)} to the options of {mp} in /etc/fstab, then: {remount}")
        elif mp == mounts.SHM:
            fixes.append("sudo systemctl unmask swirlgate-shm.service, then: sudo systemctl enable swirlgate-shm.service "
                         "&& sudo systemctl restart swirlgate-shm.service")
        else:
            fixes.append(remount)
    said = "; ".join(f"{mp} is mounted without {','.join(opts)}" for mp, opts in lacks.items())
    return Check("mounts", "warn", said, "; ".join(fixes),
                 key="mounts:" + ";".join(f"{mp}={','.join(o)}" for mp, o in sorted(lacks.items())))


def refused_modules(text: str) -> list[str]:
    """The modules a modprobe.d file refuses (`install <module> /bin/false`), named as /proc/modules names them. The
    aliases of an address family (net-pf-…) are requests, not modules, and are never in that list."""
    names = [w[1].replace("-", "_") for w in (line.split() for line in text.splitlines())
             if len(w) == 3 and w[0] == "install" and w[2] == "/bin/false"]
    return [n for n in names if not n.startswith("net_pf_")]


def check_modules(root: Path) -> Check:
    """Is a kernel module loaded that swirlgate refuses? One loaded before the package came (or with insmod) stays
    until the next boot. A warning: nothing on the box needs it, but it is not a sign of an attack by itself."""
    text = next((t for t in (_read(root / f) for f in MODPROBE_FILES) if t is not None), None)
    if text is None:
        return Check("modules", "warn", f"/{MODPROBE_FILES[1]} is missing", "reinstall the swirlgate package")
    now = _read(root / "proc/modules")
    if now is None:
        return Check("modules", "skip", "/proc/modules could not be read")
    refused = refused_modules(text)
    there = {line.split()[0] for line in now.splitlines() if line.split()}
    loaded = [m for m in refused if m in there]
    if loaded:
        return Check("modules", "warn", f"loaded, though swirlgate refuses them: {', '.join(loaded)}",
                     f"sudo rmmod {' '.join(loaded)}, or reboot; if you need one, copy /{MODPROBE_FILES[1]} to "
                     "/etc/modprobe.d/ and take its line out there", key="modules:" + ",".join(sorted(loaded)))
    return Check("modules", "ok", f"none of the {len(refused)} refused kernel modules is loaded")


def check_module_lock(root: Path, run: Run) -> Check | None:
    """[system] module_lock against what the kernel does now. None when it is off and the kernel is open, as on every box
    that never used it. "On" is the rendered list: the configuration that was activated last, one on trial too."""
    on, locked = module_lock.switched_on(root), module_lock.locked(root)
    if not on:
        return Check("module-lock", "warn", "off, but the kernel is still locked: it loads no module until the next reboot",
                     "reboot, which opens it, before you plug in a device of a new kind; if it is locked again after that, a "
                     "file in /etc/sysctl.d sets kernel.modules_disabled", key="module-lock:still-locked") if locked else None
    if locked:
        return Check("module-lock", "ok", "the kernel loads no further module until the next reboot")
    r = _run(run, ["systemctl", "show", module_lock.UNIT, "-p", "LoadState,ActiveState,Result,UnitFileState"])
    seen = dict(line.split("=", 1) for line in (r.stdout if r is not None and r.returncode == 0 else "").splitlines() if "=" in line)
    state = ", ".join(dict.fromkeys(v for k in ("LoadState", "UnitFileState", "ActiveState", "Result")
                                    if (v := seen.get(k)) and v not in ("loaded", "success"))) or "state unknown"
    # the boot's own run waits for the network and the add-ons: it needs no fix but time
    fix = ("wait until the unit has run" if seen.get("ActiveState") == "activating" else
           f"journalctl -u {module_lock.UNIT} says why; to close it now: sudo systemctl unmask {module_lock.UNIT}, then: sudo "
           f"systemctl enable {module_lock.UNIT} && sudo systemctl restart {module_lock.UNIT}")
    return Check("module-lock", "warn", f"on, but the kernel still loads modules ({module_lock.UNIT}: {state})", fix,
                 key="module-lock:open")


def check_sshd(root: Path, run: Run, is_root: bool) -> Check:
    if not (root / "usr/sbin/sshd").exists():
        return Check("ssh", "ok", "no SSH server installed")
    if not is_root:
        return Check("ssh", "skip", "sshd -T needs root", "run: sudo swirlgate doctor")
    out = _run(run, ["sshd", "-T"])
    if out is None or out.returncode != 0:
        return Check("ssh", "fail", "sshd -T failed: the config does not parse",
                     "sshd -t shows the error")
    seen = {}
    for line in out.stdout.splitlines():
        key, _, value = line.partition(" ")
        seen[key.lower()] = value.strip().lower()
    wrong = [f"{k} {seen.get(k, '?')}" for k, v in SSHD_WANT.items() if seen.get(k) != v]
    if not wrong:
        return Check("ssh", "ok", "keys only, no root login, no forwarding, no package version in the banner")
    if not (root / SSHD_DROPIN).exists():
        return Check("ssh", "fail", "hardening not installed: " + ", ".join(wrong),
                     "add an admin's SSH key (console: System → SSH keys, or ~/.ssh/authorized_keys), "
                     "then: apt reinstall swirlgate")
    return Check("ssh", "fail", "overridden: " + ", ".join(wrong),
                 "a drop-in sorting before 10-swirlgate.conf (or sshd_config itself) sets these")


def check_updates(root: Path, run: Run) -> Check:
    if not (root / "usr/bin/unattended-upgrade").exists():
        return Check("updates", "fail", "unattended-upgrades is not installed",
                     "apt install unattended-upgrades")
    out = _run(run, ["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"])
    value = ""
    if out is not None and out.returncode == 0:
        value = out.stdout.strip().rpartition(" ")[2].strip('";')
    if value not in ("1", "always"):
        return Check("updates", "fail", f"APT::Periodic::Unattended-Upgrade is {value or 'unset'}",
                     "an apt.conf.d file after 52swirlgate-unattended-upgrades turns it off")
    failed = updates.lists_failed(root)
    if failed:
        return Check("updates", "warn", f"security updates install daily, but the package lists are incomplete: a source failed ({failed})",
                     "fix or remove that source (/etc/apt/sources.list.d), then press Check now on System, Updates")
    return Check("updates", "ok", "security updates install daily (no automatic reboot)")


def check_reboot(root: Path) -> Check:
    marker = root / "run/reboot-required"
    if marker.exists():
        pkgs = (_read(root / "run/reboot-required.pkgs") or "").split()
        return Check("reboot", "warn", "a reboot is needed" + (f" ({', '.join(sorted(set(pkgs)))})" if pkgs else ""),
                     "reboot in a window that suits you; the network is down for about a minute")
    return Check("reboot", "ok", "no reboot pending")


_CYCLE_DROP = re.compile(r"Job (\S+)/start deleted to break ordering cycle")
VERIFY_BOOT = ["systemd-analyze", "verify", "default.target"]


def _dropped_jobs(text: str) -> list[str]:
    """The units whose start systemd dropped to break an ordering cycle, in the order it said so, each once."""
    return list(dict.fromkeys(_CYCLE_DROP.findall(text)))


def check_boot_order(run: Run, is_root: bool) -> Check:
    """Did systemd have to break an ordering cycle? Units that wait for each other in a circle cannot all start in
    order; systemd drops the start of one of them and goes on, and which one it drops differs from boot to boot: at
    one boot a service of little weight, at the next AppArmor's profiles or a mount a service needs. Nothing fails, so
    no other check sees it.

    Two looks. The journal of this boot: what was dropped, which is what the box runs without now. And the units as
    they are on the disk (`systemd-analyze verify default.target` works out the boot's transaction without starting
    anything): what the next boot will meet, also right after a package brought the circle and before any reboot.

    Never `fail`, as the packages check and for its reason: a `fail` opens an incident for the paired brain, and this
    is a fault in how units are written, not an attack."""
    out = _run(run, ["journalctl", "-b", "-t", "systemd", "-q", "--no-pager", "-o", "cat",
                     "-g", "deleted to break ordering cycle"])
    dropped = _dropped_jobs(out.stdout) if out is not None and isinstance(out.stdout, str) else []
    ver = _run(run, VERIFY_BOOT)
    text = "\n".join(t for t in ((ver.stdout, ver.stderr) if ver is not None else ()) if isinstance(t, str))
    ahead = _dropped_jobs(text)
    look = "systemd-analyze verify default.target names the units of the circle"
    mend = ("one of them is ordered before a target that it also waits for: in a unit of your own take that Before= or "
            "After= out (or set DefaultDependencies=no where the unit must not wait for the early boot); in a package's "
            "unit, report it to the package")
    if dropped:
        idle = []
        st = _run(run, ["systemctl", "is-active", *dropped])
        states = st.stdout.split() if st is not None and isinstance(st.stdout, str) else []
        if len(states) == len(dropped):
            idle = [u for u, state in zip(dropped, states) if state != "active"]
        said = (f"this boot had an ordering cycle, and systemd dropped the start of {len(dropped)} "
                f"unit{'s' if len(dropped) != 1 else ''} to break it: {', '.join(dropped)}")
        if idle:
            said += f"; not running now: {', '.join(idle)}"
        now = f"sudo systemctl start {' '.join(idle)} starts what is not running; " if idle else ""
        if ahead:
            return Check("boot-order", "warn", said + "; the next boot will drop one again, not always the same",
                         f"{now}{look}; {mend}; then reboot", key="boot-order:cycle")
        return Check("boot-order", "warn", said + "; the units as they are now have no cycle",
                     f"{now}a reboot at a quiet moment starts everything in order", key="boot-order:this-boot")
    if ahead:
        return Check("boot-order", "warn", "the units have an ordering cycle: at the next boot systemd drops the start of one "
                                           f"of them to break it, not always the same (as they are now: {', '.join(ahead)})",
                     f"{look}; {mend}", key="boot-order:cycle")
    if ver is None or ver.returncode in (126, 127):
        if not is_root:
            return Check("boot-order", "skip", "the journal of this boot needs root, and systemd-analyze is not there",
                         "run: sudo swirlgate doctor")
        return Check("boot-order", "ok", "systemd dropped no job in this boot to break an ordering cycle")
    if not is_root:
        return Check("boot-order", "ok", "the units as they are now have no ordering cycle (what this boot dropped is in "
                                         "the journal, which needs root or the group systemd-journal)")
    return Check("boot-order", "ok", "systemd dropped no job in this boot, and the units as they are now have no ordering cycle")


WATCHDOG_CONF = "/usr/lib/systemd/system.conf.d/50-swirlgate-watchdog.conf"


def check_watchdog(root: Path, run: Run) -> Check:
    """Does anybody feed the box's hardware watchdog? The kernel's own word (`state` in /sys/class/watchdog) counts
    where it has one: `active` is a watchdog that resets the box when nobody feeds it. Otherwise systemd's: a time to
    feed it by and a last time it did. The device node is not looked for alone: the console's doctor has its own /dev."""
    devices = sorted((root / "sys/class/watchdog").glob("watchdog*"))
    if not devices and not (root / "dev/watchdog").exists():
        return Check("watchdog", "skip", "this box has no hardware watchdog: if it hangs, it stays hung until somebody "
                                         "restarts it")
    out = _run(run, ["systemctl", "show", "-p", "RuntimeWatchdogUSec,WatchdogLastPingTimestamp"])
    props = dict(line.split("=", 1) for line in (out.stdout.splitlines() if out else []) if "=" in line)
    wanted, fed = props.get("RuntimeWatchdogUSec", ""), props.get("WatchdogLastPingTimestamp", "")
    by_systemd = wanted not in ("", "0", "infinity") and fed not in ("", "n/a", "0")
    states = {d: (_read(d / "state") or "").strip() for d in devices}
    armed = next((d for d, state in states.items() if state == "active"), None)
    if armed is not None or (by_systemd and not any(states.values())):
        name = (_read(armed / "identity") or "").strip() if armed is not None else ""
        after = (_read(armed / "timeout") or "").strip() if armed is not None else ""
        after = f"{after} s" if after.isdigit() else wanted
        return Check("watchdog", "ok", f"the hardware watchdog{f' ({name})' if name else ''} is fed"
                                       + (f": a box that hangs restarts after {after}" if after else ""))
    why = "systemd is told not to (RuntimeWatchdogSec=0)" if wanted in ("0", "infinity") else "systemd does not reach it"
    return Check("watchdog", "warn", f"this box has a hardware watchdog and nothing feeds it, so a box that hangs stays "
                                     f"hung: {why}",
                 f"see which file sets RuntimeWatchdogSec with systemd-analyze cat-config systemd/system.conf (swirlgate's is "
                 f"{WATCHDOG_CONF}), take out the one that turns it off, then sudo systemctl daemon-reload; if it stays, "
                 "sudo journalctl -b _PID=1 -g watchdog says why", key="watchdog:unfed")


def check_packages(root: Path, run: Run, is_root: bool = False) -> Check:
    """Has dpkg finished every package? A half-configured package (a postinst that failed) makes every later apt run
    fail, while the Updates page would count 0 pending. The detection is the page's own (updates.read_unfinished).

    This check is never `fail`, on purpose: a `fail` becomes a `box.fail` signal for the paired brain
    (swirlagent/signals.py), which opens an incident and a model triage. A package left half-configured is a
    maintenance state, not an attack. A test keeps it so.

    Not read while apt or dpkg is busy: a run in progress passes through these states by design. The lock probe
    needs root, so without root only the apt units' state counts."""
    try:
        b = updates.busy(run, root)
    except (OSError, subprocess.SubprocessError):
        return Check("packages", "skip", "could not tell whether apt is busy")
    if (b["busy"] and is_root) or b["active_units"]:
        return Check("packages", "skip", "apt or dpkg is busy, so the package states are not read now")
    try:
        stuck = updates.read_unfinished(run)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        return Check("packages", "skip", f"dpkg-query could not be read: {e}")
    if not stuck:
        return Check("packages", "ok", "dpkg has finished every package")
    names = updates.describe_unfinished(stuck)
    fix = updates.FINISH_CMD
    half = [p["name"] for p in stuck if p["state"] == "half-installed"]
    if half:
        fix += "; for a half-installed package that does not finish: sudo apt install --reinstall " + " ".join(half)
    return Check("packages", "warn", f"dpkg has not finished: {names}; every update run fails until it is finished", fix)


# The timers the package enables by itself (the list of its postinst): they carry the daily and hourly upkeep.
PACKAGE_TIMERS = ("swirlgate-blocklist.timer", "swirlgate-addon-keys.timer", "swirlgate-backup.timer",
                  "swirlgate-blockfeed.timer", "swirlgate-zeek-intel.timer", "swirlgate-uplink-dns-look.timer",
                  "swirlgate-logtrim.timer", "swirlgate-addon-summary.timer",
                  "swirlgate-notify.timer", "swirlgate-watch.timer", "swirlgate-brain-watch.timer",
                  "swirlgate-cert.timer", "swirlgate-actions-look.timer", "swirlgate-ddns.timer",
                  "swirlgate-canary.timer", "swirlgate-brain-model.timer")


def check_units(run: Run) -> Check:
    """Are swirlgate's own timers masked or disabled? An admin may do that on purpose, and the package upgrade goes on
    past it, but the upkeep the timer carries then does not run. A warning, never a failure: it is a choice or a
    maintenance state, not an attack."""
    masked, off = [], []
    for unit in PACKAGE_TIMERS:
        out = _run(run, ["systemctl", "is-enabled", unit])
        if out is None:
            return Check("units", "skip", "systemctl could not be read")
        state = out.stdout.strip().splitlines()[0] if out.stdout.strip() else ""
        if state.startswith("masked"):
            masked.append(unit)
        elif state == "disabled":
            off.append(unit)
    if not masked and not off:
        return Check("units", "ok", "swirlgate's timers are enabled")
    said = [f"{u} is masked" for u in masked] + [f"{u} is disabled" for u in off]
    fix = "; ".join([f"sudo systemctl unmask {u} (and its .service), then sudo systemctl enable --now {u}" for u in masked]
                    + [f"sudo systemctl enable --now {u}" for u in off])
    return Check("units", "warn", "; ".join(said) + ": what it runs does not run", fix, key="units:" + ",".join(masked + off))


CRON_DIRS = ("cron.d", "cron.hourly", "cron.daily", "cron.weekly", "cron.monthly")
CRON_TWINS = {"apt-compat": "apt-daily", "dpkg": "dpkg-db-backup"}     # the timer of a job that is not named after it


def cron_jobs(root: Path) -> list[str]:
    """The files in cron's directories whose work no systemd timer does. Debian's own (apt, dpkg, e2scrub, logrotate,
    man-db) have a timer beside them, most of the same name. A name cron itself would skip (a dot in it) is no job."""
    units = [root / d for d in ("usr/lib/systemd/system", "etc/systemd/system")]
    out = []
    for d in CRON_DIRS:
        try:
            names = sorted(os.listdir(root / "etc" / d))
        except OSError:
            continue
        out += [f"/etc/{d}/{n}" for n in names if re.fullmatch(r"[A-Za-z0-9_-]+", n)
                and not any((u / f"{CRON_TWINS.get(n, n)}.timer").exists() for u in units)]
    return out


def check_cron(root: Path, run: Run) -> Check:
    """Does cron.service run? That it does is told, never a warning: an owner may use it. Swirlgate does not. Where it
    does not run, a job somebody (or a package) left for it never runs and nothing says so: that is a warning."""
    out = _run(run, ["systemctl", "is-active", "cron.service"])
    if out is None:
        return Check("cron", "skip", "systemctl could not be read")
    if out.stdout.strip() == "active":
        return Check("cron", "ok", "cron.service runs; swirlgate does not need it (its jobs and Debian's are systemd timers). "
                                   "If you do not use it: sudo systemctl disable --now cron.service")
    jobs = cron_jobs(root)
    if jobs:
        return Check("cron", "warn", f"cron.service is not running, and these jobs have no systemd timer: {', '.join(jobs)}",
                     "sudo apt install cron and sudo systemctl enable --now cron.service, or make a systemd timer for the "
                     "job and remove the file; if another cron daemon runs them, accept this warning",
                     key="cron:" + ",".join(jobs))
    return Check("cron", "ok", "cron.service is not running, and no job in /etc/cron.* waits for it")


def edited_not_applied(root: Path) -> bool:
    """/etc's config differs from the last confirmed one while nothing is on trial. Needs root (the confirmed copy is
    root-only); where it cannot be read nothing is claimed."""
    from swirlgate import apply
    paths = apply.Paths(root)
    try:
        return apply.read_state(paths)["state"] != "pending" and apply.edited_in_place(paths)
    except (OSError, ValueError):
        return False


REST_UNIT = "swirlgate-boot-fallback-rest.service"
BOOT_STATE_UNIT = "swirlgate-boot-state.service"
_NONE = subprocess.CompletedProcess([], 1, "", "")


def _rest_unit_gone(run: Run, unsettled: dict) -> str:
    """The sentence that says the unit which starts the add-ons after a boot's settle is not doing it (it failed, or it
    is neither running nor queued a minute after it was asked for), or "" while it works or may still start."""
    out = _run(run, ["systemctl", "is-active", REST_UNIT])
    state = (out.stdout or "").strip() if out is not None else ""
    if state in ("active", "activating", "reloading"):
        return ""
    if state == "failed":
        return "failed"
    at = unsettled.get("at")
    if isinstance(at, int) and not isinstance(at, bool) and time.time() - at > 60:
        return "is not running and has not finished the start (it failed and was dropped, or it never ran)"
    return ""


def check_boot_config(root: Path, run: Run | None = None) -> Check:
    """Does the config in /etc load with this version, and did this boot run it? A config that this version refuses
    is a failure that names the key, its line and the value (the next boot could not bring the network up from it);
    when this boot could not render it, boot-state activated the newest confirmed one from the history it can render,
    or a management network alone, and recorded that in state.json (swirlgate/apply.py). Running on an earlier config
    is a warning; no config at all is a failure: the box has no network configuration."""
    from swirlgate import configcheck
    state: dict = {}
    try:
        state = json.loads((root / "var/lib/swirlgate/state.json").read_text())
        fb, unsettled, on_trial = state.get("boot_fallback"), state.get("unsettled"), state.get("state") == "pending"
    except (OSError, ValueError, AttributeError):
        state, fb, unsettled, on_trial = {}, None, None, False
    running = root / "etc/swirlgate/swirlgate.toml"
    problems: list = []
    notes: list[str] = []
    try:
        text = running.read_text()
    except FileNotFoundError:
        text = None
    except (OSError, UnicodeDecodeError) as e:
        text, problems = None, [configcheck.Problem("", f"the file could not be read: {e}")]
    if text is not None:
        _, problems, notes = configcheck.examine(text)
    if problems:
        shown = "; ".join(p.text() for p in problems[:3]) + (f"; and {len(problems) - 3} more" if len(problems) > 3 else "")
        refused = fb.get("refused") if isinstance(fb, dict) and isinstance(fb.get("refused"), list) else []
        if isinstance(fb, dict) and fb.get("used"):
            skipped = f" (newer ones were refused when activated: {_refused_entry(refused)})" if refused else ""
            ran = f"; a reboot runs the confirmed config {fb['used']} from the history{skipped}"
        elif isinstance(fb, dict) and refused and not isinstance(fb.get("lifeline"), dict):
            ran = f"; every way back was refused when activated ({_refused_entry(refused)}): the box is locked"
        elif isinstance(fb, dict):
            ran = "; no confirmed config in the history can be rendered"
        else:
            ran = ""
        return Check("boot-config", "fail",
                     f"the config in /etc/swirlgate/swirlgate.toml is refused by this version: {shown}{ran}",
                     "correct the value (sudoedit /etc/swirlgate/swirlgate.toml, at the line named above), then run "
                     "sudo swirlgate config repair; or install the swirlgate version that wrote the file")
    stuck = state.get("no_timer") if on_trial else None
    if (stuck or isinstance(unsettled, dict)) and not isinstance(fb, dict):
        from swirlgate import apply
        refusal = apply.not_confirmable(apply.Paths(root), state) if on_trial else None
        if stuck:
            way = ("sudo swirlgate rollback undoes the change and puts the confirmed text back (what it takes out is kept "
                   "under /var/lib/swirlgate/set-aside)")
            return Check("boot-config", "fail",
                         f"a change is on trial and nothing will roll it back by itself: {' '.join(str(stuck).split())[:300]}",
                         way + ("; it cannot be confirmed, apply it again afterwards if it is wanted" if refusal
                                else "; sudo swirlgate confirm keeps it instead"))
        why = " ".join(str(unsettled.get("why") or "no reason recorded").split())[:300]
        if unsettled.get("rest") and run is not None and (gone := _rest_unit_gone(run, unsettled)):
            return Check("boot-config", "fail",
                         f"the add-ons of the confirmed config were not started: {REST_UNIT} {gone}",
                         f"journalctl -u {REST_UNIT} says why; sudo swirlgate-priv boot-fallback-rest starts them now, or "
                         "reboot (/etc/swirlgate/swirlgate.toml holds the confirmed text)")
        if on_trial:
            undone = refusal == apply.NOT_CONFIRMABLE_UNDONE
            return Check("boot-config", "fail",
                         (f"a change on trial was rolled back, but the file in /etc could not be put back: {why}" if undone
                          else f"a change was on trial when the box restarted and it could not be settled: {why}"),
                         ("the confirmed config runs; the change cannot be confirmed. The rollback is tried again every "
                          "minute, up to five times, then a notification says it has stopped; " if undone else
                          "the change cannot be confirmed: this boot never ran it. A rollback is tried again every minute, "
                          "up to five times, then a notification says it has stopped; ")
                         + "sudo swirlgate rollback settles it now (it puts the confirmed text back and keeps what "
                         "it took out under /var/lib/swirlgate/set-aside); then apply the change again if it is wanted")
        return Check("boot-config", "fail",
                     f"the box runs a config that is not the confirmed one: {why}",
                     "sudo swirlgate doctor shows the rest; /etc/swirlgate/swirlgate.toml holds the confirmed text, so the "
                     "next boot runs it; to run it now: sudo swirlgate-priv reactivate (a text a change on trial left in /etc "
                     "is kept under /var/lib/swirlgate/set-aside)")
    if not isinstance(fb, dict):
        from swirlgate import apply
        if on_trial and apply.not_confirmable(apply.Paths(root), state) == apply.NOT_CONFIRMABLE and not (
                run is not None and (_run(run, ["systemctl", "is-active", BOOT_STATE_UNIT]) or _NONE).stdout.strip() in
                ("activating", "reloading")):
            # The state is a trial of an earlier boot and nothing recorded what this boot did with it: the unit that
            # settles it (boot-state) failed or never finished, so /etc and the running config are the trial's text and
            # no timer will roll it back.
            return Check("boot-config", "fail",
                         f"a change from before the restart is still on trial and nothing will roll it back by itself: "
                         f"{BOOT_STATE_UNIT} did not settle it in this boot",
                         f"journalctl -u {BOOT_STATE_UNIT} says why; sudo systemctl restart {BOOT_STATE_UNIT} settles it "
                         "now (the confirmed config is put back and the trial's text is kept under "
                         "/var/lib/swirlgate/set-aside), or sudo swirlgate rollback does the same; it cannot be confirmed, "
                         "apply it again afterwards if it is wanted")
        try:
            bad_copy = apply.confirmed_copy_problem(apply.Paths(root))
        except (OSError, ValueError):
            bad_copy = None
        if bad_copy:
            return Check("boot-config", "fail",
                         f"{bad_copy}, so a rollback cannot go back to it and the box cannot tell its last confirmed config",
                         "the next boot that renders /etc/swirlgate/swirlgate.toml with nothing on trial sets the copy aside "
                         "(/var/lib/swirlgate/set-aside) and replaces it with that file; to do it without a reboot: sudo "
                         "swirlgate apply /etc/swirlgate/swirlgate.toml, then sudo swirlgate confirm")
        if notes:
            return Check("boot-config", "warn",
                         f"the config in /etc holds {len(notes)} value(s) in a form an earlier release took, read as "
                         f"their plain form (first: {notes[0]})",
                         "sudo swirlgate config repair writes the plain form (the file as it is stays in the history); "
                         "the next confirm does too")
        if edited_not_applied(root):
            return Check("boot-config", "warn",
                         "the config in /etc/swirlgate/swirlgate.toml was edited and not applied: it differs from the last "
                         "confirmed config and no change is on trial. A reboot runs the edited file; the services run "
                         "whichever of the two was activated last",
                         "to try the edited file: sudo swirlgate apply /etc/swirlgate/swirlgate.toml, then sudo swirlgate "
                         "confirm within the window; to drop the edit: sudo swirlgate rollback (puts the confirmed text back "
                         "and keeps the edited text in /var/lib/swirlgate/set-aside)")
        return Check("boot-config", "ok", "the config in /etc/swirlgate/swirlgate.toml is the one that runs")
    why = " ".join(str(fb.get("why") or "no reason recorded").split())[:300]
    if "console.cert" in why and isinstance(fb.get("used"), str):
        # [console] tls = "file": the certificate or key could not be read when the boot rendered the config, which
        # happens when the disk they are on is not mounted yet. The version is not the cause.
        return Check("boot-config", "warn",
                     f"the certificate or key file of [console] tls = \"file\" could not be read when this boot "
                     f"rendered the config ({why}); this boot runs the confirmed config {fb['used']} from the history "
                     "instead",
                     "make the files readable at boot: mount the disk they are on before swirlgate starts (a mount "
                     "unit or fstab entry with `x-systemd.before=swirlgate-render.service`), or keep them on the root "
                     "disk; then reboot, or `sudo swirlgate config repair` to end the fallback now")
    refused = fb.get("refused") if isinstance(fb.get("refused"), list) else []
    skipped = f" ({_refused_entry(refused)})" if refused else ""
    # The file may have been corrected since the boot: the first clause says what the boot found, apart from the file.
    now = "; the file in /etc reads with this version now" if text is not None else ""
    if isinstance(fb.get("used"), str):
        last = " ".join(str(fb.get("reactivate_refused") or "").split())[:300]
        tried = f"; the last try to end it (a package install or swirlgate config repair) was refused: {last}" if last else ""
        return Check("boot-config", "warn",
                     f"this boot could not use the config in /etc ({why}){now}; it runs the confirmed config "
                     f"{fb['used']} from the history instead{skipped}{tried}",
                     "install the swirlgate version that wrote the config in /etc, or correct the file and apply it; "
                     "a package install ends the fallback only when the config in /etc then reads, renders and passes "
                     "its checks" + (" (the reason of the last try is above)" if last else ""))
    if isinstance(fb.get("lifeline"), dict):
        return Check("boot-config", "fail",
                     f"this boot could not use the config in /etc ({why}){now} and no confirmed config in the history can be "
                     f"rendered: this boot runs a management network only ({fb['lifeline'].get('where')}, from "
                     f"{fb['lifeline'].get('source')}): the console and SSH answer there and nothing is routed"
                     + (f"; {len(refused)} confirmed config(s) of the history were refused when activated" if refused else ""),
                     "correct the file in /etc (sudo swirlgate config repair names what is wrong) and apply it, or "
                     "install the swirlgate version that wrote the config")
    if refused:
        return Check("boot-config", "fail",
                     f"this boot could not use the config in /etc ({why}){now} and every way back that was tried was refused "
                     f"({_refused_entry(refused)}): "
                     "the box is locked, nothing but the loopback is allowed, the console and SSH do not answer",
                     "on the box's own screen: read the reasons in /var/lib/swirlgate/state.json (boot_fallback.refused) "
                     "and journalctl -u swirlgate-boot-state, fix what refused (usually a package the config needs), "
                     "then reboot; or swirlgate factory-config --mgmt <port> > /etc/swirlgate/swirlgate.toml")
    return Check("boot-config", "fail",
                 f"this boot could not use the config in /etc ({why}){now} and no confirmed config in the history can be "
                 "rendered: the box has no network configuration",
                 "from the console of the box: swirlgate factory-config --mgmt <port> > /etc/swirlgate/swirlgate.toml, "
                 "or install the swirlgate version that wrote the config")


def _refused_entry(refused: list) -> str:
    """The history entry a boot refused first (the newest it tried), with the reason, in one short phrase."""
    first = next((r for r in refused if isinstance(r, dict)), {})
    why = " ".join(str(first.get("why") or "no reason recorded").split())[:100]
    rest = f"; {len(refused) - 1} more refused, state.json has them" if len(refused) > 1 else ""
    return f"the newest entry, {first.get('name')}, was refused when activated: {why}{rest}"


def check_secure_boot(root: Path) -> Check:
    if not (root / "sys/firmware/efi").is_dir():
        return Check("secure-boot", "warn", "booted in legacy BIOS mode",
                     "reinstall in UEFI mode and turn Secure Boot on in the firmware")
    try:
        data = (root / SECURE_BOOT_VAR).read_bytes()
    except OSError:
        data = b""
    if len(data) >= 5 and data[4] == 1:
        return Check("secure-boot", "ok", "on")
    return Check("secure-boot", "warn", "off",
                 "turn Secure Boot on in the firmware; Debian's signed shim and kernel boot with it")


EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFIVARS = "sys/firmware/efi/efivars"


def _efivar(root: Path, name: str) -> bytes | None:
    try:
        return (root / EFIVARS / f"{name}-{EFI_GLOBAL}").read_bytes()[4:]    # efivarfs' 4 attribute bytes
    except OSError:
        return None


def _boot_entry(data: bytes) -> tuple[bool, str]:
    """An EFI load option → (active, the lower-cased loader path, if one can be read). The strings in
    it are UCS-2; the path is found by decoding the whole record, not by walking the device path."""
    active = len(data) >= 4 and bool(int.from_bytes(data[:4], "little") & 1)
    text = data[6:].decode("utf-16-le", "ignore").lower()
    i = text.rfind(".efi")
    j = text.rfind("\\efi\\", 0, i) if i >= 0 else -1
    return active, (text[j:i + 4] if i >= 0 and j >= 0 else "")


def check_boot_entries(root: Path) -> Check:
    """A firmware boot entry that starts GRUB straight, past shim. GRUB is signed by Debian, not by
    Microsoft: with Secure Boot on the firmware refuses it ("Invalid signature"). Some AMI firmware
    adds such an entry by itself, again after it is deleted; it does no harm while it is inactive or
    after the shim entry."""
    if not (root / EFIVARS).is_dir():
        return Check("boot-entries", "skip", "not booted in UEFI mode")
    order_raw, cur_raw = _efivar(root, "BootOrder"), _efivar(root, "BootCurrent")
    if order_raw is None:
        return Check("boot-entries", "skip", "no BootOrder variable")
    order = [int.from_bytes(order_raw[k:k + 2], "little") for k in range(0, len(order_raw) - 1, 2)]
    current = int.from_bytes(cur_raw[:2], "little") if cur_raw and len(cur_raw) >= 2 else None
    entries = {}
    for f in (root / EFIVARS).glob(f"Boot[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]-{EFI_GLOBAL}"):
        data = _efivar(root, f.name[:8])
        if data is not None:
            entries[int(f.name[4:8], 16)] = _boot_entry(data)
    shim = [n for n, (_, path) in entries.items() if path.endswith("shimx64.efi")]
    direct = [n for n, (_, path) in entries.items() if path.endswith("grubx64.efi")]
    if not shim:
        return Check("boot-entries", "skip", "no shim boot entry (not booted the Debian way)")
    fix = "; ".join(f"sudo efibootmgr -b {n:04X} -B" for n in direct) + \
          " — the shim entry stays; Debian's own entry boots through it"
    if current in direct:
        return Check("boot-entries", "warn",
                     f"this boot started GRUB straight (Boot{current:04X}), past shim: with Secure Boot on "
                     "the firmware refuses it (\"Invalid signature\")", fix)
    first_shim = min((order.index(n) for n in shim if n in order), default=len(order))
    ahead = [n for n in direct if entries[n][0] and n in order and order.index(n) < first_shim]
    if ahead:
        return Check("boot-entries", "warn",
                     "a boot entry that starts GRUB straight, past shim, comes before the shim one: "
                     + ", ".join(f"Boot{n:04X}" for n in ahead), fix)
    extra = f" (a direct GRUB entry is there but inactive or later: {', '.join(f'Boot{n:04X}' for n in direct)})" \
        if direct else ""
    return Check("boot-entries", "ok", f"boots through shim{extra}")

APPARMOR_UNIT = "apparmor.service"


def check_apparmor(root: Path, run: Run | None = None) -> Check:
    """AppArmor on in the kernel, and its profiles loaded. The kernel's switch alone says little: the profiles are
    loaded by apparmor.service at each boot, and a boot in which that unit did not start (systemd dropped it to break
    an ordering cycle, or it is masked) leaves every program unconfined while the switch still says Y.

    The list of loaded profiles is root's: where it can be read it decides, and its count is told. Otherwise the
    unit's state, which every user can read."""
    if (_read(root / "sys/module/apparmor/parameters/enabled") or "").strip() != "Y":
        return Check("apparmor", "fail", "disabled", "remove apparmor=0 from the kernel command line")
    out = _run(run, ["systemctl", "show", "-p", "LoadState,ActiveState", APPARMOR_UNIT]) if run is not None else None
    lines = out.stdout.splitlines() if out is not None and isinstance(out.stdout, str) else []
    props = dict(line.split("=", 1) for line in lines if "=" in line)
    load, active = props.get("LoadState", ""), props.get("ActiveState", "")
    state = "masked" if load == "masked" else active
    fix = (f"sudo systemctl start {APPARMOR_UNIT} loads them now (after sudo systemctl unmask {APPARMOR_UNIT} when it is "
           "masked); a program that was started before stays unconfined until it is restarted, so a reboot at a quiet "
           "moment is the whole fix. The boot-order check says whether systemd dropped the unit, and journalctl -b -u "
           "apparmor what else went wrong")
    profiles = _read(root / "sys/kernel/security/apparmor/profiles")
    if profiles is not None:                    # root's view: what is loaded, whatever the unit says
        n = len(profiles.splitlines())
        if n:
            return Check("apparmor", "ok", f"enabled, {n} profile{'s' if n != 1 else ''} loaded")
        return Check("apparmor", "fail", "enabled in the kernel, but no profile is loaded"
                                         + (f" ({APPARMOR_UNIT} is {state})" if state else "") + ": every program runs unconfined",
                     fix, key="apparmor:not-loaded")
    if load == "not-found":
        return Check("apparmor", "warn", f"enabled in the kernel, but nothing loads a profile: there is no {APPARMOR_UNIT} on "
                                         "this box, so every program runs unconfined",
                     "sudo apt-get install apparmor", key="apparmor:no-unit")
    if load == "masked" or (active and active != "active"):
        return Check("apparmor", "fail", f"enabled in the kernel, but the profiles were not loaded in this boot ({APPARMOR_UNIT} "
                                         f"is {state}): every program runs unconfined", fix, key="apparmor:not-loaded")
    if active == "active":
        return Check("apparmor", "ok", "enabled, the profiles were loaded at boot")
    return Check("apparmor", "ok", "enabled")


_SUDO_RUNAS = re.compile(r"(^|[=,:])\s*\([^)]*\)")                 # `(root)`, `(ALL : ALL)` before a command
_SUDO_TAGS = re.compile(r"\s*((?:[A-Z_]+:\s*)*)(.*)", re.S)        # `NOPASSWD: NOEXEC: /usr/bin/id`
_SUDO_COMMAND = re.compile(r"(?:/[^\s*?\[\]!:]*[^\s*?\[\]!:/]|sudoedit)(?:\s(?:[^:\\]|\\.)*)?")


def _sudo_named_commands(rule: str) -> list[str] | None:
    """The commands a sudoers rule lets run without a password, when it names each by its path. None when it does not,
    or cannot be read here with certainty: `ALL`, an alias, a pattern or a directory in the path, a second host list."""
    _, _, spec = _SUDO_RUNAS.sub(r"\1", rule).partition("=")
    free, out = False, []
    for item in re.split(r"(?<!\\),", spec):
        tags, command = _SUDO_TAGS.fullmatch(item).groups()
        for tag in re.findall(r"(NOPASSWD|PASSWD):", tags):         # a tag holds for the commands after it too
            free = tag == "NOPASSWD"
        command = " ".join(command.split())
        if ":" in re.sub(r"\\.", "", command):                      # another host's list, which has tags of its own
            return None
        if free:
            if not _SUDO_COMMAND.fullmatch(command):
                return None
            out.append(command)
    return out or None


def check_sudo(root: Path) -> Check:
    """Passwordless sudo rules. The console needs none (it reaches root through the root helper's socket),
    so swirlgate's own old file is a leftover, not an exception. A rule for named commands is told apart from one that
    makes the account root; what is not certainly the first counts as the second."""
    files = [root / "etc/sudoers"]
    try:
        files += sorted((root / "etc/sudoers.d").iterdir())
    except OSError:
        pass
    if (root / "etc/sudoers.d/swirlgate").exists():
        return Check("sudo", "warn", "/etc/sudoers.d/swirlgate is left over from an older swirlgate",
                     "delete it: the console reaches root through /run/swirlgate-priv.sock now, not sudo",
                     key="leftover:swirlgate")
    found, named = [], []
    for f in files:
        if f.name == "README" or "." in f.name:          # sudo itself skips names with a dot
            continue
        for line in (_read(f) or "").replace("\\\n", " ").splitlines():      # a rule may go on after a `\`
            line = line.strip()
            if line and not line.startswith("#") and "NOPASSWD" in line:
                who, commands = f"{f.name}: {line.split()[0]}", _sudo_named_commands(line)
                if commands is None:
                    found.append(who)
                else:
                    named.append(f"{who} may run {', '.join(commands)}")
    if found or named:
        detail, fix = [], []
        if found:
            detail.append("passwordless sudo: " + ", ".join(found))
            fix.append("anyone with that account's SSH key is root; prefer sudo with a password")
        if named:
            detail.append("passwordless sudo for named commands only: " + "; ".join(named))
            fix.append("anyone with that account's SSH key can run exactly these commands as root, or as the user the rule names: keep the rule "
                       "only if none of them can start a shell or write a file of the caller's choice")
        # The commands are part of the finding: a rule that gains one is a new finding, not the accepted one.
        return Check("sudo", "warn", "; ".join(detail), "; ".join(fix), key="nopasswd:" + ",".join(found + named))
    return Check("sudo", "ok", "no passwordless sudo")


def parse_ss(text: str) -> list[tuple[str, str, int, str | None]]:
    """`ss -H -lntup` lines → (protocol, local address, port, process name or None)."""
    out = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        proto, local = fields[0], fields[4]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        proc = None
        rest = " ".join(fields[5:])
        if 'users:(("' in rest:
            proc = rest.split('users:(("', 1)[1].split('"', 1)[0]
        out.append((proto, addr, int(port), proc))
    return out


def _loopback(addr: str) -> bool:
    """ss's local address ("127.0.0.1", "[::1]", "127.0.0.1%lo") is a loopback one."""
    try:
        return ipaddress.ip_address(addr.strip("[]").split("%", 1)[0]).is_loopback
    except ValueError:
        return False                                # "*" (any address) is not one


def ephemeral_start(root: Path) -> int:
    """First port of the kernel's ephemeral range; 1024 when the file cannot be read (no query socket sits below it,
    and no service port above 1023 is hidden by that choice, since those are listed in DNSMASQ_PORTS)."""
    try:
        return max(1024, int((root / PORT_RANGE_FILE).read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        return 1024


def check_listen(run: Run, is_root: bool, root: Path = Path("/")) -> Check:
    """With the Zeek add-on installed, zeek's own control/broker sockets (zeekctl picks the ports) are
    expected on loopback only; a zeek socket on any other address still warns."""
    if not is_root:
        return Check("listen", "skip", "socket owners need root", "run: sudo swirlgate doctor")
    out = _run(run, ["ss", "-H", "-lntup"])
    if out is None or out.returncode != 0:
        return Check("listen", "warn", "ss failed", "")
    odd = []
    zeek = (root / ZEEKCTL).exists()
    from swirlgate.addons import metrics_status
    exporters = metrics_status.listen(root) or {"addresses": []}
    first_ephemeral = ephemeral_start(root)
    for proto, addr, port, proc in parse_ss(out.stdout):
        if proc is None and proto == "udp":
            continue                                # kernel socket: WireGuard
        if proc == "openvpn" or (proc == "charon-systemd" and port in (500, 4500)):
            continue                                # the VPN add-ons' own ports
        if zeek and proc == "zeek" and _loopback(addr):
            continue                                # zeekctl's control/broker ports, any port
        if proto == "udp" and proc == "dnsmasq" and port >= first_ephemeral and port not in DNSMASQ_PORTS:
            continue                                # a query dnsmasq forwarded and still waits on (`ss -l` lists only unconnected sockets)
        if proto == "udp" and proc == "miniupnpd" and port >= first_ephemeral:
            continue                                # the socket the engine's discovery announcements leave from (a random port per listed network)
        if proto == "tcp" and (port, proc) in METRICS_LISTEN and addr in exporters["addresses"]:
            continue                                # [metrics]: on the listed networks' addresses, nowhere else
        if proc in EXPECTED_LOOPBACK.get((proto, port), ()) and _loopback(addr):
            continue
        allowed = EXPECTED_LISTEN.get((proto, port))
        if allowed is None or proc not in allowed:
            odd.append(f"{proto} {addr}:{port} {proc or '?'}")
    if odd:
        return Check("listen", "warn", "unexpected: " + ", ".join(sorted(set(odd))),
                     "the firewall still decides who reaches these; stop what you do not need",
                     key="sockets:" + ",".join(sorted(set(odd))))
    return Check("listen", "ok", "only swirlgate's own services listen")


def check_netflow(root: Path, run: Run) -> Check:
    """A [netflow] section asks the box for an exporter and for the unit that runs it.

    The exporter is pmacctd. The section is a promise the console shows as configured, and `apply` cannot
    see it broken: restarting a Type=simple unit whose child then exits still reports success. So
    doctor asks the two questions apply does not: is the exporter there, is the unit actually up."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("netflow", "ok", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("netflow", "ok", "the config does not parse (apply refuses it)")
    if cfg.netflow is None:                         # what parse() says, whether or not apply would accept it
        return Check("netflow", "ok", "no flow export configured")
    if not (root / PMACCTD).exists():
        return Check("netflow", "fail", "[netflow] is configured but pmacctd is not installed",
                     f"apt install pmacct — swirlgate depends on it; {NETFLOW_UNIT} fails at every "
                     "start without it")
    state = (_run(run, ["systemctl", "is-active", "--value", NETFLOW_UNIT]) or
             subprocess.CompletedProcess([], 1, "", "")).stdout.strip()
    if state == "activating":
        # the runner exits non-zero when one pmacctd does, and the unit restarts the whole set after
        # RestartSec=10: a feed that is healing itself is not a feed to alarm about.
        return Check("netflow", "warn", f"[netflow] is configured and {NETFLOW_UNIT} is restarting",
                     f"systemctl status {NETFLOW_UNIT}: it comes back on its own within a few seconds; "
                     "if it stays activating, one pmacctd is failing at every start")
    if state != "active":
        return Check("netflow", "fail",
                     f"[netflow] is configured and {NETFLOW_UNIT} is {state or 'unknown'}",
                     f"systemctl status {NETFLOW_UNIT}: it stays down while /run/swirlgate/netflow.json "
                     "is missing, so apply the config first, then read what the unit logged")
    return Check("netflow", "ok", "pmacctd is exporting to the collector")


def _running_units(run: Run, unit: str) -> list[str]:
    """The unit itself, or the running instances of a "name@*.service" pattern."""
    if "*" not in unit:
        return [unit]
    out = _run(run, ["systemctl", "list-units", "--plain", "--no-legend", "--state=active", unit])
    prefix, _, suffix = unit.partition("*")
    names = (line.split()[0] for line in (out.stdout.splitlines() if out else []) if line.split())
    return [n for n in names if n.startswith(prefix) and n.endswith(suffix)]


def _process(root: Path, pid: str) -> tuple[int, str, str, str] | None:
    """(bounding set, NoNewPrivs, effective uid, Seccomp) of a live process; None when it is gone or says less."""
    status = _read(root / "proc" / pid / "status")
    if status is None:
        return None
    fields = {k: v.split() for k, _, v in (line.partition(":") for line in status.splitlines())}
    try:
        return int(fields["CapBnd"][0], 16), fields["NoNewPrivs"][0], fields["Uid"][1], fields["Seccomp"][0]
    except (KeyError, IndexError, ValueError):
        return None


def _unit_pids(root: Path, run: Run, unit: str) -> list[str]:
    """The processes to read for a running unit: its main one, or all of its control group (see EVERY_PROCESS)."""
    prop = "ControlGroup" if unit in EVERY_PROCESS else "MainPID"
    out = _run(run, ["systemctl", "show", "-p", prop, "--value", unit])
    value = out.stdout.strip() if out else ""
    if prop == "MainPID":
        return [value] if value.isdigit() and value != "0" else []
    if not value.startswith("/") or value == "/":       # not running
        return []
    return [pid for f in sorted((root / "sys/fs/cgroup" / value.lstrip("/")).rglob("cgroup.procs"))
            for pid in (_read(f) or "").split()]


def _too_wide(unit: str, bounding: int, allowed: int) -> list[str]:
    extra = bounding & ~allowed
    if not extra:
        return []
    names = [n for i, n in enumerate(CAP_NAMES) if extra >> i & 1]
    more = f" and {len(names) - 4} more" if len(names) > 4 else ""
    return [f"{unit} may use more capabilities than swirlgate gives it ({', '.join(names[:4])}{more})"]


def _job_findings(run: Run, unit: str, root_ok: bool, allowed: int, limits: dict[str, str] | None = None) -> list[str] | None:
    """What is wider than it should be in a unit as systemd has it loaded; None when systemd does not know the unit.
    `limits`: settings of the unit that must have the value given, and with it a system call filter."""
    more = [*limits, "SystemCallFilter"] if limits else []
    out = _run(run, ["systemctl", "show", "-p",
                     ",".join(["LoadState,CapabilityBoundingSet,NoNewPrivileges,User,InaccessiblePaths,PrivatePIDs", *more]), unit])
    props = dict(line.split("=", 1) for line in (out.stdout.splitlines() if out else []) if "=" in line)
    if props.get("LoadState") != "loaded" or "CapabilityBoundingSet" not in props:
        return None
    held = {name.removeprefix("cap_") for name in props["CapabilityBoundingSet"].lower().split()}
    wrong = _too_wide(unit, _caps(*(held & set(CAP_NAMES))), allowed)
    if props.get("NoNewPrivileges") != "yes":
        wrong.append(f"{unit} may gain privileges (NoNewPrivileges is off)")
    if not root_ok and props.get("User", "") in ("", "root", "0"):
        wrong.append(f"{unit} runs as root")
    wrong += [f"{unit} has {key}={props[key]}, not {value}" for key, value in (limits or {}).items() if props.get(key, value) != value]
    if limits and props.get("SystemCallFilter", "set") in ("", "~"):
        wrong.append(f"{unit} has no system call filter")
    if unit in KEPT_FROM_THE_HELPER:
        closed = {p.lstrip("-+") for p in props.get("InaccessiblePaths", "").split()}
        if not closed.issuperset(HELPER_SOCKETS) or props.get("PrivatePIDs") != "yes":
            wrong.append(f"{unit} can reach the root helper")
    return wrong


def _backup_limits(root: Path) -> tuple[int, dict[str, str]]:
    """What the nightly backup may hold beside the packaged unit's set, and the settings it must keep, for the place that
    the applied [backup] names. Not read from the unit's drop-in: one left from another place would excuse itself."""
    from swirlgate import backup
    kind = (backup.applied_id(root) or "").partition(":")[0]
    limits = {"ProtectSystem": "strict"}
    limits |= {} if kind == "nfs" else {"PrivateNetwork": "yes"}
    limits |= {} if kind == "usb" else {"PrivateDevices": "yes"}
    return _caps("sys_admin") if kind in ("usb", "nfs") else 0, limits


def check_sandbox(root: Path, run: Run, pause: Callable[[float], object] = time.sleep) -> Check:
    """Is each running unit of SANDBOXED_UNITS still as narrow as swirlgate ships it? The live process is read, not
    the unit file: a drop-in, a replaced unit and a process left from before an upgrade all show there. A unit that
    is not running is not a finding. The jobs of SANDBOXED_JOBS are read from systemd instead."""
    found, sessions, seen, jobs = [], False, 0, 0
    for pattern, (root_ok, allowed) in SANDBOXED_UNITS.items():
        for unit in _running_units(run, pattern):
            read, waited, wrong = False, False, []
            for pid in _unit_pids(root, run, unit):
                process = _process(root, pid)
                if process is None:                     # gone between the two reads
                    continue
                if not root_ok and process[2] == "0":   # dnsmasq and avahi are root from exec until they drop it
                    if not waited:                      # once a unit, however many processes are read
                        pause(1.0)
                        waited = True
                    process = _process(root, pid) or process
                bounding, no_new, euid, seccomp = process
                read = True
                wrong += _too_wide(unit, bounding, allowed)
                if no_new != "1":
                    wrong.append(f"{unit} may gain privileges (NoNewPrivs 0)")
                if seccomp != "2":
                    wrong.append(f"{unit} has no system call filter")
                if not root_ok and euid == "0":
                    wrong.append(f"{unit} runs as root")
            seen += read
            found += dict.fromkeys(wrong)               # the processes of one unit usually say the same
            sessions = sessions or bool(wrong) and unit.startswith("swirlgate-pppoe")
    for unit, (root_ok, allowed) in SANDBOXED_JOBS.items():
        limits = None
        if unit == "swirlgate-backup.service":
            mounts, limits = _backup_limits(root)
            allowed |= mounts
        wrong = _job_findings(run, unit, root_ok, allowed, limits)
        jobs += wrong is not None
        found += wrong or []
    if found:
        fix = ("a drop-in under /etc/systemd/system/<unit>.d/ overriding swirlgate's unit is the usual cause "
               "(systemctl cat <unit> shows them); after removing it, systemctl daemon-reload && systemctl restart <unit>")
        if sessions:
            fix = ("a PPPoE session started before an upgrade keeps its old limits, because the upgrade leaves the "
                   "connection up: systemctl restart <unit> (the internet connection drops for a few seconds), or wait "
                   "for the next reboot. For anything still listed after that: " + fix)
        return Check("sandbox", "warn", "; ".join(found), fix, key="sandbox:" + ",".join(sorted(found)))
    if not seen and not jobs:
        return Check("sandbox", "skip", "none of the sandboxed services is running")
    return Check("sandbox", "ok", f"{seen} running service(s) and {jobs} background job(s) hold no more than swirlgate "
                                  "gives them")


def check_private_files(root: Path) -> Check:
    """The files that hold the configuration, its history or an address that may carry a token, open to every user of the
    box: an editor or a copy that made the file anew, or a restored archive."""
    wide = private_files.wide(root)
    if wide:
        shown = ", ".join(wide[:3]) + (f" and {len(wide) - 3} more" if len(wide) > 3 else "")
        return Check("private-files", "warn", f"readable by every user of the box: {shown}",
                     "sudo python3 -I -m swirlgate.private_files sets their owner and mode", key="wide:" + ",".join(wide))
    return Check("private-files", "ok", "the configuration and its history are not for every user of the box")


def check_user_names(root: Path) -> Check:
    """A console user whose name the firewall uses for itself (users.RESERVED), made before the name was
    reserved. Signing in is not affected; but such a user's changes read as the firewall's own (`swirlgate`: the
    brain then treats a mode that user set as the firewall's clock, not a person's decision) or are mixed up with the
    firewall's own rows in the audit trail."""
    from swirlgate import users
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not db_file.exists():
        return Check("user-names", "skip", "no console database on this box")
    try:
        conn = safefs.sqlite_ro(db_file)
        try:
            names = sorted(r[0] for r in conn.execute("SELECT username FROM users") if r[0] in users.RESERVED)
        finally:
            conn.close()
    except sqlite3.Error:
        return Check("user-names", "skip", "the console database cannot be read")
    if not names:
        return Check("user-names", "ok", "no console user has a name the firewall uses for itself")
    return Check("user-names", "warn", "console user(s) named like the firewall itself: " + ", ".join(names),
                 "create an admin with another name, sign in as it, and remove "
                 + ", ".join(names) + " on System > Users ("
                 + ("the brain reads a mode that 'swirlgate' sets as the firewall's own change; " if "swirlgate" in names
                    else "") + "in the audit trail that user's rows look like the firewall's own)")


INLINE_DOCS = "docs/guides/suricata.md#what-ips-mode-drops"


def _inline_line(root: Path, now: float | None) -> tuple[str, bool]:
    """What Suricata's inline counters say, for the suricata-ips check: a sentence, and whether it is a warning.

    Dropped packets that no rule explains are packets the stream engine judged invalid; a few are normal, but
    a link that loses one packet in a hundred is one a voice call or a VPN tunnel notices. So the warning is
    the share of the last interval's packets that were dropped for a reason that is not the owner's own rules
    (a rule's drop and the rest of that flow), from Suricata's per-reason counters; an older Suricata gives no
    reasons and the share is then the packets no blocked alert accounts for, said to be an estimate
    (addon_summary.INLINE_WARN_PCT), once the interval holds enough packets for a share to mean anything."""
    import time
    now = time.time() if now is None else now
    sur = addon_summary.read(root / addon_summary.SUMMARY.relative_to("/")).get("suricata")
    view = addon_summary.inline_view(sur, now)
    if view is None:
        return "", False
    line = (f"inline since Suricata started: {view['accepted']} packets passed, {view['blocked']} dropped "
            f"({view['since_pct']}%), {view['rule_blocked']} alerts blocked by a rule")
    pct = view["unexplained_pct"]
    if pct is None:
        return line, False
    why = addon_summary.breakdown_text(view.get("interval_breakdown"))
    note = (f" ({why})" if why else "") if not view["unexplained_estimate"] else \
        " (an estimate: this Suricata does not say why it drops)"
    if view["interval_total"] >= addon_summary.INLINE_MIN_PACKETS and pct > addon_summary.INLINE_WARN_PCT:
        return (f"{pct}% of the last {view['interval_s']} s of packets ({view['interval_total']}) were dropped "
                f"inline without a rule{note}; {line}"), True
    return f"{line}; last {view['interval_s']} s: {pct}% dropped without a rule{note}", False


def check_watched_networks(root: Path) -> Check:
    """Suricata and Zeek inspect the networks their `networks` lists name, each at its device. An inside network
    left out is inspected only where its traffic enters a listed one: what its devices send to the internet and to
    the box passes unread, and the brain gets no alert about it. A warning, since leaving a network out can be
    meant (then it is accepted once)."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("watched-networks", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("watched-networks", "skip", "the config does not parse (apply refuses it)")
    on = [name for name in ("suricata", "zeek") if (cfg.extra.get(name) or {}).get("enabled")]
    if not on:
        return Check("watched-networks", "skip", "[suricata] and [zeek] are off")
    inside = [n.name for n in cfg.networks if n.proto not in ("dhcp", "pppoe") and not n.gateway and n.address]
    missing = {name: [n for n in inside if n not in ((cfg.extra.get(name) or {}).get("networks") or [])] for name in on}
    missing = {name: nets for name, nets in missing.items() if nets}
    if not missing:
        return Check("watched-networks", "ok", f"every inside network is watched ({', '.join(on)})")
    said = "; ".join(f"[{name}] does not watch {', '.join(nets)}" for name, nets in sorted(missing.items()))
    return Check("watched-networks", "warn",
                 f"{said}: what the devices there send to the internet and to the box is not inspected",
                 fix="add the network to the add-on's `networks`, or accept the warning when it is left out on purpose",
                 key=";".join(f"{name}:{','.join(nets)}" for name, nets in sorted(missing.items())))


def check_suricata_ips(root: Path, run: Run, now: float | None = None) -> Check:
    """[suricata] mode = "ips" promises the forwarded traffic is judged on its way through.

    The queue carries `bypass` on purpose: a Suricata that is not listening must not cut the
    house off. The price of that choice is that a down unit is invisible from the traffic's side:
    everything still works, inspected by nothing. So this is a warning and not a failure, and it says
    plainly what is happening. Nothing to check when the box is not inline: ids mode reads a copy and
    a stopped sniffer changes no packet's path."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("suricata-ips", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("suricata-ips", "skip", "the config does not parse (apply refuses it)")
    if not suricata.ips_on(cfg):
        return Check("suricata-ips", "skip", "not inline: [suricata] is off or mode = ids")
    state = (_run(run, ["systemctl", "is-active", "--value", suricata.UNIT]) or
             subprocess.CompletedProcess([], 1, "", "")).stdout.strip()
    if state != "active":
        prep = _run(run, ["systemctl", "is-active", "--value", suricata.PREP_UNIT])
        why = (f"{suricata.PREP_UNIT} failed (it makes Suricata's user and gives it its files): journalctl -u "
               f"{suricata.PREP_UNIT}. " if prep is not None and prep.stdout.strip() == "failed" else "")
        return Check("suricata-ips", "warn",
                     f"IPS is configured but {suricata.UNIT} is {state or 'unknown'}: "
                     "traffic passes uninspected (fail-open)",
                     f"{why}systemctl status {suricata.UNIT}: the queue lets packets through while nothing "
                     "answers it, so the house stays up but nothing is inspected. The unit stays down "
                     "while /run/swirlgate/suricata.yaml is missing — apply the config first")
    line, warned = _inline_line(root, now)
    if warned:
        return Check("suricata-ips", "warn", line,
                     f"Packets the stream engine drops by itself are not rules: see {INLINE_DOCS} for what "
                     "governs them. To find out whether IPS is the cause, set the network back to ids in "
                     "[suricata] (or on the Suricata page) and apply")
    return Check("suricata-ips", "ok", "the forward path is queued to Suricata" + (f"; {line}" if line else ""))


def _set_macs(run: Run, table: str, name: str) -> set[str] | None:
    """The MACs in one nft set (`nft -j list set`), or None when nft could not list it."""
    r = _run(run, ["nft", "-j", "list", "set", *table.split(), name])
    if r is None or r.returncode != 0:
        return None
    try:
        items = json.loads(r.stdout)["nftables"]
        found = next(i["set"] for i in items if isinstance(i, dict) and "set" in i)
    except (ValueError, KeyError, TypeError, StopIteration):
        return None
    out = set()
    for e in found.get("elem", []) if isinstance(found, dict) else []:
        val = e.get("elem", {}).get("val") if isinstance(e, dict) else e
        if isinstance(val, str):
            out.add(val.lower())
    return out


def check_actions_sync(root: Path, run: Run, is_root: bool) -> Check:
    """An isolate_device lives in two sets when the LAN is a bridge of the box's own ports: the inet
    table's act_isolate (traffic through the box) and the bridge table's (traffic between the bridged ports).
    And in a third, the netdev table's, when a network is on one port (the drop towards the device, in that
    device's egress chain). Every writer changes all of them in one nft transaction; a MAC in one and not another
    means the device is only half isolated (or half released), and only releasing and starting the action again
    repairs it. A single-port network whose device exists and has no egress chain leaks towards every isolated
    device on it: that is a fail too. So does a chain that is not bound to that very device (no
    device, another one, or an earlier device of the name). The fix is egress's attach, not an apply (which reloads
    nothing when nothing changed) nor a restart of the firewall unit (it empties the action sets until the actions
    unit loads them again)."""
    from swirlgate import actions, egress
    rendered = root / actions.RENDERED.relative_to("/")
    tables = actions.mac_tables(actions.bridge_table(rendered), actions.netdev_table(rendered))
    ledger_db = root / "var/lib/swirlgate/console/swirlgate.db"
    try:
        has_sets = "set act_isolate {" in rendered.read_text()
    except OSError:
        has_sets = False
    compare = has_sets and ledger_db.exists()
    if len(tables) == 1 and not compare:
        return Check("actions-sync", "skip", "no bridge of the box's own ports and no single-port network: "
                     "isolation lives in one table")
    if not is_root:
        return Check("actions-sync", "skip", "listing the nft sets needs root", "run: sudo swirlgate doctor")
    blocked = None
    if compare:
        # The sets are compared with the ledger itself (a reload that cannot read it loads empty sets), and a
        # ledger that cannot be read is a fail, never an OK
        import time
        fix = ("sudo python3 -m swirlgate.actions load once the console database can be read (the hourly watch "
               "does it and says so), then: sudo swirlgate doctor")
        try:
            conn = safefs.sqlite_ro(ledger_db, actions.LEDGER_WAIT_S)
            conn.row_factory = sqlite3.Row
            try:
                odd = actions.drift(conn, lambda argv, input=None: _run(run, argv)
                                    or subprocess.CompletedProcess(argv, 1, "", ""))
                live = actions.live(conn, time.time())
            finally:
                conn.close()
        except sqlite3.Error as e:
            return Check("actions-sync", "fail", f"the ledger of timed actions cannot be read ({str(e)[-120:]}): "
                         "whether every running isolate and block is in its nft set is not known", fix)
        if odd is None:
            return Check("actions-sync", "fail", "the action sets of table inet swirlgate could not be listed",
                         "apply the config again (swirlgate apply), then: sudo swirlgate doctor")
        if odd:
            return Check("actions-sync", "fail", "the nft sets differ from the ledger of timed actions: "
                         + "; ".join(odd[:8]) + (f" (and {len(odd) - 8} more)" if len(odd) > 8 else ""), fix)
        blocked = f"{sum(1 for a in live if a.kind == actions.BLOCK)} blocked address(es)"
        if pairs := sum(1 for a in live if a.kind == actions.PAIR):
            blocked += f" and {pairs} blocked pair(s)"
    found = {t: _set_macs(run, t, "act_isolate") for t in tables}
    missing = [t for t, macs in found.items() if macs is None]
    if missing:
        return Check("actions-sync", "fail", f"the set act_isolate of table {missing[0]} could not be listed",
                     "apply the config again (swirlgate apply), then: sudo swirlgate doctor")
    every = set().union(*found.values()) if len(tables) > 1 else set()
    odd = []
    for m in sorted(every):
        inside = [t for t in tables if m in found[t]]
        odd += ([f"{m} only in table {inside[0]}"] if len(inside) == 1 else
                [f"{m} not in table {t}" for t in tables if t not in inside])
    if odd:
        return Check("actions-sync", "fail", "isolated devices out of step: " + "; ".join(odd),
                     "swirlgate action release <id> and start it again (swirlgate action list shows the id)")
    if actions.NETDEV_TABLE in tables:
        # A chain of that name is not enough: its device must be the one it is bound to (a chain
        # whose device went away stays, detached, and the box sends to an isolated device there unhindered)
        found_chains = egress.verdicts(path=root / egress.EGRESS.relative_to("/"),
                                       sys_net=root / egress.SYS_NET.relative_to("/"),
                                       bound=root / egress.BOUND.relative_to("/"),
                                       run=lambda argv, input=None: _run(run, argv)
                                       or subprocess.CompletedProcess(argv, 1, "", ""))
        if found_chains is None:
            return Check("actions-sync", "fail", "the egress chains of table netdev swirlgate could not be listed",
                         "apply the config again (swirlgate apply), then: sudo swirlgate doctor")
        words = {"missing": "no egress chain", "detached": "an egress chain without its device",
                 "elsewhere": "an egress chain bound to another device",
                 "stale": "an egress chain not proven to be on the present device of that name (an earlier "
                          "device had it, or no attach recorded it)"}
        lacking = [f"{words[v]} on {d}" for d, v in sorted(found_chains.items()) if v != "bound"]
        if lacking:
            return Check("actions-sync", "fail", "; ".join(lacking)
                         + ": traffic the box routes or sends to an isolated or quarantined device there is not dropped",
                         "sudo python3 -m swirlgate.egress attach (it makes those chains again), then: "
                         "sudo swirlgate doctor")
    where = ("one table" if len(tables) == 1 else "both tables" if len(tables) == 2
             else f"all {len(tables)} tables")
    return Check("actions-sync", "ok", f"{len(found[actions.NFT_TABLE])} isolated device(s), in {where}"
                 + (", every egress chain loaded and bound to its device" if actions.NETDEV_TABLE in tables else "")
                 + ("" if blocked is None else f"; {blocked}; the sets match the ledger"))


def check_ssh_failures(root: Path, now: float | None = None) -> Check:
    """The brain sees failed SSH logins from inside addresses only through the console's read of
    sshd's journal (by the read-only helper, at each of the brain's `events` calls). If the helper's own
    socket refuses every read, nothing else says so. This reads the outcome the console stored."""
    import json
    import time
    cfg_file = root / CONFIG_FILE
    try:
        cfg, _ = config.load(cfg_file) if cfg_file.exists() else (None, None)
    except (OSError, ValueError):
        cfg = None
    if cfg is None or cfg.brain is None:
        return Check("ssh-failures", "skip", "no [brain] configured: nothing reads them")
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not db_file.exists():
        return Check("ssh-failures", "skip", "no console database yet")
    try:
        conn = safefs.sqlite_ro(db_file, 5)
        try:
            row = conn.execute("SELECT value FROM settings WHERE key = 'ssh_failures_status'").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return Check("ssh-failures", "skip", "the console database cannot be read here", "run: sudo swirlgate doctor")
    try:
        st = json.loads(row[0]) if row else None
    except (ValueError, TypeError):
        st = None
    if not isinstance(st, dict):
        return Check("ssh-failures", "skip", "not read yet (the brain's first `events` call reads them)")
    t = time.time() if now is None else now
    ok, err = st.get("ok_at"), st.get("error_at")
    ok = ok if isinstance(ok, int) else None
    err = err if isinstance(err, int) else None
    if err is not None and (ok is None or err > ok):
        since = "never read" if ok is None else f"last read {int((t - ok) // 60)} min ago"
        return Check("ssh-failures", "warn", f"the read of sshd's journal fails ({since}; {st.get('failed', '?')} "
                     f"failure(s), the last {int((t - err) // 60)} min ago: {st.get('error') or 'no reason given'}): "
                     "an inside device brute-forcing the box's SSH is not seen",
                     "journalctl -u 'swirlgate-priv-ro@*' -n 20 (a refusal names the reason); "
                     "sudo swirlgate-priv ssh-failures </dev/null must print JSON")
    return Check("ssh-failures", "ok", f"sshd's journal read {int((t - ok) // 60)} min ago" if ok is not None
                 else "read")


CAPTURE_DOCS = "docs/guides/suricata.md#when-suricata-misses-packets"


def check_suricata_drops(root: Path, now: float | None = None) -> Check:
    """Suricata in ids mode says how many packets its capture missed; a capture that misses packets makes
    alerts go missing and the stream engine's own rules misfire (every later packet of a stream with a hole looks
    out of window). The share is the last hour of the engine's own counters (addon_summary.CAPTURE_WINDOW),
    from the summary the minute timer keeps: no second reader of eve.json. Inline mode (NFQUEUE) has no capture
    counters at all, so this check covers ids mode only; the suricata-ips check reports what the queue dropped."""
    import time
    now = time.time() if now is None else now
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("suricata-drops", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("suricata-drops", "skip", "the config does not parse (apply refuses it)")
    if not cfg.extra.get("suricata", {}).get("enabled"):
        return Check("suricata-drops", "skip", "[suricata] is off")
    if suricata.ips_on(cfg):
        return Check("suricata-drops", "skip",
                     "inline (ips) mode has no capture counters: this check covers ids mode only; "
                     "suricata-ips reports the packets dropped inline")
    sur = addon_summary.read(root / addon_summary.SUMMARY.relative_to("/")).get("suricata")
    view = addon_summary.capture_view(sur, now)
    if view is None:
        return Check("suricata-drops", "skip", "no recent Suricata statistics yet (they come every minute)")
    line = (f"Suricata's capture missed {view['pct']}% of packets ({view['missed']} of {view['packets']}) "
            f"in the last {view['minutes']} min")
    if not view["enough"]:
        return Check("suricata-drops", "ok", f"too few packets in the last {view['minutes']} min to say "
                     f"({view['packets']}; at least {addon_summary.CAPTURE_MIN_PACKETS} are needed)")
    if view["warn"]:
        return Check("suricata-drops", "warn",
                     f"{line}: alerts may be missing, and Suricata's stream rules (if on) misfire on streams "
                     "with holes",
                     "Watch fewer networks, use fewer rule sources, or run IDS on a faster box "
                     f"(docs/explanation/hardware.md says what a box can carry). See {CAPTURE_DOCS}")
    return Check("suricata-drops", "ok", line)


def check_suricata_sources(root: Path) -> Check:
    """Every source `[suricata] sources` names is fetchable.

    A paid source (`et/pro`, any `scwx/*`) needs the code the vendor sold, and the code lives in its
    own root-0600 file, not in the config. When it is not stored the apply leaves that source out of
    what it enables, which is exactly the kind of thing that stays invisible: the ruleset builds, the
    engine runs, and the commercial rules the owner paid for are simply missing. So this warns and
    names the one command that fixes it. Nothing to check when the box names no sources: ET Open alone
    is the default, not a problem."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("suricata-sources", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("suricata-sources", "skip", "the config does not parse (apply refuses it)")
    section = cfg.extra.get("suricata", {})
    # Off first: a box that runs no Suricata must not report "ok, ET Open only".
    if not section.get("enabled"):
        return Check("suricata-sources", "skip", "[suricata] is off: no rules are fetched")
    if "sources" not in section:
        return Check("suricata-sources", "ok", "ET Open only: [suricata] names no rule sources")
    listed = suricata.sources(cfg)
    if not listed:
        # suricata-update with nothing enabled falls back to ET Open, so say that instead of "none".
        return Check("suricata-sources", "ok", "ET Open only: [suricata] sources is empty")
    missing = [n for n in listed if suricata.needs_secret(n)
               and not suricata.secret_path(n, root).is_file()]
    if missing:
        names = ", ".join(missing)
        return Check("suricata-sources", "warn",
                     f"{names} {'needs' if len(missing) == 1 else 'need'} a secret code that is not "
                     "stored: those rules are not in the ruleset",
                     "; ".join(f"swirlgate suricata-source-secret {n}" for n in missing)
                     + " (root), then swirlgate apply")
    return Check("suricata-sources", "ok", "enabled sources: " + (", ".join(listed) or "none"))


SWIRLGATE_KEYS = "/run/swirlgate/ssh/%u.keys"


def check_ssh_keys(root: Path, run: Run, is_root: bool) -> Check:
    """Keys set in the console only work if sshd reads swirlgate's key files (09-swirlgate-keys.conf) and
    the user they are for exists on this box."""
    cfg_file = root / CONFIG_FILE
    try:
        cfg, _ = config.load(cfg_file) if cfg_file.exists() else (None, [])
    except Exception:
        cfg = None
    if cfg is None or not cfg.ssh_keys:
        return Check("ssh-keys", "ok", "no SSH keys set in the console")
    users = sorted({k.user for k in cfg.ssh_keys})
    known = {line.split(":", 1)[0] for line in (_read(root / "etc/passwd") or "").splitlines() if ":" in line}
    missing = [u for u in users if u not in known]
    if not (root / "usr/sbin/sshd").exists():
        return Check("ssh-keys", "warn", "SSH keys are set but no SSH server is installed", "apt install openssh-server")
    if not is_root:
        return Check("ssh-keys", "skip", "sshd -T needs root", "run: sudo swirlgate doctor")
    out = _run(run, ["sshd", "-T"])
    files = ""
    if out is not None and out.returncode == 0:
        files = next((line.partition(" ")[2] for line in out.stdout.splitlines()
                      if line.lower().startswith("authorizedkeysfile ")), "")
    if SWIRLGATE_KEYS not in files.split():
        return Check("ssh-keys", "fail", f"sshd does not read the console's keys (authorizedkeysfile {files or '?'})",
                     "/etc/ssh/sshd_config.d/09-swirlgate-keys.conf is missing, or an earlier file sets "
                     "AuthorizedKeysFile: add " + SWIRLGATE_KEYS + " there")
    if missing:
        return Check("ssh-keys", "warn", "keys for a user this box does not have: " + ", ".join(missing),
                     "create the user, or remove the key under System → SSH keys")
    n = len(cfg.ssh_keys)
    return Check("ssh-keys", "ok", f"{n} key{'s' if n != 1 else ''} for {', '.join(users)}")



def os_timezone(root: Path) -> str | None:
    """The zone this box runs on (modules/timezone.py os_zone)."""
    from swirlgate.modules import timezone
    return timezone.os_zone(root)


def check_timezone(root: Path) -> Check:
    """The clock time rules and log lines run on ([system] timezone, modules/timezone.py).

    The installer pins Etc/UTC, so a box nobody configured has a UTC clock: not broken, but an owner
    who writes "after 22:00" means their own 22:00, and the console cannot know that zone for them.
    """
    cfg_file = root / CONFIG_FILE
    try:
        cfg, _ = config.load(cfg_file) if cfg_file.exists() else (None, [])
    except Exception:
        cfg = None
    zone = os_timezone(root)
    if cfg is not None and cfg.system.timezone:
        if zone == cfg.system.timezone:
            return Check("timezone", "ok", cfg.system.timezone)
        if zone is None:
            # apply sets the zone again only when it can read the running one: say what works
            return Check("timezone", "warn",
                         f"the config says {cfg.system.timezone}; the zone the box runs on cannot be read (no "
                         "/etc/localtime link into zoneinfo, and no /etc/timezone)",
                         f"set it by hand: sudo timedatectl set-timezone {cfg.system.timezone} (apply does not set it "
                         "again while the running zone cannot be read)")
        return Check("timezone", "warn",
                     f"the config says {cfg.system.timezone}, the box runs on {zone or 'nothing'}",
                     "apply the configuration again and confirm it (sudo swirlgate apply /etc/swirlgate/swirlgate.toml, "
                     "then sudo swirlgate confirm): it sets the zone again whenever the box runs on another")
    if zone and zone not in ("UTC", "Etc/UTC"):
        return Check("timezone", "ok", zone)
    return Check("timezone", "warn", "UTC — time rules and logs run on UTC",
                 "set the zone on System → General (or [system] timezone); the box keeps it until you change it")



APT_HISTORY = "var/log/apt/history.log"
FREE_WARN = 0.15            # under this share of the device left free, snapshots are the smaller worry

# apt's own line in /var/log/apt/history.log: `Start-Date: YYYY-MM-DD  HH:MM:SS` (two spaces between date
# and time, so the value is whitespace-normalised before parsing).
APT_DATE_RE = re.compile(r"^Start-Date:\s*(.+)$", re.M)
APT_DATE_FMTS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M")


def parse_apt_history(text: str) -> float | None:
    """The newest Start-Date in an apt history log, as seconds since the epoch, or None when the log
    has no date we can read. A log that does not parse is not a warning: no apt run means nothing
    ran without a snapshot."""
    seen = None
    for line in APT_DATE_RE.findall(text):
        value = " ".join(line.split())          # apt's own double space
        for fmt in APT_DATE_FMTS:
            try:
                stamp = datetime.strptime(value, fmt).timestamp()
            except ValueError:
                continue
            seen = stamp if seen is None else max(seen, stamp)
            break
    return seen


def _not_btrfs(name: str, st: dict) -> Check | None:
    """None when this box has a btrfs root to talk about; a skip otherwise. A box installed without
    the rollback layout is not broken, it just has no OS rollback — so this is a skip, never a warn."""
    fs = st.get("root_fs")
    if fs is None:
        return Check(name, "skip", "root is unknown (findmnt did not answer): no OS rollback")
    if fs["fstype"] != "btrfs":
        return Check(name, "skip", f"root is {fs['fstype']}: no OS rollback")
    return None


def check_btrfs_root(st: dict) -> Check:
    """The rollback story starts with an install that put `/` on btrfs in a subvolume."""
    skip = _not_btrfs("btrfs-root", st)
    if skip:
        return skip
    fs = st["root_fs"]
    if not fs["subvol"] or fs["subvol"] == "/":
        return Check("btrfs-root", "skip", "root is btrfs on the top-level subvolume: no OS rollback",
                     "OS rollback needs an install that puts / on @ and keeps the snapshots separate")
    return Check("btrfs-root", "ok", f"btrfs on {fs['source']} subvolume {fs['subvol']}")


def check_snapshots(root: Path, st: dict, is_root: bool = True) -> Check:
    """Is there a snapshot newer than the last apt run? The upgrade path promises a snapshot before
    it changes the system; if the newest one predates apt's newest transaction, that promise broke
    somewhere — the snapper apt hook is missing, or it failed."""
    skip = _not_btrfs("snapshots", st)
    if skip:
        return skip
    snapper = st.get("snapper") or {}
    if not snapper.get("present"):
        return Check("snapshots", "warn", "apt upgrades are not snapshotted",
                     "snapper -c root create-config /, and the apt hook that takes a "
                     "snapshot before the transaction")
    snaps = st.get("snapshots") or []
    listed = next((e for e in st.get("errors") or [] if e.startswith("snapshots:")), None)
    if listed is not None:
        # snapper could not list them: not the same as "none" (a non-root doctor on a live box
        # would report "no snapshots yet" right after apt had taken one)
        if not is_root:
            return Check("snapshots", "skip", "snapper list needs root", "run: sudo swirlgate doctor")
        return Check("snapshots", "warn", f"the snapshots could not be listed ({listed[len('snapshots: '):]})",
                     "snapper -c root list")
    if not snaps:
        timeline = (snapper.get("config") or {}).get("TIMELINE_CREATE")
        fix = "swirlgate's install takes a snapshot before every apt run; none here: snapper -c root list"
        if timeline == "no":
            fix += " (TIMELINE_CREATE is off, so nothing makes them on its own either)"
        return Check("snapshots", "warn", "no snapshots yet", fix)
    newest = max(snaps, key=lambda s: s["number"])
    stamp = snapshots.parse_time(newest.get("date"))
    if stamp is None:
        return Check("snapshots", "warn",
                     f"the newest snapshot's date is unreadable ({newest['date'] or 'blank'})",
                     "snapper -c root list: its date is what says whether the last upgrade was covered")
    last_apt = parse_apt_history(_read(root / APT_HISTORY) or "")
    count = f"{len(snaps)} snapshot{'s' if len(snaps) != 1 else ''}"
    if last_apt is not None and stamp < last_apt:
        return Check("snapshots", "warn",
                     f"no snapshot after the last apt run ({count}, "
                     f"newest {newest['date']})",
                     "snapper's apt hook is missing or failed: snapper -c root list, then "
                     "journalctl -u snapper")
    return Check("snapshots", "ok", f"{count}, newest {newest['date']}")


def check_snapshot_space(st: dict) -> Check:
    """Snapshots only help while there is room to take one. 15 % of the device is a floor, not a
    target: an upgrade needs room for the new system as well (3-5 GB after a major one)."""
    skip = _not_btrfs("snapshot-space", st)
    if skip:
        return skip
    space = st.get("space")
    if space is None:
        return Check("snapshot-space", "warn", "btrfs did not report its free space",
                     "apt install btrfs-progs, or btrfs filesystem usage -b / to see it by hand")
    total, free = space.get("device_size"), space.get("free")
    if not total or free is None:
        return Check("snapshot-space", "warn", "btrfs did not report its free space",
                     "apt install btrfs-progs, or btrfs filesystem usage -b / to see it by hand")
    pct = free / total
    quotas = ", quotas on" if space.get("quotas") else ", quotas off"
    if pct < FREE_WARN:
        return Check("snapshot-space", "warn",
                     f"{pct * 100:.0f}% of the device free, under {FREE_WARN * 100:.0f}%"
                     f" ({snapshots.fmt_size(free)} of {snapshots.fmt_size(total)}){quotas}",
                     "snapper -c root set-config NUMBER_LIMIT=10 (five pairs), or delete "
                     "a snapshot you do not need"
                     + ("; quotas are off, so snapper's SPACE_LIMIT cannot help you"
                        if not space.get("quotas") else ""))
    return Check("snapshot-space", "ok",
                 f"{pct * 100:.0f}% of the device free ({snapshots.fmt_size(free)} of "
                 f"{snapshots.fmt_size(total)}){quotas}")


def check_geoip(root: Path) -> Check:
    """A [geoip] section promises the country sets are filled, and nothing else notices when
    they are not: a country whose ranges never arrived simply matches nothing, so the traffic the
    admin believes is blocked flows. Doctor asks the one question apply cannot: has the file ever
    downloaded successfully on this box?"""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("geoip", "ok", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("geoip", "ok", "the config does not parse (apply refuses it)")
    if cfg.geoip is None:
        return Check("geoip", "ok", "no country blocking configured")
    from swirlgate import blockfeed, geoip
    rec = blockfeed.read_state(root / geoip.STATE.relative_to("/")).get(geoip.NAME)
    if not isinstance(rec, dict) or "ok" not in rec:
        return Check("geoip", "warn", "[geoip] is configured but the DB-IP Lite file has never "
                                      "downloaded: no country is blocked",
                     "swirlgate-priv blockfeed-update, then swirlgate-priv blockfeed-status: the "
                     "record says why (download.db-ip.com unreachable, no rows for those countries)")
    return Check("geoip", "ok", f"{len(cfg.geoip.countries)} countries, {rec.get('entries', 0)} ranges "
                                f"from {rec.get('source', 'DB-IP Lite')}")


def check_sources(root: Path, run: Run, is_root: bool, now: float | None = None) -> Check:
    """A source that fails keeps its last good copy, so nothing on the box changes on the day it stops updating. This
    names each one that is on and late (sources.late), and each feed whose credential was never stored. A country
    file that never arrived is check_geoip's, which says what follows from it; a paid rule source without its code is
    check_suricata_sources's: neither is named twice."""
    if not is_root:
        return Check("sources", "skip", "the sources' state is root's", "run: sudo swirlgate doctor")
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("sources", "ok", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
        since = cfg_file.stat().st_mtime
    except (OSError, ValueError):
        return Check("sources", "ok", "the config does not parse (apply refuses it)")
    from swirlgate import source_secret, sources
    now = time.time() if now is None else now
    rows = sources.rows(cfg, root, run)
    up = sysinfo.uptime(root)
    settling = up is not None and up < sources.LATE_FLOOR      # a box that was off for days fetches in its first minutes
    said, fixes, keys = [], [], []
    for r in rows:
        what, where = sources.PLACES[r["kind"]]
        if r["secret"] is False:
            if r["kind"] not in source_secret.COMMANDS or not r["on"]:
                continue
            said.append(f"{what} '{r['name']}' has `auth` and no stored credential: it is not fetched")
            fix = f"sudo swirlgate {source_secret.COMMANDS[r['kind']]} {r['name']} ({where})"
        elif not settling and sources.late(r, now, since) and not (r["kind"] == "geoip" and r["updated"] is None):
            when = "has never been fetched" if r["updated"] is None else \
                "has not updated since " + datetime.fromtimestamp(r["updated"]).strftime("%Y-%m-%d %H:%M")
            said.append(f"{what} '{r['name']}' {when}" + (f" ({r['error']})" if r["error"] else ""))
            fix = f"{where}: correct the source or turn it off"
        else:
            continue
        keys.append(f"{r['kind']}/{r['name']}")
        if fix not in fixes:
            fixes.append(fix)
    if said:
        return Check("sources", "warn", "; ".join(said), "; ".join(fixes), key="sources:" + ",".join(sorted(keys)))
    count = sum(1 for r in rows if r["on"] and r["interval"] is not None)
    return Check("sources", "ok", f"{count} sources, none late" if count else "nothing is downloaded on a schedule")


def check_dns_feeds(root: Path) -> Check:
    """A feed's address is the admin's, not ours, and upstream moves them. A box set up before a move still
    has the old url in its [[dns.feed]] and sees only "HTTP 404" in the console: the feed keeps serving from its
    cache, so nothing points the admin to the address that replaced it."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("dns-feeds", "ok", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("dns-feeds", "ok", "the config does not parse (apply refuses it)")
    from swirlgate import blocklist
    moved = [(f, blocklist.moved(f.url)) for f in cfg.dns.feed if blocklist.moved(f.url)]
    if moved:
        return Check("dns-feeds", "warn",
                     "; ".join(f"feed '{f.name}' uses an address that moved upstream" for f, _ in moved),
                     "; ".join(f"use {label}: {new} (Adblock page: delete the feed and add the preset)"
                               for _, (label, new) in moved))
    return Check("dns-feeds", "ok", f"{len(cfg.dns.feed)} feeds, none on a moved address")


def check_crowdsec_console_management(root: Path) -> Check:
    """Whether the CrowdSec Console may write bans and allowlists into this box. It is the owner's
    choice, so this never warns: it says which way the box is, in plain words, so nobody finds out
    from a ban they did not make."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("crowdsec-console", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("crowdsec-console", "skip", "the config does not parse (apply refuses it)")
    section = cfg.extra.get("crowdsec")
    if not isinstance(section, dict):
        return Check("crowdsec-console", "skip", "no [crowdsec] on this box")
    if section.get("console_management") is True:
        return Check("crowdsec-console", "ok", "on: bans sent from the CrowdSec Console (a paid plan "
                                               "sends them) are applied, its own networks excluded")
    return Check("crowdsec-console", "ok", "off: bans sent from the CrowdSec Console are not applied "
                                           "(the bouncer takes only local origins)")


def check_crowdsec(root: Path, run: Run, is_root: bool = False) -> Check:
    """A `[crowdsec]` section promises a bouncer that drops what the engine bans. The bouncer needs a key the local
    API gave it: an install that stopped half-way (the package half-configured, its own setup step never run) leaves
    the vendor's placeholder, and then the unit loops on "access forbidden" while the engine looks well and nothing
    is dropped. Said in order: the add-on is not (fully) installed, the bouncer unit is not active, the bouncer is not
    registered or its file has no real key. A real key with an active unit is the good state whatever name the
    bouncer is registered under (the vendor's own postinst registers one by itself). The last two are read as root
    (the file and the database are root's)."""
    from swirlgate import crowdsec_sync as sync
    from swirlgate.addons import needs
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("crowdsec", "skip", "no config on this box")
    try:
        cfg, errors = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("crowdsec", "skip", "the config does not parse (apply refuses it)")
    if errors or cfg is None:
        return Check("crowdsec", "skip", "the config does not parse (apply refuses it)")
    if not isinstance(cfg.extra.get("crowdsec"), dict):
        return Check("crowdsec", "skip", "no [crowdsec] on this box")
    if not needs.installed("crowdsec", root):
        if needs.unfinished("crowdsec", root):
            return Check("crowdsec", "warn", "[crowdsec] is on but CrowdSec's package is not fully installed",
                         updates.FINISH_CMD + "; then Apply [crowdsec] again")
        return Check("crowdsec", "warn", "[crowdsec] is on but the CrowdSec add-on is not installed",
                     needs.install_command("crowdsec"))
    repair = ("Apply [crowdsec] again; if that does not help: sudo cscli bouncers add " + sync.BOUNCER_NAME +
              " -o raw, put that key in api_key: of " + str(sync.BOUNCER_YAML) + ", then sudo systemctl restart " +
              sync.BOUNCER)
    r = _run(run, ["systemctl", "is-active", sync.BOUNCER])
    state = (r.stdout.strip() if r is not None else "") or "unknown"
    if state != "active":
        return Check("crowdsec", "warn", f"[crowdsec] is on but {sync.BOUNCER} is {state}: nothing is dropped",
                     repair + "; see journalctl -u crowdsec-firewall-bouncer")
    if not is_root:
        return Check("crowdsec", "ok", f"{sync.BOUNCER} is active (its key and registration are read as root)")
    if sync.file_key(root / sync.BOUNCER_YAML.relative_to("/")) is None:
        return Check("crowdsec", "warn", "the bouncer's file has no API key (still the placeholder): the bouncer "
                                         "is refused by the local API and nothing is dropped", repair)
    names = sync.bouncer_names(lambda argv: _run(run, argv) or subprocess.CompletedProcess(argv, 1, "", ""))
    if names is None:
        return Check("crowdsec", "warn", "could not read the CrowdSec bouncer list (cscli bouncers list)",
                     "sudo cscli bouncers list; sudo systemctl status crowdsec")
    if not names:
        return Check("crowdsec", "warn", "the local API has no bouncer registered: the bouncer is refused "
                                         "and nothing is dropped", repair)
    return Check("crowdsec", "ok", f"{sync.BOUNCER} is active and registered")


def check_openvpn(root: Path, run: Run) -> Check:
    """An [openvpn] section promises a server. Apply restarts the unit but cannot see it die a
    second later (a port taken, a missing file), and the certificates run out on their own: 825 days
    for the server, so doctor says so a month ahead."""
    import datetime as dt

    from swirlgate.addons import openvpn_status
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("openvpn", "skip", "no config on this box")
    try:
        st = openvpn_status.status(root, cfg_file, run)
    except (OSError, ValueError, subprocess.SubprocessError):
        return Check("openvpn", "warn", "could not read the OpenVPN state", "")
    if not st["configured"]:
        return Check("openvpn", "skip", "no [openvpn] on this box")
    if not st["running"]:
        return Check("openvpn", "warn", "[openvpn] is configured but the server is not running",
                     "journalctl -u swirlgate-openvpn.service; is the OpenVPN add-on installed?")
    today = dt.date.today()
    for what, when in (("server", st["server_expires"]), ("CA", st["ca_expires"])):
        if when and dt.date.fromisoformat(when) - today < dt.timedelta(days=30):
            return Check("openvpn", "warn", f"the {what} certificate expires on {when}",
                         "renewal is not automatic yet: see docs/guides/openvpn.md")
    issued = sum(1 for c in st["clients"] if c["state"] == "issued")
    return Check("openvpn", "ok", f"running; {issued} client certificate(s), {len(st['connected'])} connected")


def check_ups(root: Path, run: Run) -> Check:
    """With [ups] on, a power cut must be noticed and end in a clean shutdown: the driver, NUT's server and the monitor
    run, the UPS answers with fresh data, and the other machine's server lets the box sign in. Being on battery is no
    finding: the notifications say so."""
    from swirlgate.addons import ups_status
    from swirlgate.modules import ups
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("ups", "skip", "no config on this box")
    try:
        st = ups_status.status(root, cfg_file, run)
    except (OSError, ValueError, subprocess.SubprocessError):
        return Check("ups", "warn", "could not read the UPS's state", "")
    if not st["configured"]:
        return Check("ups", "skip", "no [ups] switched on")
    problems, fixes, keys = [], [], []

    def found(key: str, what: str, fix: str) -> None:
        problems.append(what)
        fixes.append(fix)
        keys.append(key)

    logs = {"driver": "swirlgate-ups-driver", "server": "swirlgate-upsd", "monitor": "swirlgate-upsmon"}
    said = st["ups"]
    # With the UPS on another machine the monitor starts only at an answer it can live with (swirlgate/ups_files.py).
    waits = not st["on_box"] and not st["units"]["monitor"] and bool(said["error"] or said["told_to_stop"])
    if waits and not said["error"]:
        found("told-to-stop", f"the NUT server of {st['target']} still tells its clients to shut down, though the UPS is on "
                              "mains power: the box stays on, and watches the UPS again when the server takes that back",
              "restart the NUT server on that machine")
    down = [logs[k] for k, active in st["units"].items() if not active and not waits]
    if down:
        found("down", f"{', '.join(down)} not running", f"journalctl -u {down[0]}; is the UPS add-on installed?")
    if st["deaf"]:
        found("deaf", f"{', '.join(st['deaf'])} not running: " +
              ("a low battery would not shut the box down" if ups.SHUTDOWN_PATH in st["deaf"] else "no message about the UPS is sent"),
              f"journalctl -u {st['deaf'][0]} -u swirlgate-upsmon, then systemctl restart swirlgate-upsmon.service")
    if said["error"]:
        why = {"stale": "its data is stale: the driver runs but the UPS does not answer it",
               "no-driver": "the driver has no UPS", "unknown-ups": "the server has no UPS of that name",
               "denied": "the server refuses this box", "no-server": "the NUT server cannot be reached",
               "timeout": "the NUT server does not answer"}.get(said["error"], "the reason is in the journal")
        found(said["error"], f"the UPS {st['target']} cannot be read: {why}",
              "check the USB cable and [ups] driver (docs/guides/ups.md)" if st["on_box"]
              else "check [ups] server and name, and that the server listens on its LAN address and lets this box in")
    elif said["replace_battery"]:
        found("battery", "the UPS asks for a new battery", "replace the battery of the UPS")
    if not st["on_box"] and not st["secret_set"]:
        found("no-password", "no password is stored for the NUT server: the box is not signed in, and the server does not "
                             "wait for it before it switches the UPS off", "Add-ons → UPS, or: swirlgate-priv ups-secret")
    elif st["refused"]:
        found("refused", "the NUT server refused the monitor's user or password: the server does not wait for this box "
                         "before it switches the UPS off", "check [ups] user, then Add-ons → UPS, or: swirlgate-priv ups-secret")
    if problems:
        return Check("ups", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)), key="ups:" + ",".join(keys))
    figures = [{"online": "on mains power", "battery": "on battery", "battery-low": "on battery, which is low",
                "off": "the UPS is switched off"}.get(said["state"], "state unknown")]
    if said["charge"] is not None:
        figures.append(f"battery {said['charge']:.0f} %")
    if said["runtime"] is not None:
        figures.append(f"about {int(said['runtime'] // 60)} min")
    return Check("ups", "ok", f"{st['target']}: " + ", ".join(figures))


def _unbound_restricted(cfg) -> list[str]:
    """The restricted uplinks that would not carry Unbound's own queries. The servers an uplink learnt are exempt from the
    restriction (swirlgate/multiwan.py), the name servers of the internet are not."""
    from swirlgate.modules.dhcp import _port_in
    if not config.multiwan_on(cfg):
        return []
    named = {u for r in cfg.multiwan.rule for u in config.multiwan_rule_uplinks(r)
             if r.proto in (None, "udp") and _port_in(r.dest_port, 53)
             and not (r.network or r.host or r.src_mac or r.src_ip or r.dest or r.domains)}
    return [n.name for n in config.uplinks(cfg) if n.restricted and n.name not in named]


def check_unbound(root: Path, run: Run, probe: Callable[[], dict] | None = None) -> Check:
    """[unbound] promises that every name is resolved here and its signature checked. When Unbound does not run or
    cannot reach the name servers, no device resolves anything; when it answers without validating, nothing shows it."""
    from swirlgate.addons import unbound_status
    from swirlgate.modules import unbound
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("unbound", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("unbound", "skip", "the config does not parse (apply refuses it)")
    if not unbound.on(cfg):
        return Check("unbound", "skip", "[unbound] is not on")
    st = unbound_status.status(lambda argv: _run(run, argv) or subprocess.CompletedProcess(argv, 1, "", ""),
                               probe or unbound_status.probe)
    if not st["active"]:
        return Check("unbound", "warn", "[unbound] is on but Unbound is not running: no name outside the box resolves",
                     f"journalctl -u {unbound.UNIT}; is the Unbound add-on installed?", key="unbound:down")
    if not st["answered"]:
        return Check("unbound", "warn", f"Unbound runs, but a signed name got no valid answer: {st['error']}",
                     "Is the uplink up, and is the clock right (timedatectl)? A signature is valid between two dates. If both are "
                     "fine, the provider may intercept or block DNS: dig +norecurse @198.41.0.4 . SOA must be "
                     "answered with the flag aa. Then use DNS over HTTPS instead (the DNS page). If it is, the box's copy of the root "
                     f"key may be wrong: rm {unbound.ANCHOR}; systemctl restart {unbound.UNIT}", key="unbound:no-answer")
    if not st["validating"]:
        return Check("unbound", "warn", f"{st['error']}: DNSSEC is not checked",
                     f"systemctl restart {unbound.UNIT}; journalctl -u {unbound.UNIT}", key="unbound:not-validating")
    stranded = _unbound_restricted(cfg)
    if stranded:
        return Check("unbound", "warn", f"no name resolves while {', '.join(stranded)} is the only uplink: a restricted uplink "
                     "carries what a rule names, and no rule names Unbound's queries",
                     f'add a [[multiwan.rule]] with proto = "udp", dest_port = "53" and {stranded[0]} at the end of its uplink '
                     "list, or let the uplinks' own servers answer (switch Unbound off)", key="unbound:restricted")
    return Check("unbound", "ok", f"running; {unbound_status.NAME} answered and validated in {st['ms']} ms")


def check_metrics(root: Path, run: Run) -> Check:
    """[metrics] promises two exporters on the listed networks' addresses. They have no password, so a listener on
    one of their ports at any other address is as much a finding as one that is missing."""
    from swirlgate.addons import metrics_status, needs
    from swirlgate.metrics import STALE
    from swirlgate.modules import metrics
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("metrics", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("metrics", "skip", "the config does not parse (apply refuses it)")
    if metrics.settings(cfg) is None:
        return Check("metrics", "skip", "no [metrics] on this box, or it is switched off")
    if not needs.installed("metrics", root):
        return Check("metrics", "warn", "[metrics] is on but the Prometheus metrics add-on is not installed completely",
                     f"run {needs.install_command('metrics')}, or switch [metrics] off")
    st = metrics_status.status(root, run)
    if not st["configured"]:
        return Check("metrics", "warn", "[metrics] is on but its files are not rendered", "apply the configuration again")
    down = [f"{u} is {s}" for u, s in st["units"].items() if s != "active"]
    if down:
        return Check("metrics", "warn", "; ".join(down), "journalctl -u " + " -u ".join(st["units"])
                     + ": a port another program holds is the usual cause")
    if st["elsewhere"]:
        return Check("metrics", "warn", "the exporters' ports are also answered at " + ", ".join(st["elsewhere"]),
                     "ss -lntp shows the program; the exporters themselves listen on the [metrics] networks' addresses only",
                     key="metrics:" + ",".join(st["elsewhere"]))
    if st["missing"]:
        return Check("metrics", "warn", "nothing listens on " + ", ".join(st["missing"]),
                     f"systemctl restart {metrics.NODE_UNIT} {metrics.UNIT}")
    if st["snapshot_age"] is None or st["snapshot_age"] > STALE:
        old = "were never collected" if st["snapshot_age"] is None else f"are {st['snapshot_age']} s old"
        return Check("metrics", "warn", f"the firewall's figures {old}: the exporter leaves them out",
                     f"systemctl status {metrics.SNAPSHOT_TIMER}; journalctl -u swirlgate-metrics-snapshot.service",
                     key="metrics:snapshot")
    return Check("metrics", "ok", f"both exporters answer on {len(metrics.listed(cfg))} network(s)")


def check_zeek(root: Path, run: Run, is_root: bool = False) -> Check:
    """A `[zeek]` section that is switched on promises a running cluster. Apply restarts the unit but cannot see it
    stop a minute later, and systemd gives up on a unit that was started too often (three starts in five minutes),
    which no later apply notices. Said in order: the add-on is not (fully) installed, the unit is not active (and
    whether it is the start limit), a cluster node is not running. The nodes are read with zeekctl, which needs root."""
    from swirlgate.addons import needs, zeek_status
    from swirlgate.modules import zeek
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("zeek", "skip", "no config on this box")
    try:
        cfg, errors = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("zeek", "skip", "the config does not parse (apply refuses it)")
    if errors or cfg is None:
        return Check("zeek", "skip", "the config does not parse (apply refuses it)")
    if not cfg.extra.get("zeek", {}).get("enabled"):
        return Check("zeek", "skip", "[zeek] is off on this box")
    if not needs.installed("zeek", root):
        if needs.unfinished("zeek", root):
            return Check("zeek", "warn", "[zeek] is on but Zeek's package is not fully installed", updates.FINISH_CMD)
        return Check("zeek", "warn", "[zeek] is on but the Zeek add-on is not installed", needs.install_command("zeek"))
    r = _run(run, ["systemctl", "is-active", "--value", zeek.UNIT])
    state = (r.stdout.strip() if r is not None else "") or "unknown"
    # zeekctl sources shell from a directory Zeek's user writes: an owner is never told to run it as root
    by_hand = f"sudo -u {zeek_status.USER} {zeek_status.ZEEKCTL} status"
    if state != "active":
        prepare = "swirlgate-zeek-prepare.service"
        p = _run(run, ["systemctl", "show", "--value", "-p", "ActiveState", prepare])
        if p is not None and p.stdout.strip() == "failed":
            # the reason is in that unit's journal, and Zeek's retries may have used up its start limit
            return Check("zeek", "warn", f"[zeek] is on but {prepare}, which Zeek needs first, failed",
                         f"journalctl -u {prepare}; then sudo systemctl reset-failed {zeek.UNIT} && "
                         f"sudo systemctl start {zeek.UNIT}")
        result = _run(run, ["systemctl", "show", "--value", "-p", "Result", zeek.UNIT])
        why = (result.stdout.strip() if result is not None else "")
        if why == "start-limit-hit":
            return Check("zeek", "warn", f"{zeek.UNIT} is {state}: systemd stopped trying after too many starts",
                         f"journalctl -u {zeek.UNIT}; then sudo systemctl reset-failed {zeek.UNIT} && "
                         f"sudo systemctl start {zeek.UNIT}")
        return Check("zeek", "warn", f"[zeek] is on but {zeek.UNIT} is {state}",
                     f"journalctl -u {zeek.UNIT}; sudo systemctl start {zeek.UNIT}")
    if not is_root:
        return Check("zeek", "ok", f"{zeek.UNIT} is active (the nodes are read as root)")
    try:
        nodes = zeek_status.status(run)["nodes"]
    except (OSError, subprocess.SubprocessError):
        return Check("zeek", "warn", "could not read the Zeek nodes", by_hand)
    down = [n["name"] for n in nodes if n["status"] != "running"]
    if not nodes:
        return Check("zeek", "warn", "the unit is active but zeekctl lists no nodes", by_hand)
    if down:
        return Check("zeek", "warn", f"Zeek nodes not running: {', '.join(down)}", f"journalctl -u {zeek.UNIT}")
    return Check("zeek", "ok", f"running; {len(nodes)} node(s)")


def check_ipsec(root: Path, run: Run) -> Check:
    """A [[ipsec]] tunnel promises a running tunnel. The two ways it quietly is not one: its
    pre-shared key was never written (apply skips the tunnel and says so once), or strongSwan is not
    up. doctor says which, and counts what is actually established."""
    from swirlgate.addons import ipsec_status
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("ipsec", "skip", "no config on this box")
    try:
        st = ipsec_status.status(root, cfg_file, run)
    except (OSError, ValueError, subprocess.SubprocessError):
        return Check("ipsec", "warn", "could not read the IPsec state", "")
    if not st["configured"]:
        return Check("ipsec", "skip", "no [[ipsec]] on this box")
    for t in st["tunnels"]:
        if not t["psk"]:
            return Check("ipsec", "warn", f"tunnel {t['name']} has no pre-shared key",
                         f"sudo swirlgate ipsec-psk {t['name']}   (or the console's IPsec page)")
    if not st["running"]:
        return Check("ipsec", "warn", "[[ipsec]] is configured but strongswan.service is not active",
                     "journalctl -u strongswan.service; is the IPsec add-on installed?")
    up = sum(1 for t in st["tunnels"] if t["state"] == "up")
    return Check("ipsec", "ok", f"{len(st['tunnels'])} tunnel(s), {up} up")


def _upnp_config(root: Path, name: str) -> tuple[config.Config | None, Check | None]:
    """The config when [upnp] is in it, else the Check that says why not (skip: nothing to look at)."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return None, Check(name, "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return None, Check(name, "skip", "the config does not parse (apply refuses it)")
    if cfg.upnp is None:
        return None, Check(name, "skip", "no [upnp] on this box")
    return cfg, None


def check_upnp(root: Path) -> Check:
    """[upnp] lets any device on the listed networks open a port to itself from the internet. Nothing is wrong
    with that when it is wanted, so it is a warning that names the networks and counts the open mappings, for
    whoever turned it on to accept (swirlgate.accepted) and for whoever did not to see."""
    from swirlgate import upnp_mappings
    from swirlgate.modules import upnp
    cfg, skip = _upnp_config(root, "upnp")
    if cfg is None:
        return skip
    lease_file = root / upnp.LEASES.relative_to("/")
    try:
        counted = f"{len(upnp_mappings.parse(lease_file.read_text(errors='replace')))} mapping(s) open now"
    except FileNotFoundError:
        counted = "0 mapping(s) open now"
    except OSError:                     # the lease directory is root's: a doctor run by anyone else cannot count
        counted = "the open mappings are counted when doctor runs as root"
    nets = ", ".join(cfg.upnp.networks)
    return Check("upnp", "warn", f"[upnp] is on: any device on {nets} can open a port to itself from the internet; "
                                 f"{counted}",
                 "remove [upnp] (Network, UPnP) if no device needs it; the page lists the open mappings with Remove",
                 key="networks:" + ",".join(cfg.upnp.networks))


def _ipv4_of(run: Run, device: str) -> ipaddress.IPv4Address | None:
    r = _run(run, ["ip", "-4", "-o", "addr", "show", "dev", device])
    for m in re.finditer(r"\binet (\d+\.\d+\.\d+\.\d+)", r.stdout if r is not None and r.returncode == 0 else ""):
        try:
            return ipaddress.IPv4Address(m[1])
        except ValueError:
            continue
    return None


# Addresses nobody on the internet can reach: private, shared (carrier-grade NAT), link-local, loopback.
NOT_PUBLIC = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                       "169.254.0.0/16", "127.0.0.0/8"))


def check_upnp_engine(root: Path, run: Run) -> Check:
    """The engine runs, and the uplink has an address a mapping can be reached through: a private one (a modem
    that does its own NAT, a provider's carrier-grade NAT) makes every mapping useless, and nothing else says so."""
    from swirlgate.modules import upnp
    cfg, skip = _upnp_config(root, "upnp-engine")
    if cfg is None:
        return skip
    state = (_run(run, ["systemctl", "is-active", "--value", upnp.UNIT]) or
             subprocess.CompletedProcess([], 1, "", "")).stdout.strip()
    if state != "active":
        return Check("upnp-engine", "warn", f"[upnp] is configured but {upnp.UNIT} is {state or 'unknown'}",
                     f"journalctl -u {upnp.UNIT}; is /usr/sbin/miniupnpd there (package miniupnpd-nftables, a dependency of swirlgate)? "
                     "The unit stays down while /run/swirlgate/miniupnpd.conf is missing: apply the config first")
    up = upnp.uplink(cfg)
    addr = _ipv4_of(run, up.device) if up is not None else None
    if up is None or addr is None:
        return Check("upnp-engine", "warn", "the uplink has no IPv4 address now: a mapping cannot be reached",
                     "networkctl status; journalctl -u swirlgate-pppoe -u 'swirlgate-pppoe@*'")
    if any(addr in n for n in NOT_PUBLIC):
        return Check("upnp-engine", "warn", f"the uplink's address {addr} is not a public one: mappings cannot be "
                                            "reached from the internet",
                     "the modem or the provider does its own NAT: put the modem in bridge mode, or ask the provider "
                     "for a public address")
    return Check("upnp-engine", "ok", f"{upnp.UNIT} is active and the uplink has the public address {addr}")


def _multiwan_began(root: Path, run: Run) -> int | None:
    """How many seconds ago swirlgate-multiwan.service started, or None when that cannot be told."""
    from swirlgate import multiwan
    r = _run(run, ["systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", multiwan.UNIT])
    up, at = sysinfo.uptime(root), (r.stdout.strip() if r is not None and r.returncode == 0 else "")
    return max(0, up - int(at) // 1_000_000) if up is not None and at.isdigit() and int(at) else None


def check_multiwan(root: Path, run: Run | None = None, now: float | None = None) -> Check:
    """With `[multiwan]` applied: each uplink judged on its own, from the service's state (swirlgate/multiwan.py).
    A warning names every uplink that is down and why; a failure when none is up; a warning when the service is not
    running or its state is old (the figures are then not current), and when the shaper covers some uplinks and not
    others. Quiet without `[multiwan]`."""
    from swirlgate import multiwan_status
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("multiwan", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("multiwan", "skip", "the config does not parse (apply refuses it)")
    if not config.multiwan_on(cfg):
        return Check("multiwan", "skip", "no [multiwan] on this box")
    st = multiwan_status.status(root, (lambda argv: _run(run, argv)) if run is not None else None, now)
    ups = st.get("uplinks") or []
    problems: list[str] = []
    fixes: list[str] = []
    if st.get("running") and not ups and (began := _multiwan_began(root, run)) is not None and began < multiwan_status.FRESH_MIN:
        problems.append(f"not known yet: the service started {began} s ago and has not written the state of the uplinks; it does "
                        "after its first round of probes")
        fixes.append("look again in half a minute; if it still says so: journalctl -u swirlgate-multiwan")
    elif not st["enabled"] or not ups:
        problems.append("the service has not written the state of the uplinks")
        fixes.append("systemctl status swirlgate-multiwan; journalctl -u swirlgate-multiwan")
    elif st.get("running") is False or st["stale"]:
        problems.append("swirlgate-multiwan.service is not running or has stopped writing its state: "
                        "new connections are balanced by the last state it left, and a failing uplink is not noticed")
        fixes.append("systemctl status swirlgate-multiwan; journalctl -u swirlgate-multiwan")
    if st.get("restricted_only"):
        problems.append(f"the box is on its restricted uplink: only the traffic of {st.get('restricted_rules', 0)} rule(s) passes and "
                        "everything else is refused at once; this is not an outage of the firewall, an ordinary uplink is down")
        fixes.append("restricted: check the ordinary uplink (its cable and modem); swirlgate uplinks shows why it is down and which rules still pass")
    named = {u for r in [*cfg.multiwan.rule, *config.multiwan_tunnel_rules(cfg)] for u in config.multiwan_rule_uplinks(r)} \
        | {n.uplink for n in cfg.networks if n.uplink}
    for n in config.uplinks(cfg):
        if n.restricted and n.name not in named:
            problems.append(f"the restricted uplink {n.name} is named by no rule and no pin: it carries nothing, not even when "
                            "the others are down")
            fixes.append("add a [[multiwan.rule]] that lists it as a backup, or take `restricted` off")
    down = [u for u in ups if u["state"] != "up"]
    if ups and len(down) == len(ups):
        return Check("multiwan", "fail", "every uplink is down: " + "; ".join(f"{u['name']} ({u['reason']})" for u in down),
                     "Check the cables and the modems, then the uplinks one by one: swirlgate uplinks; "
                     "journalctl -u swirlgate-pppoe -u 'swirlgate-pppoe@*' -u swirlgate-multiwan")
    if down:
        problems.append("down: " + "; ".join(f"{u['name']} ({u['reason']})" for u in down) + ": new connections use the others")
        fixes.append("swirlgate uplinks shows the probe results; journalctl -u swirlgate-multiwan")
    # The box's own lookups (apt, certificates, dynamic DNS, list downloads) read /etc/resolv.conf. A PPPoE provider's
    # servers there are asked by the main default route, which may be the other uplink: they do not answer it.
    resolv = _read(root / "etc/resolv.conf") or ""
    first = next((ln.split()[1] for ln in resolv.splitlines() if ln.startswith("nameserver") and len(ln.split()) > 1), None)
    if cfg.dhcp and first != "127.0.0.1":
        problems.append(f"the box's own lookups ask {first or 'no server'} (/etc/resolv.conf), not its own resolver: with "
                        "several uplinks a provider's server does not answer a query that leaves by the other one")
        fixes.append("systemctl restart swirlgate-multiwan (it takes /etc/resolv.conf over); journalctl -u swirlgate-multiwan")
    elif not cfg.dhcp:
        problems.append("no DHCP network, so no resolver of the box's own: its lookups ask what /etc/resolv.conf names "
                        f"({first or 'nothing'}), by the best uplink")
        fixes.append("name resolvers that answer from every uplink in /etc/resolv.conf (a public resolver), or add a DHCP network")
    for r in st.get("rules") or []:
        if r.get("state") == "blocking" and r.get("since") and (now or time.time()) - r["since"] > 300:
            problems.append(f"rule {r['name']} has refused its connections for {int(((now or time.time()) - r['since']) // 60)} minutes: "
                            f"its uplink {r['uplink']} is down and the rule says block")
            fixes.append(f"bring {r['uplink']} back, or give the peer's `uplink` a second name if another line will do" if r.get("own")
                         else f"bring {r['uplink']} back, or set fallback = \"any\" on the rule if another line will do")
        elif r.get("state") == "active" and r.get("addresses") == 0 and r.get("since") \
                and (now or time.time()) - r["since"] > 600:
            problems.append(f"rule {r['name']} names domains and its set of addresses is empty: no lookup has gone through "
                            "the box's resolver for them (a device with its own DNS-over-HTTPS, or a dnsmasq built without nftset)")
            fixes.append("point the devices at the box's DNS (block_doh on their zone narrows the others); `dnsmasq --version` lists nftset")
    for later, earlier in config.multiwan_rule_shadows(cfg):
        problems.append(f"rule {later} is never reached: rule {earlier} names the same or less and comes first")
        fixes.append("move the narrower rule up (Network, Multi-WAN) or remove the one that never matches")
    pppoe = [n.name for n in cfg.networks if n.proto == "pppoe"]
    if len(pppoe) > 1:
        from swirlgate import pppoe_secret
        lacking = [n for n in pppoe if not pppoe_secret.is_set(root, n)]
        if lacking:
            problems.append("no PPPoE password is stored for " + ", ".join(lacking) + ": that session cannot dial")
            fixes.extend(f"sudo swirlgate pppoe-password --network {n}" for n in lacking)
    shaped = {cfg.sqm.network} if cfg.sqm is not None else set()
    shaped |= {x.network for x in getattr(cfg.sqm, "also", [])} if cfg.sqm is not None else set()
    names = [n.name for n in config.uplinks(cfg)]
    if shaped and set(names) - shaped:
        problems.append("the shaper (SQM) covers " + ", ".join(sorted(shaped & set(names))) + " but not "
                        + ", ".join(n for n in names if n not in shaped)
                        + ": the unshaped line queues under load, and a speed test spread over both is judged by it")
        fixes.append("add the other uplink's rates under [sqm] (Network, SQM), or leave it unshaped on purpose and accept this")
    if problems:
        # the most important first: an uplink that is down, then a service that is not watching, then the rest
        problems.sort(key=lambda t: 0 if t.startswith(("down:", "the box is on its restricted")) else 1 if ("swirlgate-multiwan.service" in t or "has not written" in t) else 2)
        fixes.sort(key=lambda t: 0 if t.startswith("restricted:") else 1 if t.startswith("swirlgate uplinks") else 2)
        return Check("multiwan", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)),
                     key="multiwan:" + ",".join(sorted(u["name"] for u in down)) + (":stale" if st["stale"] else "")
                     + (":sqm" if shaped and set(names) - shaped else ""))
    return Check("multiwan", "ok", "; ".join(f"{u['name']} up, {u.get('share', 0)}%" for u in ups))


def check_uplink_address(root: Path, run: Run) -> Check:
    """A DHCP uplink takes the first lease it is offered. With its cable in the box's own LAN that is one from the box's
    own DHCP server: the uplink is up, has an address, a gateway and a DNS server, all of them the box itself, and every
    other check is content while nothing reaches the internet. The box's own lease file says it for certain: the lease on
    the uplink is in it, under the uplink's own MAC. A network in front of the box with the range of an inside network
    gives the same overlap with a lease the file does not have. The lease is not refused beforehand ([DHCPv4] DenyList=):
    the uplink would then only have no address, with nothing to say why."""
    try:
        cfg, _ = config.load(root / CONFIG_FILE)
    except (OSError, ValueError):
        return Check("uplink-address", "skip", "no config on this box that parses")
    ups = [n for n in config.uplinks(cfg) if n.proto == "dhcp"]
    if not ups:
        return Check("uplink-address", "skip", "no uplink takes its address by DHCP")
    outside = {n.name for n in config.uplinks(cfg)}
    inside = [n for n in cfg.networks if n.name not in outside and n.interface is not None]
    given = {(lease.mac, lease.ip): lease.network for lease in status.leases(root, cfg)}
    looped, shared, fine = [], [], []
    for up in ups:
        addr = _ipv4_of(run, up.device)
        if addr is None:
            continue
        mac = (_read(root / "sys/class/net" / up.device / "address") or "").strip().lower()
        same = next((n for n in inside if addr in n.interface.network), None)
        if (mac, str(addr)) in given:
            looped.append(f"uplink {up.name} got its address {addr} from this box's own DHCP server: "
                          f"{up.device} is plugged into the box's own network {given[mac, str(addr)] or 'inside'}")
        elif same is not None:
            shared.append(f"uplink {up.name}'s address {addr} lies in the box's own network {same.name} "
                          f"({same.interface.network})")
        else:
            fine.append(f"{up.name} {addr}")
    if looped:
        return Check("uplink-address", "fail", "; ".join(looped + shared),
                     "put that cable into the modem or the provider's box, not into a switch or a port of the inside network")
    if shared:
        return Check("uplink-address", "warn", "; ".join(shared),
                     "the network in front of the box uses the same range, so part of it cannot be reached: give the inside "
                     "network another one (Network, Interfaces); or the uplink's cable is in the inside network: put it into the modem")
    return Check("uplink-address", "ok", "; ".join(fine) + ": outside the box's own networks" if fine
                 else "no DHCP uplink has an address now")


def check_dns_servers(root: Path, run: Run | None = None) -> Check:
    """With no [dns] upstream, no DoH and no Unbound, the box's DNS forwards to the servers the uplink learnt
    (swirlgate/uplink_dns.py). An uplink that is down, or a DHCP server or ISP that hands out none,
    leaves dnsmasq with nobody to ask: every name outside the box's own fails, and nothing else says why."""
    from swirlgate import uplink_dns
    from swirlgate.modules import unbound
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("dns-servers", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("dns-servers", "skip", "the config does not parse (apply refuses it)")
    if not cfg.dhcp:
        return Check("dns-servers", "skip", "no DHCP network, so no DNS forwarder on this box")
    if cfg.dns.doh:
        return _check_doh_servers(cfg, run)
    if unbound.on(cfg):
        return Check("dns-servers", "ok", "Unbound: the box asks the name servers itself (check unbound)")
    if cfg.dns.upstream:
        return Check("dns-servers", "ok", "[dns] upstream: " + " ".join(cfg.dns.upstream))
    if config.multiwan_on(cfg):
        return _check_uplink_servers(cfg, root, uplink_dns)
    text = _read(root / uplink_dns.OUT.relative_to("/")) or ""
    found = [ln.split()[1] for ln in text.splitlines() if ln.startswith("nameserver ")]
    if found:
        return Check("dns-servers", "ok", "learnt from the uplink: " + " ".join(found))
    if held := uplink_dns.servers(root):
        return Check("dns-servers", "warn", f"the resolver was not given the servers the uplink learnt ({' '.join(held)}): the "
                                            f"file it reads ({uplink_dns.OUT}) is older, and names outside the box do not resolve",
                     "it is written again within a minute (swirlgate-uplink-dns-look.timer), or at once by "
                     "python3 -m swirlgate.uplink_dns (as root)")
    return Check("dns-servers", "warn", "[dns] upstream is empty and the uplink has learnt no DNS server: "
                                        "names outside the box do not resolve",
                 "set [dns] upstream (the DNS page), or bring the uplink up: networkctl status, "
                 "journalctl -u swirlgate-pppoe -u 'swirlgate-pppoe@*'")


def _check_uplink_servers(cfg, root: Path, uplink_dns) -> Check:
    """Several uplinks: every server is asked through the uplink it was learnt on, so each uplink needs its own. One that
    learnt none leaves the names that would have gone through it to the others' servers only while they answer."""
    text = _read(root / uplink_dns.SERVERS.relative_to("/"))
    if text is None:
        held = uplink_dns.per_uplink(root)
        if held:
            return Check("dns-servers", "warn", "the per-uplink DNS servers file (" + str(uplink_dns.SERVERS) + ") is missing, "
                         "though the uplinks hold servers: the resolver keeps the servers it had until it restarts, then "
                         "has none", "python3 -m swirlgate.uplink_dns (as root) writes it again; systemctl restart swirlgate-multiwan")
        text = ""
    by_dev: dict[str, list[str]] = {}
    for ln in text.splitlines():
        if ln.startswith("server=") and "@" in ln:
            addr, _, dev = ln[len("server="):].partition("@")
            by_dev.setdefault(dev, []).append(addr)
    names = {n.device: n.name for n in config.uplinks(cfg)}
    # what the uplinks' own files hold against what the file dnsmasq reads carries: a server the resolver was not given
    held: dict[str, list[str]] = {}
    for dev, addr in uplink_dns.per_uplink(root):
        if dev in names and addr not in held.setdefault(dev, []):
            held[dev].append(addr)
    behind = {dev: [a for a in addrs if a not in by_dev.get(dev, [])] for dev, addrs in held.items()}
    behind = {dev: a for dev, a in behind.items() if a}
    if behind:
        said = "; ".join(f"{names[dev]}'s servers ({' '.join(a)})" for dev, a in behind.items())
        return Check("dns-servers", "warn", f"the resolver was not given {said}: the file it reads "
                     f"({uplink_dns.SERVERS}) is older than what the uplinks learnt, and names that would have gone "
                     "through that uplink are asked of the others",
                     "python3 -m swirlgate.uplink_dns (as root) writes the file and tells dnsmasq; it is run again by "
                     "swirlgate-uplink-dns.service")
    none = [name for dev, name in names.items() if dev not in by_dev]
    if none:
        return Check("dns-servers", "warn", "[dns] upstream is empty and " + ", ".join(none) + " learnt no DNS server: "
                     "its names are asked of the other uplinks' servers, which may refuse the query from another provider",
                     "set [dns] upstream (the DNS page), or bring the uplink up: swirlgate uplinks, "
                     "journalctl -u swirlgate-pppoe -u 'swirlgate-pppoe@*'")
    return Check("dns-servers", "ok", "learnt from the uplinks, each asked through its own: "
                 + "; ".join(f"{names[d]}: {' '.join(a)}" for d, a in by_dev.items() if d in names))


def _check_doh_servers(cfg, run: Run | None) -> Check:
    """DoH is configured: the proxy's own log says whether it reaches any server (swirlgate/doh_status.py). A proxy
    that reaches none leaves dnsmasq with nobody to ask, and the unit itself still shows as running."""
    from swirlgate import doh_status
    total = len(cfg.dns.doh)
    live = None if run is None else doh_status.live_servers(lambda argv: _run(run, argv))
    if live is None:
        return Check("dns-servers", "ok", f"DoH: {total} server(s)")
    if live > 0:
        return Check("dns-servers", "ok", f"DoH: {live} of {total} server(s) reachable")
    meanwhile = ("the unencrypted [dns] upstream servers answer instead" if cfg.dns.doh_fallback == "plain"
                 else "with doh_fallback = \"none\" no name resolves for any client")
    return Check("dns-servers", "warn", f"DoH: the proxy reaches none of its {total} server(s)",
                 f"Until one is reachable {meanwhile}. The network upstream of the box may block DoH (port 443 to "
                 "the server's address): try another server on the DNS page, or set doh_fallback = \"plain\" with "
                 "[dns] upstream; journalctl -u swirlgate-doh.service shows what the proxy tried")


def check_notify(root: Path, now: float | None = None) -> Check:
    """The box can only tell its owner something when a channel works. An enabled Telegram channel
    with no bot token can never send; a channel whose last send failed (and no success since) more than
    an hour ago is not a blip: the sender retries every minute, so it is a standing fault."""
    import time
    from swirlgate import notify
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("notify", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("notify", "skip", "the config does not parse (apply refuses it)")
    if not cfg.notify:
        return Check("notify", "skip", "no [[notify]] channel configured")
    st = notify.status(cfg, root / notify.STATE_PATH.relative_to("/"), root / notify.SPOOL_DIR.relative_to("/"),
                       root / notify.SECRET_DIR.relative_to("/"))["channels"]
    missing = [c.name for c in cfg.notify if c.enabled and c.kind == "telegram" and not st[c.name]["secret"]]
    if missing:
        return Check("notify", "fail", "Telegram channel(s) without a bot token: " + ", ".join(missing),
                     "System → Notifications → Set secret, or: swirlgate-priv notify-secret NAME")
    t = time.time() if now is None else now
    stuck = []
    for c in cfg.notify:
        rec = st[c.name]
        err, ok = notify._parse_iso(rec["last_error_at"]), notify._parse_iso(rec["last_success"])
        if err is not None and (ok is None or err > ok) and t - err > 3600:
            stuck.append(f"{c.name}: {rec['last_error'] or 'send failed'}")
    if stuck:
        return Check("notify", "warn", "no message got through since the last error: " + "; ".join(stuck),
                     "swirlgate-priv notify-test NAME, then swirlgate-priv notify-status; "
                     "journalctl -u swirlgate-notify")
    return Check("notify", "ok", f"{len(cfg.notify)} channel(s)")

def _agent_egress(root: Path, run: Run, cfg, is_root: bool) -> list[str]:
    """What is missing, on the running box, of the two layers that hold the brain's agent to its model: the rules on
    the agent's user in the ruleset's output chain, and the file that names the address for the agent's unit."""
    from swirlgate import brain_egress
    wrong = []
    dropin = _read(root / str(brain_egress.DROPIN).lstrip("/"))
    if dropin is None:
        wrong.append(f"{brain_egress.DROPIN} is missing (the agent's unit then allows it no address at all)")
    elif dropin != brain_egress.dropin(cfg):
        wrong.append(f"{brain_egress.DROPIN} is not what the running configuration renders")
    if is_root:
        r = _run(run, ["nft", "list", "chain", "inet", "swirlgate", "output"])
        lines = [line.strip() for line in r.stdout.splitlines()] if r is not None and r.returncode == 0 else None
        if lines is None:
            wrong.append("nft could not list the output chain")
        else:
            ours = [n for n, line in enumerate(lines) if 'comment "brain agent' in line]
            loopback = [n for n, line in enumerate(lines) if line.startswith('oif "lo" accept')]
            if not any(lines[n].endswith('comment "brain agent"') for n in ours):
                wrong.append("the ruleset has no rule that refuses the agent's other connections")
            elif not any(lines[n].endswith('comment "brain agent: model"') for n in ours):
                wrong.append("the ruleset has no rule that lets the agent reach the model")
            elif loopback and max(ours) > loopback[0]:
                wrong.append("the ruleset accepts the loopback before the agent's rules")
    return wrong


def check_brain_model(root: Path, run: Run | None = None, is_root: bool = False) -> Check:
    """Where the brain's model is, whether it can work, and what holds the agent to it. A URL that names this box is
    refused and gives the agent no way out (fail); an anthropic endpoint with no key cannot answer (fail); a layer of
    the agent's egress that is not in place on the running box fails. A model at an address on your network is fine;
    one outside it, or one given by name, is a warning that says what leaves and what the box can and cannot hold."""
    from swirlgate import brain_egress, brain_model
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("brain-model", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("brain-model", "skip", "the config does not parse (apply refuses it)")
    b = cfg.brain
    if b is None or b.model is None:
        return Check("brain-model", "skip", "no [brain.model] configured")
    m = b.model
    refusal = config.model_refusal(cfg, m.url)
    if refusal is not None:
        return Check("brain-model", "fail", f"[brain.model] url cannot be the model's: {refusal}. The agent is allowed "
                                            "no connection, so the brain runs on its rules alone",
                     "set [brain.model] url to the address of the machine the model runs on")
    host, port, _ = config.model_endpoint(m.url)
    if m.api == "anthropic" and not brain_model.is_set(root):
        return Check("brain-model", "fail", f"the model at {host} is an anthropic endpoint and has no API key",
                     "Brain → Model → Set key, or: swirlgate-priv brain-model-key")
    wrong = _agent_egress(root, run, cfg, is_root) if run is not None else []
    if wrong:
        return Check("brain-model", "fail", "what holds the brain's agent to its model is not in place: " + "; ".join(wrong),
                     "apply the configuration again (Changes → Apply); if it stays, systemctl status swirlgate-firewall")
    target = brain_egress.target(cfg)
    if target.by_name:
        now = brain_egress.addresses(cfg, root)
        if not now:
            return Check("brain-model", "warn", f"the model is {host}, a name this box has not resolved: the agent has "
                                                "no address to connect to and the brain runs on its rules alone",
                         f"systemctl status {brain_egress.UNIT}; does this box resolve {host}?")
        held = (f"the model is {host} port {port} (now {', '.join(now[:3])}{' and more' if len(now) > 3 else ''}). This box "
                "looks the name up and its ruleset holds the agent to the answers; whoever answers for that name decides "
                "where the agent may connect")
    else:
        held = f"the model is at {host} port {port}: the agent's unit and the ruleset let it connect there and nowhere else"
    if config.model_location(m.url) == "private":
        return Check("brain-model", "ok", held + "; what the brain is shown stays on your network")
    grants = b.grants
    activity = sorted({g for mode in config.BRAIN_MODES for g in (getattr(grants, mode, []) if grants else [])
                        if g in ("devices", "dns", "traffic")})
    detail = held + ". That is outside your network, or a name that can be: what the brain is shown goes there"
    if activity:
        detail += f"; activity data leaves with it ({', '.join(activity)} granted)"
    if b.incident_reads:
        detail += ("; while a device is triggered its logs go there too, whatever the mode grants: its alerts, connections, "
                   "DNS names and lease ([brain] incident_reads)")
    detail += ". The box holds the agent to the address, not to your account there"
    return Check("brain-model", "warn", detail,
                 "run the model on a machine of your network and give its address, or take devices, dns and traffic out "
                 "of the modes' groups on Brain → Permissions"
                 + (", and untick the sharing of a triggered device's logs there" if b.incident_reads else ""))


def check_brain_limits(root: Path) -> Check:
    """A `max_action_minutes` below the 30 minutes the brain's rules and the model ask for."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("brain-limits", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("brain-limits", "skip", "the config does not parse (apply refuses it)")
    if cfg.brain is None:
        return Check("brain-limits", "skip", "no [brain] configured")
    warnings = config.brain_limit_warnings(cfg)
    if warnings:
        return Check("brain-limits", "warn", warnings[0],
                     f"set [brain] max_action_minutes to {config.RULE_MINUTES} or more (the default is 240)")
    b = cfg.brain
    return Check("brain-limits", "ok", f"the brain may start {b.actions_per_hour} actions an hour, each up to "
                                       f"{b.max_action_minutes} minutes")


def _installed_version(run: Run, package: str) -> str | None:
    r = _run(run, ["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", package])
    state, _, version = (r.stdout or "").strip().partition(" ") if r is not None and r.returncode == 0 else ("", "", "")
    return version if state == "installed" else None


def _brain_row(root: Path):
    """The console's record of the pairing. None: there is none, or no database; an sqlite3.Error is the caller's."""
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not db_file.exists():
        return None
    conn = safefs.sqlite_ro(db_file)
    try:
        conn.row_factory = sqlite3.Row
        return conn.execute("SELECT * FROM brain WHERE id = 1").fetchone()
    finally:
        conn.close()


BRAIN_ON = "sudo swirlgate priv addon-install brain"


def check_brain_agent(root: Path, run: Run, is_root: bool, now: float | None = None) -> Check:
    """The agent on this box, while the brain is switched on: its service is enabled and runs, its pairing with the
    console is whole (the token root made and the hash of it in the console's database), and it is heard. Its version is
    named beside the firewall's and is no fault: the two are updated separately. Only root sees the pairing."""
    from swirlgate import brain, brain_local, brain_unit
    agent, firewall = (_installed_version(run, p) for p in ("swirlagent", "swirlgate"))
    row = None
    broken = None
    if is_root:
        try:
            row = _brain_row(root)
            token = safefs.read_path(brain_local.token_path(root), limit=4096).decode("ascii", "replace").strip() \
                if brain_local.paired(root) else None
            if row is None and token is not None:
                broken = "the console knows of no pairing"
            elif row is not None and token is None:
                broken = "the agent's token is missing (a restored backup does not hold it)"
            elif row is not None and brain.token_hash(token) != row["token_hash"]:
                broken = "the agent's token is not the one the console knows (a restored backup, for one)"
        except (OSError, sqlite3.Error) as e:
            broken = f"the pairing cannot be read ({type(e).__name__})"
    if agent is None:
        if row is None and broken is None:
            return Check("brain-agent", "skip", "the brain is switched off")
        return Check("brain-agent", "fail", "the console has a brain switched on, and its agent (swirlagent) is not installed",
                     f"switch it on again: {BRAIN_ON}; or off: sudo swirlgate addon-remove brain")
    problems, fixes = [], []
    unit = brain_unit.look(run)
    enabled = _run(run, ["systemctl", "is-enabled", brain_unit.UNIT])
    enabled = (enabled.stdout or "").strip() if enabled is not None else ""
    runs = brain_unit.kind(unit) == "running"
    if is_root and row is None and broken is None and not runs and enabled != "enabled":
        # The package without a switch-on (installed by hand, or left by a version that ran it elsewhere): nothing of
        # it runs, starts with the box or holds a token
        return Check("brain-agent", "skip", f"the brain is switched off (swirlagent {agent} is installed and does nothing)",
                     f"to use it: {BRAIN_ON}; to take the package off: sudo apt purge swirlagent")
    if not runs:
        problems.append(brain_unit.explain(unit))
        fixes.append(f"what the line above says; if that does not help, {BRAIN_ON}")
    if enabled != "enabled":
        problems.append(f"{brain_unit.UNIT} is {enabled or 'not known to be enabled'}: it does not start with the box")
        fixes.append(f"sudo systemctl enable {brain_unit.UNIT}")
    if is_root and row is None and broken is None:
        broken = "the agent is not paired with the console"
    if broken:
        problems.append(broken)
        fixes.append(f"{BRAIN_ON} (makes a new pairing)")
    versions = f"swirlagent {agent} beside swirlgate {firewall or '(not installed as a package)'}"
    if problems:
        return Check("brain-agent", "fail", f"{versions}: " + "; ".join(problems), "; ".join(dict.fromkeys(fixes)))
    if row is not None:
        try:
            cfg = config.load(root / CONFIG_FILE)[0]
        except (OSError, ValueError):
            cfg = None
        if cfg is not None and cfg.brain is None:
            return Check("brain-agent", "warn", f"{versions}: the brain is switched on, but the running configuration has no "
                                                "[brain] section, so the firewall refuses the agent",
                         "apply [brain] again (Brain → Permissions), or switch the brain off")
        if brain.state(row, cfg, time.time() if now is None else now) == "silent":
            return Check("brain-agent", "warn", f"{versions}: no heartbeat for {brain.SILENT_AFTER} seconds. "
                                                + brain_unit.explain(unit), brain_unit.JOURNAL)
    return Check("brain-agent", "ok", f"{versions} runs" + (" and is paired with the console" if is_root else
                                                            " (root sees whether its pairing is whole)"))


def check_squid(root: Path) -> Check:
    """Debian's squid with its own service masked is what an earlier version installed as the update proxy of a brain
    on another machine. Nothing in swirlgate uses it any more, and only the administrator takes a package away. A
    squid whose service is not masked is the administrator's own and is not mentioned."""
    unit = root / "etc/systemd/system/squid.service"
    masked = unit.is_symlink() and os.readlink(unit) == "/dev/null"
    if not (masked and (root / "usr/sbin/squid").exists()):
        return Check("squid", "skip", "no squid left behind by an earlier version")
    return Check("squid", "warn", "squid is installed with its service masked: an earlier version of swirlgate used it as "
                                  "the update proxy of a brain on another machine, and nothing uses it now",
                 "sudo apt purge squid squid-common, then sudo systemctl unmask squid.service; to keep squid for "
                 "a use of your own, unmask it only (it then starts with the configuration in /etc/squid)")


def _console_config(root: Path, name: str):
    """(the applied [console], None) or (None, the Check to return): no config, none that parses, or the
    console on its self-signed certificate (nothing to look after)."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return None, Check(name, "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return None, Check(name, "skip", "the config does not parse (apply refuses it)")
    return cfg.console, None


REMADE_DAYS = 7              # how long the doctor reminds that the console's certificate was made again


def _console_remade(root: Path, now: float | None = None) -> str | None:
    """The console's certificate files were unusable at its start and were made again (console_cert.ensure): said for
    a week, because what the owner has to do (have the browsers trust the new certificate) is not visible
    anywhere else."""
    import time
    from swirlgate import console_cert
    st = console_cert.read_state(root)
    at = st.get(console_cert.REMADE)
    if not isinstance(at, int) or (time.time() if now is None else now) - at > REMADE_DAYS * 86400:
        return None
    if st.get(console_cert.REMADE_KEY):
        return ("the console's certificate files were unusable at its start, so it made a new self-signed certificate "
                "and key; browsers will ask to trust it again")
    return ("the console's certificate files were unusable at its start, so it serves the self-signed pair made at "
            "install again (the same key)")


NAMING_TIME = 3600           # seconds after an apply by which the certificate unit has long made the certificate again


def _some(items: list[str], most: int = 3) -> str:
    return ", ".join(items[:most]) + (f" and {len(items) - most} more" if len(items) > most else "")


def _console_unnamed(root: Path, run: Run, now: float | None = None) -> tuple[list[str], list[str]]:
    """(problems, fixes): addresses of the running config that the self-signed certificate does not name. The
    certificate is made in the background after an apply, so it has NAMING_TIME from the later of the two moments an
    apply leaves behind: the names it handed over and the config it confirmed."""
    from swirlgate import console_cert
    from swirlgate.modules import console_tls
    try:
        own = console_tls.addresses_of(config.load(root / CONFIG_FILE)[0])
    except (OSError, ValueError, TypeError):
        return [], []
    crt = console_cert.paths_of(root)[0]
    info = console_cert.cert_info(crt, run) if own and crt.is_file() else None
    if info is None or not info["self_signed"]:
        return [], []
    problems, fixes = [], []
    wanted, left_out = own[:console_cert.MAX_ADDRESSES], own[console_cert.MAX_ADDRESSES:]
    missing = [a for a in wanted if a not in info["addresses"]]
    applied = 0.0
    for f in (root / CONFIG_FILE, root / str(console_cert.NAMES).lstrip("/")):
        with contextlib.suppress(OSError):
            applied = max(applied, f.stat().st_mtime)
    if missing and (time.time() if now is None else now) - applied > NAMING_TIME:
        last = console_cert.read_state(root)
        why = last.get("error") if last.get("ok") is False and last.get("mode") == "self-signed" else None
        problems.append(f"the console's self-signed certificate does not name {_some(missing)}, so a client that checks "
                        "the address refuses it there" + (f" (making it again failed: {why})" if why else ""))
        fixes.append("sudo swirlgate-priv cert-renew, then journalctl -u swirlgate-cert")
    if left_out:
        problems.append(f"the config gives this box {len(own)} addresses and the console's self-signed certificate names "
                        f"the first {len(wanted)} of them: not {_some(left_out)}")
        fixes.append("open the console at an address the certificate names, or give it a certificate for a name "
                     "(System → Certificate)")
    return problems, fixes


def check_console_cert(root: Path, run: Run, now: float | None = None) -> Check:
    """A console certificate from Let's Encrypt or from a file has to be there, belong to the name, and
    not be about to end. warn: it expires in under 14 days (the renewal did not run or keeps failing), ACME is
    configured but has no token, no certbot or a last attempt that failed, or the served certificate is not
    for the name (a file that was swapped, or ACME that has not issued yet). A self-signed one is to name the box's
    addresses (see _console_unnamed)."""
    from swirlgate import console_cert
    c, skip = _console_config(root, "console-cert")
    if skip:
        return skip
    broken = console_cert.served_problem(root)
    if broken:
        last = (console_cert.read_state(root).get(console_cert.ENSURE_FAILED) or {}).get("error")
        return Check("console-cert", "fail",
                     f"the console cannot start: its certificate files are unusable ({broken})"
                     + (f"; making them again failed: {last}" if last else ""),
                     "sudo python3 -m swirlgate.console_cert ensure (it prints what it did or why it could not), "
                     "then systemctl restart swirlgate-web; journalctl -u swirlgate-web")
    remade = _console_remade(root, now)
    if c is None or c.tls == "self-signed":
        problems, fixes = _console_unnamed(root, run, now)
        if remade:
            problems.insert(0, remade)
            fixes = fixes or ["nothing to fix on the box; it is said for a week"]
        if problems:
            return Check("console-cert", "warn", "; ".join(problems), "; ".join(fixes))
        return Check("console-cert", "skip", "the console uses its self-signed certificate")
    st = console_cert.status(root, run, now)
    problems: list[str] = [remade] if remade else []
    fixes: list[str] = []
    if c.tls == "acme":
        missing = console_cert.missing_packages(run, c.provider)
        if missing:
            problems.append("not installed: " + ", ".join(missing))
            fixes.append("apt install " + " ".join(missing))
        if not st["secret_set"] or st["secret_provider"] != c.provider:
            problems.append("the DNS API token is not stored" if not st["secret_set"]
                            else f"the stored token is not for {c.provider}")
            fixes.append("System → Certificate → Set token, or: swirlgate-priv acme-secret " + c.provider)
        last = st["last"] or {}
        if last.get("ok") is False:
            problems.append("the last attempt to get a certificate failed: " + str(last.get("error") or "no reason recorded"))
            fixes.append("System → Certificate → Renew now, and journalctl -u swirlgate-cert")
    info = st["cert"]
    if info is None:
        problems.append("the console has no readable certificate")
        fixes.append("reinstall the swirlgate package, or System → Certificate")
    else:
        days = info.get("days_left")
        if days is not None and days < console_cert.DAYS_WARN:
            problems.append(f"the certificate ends in {days} day(s)" if days >= 0 else "the certificate has expired")
            fixes.append("swirlgate-priv cert-renew, then journalctl -u swirlgate-cert; "
                         + ("renewal needs the DNS API token" if c.tls == "acme" else "renew the file you gave"))
        if c.name and not console_cert.name_matches(c.name, info["names"]):
            problems.append(f"the served certificate is not valid for {c.name} (it says: "
                            f"{', '.join(info['names']) or info['subject'] or 'nothing'})")
            fixes.append("it is still the old certificate until the first one is issued: System → Certificate → Renew now"
                         if c.tls == "acme" else "use a certificate that lists the name, or change [console] name")
    if problems:
        return Check("console-cert", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)))
    left = f", {info['days_left']} days left" if info and info.get("days_left") is not None else ""
    return Check("console-cert", "ok", f"{c.tls} certificate for {c.name or 'the console'}{left}")


def check_console_name(root: Path, run: Run) -> Check:
    """The console's name has to lead to this box. warn: it does not resolve from here, or resolves to
    an address that is not one of the box's own. The fix is a [[dns_record]]; when the public DNS answers a
    private address for the name, the box's DNS must be told it may relay it ([dns] rebind_domains)."""
    c, skip = _console_config(root, "console-name")
    if skip:
        return skip
    if c is None or not c.name:
        return Check("console-name", "skip", "[console] has no name")
    own: set[str] = set()
    r = _run(run, ["ip", "-j", "addr", "show"])
    try:
        for link in json.loads(r.stdout) if r is not None and r.returncode == 0 else []:
            own |= {a["local"] for a in link.get("addr_info", []) if a.get("local")}
    except (ValueError, TypeError, AttributeError):
        pass
    r = _run(run, ["getent", "ahosts", c.name])
    seen = {line.split()[0] for line in (r.stdout.splitlines() if r is not None and r.returncode == 0 else []) if line.split()}
    fix = (f'add a [[dns_record]] (name = "{c.name}", ip = "<the box address on your network>"; DNS page), '
           "and if the public DNS answers a private address for this name, put the domain in [dns] rebind_domains")
    if not seen:
        return Check("console-name", "warn", f"{c.name} does not resolve from this box", fix)
    if not seen & own:
        return Check("console-name", "warn", f"{c.name} resolves to {', '.join(sorted(seen))}, which is not an address "
                                              "of this box", fix)
    return Check("console-name", "ok", f"{c.name} resolves to this box ({', '.join(sorted(seen & own))})")


def check_ddns(root: Path, run: Run, now: float | None = None) -> Check:
    """Dynamic DNS ([ddns]): the name should follow the uplink's address. Warns when the stored token is missing,
    when the uplink has no public address to publish, when the last update failed, and when the address the
    provider was last given is not the one on the uplink now (the updater runs every five minutes and on every
    address change, so a difference older than a quarter of an hour is not a blip). Quiet when [ddns] is off."""
    import time
    from swirlgate import ddns
    st = ddns.status(root, run)
    if not st["enabled"]:
        return Check("ddns", "skip", "no [ddns] applied")
    t = time.time() if now is None else now
    last = st["state"]
    problems: list[str] = []
    fixes: list[str] = []
    if not st["secret_set"]:
        problems.append("no API token is stored")
        fixes.append("Network → Names → Dynamic DNS → Set token, or: swirlgate-priv ddns-secret")
    if st["problem"]:
        problems.append(f"{st['name']} cannot be kept: {st['problem']}")
        fixes.append("publish the name from a box that has the public address, or ask the ISP for a public address")
    elif st["local"] is None:
        problems.append("the uplink has no IPv4 address to publish")
    elif last.get("ok") is False and last.get("error") and not st["problem"]:
        problems.append("the last update failed: " + str(last["error"]))
        fixes.append("Network → Names → Dynamic DNS → Update now, and journalctl -u swirlgate-ddns")
    elif (last.get("address") and last["address"] != st["local"]
          and t - float(last.get("attempt_at") or last.get("checked_at") or 0) > 900):
        problems.append(f"{st['name']} was last set to {last['address']}, the uplink has {st['local']}")
        fixes.append("Network → Names → Dynamic DNS → Update now, and journalctl -u swirlgate-ddns")
    if problems:
        return Check("ddns", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)))
    if not last.get("address"):
        return Check("ddns", "ok", f"{st['name']}: no update has run yet")
    return Check("ddns", "ok", f"{st['name']} -> {last['address']}")


# The names in the warning change every night; the key of the finding does not, so that accepting it lasts.
STAYED_FIX = ("let the box delete files there, or delete the old archives yourself before the place is full; if it is meant "
              "to keep everything, accept this warning on the Health page")


def check_backup(root: Path, run: Run, now: float | None = None) -> Check:
    """The nightly backup ([backup]): its directory has to be there, writable, and not on the box's own disk when it was
    elsewhere at the last good run (its disk or share is not mounted then, and the run fails). The newest archive has
    to be recent, and the last run must not have failed. Quiet when there is no [backup]."""
    import time
    from swirlgate import backup
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("backup", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("backup", "skip", "the config does not parse (apply refuses it)")
    if cfg.backup is None:
        return Check("backup", "skip", "no [backup] configured")
    from swirlgate.modules.backup import PLACE_DROP_IN
    if (root / str(backup.PATH).lstrip("/")).exists() and not (root / str(PLACE_DROP_IN).lstrip("/")).exists():
        # An upgrade that found a change waiting for its confirmation renders nothing, and a confirm does not either.
        return Check("backup", "warn", f"{PLACE_DROP_IN} is missing: the backup's service may not write to its place, and the "
                     "nightly backup fails", "sudo swirlgate-priv reactivate writes it again, and so does a restart of the box",
                     key="backup:drop-in")
    if cfg.backup.target is not None:
        return _check_backup_target(cfg.backup, root, run, time.time() if now is None else now)
    directory = root / cfg.backup.dir.lstrip("/")
    if not directory.is_dir():
        return Check("backup", "warn", f"{cfg.backup.dir} does not exist, so the nightly backup fails",
                     "mount the disk or share there, let swirlgate mount it (`target` instead of `dir`), or change `dir` in [backup]")
    problems, fixes = [], []
    own_disk = backup.on_own_disk(directory, root)
    if own_disk and backup.read_state(root, backup.target_id(cfg.backup)).get("own_disk") is False:
        return Check("backup", "warn", f"{cfg.backup.dir} {backup.NOT_MOUNTED}; the nightly backup fails until then",
                     "mount the disk or share there, or change `dir` in [backup]", key="backup:not-mounted")
    if not os.access(directory, os.W_OK):
        problems.append(f"{cfg.backup.dir} is not writable")
        fixes.append("mount it read-write, or fix its owner and mode; the nightly run is root's")
    try:
        kept, newest = backup.newest_archive(directory)
    except OSError:
        if problems:
            return Check("backup", "warn", "; ".join(problems), "; ".join(fixes))
        return Check("backup", "skip", f"{cfg.backup.dir} cannot be read by this user (run doctor as root)")
    t = time.time() if now is None else now
    age = None if newest is None else max(0, int(t - newest))
    if age is None:
        problems.append("no backup archive exists yet")
        fixes.append("sudo systemctl start swirlgate-backup.service and read journalctl -u swirlgate-backup")
    elif age > backup.STALE_AFTER_S:
        problems.append(f"the newest backup is {age // 86400} days old")
        fixes.append("systemctl status swirlgate-backup.timer; sudo systemctl start swirlgate-backup.service")
    r = _run(run, ["systemctl", "is-failed", "swirlgate-backup.service"])
    if r is not None and r.stdout.strip() == "failed":
        problems.append("the last backup run failed")
        fixes.append("journalctl -u swirlgate-backup says why")
    stayed = backup.read_state(root, backup.target_id(cfg.backup)).get("last", {}).get("warning")
    if stayed:
        problems.append(str(stayed))
        fixes.append(STAYED_FIX)
    if problems:
        return Check("backup", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)),
                     key="backup:prune" if problems == [stayed] else "")
    hours = age // 3600
    return Check("backup", "ok", f"{kept} archive(s) in {cfg.backup.dir}, the newest {hours} hour(s) old"
                                 + (". This is the box's own disk: the archives are lost with it" if own_disk else ""))


def _check_backup_target(b: config.Backup, root: Path, run: Run, now: float) -> Check:
    """A target is mounted only while a backup runs, so what can be said is whether it could be, and how the last run
    went (the state that run kept). Nothing is mounted to find out."""
    from swirlgate import backup, backup_target
    from swirlgate.addons.install import rpcbind_open
    problems, fixes, kinds = [], [], []

    def add(kind: str, problem: str, fix: str) -> None:
        kinds.append(kind)
        problems.append(problem)
        fixes.append(fix)

    if b.target == "nfs" and not backup_target.nfs_client(root):
        add("client", "the NFS client is not installed", "sudo swirlgate priv addon-install nfs-client")
    elif b.target == "nfs" and rpcbind_open(lambda argv: _run(run, argv) or subprocess.CompletedProcess(argv, 1, "", "")):
        add("rpcbind", "rpcbind is enabled or running: it listens on port 111, and a backup to a share does not need it",
            "unless an NFS version 3 mount or an NFS server of yours needs it: sudo systemctl disable --now rpcbind.socket "
            "rpcbind.service, then sudo swirlgate priv addon-install nfs-client, which masks it")
    if b.target == "usb":
        try:
            backup_target.find_disk(b.usb_uuid, run)
        except backup.BackupError as e:
            add("disk", str(e), "plug the disk in, or choose another one on System → Maintenance → Backup")
    st = backup.read_state(root, backup.target_id(b))
    last, good = st.get("last", {}), st.get("good")
    start = f"sudo systemctl start {backup.UNIT} and read journalctl -u swirlgate-backup"
    if not isinstance(good, int):
        add("none", "no backup has reached this target yet", start)
    elif now - good > backup.STALE_AFTER_S:
        add("stale", f"the last good backup is {int(now - good) // 86400} days old", start)
    r = _run(run, ["systemctl", "is-active", backup.UNIT])
    if last.get("ok") is False:
        add("failed", f"the last run failed: {last.get('error')}", start)
    elif last and last.get("ok") is None and (r is None or r.stdout.strip() != "activating"):
        add("failed", "the last run did not finish", start)
    if last.get("warning"):
        add("prune", str(last["warning"]), STAYED_FIX)
    if problems:
        return Check("backup", "warn", "; ".join(dict.fromkeys(problems)), "; ".join(dict.fromkeys(fixes)),
                     key="backup:" + ",".join(kinds))
    return Check("backup", "ok", f"{len(st['archives'])} archive(s) on the target, the newest "
                                 f"{max(0, int(now - good)) // 3600} hour(s) old")


def check_canary(root: Path, run: Run) -> Check:
    """The decoys of [canary] are only worth anything while nothing real uses them. warn: the decoy address has
    become a live device's (a DHCP lease, or a neighbour entry the box learned by talking to it), or a decoy port is
    now answered by a listening service; or decoy ports towards the internet with no CrowdSec to ban who tries
    them. Quiet when there is no [canary]."""
    from swirlgate import canary, neighbours, status
    from swirlgate.addons import needs
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("canary", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("canary", "skip", "the config does not parse (apply refuses it)")
    if cfg.canary is None:
        return Check("canary", "skip", "no [canary] configured")
    problems, fixes = [], []
    a = canary.decoy_address(cfg)
    if a is not None:
        live = [f"a DHCP lease of {l.hostname or l.mac}" for l in status.leases(root, cfg) if l.ip == str(a)]
        r = _run(run, ["ip", "-j", "neigh", "show"])
        if r is not None and r.returncode == 0:
            live += [f"a neighbour entry ({n['mac']}, {n['state']})" for n in neighbours.parse(r.stdout)
                     if n["address"] == str(a) and n["state"] != "noarp"]
        if live:
            problems.append(f"the decoy address {a} is in use: {', '.join(live)}")
            fixes.append("pick another unused address for [canary] address, or take the device off it")
    nets = canary.port_networks(cfg)
    if nets:
        mine = {str(n.interface.ip) for n in nets if n.interface is not None}
        r = _run(run, ["ss", "-H", "-lntu"])
        if r is not None and r.returncode == 0:
            taken = set()
            for proto, addr, port, _ in parse_ss(r.stdout):
                spec = cfg.canary.tcp_ports if proto == "tcp" else cfg.canary.udp_ports if proto == "udp" else None
                if addr.strip("[]") not in ("*", "0.0.0.0", "::") and addr not in mine:
                    continue
                if any(lo <= port <= hi for lo, hi in canary._spec_ranges(spec)):
                    taken.add(f"{proto}/{port}")
            if taken:
                problems.append(f"a service listens on decoy port(s) {', '.join(sorted(taken))}")
                fixes.append("take those ports out of [canary] tcp_ports / udp_ports, or stop the service")
    outside = canary.wan_networks(cfg)
    if outside:
        # an uplink's address may be any: what listens on every address, or on a static uplink address, answers there
        mine = {str(n.interface.ip) for n in outside if n.interface is not None}
        r = _run(run, ["ss", "-H", "-lntu"])
        if r is not None and r.returncode == 0:
            taken = {f"tcp/{port}" for proto, addr, port, _ in parse_ss(r.stdout)
                     if proto == "tcp" and (addr.strip("[]") in ("*", "0.0.0.0", "::") or addr in mine)
                     and any(lo <= port <= hi for lo, hi in canary.wan_ports(cfg))}
            if taken:
                problems.append(f"a service listens on internet-side decoy port(s) {', '.join(sorted(taken))}")
                fixes.append("take those ports out of [canary] wan_tcp_ports, or stop the service")
        if "crowdsec" not in cfg.extra or not needs.installed("crowdsec", root):
            state = "off" if "crowdsec" not in cfg.extra else "not installed"
            problems.append(f"[canary] wan_tcp_ports is set but CrowdSec is {state}: nothing will ban")
            fixes.append(needs.install_command("crowdsec") if state == "not installed"
                         else "turn on [crowdsec] (the CrowdSec add-on), or take wan_tcp_ports out")
    if problems:
        return Check("canary", "warn", "; ".join(problems), "; ".join(fixes), key="canary:" + ",".join(problems))
    parts = ([f"decoy address {a}"] if a is not None else []) + (["decoy ports"] if nets else []) \
        + (["internet-side decoy ports"] if outside else [])
    return Check("canary", "ok", " and ".join(parts) + " unused")


def check_ppp_hooks(root: Path, who: tuple[int, set[int]] | None = None) -> Check:
    """With a PPPoE uplink: can pppd, which is not root, run and read what is kept for it in /etc/ppp (swirlgate/ppp_files.py)?"""
    ports = ppp_files.links(root)
    if not ports:
        return Check("ppp-hooks", "skip", "no PPPoE uplink on this box")
    who = who or ppp_files.ids()
    if who is None:
        return Check("ppp-hooks", "skip", f"there is no user {ppp_files.USER} on this box")
    names = ppp_files.passed_over(root, *who, ports)
    if names:
        return Check("ppp-hooks", "warn", f"pppd runs as {ppp_files.USER} and passes over what that user may not run or read: "
                                          + ", ".join(names),
                     "sudo chmod 755 <script> (a directory too), or sudo chmod 644 for options, after a look that no password is in "
                     "it; what needs root goes into a path unit (docs/guides/uplink.md)", key="ppp-hooks:" + ",".join(sorted(names)))
    return Check("ppp-hooks", "ok", "pppd can run and read what is kept for it in /etc/ppp")


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    # as apply.system_run: what drops to another user gets neither root's input nor its terminal
    apart = {"stdin": subprocess.DEVNULL, "start_new_session": True} if argv[0] == "setpriv" else {}
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **apart)


def run_all(root: Path = Path("/"), run: Run | None = None, is_root: bool | None = None) -> list[Check]:
    run = run or _system_run
    is_root = os.geteuid() == 0 if is_root is None else is_root
    snap = snapshots.status(run, root)          # the three btrfs checks below read this, not the commands
    lock = check_module_lock(root, run)
    return [check_sysctl(root), check_mounts(root), check_modules(root), *([lock] if lock else []), check_sshd(root, run, is_root), check_updates(root, run),
            check_reboot(root), check_boot_order(run, is_root), check_watchdog(root, run), check_packages(root, run, is_root), check_units(run), check_cron(root, run), check_boot_config(root, run), check_secure_boot(root), check_boot_entries(root), check_apparmor(root, run), check_sudo(root),
            check_listen(run, is_root, root), check_netflow(root, run), check_sandbox(root, run), check_suricata_ips(root, run), check_suricata_drops(root), check_watched_networks(root),
            check_geoip(root), check_ppp_hooks(root), check_uplink_address(root, run), check_dns_servers(root, run), check_dns_feeds(root), check_sources(root, run, is_root), check_notify(root), check_private_files(root), check_user_names(root),
            check_brain_model(root, run, is_root), check_brain_limits(root), check_brain_agent(root, run, is_root), check_squid(root),
            check_console_cert(root, run), check_console_name(root, run), check_ddns(root, run),
            check_suricata_sources(root),
            check_actions_sync(root, run, is_root), check_ssh_failures(root),
            check_crowdsec_console_management(root),
            check_canary(root, run),
            check_backup(root, run),
            check_openvpn(root, run),
            check_ipsec(root, run),
            check_ups(root, run),
            check_unbound(root, run),
            check_upnp(root), check_upnp_engine(root, run), check_multiwan(root, run),
            check_zeek(root, run, is_root),
            check_metrics(root, run),
            check_crowdsec(root, run, is_root),
            check_ssh_keys(root, run, is_root),
            check_timezone(root),
            check_btrfs_root(snap), check_snapshots(root, snap, is_root), check_snapshot_space(snap)]


def report(checks: list[Check], as_json: bool = False) -> tuple[str, int]:
    """Text (or JSON) for the CLI, and its exit code: 1 when any check failed. A warning the owner accepted
    (`Check.accepted`, see swirlgate.accepted) is listed as ACCEPT with who and when, without its fix line, and
    exits 0 like any warning; a failing check is never accepted."""
    code = 1 if any(c.level == "fail" for c in checks) else 0
    if as_json:
        return json.dumps([asdict(c) for c in checks], indent=2), code
    lines = []
    for c in checks:
        if c.accepted and c.level == "warn":
            a = c.accepted
            when = datetime.fromtimestamp(int(a["at"])).strftime("%Y-%m-%d")
            lines.append(f"{'ACCEPT':6} {c.name:11} {c.detail}")
            from swirlgate.brain_reports import plain     # stored text: it may not carry escape sequences to a terminal
            lines.append(f"{'':5} {'':12} accepted by {plain(str(a['by']))} on {when}"
                         + (f": {plain(str(a['reason']))}" if a.get("reason") else "")
                         + f" (withdraw: swirlgate doctor withdraw {c.name})")
            continue
        lines.append(f"{c.level.upper():5} {c.name:12} {c.detail}")
        if c.fix and c.level != "ok":
            lines.append(f"{'':5} {'':12} → {c.fix}")
    return "\n".join(lines), code

"""swirlgate doctor: is this box still hardened the way swirlgate ships it?

Every check reads the running system (through a `root` prefix, so tests use a fake tree) and gives
one line: ok, warn or fail, what it saw, and the fix. Nothing here changes anything. Run it as root:
`sshd -T` and the socket owners need it; without root those checks say so instead of guessing.

fail = a hardening the package installs is not in effect (someone changed it, or it never applied).
warn = something swirlgate cannot fix by itself (firmware Secure Boot, a reboot the owner must choose,
       a passwordless sudo rule an admin added, a port nobody expected).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from swirlgate import config, snapshots, updates
from swirlgate.modules import suricata

SYSCTL_FILE = "usr/lib/sysctl.d/90-swirlgate.conf"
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
    ("tcp", 8080): {"crowdsec"},               # CrowdSec's local API (loopback unless [crowdsec] remote)
    ("tcp", config.BRAIN_PROXY_PORT): {"squid", "squid-gnutls"},   # the brain's update proxy (its address: brain-updates)
    ("tcp", 6060): {"crowdsec"},               # its Prometheus metrics, loopback
    # one dnsmasq per [[dns.policy]], on 5301 + its index (at most 8)
    **{(proto, port): {"dnsmasq"} for proto in ("tcp", "udp") for port in range(5301, 5309)},
}

Run = Callable[[list[str]], subprocess.CompletedProcess]


@dataclass(frozen=True)
class Check:
    name: str
    level: str          # "ok" | "warn" | "fail" | "skip"
    detail: str
    fix: str = ""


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


def check_sysctl(root: Path) -> Check:
    text = _read(root / SYSCTL_FILE)
    if text is None:
        return Check("sysctl", "fail", f"/{SYSCTL_FILE} is missing", "reinstall the swirlgate package")
    want = parse_sysctl(text)
    wrong = []
    for key, value in sorted(want.items()):
        seen = _read(root / "proc/sys" / key.replace(".", "/"))
        if seen is None:
            continue                    # a key this kernel does not have (yama off, no IPv6)
        if " ".join(seen.split()) != value:
            wrong.append(f"{key}={' '.join(seen.split())} (want {value})")
    if wrong:
        return Check("sysctl", "fail", "; ".join(wrong),
                     "sysctl --system, then look for an override in /etc/sysctl.d/")
    return Check("sysctl", "ok", f"{len(want)} kernel and network settings in effect")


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
        return Check("ssh", "ok", "keys only, no root login, no forwarding")
    if not (root / SSHD_DROPIN).exists():
        return Check("ssh", "fail", "hardening not installed: " + ", ".join(wrong),
                     "add an admin's SSH key (console: Security page, or ~/.ssh/authorized_keys), "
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
    return Check("updates", "ok", "security updates install daily (no automatic reboot)")


def check_reboot(root: Path) -> Check:
    marker = root / "run/reboot-required"
    if marker.exists():
        pkgs = (_read(root / "run/reboot-required.pkgs") or "").split()
        return Check("reboot", "warn", "a reboot is needed" + (f" ({', '.join(sorted(set(pkgs)))})" if pkgs else ""),
                     "reboot in a window that suits you; the network is down for about a minute")
    return Check("reboot", "ok", "no reboot pending")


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
    names = ", ".join(f"{p['name']}{' ' + p['version'] if p['version'] else ''} ({p['state']})" for p in stuck)
    fix = updates.FINISH_CMD
    half = [p["name"] for p in stuck if p["state"] == "half-installed"]
    if half:
        fix += "; for a half-installed package that does not finish: sudo apt install --reinstall " + " ".join(half)
    return Check("packages", "warn", f"dpkg has not finished: {names}; every update run fails until it is finished", fix)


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

def check_apparmor(root: Path) -> Check:
    if (_read(root / "sys/module/apparmor/parameters/enabled") or "").strip() == "Y":
        return Check("apparmor", "ok", "enabled")
    return Check("apparmor", "fail", "disabled", "remove apparmor=0 from the kernel command line")


def check_sudo(root: Path) -> Check:
    """Passwordless sudo rules. The console needs none (it reaches root through the root helper's socket),
    so swirlgate's own old file is a leftover, not an exception."""
    files = [root / "etc/sudoers"]
    try:
        files += sorted((root / "etc/sudoers.d").iterdir())
    except OSError:
        pass
    if (root / "etc/sudoers.d/swirlgate").exists():
        return Check("sudo", "warn", "/etc/sudoers.d/swirlgate is left over from an older swirlgate",
                     "delete it: the console reaches root through /run/swirlgate-priv.sock now, not sudo")
    found = []
    for f in files:
        if f.name == "README" or "." in f.name:          # sudo itself skips names with a dot
            continue
        for line in (_read(f) or "").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "NOPASSWD" in line:
                found.append(f"{f.name}: {line.split()[0]}")
    if found:
        return Check("sudo", "warn", "passwordless sudo: " + ", ".join(found),
                     "anyone with that account's SSH key is root; prefer sudo with a password")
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
    for proto, addr, port, proc in parse_ss(out.stdout):
        if proc is None and proto == "udp":
            continue                                # kernel socket: WireGuard
        if proc == "openvpn" or (proc == "charon-systemd" and port in (500, 4500)):
            continue                                # the VPN add-ons' own ports
        if zeek and proc == "zeek" and _loopback(addr):
            continue                                # zeekctl's control/broker ports, any port
        if proto == "udp" and proc in SQUID_PROCS:
            continue                                # the update proxy's own DNS client socket (a random port)
        allowed = EXPECTED_LISTEN.get((proto, port))
        if allowed is None or proc not in allowed:
            odd.append(f"{proto} {addr}:{port} {proc or '?'}")
    if odd:
        return Check("listen", "warn", "unexpected: " + ", ".join(sorted(set(odd))),
                     "the firewall still decides who reaches these; stop what you do not need")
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


def _port_in(spec: str | None, port: int) -> bool:
    """A [[rule]] dest_port ("80,443", "8000-9000") covers `port`; no spec = every port."""
    if not spec:
        return True
    for part in str(spec).split(","):
        lo, _, hi = part.strip().partition("-")
        try:
            if int(lo) <= port <= int(hi or lo):
                return True
        except ValueError:
            continue
    return False


def console_reachable(cfg: config.Config, net: config.Network, address: str) -> bool:
    """Whether the zone of `net` lets `address` reach the console's port on this box: the first
    [[rule]] of the zone that matches decides, then the zone's input policy. A rule limited to a time
    window counts as open (it is open some of the time; doctor does not second-guess a schedule)."""
    zone = cfg.zone(net.zone)
    if zone is None:
        return False
    own = [n.interface.ip for n in cfg.networks if n.interface is not None]
    for r in cfg.rules:
        if r.src != zone.name or r.dest is not None:
            continue
        if r.proto not in ("any", "tcp") or not (r.proto == "any" or _port_in(r.dest_port, config.CONSOLE_PORT)):
            continue
        try:
            if r.src_ip and ipaddress.ip_address(address) not in ipaddress.ip_network(r.src_ip, strict=False):
                continue
            if r.dest_ip and not any(o in ipaddress.ip_network(r.dest_ip, strict=False) for o in own):
                continue
        except ValueError:
            continue
        return r.target == "accept"
    return zone.input == "accept"


def _brain_lost_the_key(root: Path, now: float | None = None) -> str | None:
    """A paired brain pins the console's public key. When the console was given another key (a certificate
    file of its own, `[console] tls = "file"`) and the brain has been silent since, that is why: it has to pair
    again. Reads the heartbeat state the watch keeps (`silent`, `last_seen_at`) and the time console_cert
    recorded the change; no new mechanism."""
    import sqlite3
    import time
    from swirlgate import console_cert
    changed = console_cert.read_state(root).get("key_changed_at")
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not isinstance(changed, int) or not db_file.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT name, last_seen_at, silent FROM brain WHERE id = 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    if row is None or (row[1] or 0) >= changed:
        return None
    t = time.time() if now is None else now
    if not row[2] and t - changed < 300:
        return None
    return (f"the brain '{row[0]}' has not answered since the console's key was replaced; it pins the key it "
            "paired with, so it has to pair again")


def _paired_brain(root: Path) -> str | None:
    """The paired brain's name from the console's database (read-only), None when none is paired or it cannot be
    read."""
    import sqlite3
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not db_file.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT name FROM brain WHERE id = 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return str(row[0]) if row is not None else None


LINK_INPUT_OK = ('iif "lo" accept', "ct state established,related accept")
# a quarantined or isolated device's DHCP: udp 67 only, and the link has no DHCP server. A pattern, not the
# lines: those rules belong to the quarantine and isolate features and may change their words
DHCP_ONLY_RE = re.compile(r'ether saddr @\w+ udp dport 67 accept( comment "[^"]*")?')


def _link_address_open(run: Run, net) -> str | None:
    """What in the live input chain lets another zone reach the link's own address, or None
    when it is closed. The drop "brain link address" must be there, and nothing may accept or dispatch to a zone
    before it but lo, established, the link's own rules and an isolated device's DHCP (udp 67)."""
    r = _run(run, ["nft", "list", "chain", "inet", "swirlgate", "input"])
    if r is None or r.returncode != 0:
        return "nft could not list the input chain"
    drop = f'ip daddr {net.interface.ip} drop comment "brain link address"'
    lines = [line.strip() for line in r.stdout.splitlines()]
    if drop not in lines:
        return f"the input chain has no drop for {net.interface.ip} from other zones"
    for line in lines[:lines.index(drop)]:
        if " jump input_" in f" {line}" or line.endswith(" accept") or " accept " in line:
            if line not in LINK_INPUT_OK and not DHCP_ONLY_RE.fullmatch(line) \
                    and not line.startswith(f'iifname "{net.device}" '):
                return f"the input chain accepts before the link address's drop: {line}"
    return None


def check_brain_link(root: Path, run: Run | None = None, is_root: bool = False) -> Check:
    """Where the brain is. A direct link is a port of its own (the firewall answers it the
    console's port and nothing else); on an inside network it is one host among others, and it must be
    able to reach the console at all. As root on a direct link it also reads the live input chain:
    the link's own address must answer nothing that does not arrive on the link."""
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("brain-link", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("brain-link", "skip", "the config does not parse (apply refuses it)")
    brain = cfg.brain
    if brain is None:
        paired = _paired_brain(root)
        if paired is not None:          # its token is refused until [brain] is applied again
            return Check("brain-link", "warn", f"a brain is paired ('{paired}'), but [brain] is not in the running "
                                               "configuration: its token is refused",
                         "apply a [brain] section again (the same pairing works again, no new pairing needed), or "
                         "unpair it on Add-ons → Brain")
        return Check("brain-link", "skip", "no [brain] configured")
    gone = _brain_lost_the_key(root)
    if gone:
        return Check("brain-link", "warn", gone, "on the brain: sudo swirlagent unpair, then sudo swirlagent pair "
                                               "(Add-ons → Brain makes the code)")
    if brain.link == "direct":
        net = cfg.network(brain.network) if isinstance(brain.network, str) else None
        if run is not None and is_root and net is not None and net.interface is not None:
            problem = _link_address_open(run, net)
            if problem:
                return Check("brain-link", "fail", f"{problem}: other zones may reach the update proxy, the console "
                                                   f"and ping on {net.interface.ip}",
                             "apply the configuration again (`sudo swirlgate apply /etc/swirlgate/swirlgate.toml`); "
                             "the firewall drops the link's address everywhere but on the link")
            return Check("brain-link", "ok", f"a link of its own ({brain.network}): nothing else is on that wire, and "
                                             f"its address {net.interface.ip} answers only there")
        return Check("brain-link", "ok", f"a link of its own ({brain.network}): nothing else is on that wire")
    net = cfg.network(brain.network) if isinstance(brain.network, str) else None
    if net is None:
        return Check("brain-link", "skip", "[brain] names a network that does not exist (apply refuses it)")
    if not console_reachable(cfg, net, brain.address):
        return Check("brain-link", "fail",
                     f"the brain on {brain.network} cannot reach the console (tcp {config.CONSOLE_PORT}): "
                     f"zone '{net.zone}' does not let it",
                     f'add a [[rule]]: name = "brain-console", src = "{net.zone}", src_ip = "{brain.address}", '
                     f'proto = "tcp", dest_port = "{config.CONSOLE_PORT}", target = "accept"')
    left = _old_direct_link(cfg)
    if left:
        return Check("brain-link", "warn",
                     f"the brain shares {brain.network} with other hosts, and [ntp] serve still names "
                     f"{', '.join(repr(n) for n in left)} (a two-address network in a zone of its own: the old direct "
                     f"link, it seems) but not '{brain.network}', where the brain is now: it gets no time from this box",
                     f"add '{brain.network}' to [ntp] serve and remove the old link's [[network]] and [[zone]] (the "
                     "brain guide: Moving the brain between link types); for the brain's safety, a port of its own: "
                     '[brain] link = "direct"')
    return Check("brain-link", "warn", f"the brain shares {brain.network} with other hosts",
                 'give it a port of its own: [brain] link = "direct"')


def _old_direct_link(cfg: config.Config) -> list[str]:
    """On a `lan` link, the networks `[ntp] serve` names that look like a direct link left behind (a
    /30 or /31 in a zone that holds nothing else), while the brain's own network is not served. Empty otherwise."""
    b = cfg.brain
    serve = [x for x in ((cfg.ntp.serve if cfg.ntp is not None else None) or []) if isinstance(x, str)]
    if b is None or b.link != "lan" or b.network in serve:
        return []
    out = []
    for name in serve:
        net = cfg.network(name)
        if net is None or net.interface is None or net.interface.network.prefixlen < 30:
            continue
        if [n.name for n in cfg.networks if n.zone == net.zone] == [name]:
            out.append(name)
    return out


def check_user_names(root: Path) -> Check:
    """A console user whose name the firewall uses for itself (users.RESERVED), made before the name was
    reserved. Signing in is not affected; but such a user's changes read as the firewall's own (`swirlgate`: the
    brain then treats a mode that user set as the firewall's clock, not a person's decision) or are mixed up with the
    firewall's own rows in the audit trail."""
    import sqlite3
    from swirlgate import users
    db_file = root / "var/lib/swirlgate/console/swirlgate.db"
    if not db_file.exists():
        return Check("user-names", "skip", "no console database on this box")
    try:
        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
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


def check_brain_host(root: Path, run: Run | None = None, is_root: bool = False) -> Check:
    """The paired brain's own host is not cut off by a MAC entry (an isolated or quarantined MAC also
    loses what the box sends towards it). Which MACs are the brain's: swirlgate/brain_host.py (the one it paired from,
    `[brain] wake_mac`, on a direct link anything on that wire). Warns when one of them is in a `[[quarantine]]`, in a
    MAC feed's list (the loader leaves it out of the set) or, as root, in the live act_isolate set; when the brain's
    MAC is not known on a `lan` link; and when the brain's address answers from another MAC."""
    from swirlgate import blockfeed, brain_host
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("brain-host", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("brain-host", "skip", "the config does not parse (apply refuses it)")
    if cfg.brain is None:
        return Check("brain-host", "skip", "no [brain] configured")
    if _paired_brain(root) is None:
        return Check("brain-host", "skip", "no brain is paired")
    paired = brain_host.stored_mac(root / "var/lib/swirlgate/console")
    entries = []
    if run is not None:
        entries = brain_host.read_neighbours(lambda argv: _run(run, argv) or subprocess.CompletedProcess(argv, 1, "", ""))
    known = brain_host.macs(cfg, paired)
    mine = brain_host.macs(cfg, paired, entries)
    problems, fixes = [], []
    if not known and cfg.brain.link == "lan":
        problems.append("the MAC the brain paired from is not known (paired by an older version, or not in the "
                        "neighbour table then): a timed action, a [[quarantine]] or a MAC feed could isolate it")
        fixes.append("unpair the brain and pair it again (the firewall records the MAC then), or set [brain] wake_mac "
                     "to its network card")
    moved = brain_host.moved(cfg, paired, entries)
    if moved is not None:
        problems.append(f"the brain's address {cfg.brain.address} answers from {moved}, not from its own MAC "
                        f"({', '.join(sorted(known))}): another device on {cfg.brain.network} may be impersonating the "
                        "brain, or its network card changed")
        fixes.append(f"find {moved} (Devices, the neighbour table); if the brain's network card changed, unpair and "
                     "pair it again")
    for q in cfg.quarantine:
        if str(q.mac).lower() in mine:
            problems.append(f"[[quarantine]] '{q.name}' is the brain's own MAC {str(q.mac).lower()}: it cuts the "
                            "brain off in both directions")
            fixes.append(f"remove the [[quarantine]] '{q.name}'; to take the brain out, switch it offline or unpair it")
    cache = root / blockfeed.CACHE_DIR.relative_to("/")
    for f in cfg.block_feeds:
        if f.enabled and f.kind == "mac" and blockfeed.FEED_NAME.match(f.name):
            try:
                listed = blockfeed.parse_mac((cache / f"{f.name}.list").read_text()) & mine
            except OSError:
                continue
            if listed:
                problems.append(f"the MAC feed '{f.name}' lists the brain's own MAC {', '.join(sorted(listed))}: "
                                "it is left out of the set")
                fixes.append(f"tell the feed's owner, or stop using '{f.name}'")
    if run is not None and is_root and mine:
        from swirlgate import actions
        isolated = (_set_macs(run, actions.NFT_TABLE, "act_isolate") or set()) & mine
        if isolated:
            problems.append(f"the brain's own MAC {', '.join(sorted(isolated))} is isolated now: the brain is cut off")
            fixes.append("release the action on Firewall > Actions (swirlgate action list shows it)")
    if problems:
        return Check("brain-host", "warn", "; ".join(problems), "; ".join(dict.fromkeys(fixes)))
    what = (f"MAC {', '.join(sorted(mine))}" if mine else "its address only (direct link, no MAC seen yet)")
    return Check("brain-host", "ok", f"the brain's own host ({what}) is protected and nothing isolates it")


def check_suricata_ips(root: Path, run: Run) -> Check:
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
        return Check("suricata-ips", "warn",
                     f"IPS is configured but {suricata.UNIT} is {state or 'unknown'}: "
                     "traffic passes uninspected (fail-open)",
                     f"systemctl status {suricata.UNIT}: the queue lets packets through while nothing "
                     "answers it, so the house stays up but nothing is inspected. The unit stays down "
                     "while /run/swirlgate/suricata.yaml is missing — apply the config first")
    return Check("suricata-ips", "ok", "the forward path is queued to Suricata")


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
        import sqlite3
        import time
        fix = ("sudo python3 -m swirlgate.actions load once the console database can be read (the hourly watch "
               "does it and says so), then: sudo swirlgate doctor")
        try:
            conn = sqlite3.connect(ledger_db.as_uri() + "?mode=ro", uri=True, timeout=actions.LEDGER_WAIT_S)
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
        blocked = sum(1 for a in live if a.kind == actions.BLOCK)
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
                 + ("" if blocked is None else f"; {blocked} blocked address(es); the sets match the ledger"))


def check_ssh_failures(root: Path, now: float | None = None) -> Check:
    """The brain sees failed SSH logins from inside addresses only through the console's read of
    sshd's journal (by the read-only helper, at each of the brain's `events` calls). If the helper's own
    socket refuses every read, nothing else says so. This reads the outcome the console stored."""
    import json
    import sqlite3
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
        conn = sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True, timeout=5)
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
                     "create the user, or remove the key on the Security page")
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
                     "snapper create-config -f btrfs -c root /, and the apt hook that takes a "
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
                     "snapper -c root modify-config --set-number-limit NUMBER_LIMIT=5, or delete "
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


def check_dns_servers(root: Path) -> Check:
    """With no [dns] upstream and no DoH, the box's DNS forwards to the servers the uplink learnt
    (swirlgate/uplink_dns.py). An uplink that is down, or a DHCP server or ISP that hands out none,
    leaves dnsmasq with nobody to ask: every name outside the box's own fails, and nothing else says why."""
    from swirlgate import uplink_dns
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
        return Check("dns-servers", "ok", f"DoH: {len(cfg.dns.doh)} server(s)")
    if cfg.dns.upstream:
        return Check("dns-servers", "ok", "[dns] upstream: " + " ".join(cfg.dns.upstream))
    text = _read(root / uplink_dns.OUT.relative_to("/")) or ""
    found = [ln.split()[1] for ln in text.splitlines() if ln.startswith("nameserver ")]
    if found:
        return Check("dns-servers", "ok", "learnt from the uplink: " + " ".join(found))
    return Check("dns-servers", "warn", "[dns] upstream is empty and the uplink has learnt no DNS server: "
                                        "names outside the box do not resolve",
                 "set [dns] upstream (the DNS page), or bring the uplink up: networkctl status, "
                 "journalctl -u swirlgate-pppoe.service")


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
                     "System -> Notifications -> Set secret, or: swirlgate-priv notify-secret NAME")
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

def check_brain_model(root: Path) -> Check:
    """Where the brain's model is, and whether it can work. On the brain or on your network, what the
    brain is shown stays on your network; outside it, it goes to that provider (warn, and louder when a mode
    grants household data); an anthropic endpoint with no key cannot answer at all (fail)."""
    from swirlgate import brain_model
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
    ep = config.model_endpoint(m.url)
    where = config.model_location(m.url, b.address)
    if ep is None or where is None:
        return Check("brain-model", "skip", "[brain.model] has no usable url (apply refuses it)")
    if m.api == "anthropic" and not brain_model.is_set(root):
        return Check("brain-model", "fail", f"the model at {ep[0]} is an anthropic endpoint and has no API key",
                     "Add-ons → Brain -> Set key, or: swirlgate-priv brain-model-key")
    if where != "external":
        return Check("brain-model", "ok", f"the model is {'on the brain' if where == 'on-brain' else 'on your network'} "
                                          f"({ep[0]}): what the brain is shown stays on your network")
    grants = b.grants
    household = sorted({g for mode in config.BRAIN_MODES for g in (getattr(grants, mode, []) if grants else [])
                        if g in ("devices", "dns", "traffic")})
    detail = f"the model is at {ep[0]}, outside your network: what the brain is shown goes there"
    if household:
        detail += f"; household data leaves with it ({', '.join(household)} granted)"
    if b.link == "lan":
        detail += "; on a shared network the firewall cannot limit where this brain connects"
    return Check("brain-model", "warn", detail,
                 "run the model on the brain or on your network, or take devices, dns and traffic out of the "
                 "modes' groups on Add-ons → Brain")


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


SQUID_PROCS = ("squid", "squid-gnutls")       # ss's comm for the proxy: the alternative's name or the binary's


def check_brain_updates(root: Path, run: Run, is_root: bool) -> Check:
    """A direct-link brain's update proxy. Skipped without [brain] and on a `lan` link; a warning with
    updates = false (the brain then gets no updates at all; brain_proxy.enabled is the same answer the
    renderer and the firewall rule use). Fails when squid is missing, the unit is down, anything listens
    on the proxy's port but the link's address (or the proxy on any other TCP port), or the rendered file
    is not a fresh render of the running config."""
    from swirlgate.modules import brain_proxy
    cfg_file = root / CONFIG_FILE
    if not cfg_file.exists():
        return Check("brain-updates", "skip", "no config on this box")
    try:
        cfg, _ = config.load(cfg_file)
    except (OSError, ValueError):
        return Check("brain-updates", "skip", "the config does not parse (apply refuses it)")
    b = cfg.brain
    if b is None:
        return Check("brain-updates", "skip", "no [brain] configured")
    if b.link != "direct":
        return Check("brain-updates", "skip", "the brain is on a lan link: it has its own way out")
    if b.updates is not True:
        # A choice, but one that costs: on a direct link this box is the brain's only way out
        return Check("brain-updates", "warn", "[brain] updates = false: the brain gets no OS security updates and no new "
                                              "swirlagent through this box",
                     "set [brain] updates = true (and install the update proxy), or keep the brain current by hand "
                     "(ssh -J through this box)")
    if not brain_proxy.squid_installed(root):
        return Check("brain-updates", "fail", "the brain's update proxy needs squid, which is not installed: the brain gets no "
                                   "OS security updates and no new swirlagent",
                     "install the update proxy: Add-ons → Brain → Install the update proxy, or "
                     "`sudo swirlgate brain proxy-install`")
    want = brain_proxy.conf(cfg)
    have = _read(root / str(brain_proxy.PATH).lstrip("/"))
    if want is None or have != want:
        return Check("brain-updates", "fail", f"{brain_proxy.PATH} is not what the running config renders"
                                   + (" (it is missing)" if have is None else ""),
                     "apply the configuration again: `sudo swirlgate apply /etc/swirlgate/swirlgate.toml`")
    state = (_run(run, ["systemctl", "is-active", brain_proxy.UNIT]) or
             subprocess.CompletedProcess([], 1, "", "")).stdout.strip()
    if state != "active":
        return Check("brain-updates", "fail", f"{brain_proxy.UNIT} is {state or 'unknown'}: the brain gets no updates",
                     f"systemctl status {brain_proxy.UNIT}; it binds the link's own address, so the brain's port "
                     "must be up (its cable in)")
    out = _run(run, ["ss", "-H", "-lntup"])
    if out is None or out.returncode != 0:
        return Check("brain-updates", "warn", "ss failed: who listens on the proxy's port is unknown", "")
    link = brain_proxy.link_address(cfg)
    odd = []
    for proto, addr, port, proc in parse_ss(out.stdout):
        if proto != "tcp":
            continue
        on_port, ours = port == config.BRAIN_PROXY_PORT, proc in SQUID_PROCS
        if on_port and addr != link:
            odd.append(f"{addr}:{port} {proc or '?'}")
        elif ours and not on_port:
            odd.append(f"{addr}:{port} {proc}")
    if odd:
        return Check("brain-updates", "fail", "the update proxy's port is open on more than the link's address: " + ", ".join(sorted(set(odd))),
                     f"only {link}:{config.BRAIN_PROXY_PORT} may listen; stop what else listens there "
                     f"(the rendered file has one http_port)")
    if is_root and not any(p == config.BRAIN_PROXY_PORT and a == link for pr, a, p, _ in parse_ss(out.stdout) if pr == "tcp"):
        return Check("brain-updates", "fail", f"nothing listens on {link}:{config.BRAIN_PROXY_PORT}",
                     f"systemctl restart {brain_proxy.UNIT}; journalctl -u {brain_proxy.UNIT}")
    # The proxy refuses a destination inside your networks unless its name is in update_inside_hosts;
    # say which listed names resolve inside now (as this box resolves them, as squid does)
    refused, opted = brain_proxy.inside_answers(
        cfg, brain_proxy.resolve_all([*b.update_hosts, *b.update_https_hosts], timeout=5.0))
    if refused:
        def why(h, a):
            if h in b.update_inside_hosts:      # opted in, but this box, loopback or link-local: never
                return f"{h} resolves to this box, loopback or link-local ({', '.join(a)}): refused even opted in"
            return f"{h} resolves inside your network ({', '.join(a)}) and is not in [brain] update_inside_hosts"
        return Check("brain-updates", "warn", "refused by the proxy: " + "; ".join(why(h, a) for h, a in refused.items()),
                     "a package registry of your own on your network: add its name to [brain] update_inside_hosts if "
                     "you mean it — not one behind a reverse proxy shared with other services: the brain could ask "
                     "that proxy for any of its sites, arriving from this box's address, inside any allow-list for "
                     "your LAN. A distribution's mirror resolving inside: check this box's DNS. An address of this "
                     "box, loopback or link-local is refused even when opted in")
    n, k = len(b.update_hosts), len(b.update_https_hosts)
    tunnels = f"{k} by HTTPS (a tunnel the proxy cannot look into)" if k else "no HTTPS tunnel"
    detail = (f"the brain reaches {n} update host{'s' if n != 1 else ''} by plain HTTP and {tunnels} through this box, "
              "nothing else")
    if opted:
        detail += "; inside your network by your choice: " + "; ".join(
            f"{h} ({', '.join(a)}, {'plain HTTP' if h in b.update_hosts else ''}"
            f"{' and ' if h in b.update_hosts and h in b.update_https_hosts else ''}"
            f"{'HTTPS' if h in b.update_https_hosts else ''})" for h, a in opted.items()) + \
            ": the brain can reach that host by that name"
    return Check("brain-updates", "ok", detail)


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


def check_console_cert(root: Path, run: Run, now: float | None = None) -> Check:
    """A console certificate from Let's Encrypt or from a file has to be there, belong to the name, and
    not be about to end. warn: it expires in under 14 days (the renewal did not run or keeps failing), ACME is
    configured but has no token, no certbot or a last attempt that failed, or the served certificate is not
    for the name (a file that was swapped, or ACME that has not issued yet)."""
    from swirlgate import console_cert
    c, skip = _console_config(root, "console-cert")
    if skip:
        return skip
    if c is None or c.tls == "self-signed":
        return Check("console-cert", "skip", "the console uses its self-signed certificate")
    st = console_cert.status(root, run, now)
    problems: list[str] = []
    fixes: list[str] = []
    if c.tls == "acme":
        missing = console_cert.missing_packages(run, c.provider)
        if missing:
            problems.append("not installed: " + ", ".join(missing))
            fixes.append("apt install " + " ".join(missing))
        if not st["secret_set"] or st["secret_provider"] != c.provider:
            problems.append("the DNS API token is not stored" if not st["secret_set"]
                            else f"the stored token is not for {c.provider}")
            fixes.append("System -> Certificate -> Set token, or: swirlgate-priv acme-secret " + c.provider)
        last = st["last"] or {}
        if last.get("ok") is False:
            problems.append("the last attempt to get a certificate failed: " + str(last.get("error") or "no reason recorded"))
            fixes.append("System -> Certificate -> Renew now, and journalctl -u swirlgate-cert")
    info = st["cert"]
    if info is None:
        problems.append("the console has no readable certificate")
        fixes.append("reinstall the swirlgate package, or System -> Certificate")
    else:
        days = info.get("days_left")
        if days is not None and days < console_cert.DAYS_WARN:
            problems.append(f"the certificate ends in {days} day(s)" if days >= 0 else "the certificate has expired")
            fixes.append("swirlgate-priv cert-renew, then journalctl -u swirlgate-cert; "
                         + ("renewal needs the DNS API token" if c.tls == "acme" else "renew the file you gave"))
        if c.name and not console_cert.name_matches(c.name, info["names"]):
            problems.append(f"the served certificate is not valid for {c.name} (it says: "
                            f"{', '.join(info['names']) or info['subject'] or 'nothing'})")
            fixes.append("it is still the old certificate until the first one is issued: System -> Certificate -> Renew now"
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


def run_all(root: Path = Path("/"), run: Run | None = None, is_root: bool | None = None) -> list[Check]:
    run = run or (lambda argv: subprocess.run(argv, capture_output=True, text=True, timeout=30))
    is_root = os.geteuid() == 0 if is_root is None else is_root
    snap = snapshots.status(run, root)          # the three btrfs checks below read this, not the commands
    return [check_sysctl(root), check_sshd(root, run, is_root), check_updates(root, run),
            check_reboot(root), check_packages(root, run, is_root), check_secure_boot(root), check_boot_entries(root), check_apparmor(root), check_sudo(root),
            check_listen(run, is_root, root), check_netflow(root, run), check_suricata_ips(root, run),
            check_geoip(root), check_dns_servers(root), check_dns_feeds(root), check_notify(root), check_brain_link(root, run, is_root),
            check_brain_host(root, run, is_root), check_user_names(root),
            check_brain_model(root), check_brain_limits(root), check_brain_updates(root, run, is_root),
            check_console_cert(root, run), check_console_name(root, run),
            check_suricata_sources(root),
            check_actions_sync(root, run, is_root), check_ssh_failures(root),
            check_crowdsec_console_management(root),
            check_openvpn(root, run),
            check_ipsec(root, run),
            check_ssh_keys(root, run, is_root),
            check_timezone(root),
            check_btrfs_root(snap), check_snapshots(root, snap, is_root), check_snapshot_space(snap)]


def report(checks: list[Check], as_json: bool = False) -> tuple[str, int]:
    """Text (or JSON) for the CLI, and its exit code: 1 when any check failed."""
    code = 1 if any(c.level == "fail" for c in checks) else 0
    if as_json:
        return json.dumps([asdict(c) for c in checks], indent=2), code
    lines = []
    for c in checks:
        lines.append(f"{c.level.upper():5} {c.name:12} {c.detail}")
        if c.fix and c.level != "ok":
            lines.append(f"{'':5} {'':12} → {c.fix}")
    return "\n".join(lines), code

"""`swirlagent doctor`: is this box fit to be a brain?

The brain is a target: whoever is inside will try to silence or steer it first. Every check reads the running
box and gives one line: ok, warn, fail or skip, what it saw, and the fix. Nothing here changes anything. It runs
as root (`sudo swirlagent doctor`): the token, the socket owners, `sshd -T` and the sudoers files need it.

fail = something the agent itself needs or ships is not in effect: the pairing is broken, the firewall does
       not answer, the unit's sandbox or its address allow-list is gone.
warn = something on the box the package does not own and cannot fix by itself: a listener, a second way out,
       SSH with passwords, passwordless sudo, no automatic security updates, a clear-text disk, a model that
       does not answer or is outside your network, a clock that is off.

Mirrors swirlgate's doctor (swirlgate/doctor.py) in style, without importing it: the agent is its own package.
Every command goes through `run` and every look at the firewall through `open_channel` and `peek`, each looked up
when it is called, so the tests replace them; nothing here is cached. The doctor's only network contact is the
pinned firewall (a heartbeat, and the key it presents): it never calls the model. It runs as root, outside the
unit's address allow-list, and the model's URL is the firewall's choice, so a fetch here would make the brain box a
root-run HTTP client for whoever controls the firewall. The `model` check reads what the sandboxed agent last saw
instead (its probe in state.json, its allow-list word).

The result is also written to /var/lib/swirlagent/doctor.json (root:swirlagent 0640) by the CLI, where the
daemon's checkup, which cannot do any of this from its sandbox, reads it (checkup.brain_findings)."""
from __future__ import annotations

import grp
import ipaddress
import json
import pwd
import re
import socket
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, aptproxy, channel, paths, selfupgrade

CLOCK_MAX_S = 60
UPDATES_MAX_DAYS = 14          # a security index older than this: no mirror has answered (Ubuntu's security pocket
                               # has no Valid-Until and can sit a quiet week; a false alarm costs more than a week's delay)
APT_LISTS = "var/lib/apt/lists"
UPDATES_FIX = ("apt update shows which source fails. On a direct link the firewall forwards only the model's connection: "
               "this box reaches its mirrors through the firewall's update proxy only ([brain] updates = true on the "
               "firewall, and its doctor's brain-updates ok)")
UPDATES_FIX_PROXY = ("the firewall's update proxy: see `brain-updates` on the firewall (`sudo swirlgate doctor` there); "
                     "`apt update` here shows which source fails: the proxy answers 403 to an http:// source whose "
                     "host is not in the firewall's [brain] update_hosts, to an https:// source whose host is not "
                     "in [brain] update_https_hosts, and to a source whose host resolves inside the firewall's "
                     "networks unless it is also in [brain] update_inside_hosts")
UPDATES_FIX_MISSING = ("the firewall says updates are on, but 80swirlagent-proxy is missing: "
                       "`sudo systemctl start swirlagent-apt`")


def updates_fix() -> str:
    """The fix for a security index that is too old, from what this box knows about the firewall's proxy: the
    agent's last request word (what brain_config said) and whether the apt file is there."""
    word = aptproxy.read_request_untrusted(aptproxy.request_file())
    if paths.apt_proxy_file().exists():
        site = selfupgrade.site_of_file()
        if site and selfupgrade.scheme_of_file() == "https":
            return UPDATES_FIX_PROXY + f"; swirlagent's own source is https://{site}: add its host to [brain] " \
                                       "update_https_hosts on the firewall, or name the source http:// (the " \
                                       f"documented http://{selfupgrade.PROJECT_REPO} needs nothing on the firewall)"
        return UPDATES_FIX_PROXY
    if word is not None and word != aptproxy.OFF:
        return UPDATES_FIX_MISSING
    return UPDATES_FIX
LEVELS = ("ok", "skip", "warn", "fail")          # lowest first: the exit code follows the worst
EXIT = {"ok": 0, "skip": 0, "warn": 1, "fail": 2}

# What sshd -T must say (lower-case keys and values, as sshd prints them): keys only, no root login.
SSHD_WANT = {
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "permitemptypasswords": "no",
    "permitrootlogin": "no",
}

# The unit's sandbox as `systemctl show` prints it (packaging/agent/swirlagent.service): the directives a
# drop-in could take away without anyone noticing. CapabilityBoundingSet is empty when no capability is left.
UNIT_WANT = {
    "User": "swirlagent",
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "CapabilityBoundingSet": "",
}
UNIT_SHOW = ("ActiveState", "IPAddressDeny", "IPAddressAllow", *UNIT_WANT)

# A UDP socket on these ports is a DHCP client asking for this box's address, not a service.
DHCP_CLIENT_PORTS = {68, 546}
LLMNR_PORT = 5355

# The firewall's classes of a model endpoint (swirlgate/config.py model_location), decided from the URL's host.
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"))


@dataclass(frozen=True)
class Check:
    name: str
    level: str          # "ok" | "warn" | "fail" | "skip"
    detail: str
    fix: str = ""


def run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def open_channel(pairing: dict):
    """The same pinned channel the daemon uses (cli._channel), except that it never swaps an old certificate pin
    for the key's: the doctor looks, it changes nothing."""
    from .cli import _channel
    return _channel(pairing, upgrade=False)


def peek(url: str) -> tuple[str, str]:
    """The key pin the firewall presents now, without sending anything (channel.peek)."""
    return channel.peek(url)


PROXY_PROBE_S = 5


def proxy_refusal(site: str, scheme: str, pairing: dict | None) -> str | None:
    """Ask the firewall's update proxy, as apt would, whether it lets swirlagent's own source through:
    a CONNECT for an https:// source, a HEAD for an http:// one. The proxy's own refusal (squid's `403` with
    `X-Squid-Error: ERR_ACCESS_DENIED`) comes back as its status line; anything else (an answer from the source
    itself, no answer) is None: this check says only what it knows. Nothing is sent but the request line; a tunnel
    that opens is closed at once."""
    import socket

    from .allow import firewall_address
    fw = firewall_address(pairing["url"]) if isinstance(pairing, dict) and isinstance(pairing.get("url"), str) else None
    if fw is None or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", site or ""):
        return None
    line = (f"CONNECT {site}:443 HTTP/1.1\r\nHost: {site}:443\r\n\r\n" if scheme == "https"
            else f"HEAD http://{site}/ HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n")
    deadline = time.monotonic() + PROXY_PROBE_S
    try:
        with socket.create_connection((fw, aptproxy.PROXY_PORT), timeout=PROXY_PROBE_S) as s:
            s.sendall(line.encode())
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 8192:
                left = deadline - time.monotonic()     # one deadline for the whole answer, not per recv
                if left <= 0:
                    break
                if hasattr(s, "settimeout"):
                    s.settimeout(left)
                chunk = s.recv(2048)
                if not chunk:
                    break
                head += chunk
    except OSError:
        return None
    text = head.decode("latin-1")
    status = text.split("\r\n", 1)[0]
    if " 403 " in f"{status} " and re.search(r"^X-Squid-Error:\s*ERR_ACCESS_DENIED", text, re.M | re.I):
        return status.strip()
    return None


def owner(path: Path) -> tuple[str, str, int]:
    """(user, group, permission bits) of a file."""
    st = path.stat()
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return user, group, st.st_mode & 0o7777


def _cmd(argv: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return run(argv)                            # the module's `run`, looked up now
    except (OSError, subprocess.SubprocessError):
        return None


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except (OSError, UnicodeDecodeError):
        return None


PAIRING_FILES = (("pairing.json", paths.pairing_file, ("root", paths.USER, 0o640)),
                 ("token", paths.token_file, (paths.USER, paths.USER, 0o400)))


def check_pairing(pairing: dict | None, error: str | None) -> Check:
    if pairing is None:
        return Check("pairing", "fail", error or "not paired", "sudo swirlagent pair https://<firewall>:8443")
    wrong = []
    for label, where, want in PAIRING_FILES:
        try:
            got = owner(where())
        except OSError:
            wrong.append(f"{label} is missing")
            continue
        if got != want:
            wrong.append(f"{label} is {got[0]}:{got[1]} {got[2]:04o} (want {want[0]}:{want[1]} {want[2]:04o})")
    if not paths.dropin_file().exists():
        wrong.append("the unit's allow-list (10-addresses.conf) is missing")
    if wrong:
        return Check("pairing", "fail", "; ".join(wrong), "sudo swirlagent unpair, then pair again")
    key, cert = paths.pins(pairing)
    try:
        seen, _address = peek(pairing["url"])
    except channel.ChannelDown as e:
        return Check("pairing", "warn", f"paired with {pairing['url']}, but its key could not be compared: {e}",
                     "see the channel check")
    if key is None:
        return Check("pairing", "warn", "paired before key pins: the certificate is pinned, not its key",
                     "start the agent once (it swaps in the key's pin), or pair again")
    if paths.normalize_fingerprint(key) != seen:
        return Check("pairing", "fail", f"the firewall at {pairing['url']} presents a key that is not the pinned one",
                     "compare the fingerprint with Add-ons → Brain; if the console's key was replaced on purpose, "
                     "unpair and pair again; if not, something is between this box and the firewall")
    return Check("pairing", "ok", f"paired with {pairing['url']} as '{pairing['name']}', the key pin matches")


def check_channel(pairing: dict | None, stopped: bool = False) -> tuple[Check, dict | None]:
    """A heartbeat now; the answer goes on to the clock check. Not while the agent's unit is stopped: the firewall
    counts any heartbeat as the brain being alive, so a doctor run must not keep a stopped brain from going
    "silent". The pairing check has already compared the key the firewall presents, sending nothing."""
    if pairing is None:
        return Check("channel", "skip", "not paired"), None
    if stopped:
        return Check("channel", "skip", "the agent is not running: no heartbeat sent (one would tell the firewall "
                                        "a stopped brain is alive); the pairing check looked at the firewall's key"), None
    try:
        answer = open_channel(pairing).call("heartbeat", {"agent_version": __version__})
    except channel.PinMismatch as e:                 # not the cable; the message says what to do
        return Check("channel", "fail", f"no heartbeat: {e}",
                     "compare the console key on Add-ons → Brain; see the pairing check"), None
    except channel.Unauthorized as e:                # not the cable either
        return Check("channel", "fail", f"no heartbeat: {e}",
                     "on the firewall: is [brain] in the running configuration (swirlgate doctor, brain-link)? "
                     "Applying it again revives this pairing; if Add-ons → Brain shows no brain, unpair here "
                     "and pair again"), None
    except channel.ChannelDown as e:
        return Check("channel", "fail", f"no heartbeat: {e}",
                     "check the cable or the network to the firewall, and its console (Add-ons → Brain)"), None
    except channel.ToolRefused as e:
        return Check("channel", "fail", f"the firewall refused the heartbeat: {str(e)[:160]}",
                     "look at Add-ons → Brain on the firewall; pair again if it lost this brain"), None
    state = answer.get("state") if isinstance(answer.get("state"), str) else "online"
    mode = answer.get("mode") if isinstance(answer.get("mode"), str) else "unknown"
    return Check("channel", "ok", f"a heartbeat was answered now (the firewall says {state}, mode {mode})"), answer


def parse_show(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


STOPPED = ", not active"          # the unit check's words for a unit that is not running (no heartbeat then)


def check_unit() -> Check:
    out = _cmd(["systemctl", "show", paths.UNIT, "-p", ",".join(UNIT_SHOW)])
    if out is None or out.returncode != 0:
        return Check("unit", "fail", "systemctl show failed", "is the package installed? systemctl status swirlagent")
    seen = parse_show(out.stdout)
    if seen.get("ActiveState") != "active":
        return Check("unit", "fail", f"the agent is {seen.get('ActiveState') or 'unknown'}{STOPPED}",
                     "systemctl status swirlagent; journalctl -u swirlagent")
    wrong = [f"{k}={seen.get(k, '?') or '(empty)'}" for k, v in UNIT_WANT.items() if seen.get(k) != v]
    deny = seen.get("IPAddressDeny", "").split()
    if not ({"0.0.0.0/0", "::/0"} <= set(deny) or "any" in deny):
        wrong.append(f"IPAddressDeny={' '.join(deny) or '(empty)'}")
    if not seen.get("IPAddressAllow", "").strip():
        wrong.append("no IPAddressAllow (the allow-list is missing)")
    if wrong:
        return Check("unit", "fail", "the sandbox is not in effect: " + ", ".join(wrong),
                     "a drop-in in /etc/systemd/system/swirlagent.service.d/ (other than 10-addresses.conf) "
                     "overrides it: remove it, then systemctl daemon-reload and restart swirlagent")
    return Check("unit", "ok", f"active, sandboxed, may reach {seen['IPAddressAllow']} and nothing else")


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


def _bare(addr: str) -> str:
    """'[::1]' → '::1', '127.0.0.53%lo' → '127.0.0.53'."""
    return addr.strip("[]").split("%", 1)[0]


def is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(_bare(addr)).is_loopback
    except ValueError:
        return False


def is_wildcard(addr: str) -> bool:
    return _bare(addr) in ("*", "0.0.0.0", "::")


def check_listen() -> Check:
    out = _cmd(["ss", "-H", "-lntup"])
    if out is None or out.returncode != 0:
        return Check("listen", "warn", "ss failed", "")
    odd, everywhere, llmnr, other = [], False, False, False
    for proto, addr, port, proc in parse_ss(out.stdout):
        if is_loopback(addr):
            continue
        if proc == "sshd" and proto == "tcp":
            continue
        if proto == "udp" and port in DHCP_CLIENT_PORTS:
            continue
        odd.append(f"{proto} {addr}:{port} {proc or '?'}")
        if port == LLMNR_PORT and (proc or "systemd-resolve").startswith("systemd-resolve"):
            llmnr = True                      # systemd-resolved's LLMNR responder: a setting, not a model server
            continue
        other = True
        everywhere = everywhere or is_wildcard(addr)
    if not odd:
        return Check("listen", "ok", "only SSH listens beyond loopback (the agent itself listens on nothing)")
    hint = ("systemd-resolved answers LLMNR (port 5355): set `LLMNR=no` in the [Resolve] section of "
            "/etc/systemd/resolved.conf and run `systemctl restart systemd-resolved`")
    if not other:
        fix = hint
    else:
        fix = "stop what you do not need, or bind it to 127.0.0.1"
        if everywhere:
            fix = ("a model server bound to all addresses is the common find: bind it to 127.0.0.1 (its host or "
                   "listen setting), so only this box reaches it; stop what else you do not need")
        if llmnr:
            fix += "; " + hint
    return Check("listen", "warn", "listening beyond loopback: " + ", ".join(sorted(set(odd))), fix)


def _json(argv: list[str]):
    out = _cmd(argv)
    if out is None or out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout or "null")
    except ValueError:
        return None


def _only_way_out(pairing: dict | None) -> bool:
    """Is the firewall this box's only way out — the interface toward it holds a /30 or /31 (a direct link) and
    the default route points at it? (Other interfaces' addresses do not matter here: without a route they lead
    nowhere.)"""
    if pairing is None:
        return False
    from .allow import firewall_address
    fw = firewall_address(pairing["url"])
    addrs = _json(["ip", "-j", "addr", "show"])
    route = _json(["ip", "-j", "route", "get", fw]) if fw else None
    if not isinstance(addrs, list) or not isinstance(route, list) or not route or not isinstance(route[0], dict):
        return False
    link = next((a for a in addrs if isinstance(a, dict) and a.get("ifname") == route[0].get("dev")), None)
    if not any(i.get("prefixlen") in (30, 31) for i in (link or {}).get("addr_info", []) if i.get("family") == "inet"):
        return False
    default = _json(["ip", "-j", "route", "show", "default"])
    # No default route at all is no other way out either (the link's own /30 still reaches the proxy)
    return isinstance(default, list) and \
        sorted({r.get("gateway") or "" for r in default if isinstance(r, dict)}) in ([fw], [])


WIN_PROBE = "203.0.113.1"      # an outside address (TEST-NET-3) for `ip route get`: which route wins


def check_routes(pairing: dict | None) -> Check:
    """On a direct link (the brain's interface toward the firewall holds a /30 or /31) the firewall is
    the only way out: the default route points at it and no other interface has an address."""
    if pairing is None:
        return Check("routes", "skip", "not paired")
    from .allow import firewall_address
    fw = firewall_address(pairing["url"])
    addrs = _json(["ip", "-j", "addr", "show"])
    route = _json(["ip", "-j", "route", "get", fw]) if fw else None
    if not isinstance(addrs, list) or not isinstance(route, list) or not route or not isinstance(route[0], dict):
        return Check("routes", "warn", "ip could not show the addresses or the route to the firewall", "")
    dev = route[0].get("dev")
    link = next((a for a in addrs if isinstance(a, dict) and a.get("ifname") == dev), None)
    prefixes = [i.get("prefixlen") for i in (link or {}).get("addr_info", []) if i.get("family") == "inet"]
    if not any(p in (30, 31) for p in prefixes):
        return Check("routes", "skip", f"not a direct link: the firewall is reached over {dev}, a shared network "
                                       "(the firewall's brain-link check says what that means)")
    others = []
    for a in addrs:
        if not isinstance(a, dict) or a.get("ifname") in (dev, "lo"):
            continue
        for i in a.get("addr_info", []):
            if i.get("scope") == "global":
                others.append(f"{a.get('ifname')} {i.get('local')}")
    default = _json(["ip", "-j", "route", "show", "default"])
    gateways = sorted({r.get("gateway") or "" for r in default if isinstance(r, dict)}) if isinstance(default, list) else []
    problems, fixes = [], []       # the fix names only what is still wrong
    if others:
        problems.append("other interfaces have addresses: " + ", ".join(others))
        fixes.append("take the address off every other interface (unplug Wi-Fi and spare ports)")
    persist = (f"make it persistent in this box's network configuration (netplan: `routes: [{{to: default, via: {fw}}}]` "
               f"on {dev}; a route added with `ip route` is lost when the link goes down, as at the firewall's reboot)")
    if not gateways:
        # A runtime-only default route went with the firewall's reboot (the link's carrier bounced)
        problems.insert(0, "no default route at all: only the link's own /30 is reachable, so the model's endpoint "
                           "and anything routed through the firewall are not")
        fixes.insert(0, f"route through the firewall: default via {fw} dev {dev}, and {persist}")
        return Check("routes", "warn", "; ".join(problems), " and ".join(fixes))
    if gateways != [fw]:
        problems.insert(0, "the default route is " + ", ".join(g or "a device route" for g in gateways)
                        + f", not the firewall ({fw})")
        fixes.append(f"route through the firewall: default via {fw} dev {dev}, and {persist}")
        # A second default route (netplan's) beside the link's, at the same metric, can win: the brain's traffic then goes
        # round the firewall while the check would only say "another way out". The route that wins for an outside address
        # is what decides; when it is not the firewall, say so first.
        win = _json(["ip", "-j", "route", "get", WIN_PROBE])
        win = win[0] if isinstance(win, list) and win and isinstance(win[0], dict) else {}
        if win.get("gateway") and win.get("gateway") != fw:
            problems.insert(0, f"traffic to the outside leaves round the firewall: the default route that wins is "
                               f"via {win.get('gateway')} dev {win.get('dev')}")
            fixes.insert(0, "remove that default route (persistently, in this box's network configuration: a reboot "
                            "or a power cut brings a runtime-only change back)")
            return Check("routes", "fail", "; ".join(problems), " and ".join(fixes))
    if problems:
        return Check("routes", "warn", "this box has another way out: " + "; ".join(problems), " and ".join(fixes))
    return Check("routes", "ok", f"direct link on {dev}: the firewall ({fw}) is the only way out")


def check_ssh(root: Path) -> Check:
    if not (root / "usr/sbin/sshd").exists():
        return Check("ssh", "ok", "no SSH server installed")
    out = _cmd(["sshd", "-T"])
    if out is None or out.returncode != 0:
        return Check("ssh", "warn", "sshd -T failed: the config does not parse", "sshd -t shows the error")
    seen = {}
    for line in out.stdout.splitlines():
        key, _, value = line.partition(" ")
        seen[key.lower()] = value.strip().lower()
    wrong = [f"{k} {seen.get(k, '?')}" for k, v in SSHD_WANT.items() if seen.get(k) != v]
    if wrong:
        return Check("ssh", "warn", "not keys only: " + ", ".join(wrong),
                     "in /etc/ssh/sshd_config.d/: PasswordAuthentication no, KbdInteractiveAuthentication no, "
                     "PermitRootLogin no; then systemctl reload ssh (add your key first)")
    return Check("ssh", "ok", "keys only, no root login")


def check_sudo(root: Path) -> Check:
    files = [root / "etc/sudoers"]
    try:
        files += sorted((root / "etc/sudoers.d").iterdir())
    except OSError:
        pass
    found = []
    for f in files:
        if f.name == "README" or "." in f.name or f.name.endswith("~"):      # sudo itself skips these
            continue
        for line in (_read(f) or "").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "NOPASSWD" in line:
                found.append(f"{f.name}: {line.split()[0]}")
    if found:
        return Check("sudo", "warn", "passwordless sudo: " + ", ".join(found),
                     "anyone with that account's SSH key is root on the brain, with its token; prefer sudo with a password")
    return Check("sudo", "ok", "no passwordless sudo")


UPDATES_OFF = ("the firewall's update proxy is off ([brain] updates = false): this box gets no OS security updates "
               "and no new swirlagent over the link")
UPDATES_OFF_FIX = ("set [brain] updates = true on the firewall (Add-ons → Brain shows what it needs), or keep this box "
                   "current by hand")


def check_updates(root: Path, now: float | None = None, pairing: dict | None = None) -> Check:
    if not (root / "usr/bin/unattended-upgrade").exists():
        return Check("updates", "warn", "unattended-upgrades is not installed",
                     "apt install unattended-upgrades, then dpkg-reconfigure -plow unattended-upgrades")
    out = _cmd(["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"])
    value = ""
    if out is not None and out.returncode == 0:
        value = out.stdout.strip().rpartition(" ")[2].strip('";')
    if value not in ("1", "always"):
        return Check("updates", "warn", f"APT::Periodic::Unattended-Upgrade is {value or 'unset'}",
                     "dpkg-reconfigure -plow unattended-upgrades (it writes /etc/apt/apt.conf.d/20auto-upgrades)")
    # With the firewall's proxy off and the link the only way out, nothing can answer apt:
    # say so now, not when the security index turns 14 days old
    if aptproxy.read_request_untrusted(aptproxy.request_file()) == aptproxy.OFF and _only_way_out(pairing):
        return Check("updates", "warn", UPDATES_OFF, UPDATES_OFF_FIX)
    # Configured is not the same as working. apt-get update exits 0 and writes its success
    # stamp with every source failed, so look at what it actually holds: the newest security archive's index.
    newest = newest_security_index(root)
    if newest is None:
        return Check("updates", "warn", "configured, but apt holds no index of a security archive: no package source "
                                        "has answered yet", updates_fix())
    days = int(max(0.0, (time.time() if now is None else now) - newest) // 86400)
    if days > UPDATES_MAX_DAYS:
        return Check("updates", "warn", f"configured, but no package source has answered for {days} days (the "
                                        "newest security index apt holds is that old)", updates_fix())
    if _source_refused(selfupgrade.site_of_file(), pairing) is not None:     # not silent here either
        return Check("updates", "ok", "security updates install by themselves; swirlagent's own source is refused by "
                                      "the firewall's proxy (see agent-updates)")
    return Check("updates", "ok", "security updates install by themselves")


def newest_security_index(root: Path) -> float | None:
    """The mtime of the newest security archive's Release file in apt's lists, or None. apt sets that mtime to the
    archive's Last-Modified (and leaves it on a 304), so it is how fresh the newest security index this box holds is.
    Debian `<codename>-security`, Ubuntu `<codename>-security` on any mirror, Ubuntu Pro's `*-apps-security`: all
    end the same way. The security pocket is re-signed often (Debian's Valid-Until is a week ahead); a main suite
    can sit unchanged for weeks, so it is no sign."""
    try:
        entries = list((root / APT_LISTS).iterdir())
    except OSError:
        return None
    times = []
    for f in entries:
        if "_dists_" in f.name and f.name.endswith(("-security_InRelease", "-security_Release")):
            try:
                times.append(f.stat().st_mtime)
            except OSError:
                pass
    return max(times, default=None)


AGENT_UPDATES_FIX = ("add the package source that publishes swirlagent (the project's: http://apt.swirlgate.org, "
                     "suite stable; the brain guide's \"Installing the agent\"), then `sudo apt update` (it writes the origin "
                     "by itself after every update, as does `sudo swirlagent apply-apt --origin-only`); on a direct "
                     "link its host must be in the firewall's [brain] update_hosts (an http:// source) or "
                     "update_https_hosts (an https:// source; apt.swirlgate.org by http:// is in the default update_hosts), and "
                     "in update_inside_hosts too when it resolves inside the firewall's networks (a registry on your "
                     "LAN): the proxy answers 403 otherwise")


def _swirlagent_policy() -> str | None:
    out = _cmd(["env", "LC_ALL=C", "LANG=C", "apt-cache", "policy", selfupgrade.PACKAGE])
    return out.stdout if out is not None and out.returncode == 0 else None


INSIDE_REFUSED_FIX = ("on the firewall: if {site} is your own package registry inside your network, add it to "
                      "[brain] update_inside_hosts (the brain's proxy refuses a host that resolves inside "
                      "your networks unless it is listed there; `swirlgate doctor` there names the reason under "
                      "brain-updates). Not if that name sits behind a reverse proxy shared with other services (one "
                      "address for many sites): the brain could ask that proxy for any of them; give the registry an "
                      "address of its own, or use the project's http://apt.swirlgate.org")


_PROBED: dict = {}


def _source_refused(site: str | None, pairing: dict | None) -> str | None:
    """The proxy's refusal of swirlagent's own source, when apt goes through the firewall's proxy (a direct link).
    Asked once per doctor run (run_all clears the cache): `updates` and `agent-updates` share the answer."""
    if not site or not paths.apt_proxy_file().exists():
        return None
    scheme = selfupgrade.scheme_of_file() or "http"
    key = (site, scheme, json.dumps(pairing, sort_keys=True, default=str))
    if key not in _PROBED:
        _PROBED[key] = proxy_refusal(site, scheme, pairing)
    return _PROBED[key]


def check_agent_updates(pairing: dict | None = None) -> Check:
    """New swirlagent versions install by themselves (selfupgrade.py wrote one Origins-Pattern entry for the source
    they come from), or not. It reads `apt-cache policy swirlagent` too, so a version installed from a file that is
    newer than the source, and a source that offers it with no origin written, are said as they are (without
    apt-cache's answer: from the file alone)."""
    site = selfupgrade.site_of_file()
    pkg = _swirlagent_policy()
    pick = selfupgrade.chosen(pkg) if pkg is not None else None
    mine = selfupgrade.installed(pkg) if pkg is not None else None
    refused = _source_refused(site, pairing)
    if refused is not None:
        return Check("agent-updates", "warn", f"the firewall's update proxy refuses swirlagent's own source {site} "
                                              f"({refused}): no new swirlagent arrives until that changes",
                     INSIDE_REFUSED_FIX.format(site=site))
    if site:
        offered = {v for v, _, _ in selfupgrade.offers(pkg)} if pkg is not None else set()
        if pick is not None and mine and mine not in offered and selfupgrade.candidate(pkg) == mine:
            return Check("agent-updates", "warn", f"installed from a file ({mine}); {site} offers up to {pick[1]}: it "
                                                  "upgrades by itself when the source has a newer one",
                         f"nothing to do if running ahead of {site} is what you meant; otherwise publish {mine} (or "
                         "newer) there")
        detail = f"new swirlagent versions install by themselves from {site}"
        if selfupgrade.scheme_of_file() == "https" and paths.apt_proxy_file().exists():
            detail += " (by HTTPS: through the firewall's proxy it needs its host in [brain] update_https_hosts)"
        return Check("agent-updates", "ok", detail)
    if pick is not None:
        return Check("agent-updates", "warn", f"a package source offers swirlagent (up to {pick[1]}), but no upgrade "
                                              "origin is written: new versions need a hand install",
                     "sudo swirlagent apply-apt --origin-only; the distribution's own archive and a source whose "
                     "release has no site never get one (apt-cache policy shows them)")
    return Check("agent-updates", "warn", "installed from a file: no package source offers swirlagent, so new "
                                          "versions need a hand install", AGENT_UPDATES_FIX)


def check_disk() -> Check:
    out = _cmd(["findmnt", "-n", "-o", "SOURCE", "/"])
    source = (out.stdout.strip().split("[", 1)[0] if out is not None and out.returncode == 0 else "")
    if not source.startswith("/dev/"):
        return Check("disk", "skip", f"the root filesystem is on {source or 'an unknown device'}")
    out = _cmd(["lsblk", "-r", "-n", "-s", "-o", "TYPE", source])
    if out is None or out.returncode != 0:
        return Check("disk", "skip", f"lsblk could not describe {source}")
    if "crypt" in out.stdout.split():
        return Check("disk", "ok", f"the root filesystem ({source}) is encrypted")
    return Check("disk", "warn", f"the root filesystem ({source}) is not encrypted: the pairing token and the "
                                 "model's key are on it (the key in memory can reach swap)",
                 "reinstall with an encrypted disk (LUKS: the installer's guided, encrypted partitioning); whoever "
                 "takes the disk otherwise has the brain's token")


def where_of(entry: str | None) -> str | None:
    """The firewall's class of the model's host (swirlgate/config.py model_location), from the word the sandboxed
    agent wrote for its allow-list (allow.py: `localhost`, an address, or `any` for a host name): on-brain, private
    or external. None: no word. Text only: nothing is looked up or fetched."""
    if not entry:
        return None
    if entry == "localhost":
        return "on-brain"
    if entry == "any":
        return "external"                    # a name can resolve anywhere
    try:
        a = ipaddress.ip_address(entry)
    except ValueError:
        return None
    if a.is_loopback:
        return "on-brain"
    if any(a in n for n in PRIVATE_NETS if n.version == a.version):
        return "private"
    return "external"


def agent_state() -> dict:
    """state.json as the sandboxed daemon last wrote it ({} when there is none)."""
    try:
        data = json.loads(paths.state_file().read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _resolve(host: str) -> list[str]:
    """The addresses a name gives, in the order a client tries them (the system resolver, as the agent's own
    probe uses). Empty when it does not resolve."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(str(f[4][0]).split("%", 1)[0] for f in found))


def model_path(pairing: dict | None, entry: str | None, host: str | None) -> tuple[str, str]:
    """Which way the kernel sends this box's traffic to the model: (`local`, ``) for a model on this box, (`link`, dev)
    when it leaves over the interface toward the firewall, (`other`, dev) when it leaves over another one on a direct
    link (round the firewall), (`via`, dev) on a shared network, where any interface is as good as another, and
    (`unknown`, why) when it cannot be told. Only `ip route get` and the resolver are asked: nothing is sent to
    the model."""
    if entry == "localhost":
        return "local", ""
    if pairing is None:
        return "unknown", "not paired"
    word = host if entry == "any" else entry
    if not word:
        return "unknown", "the model's host is not recorded"
    try:
        literal = str(ipaddress.ip_address(_bare(word)))
    except ValueError:
        literal = None
    if literal is None:
        found = _resolve(word)
        if not found:
            return "unknown", "the name does not resolve"
        literal = found[0]
    if is_loopback(literal):
        return "local", ""
    from .allow import firewall_address
    fw = firewall_address(pairing["url"])
    toward = _json(["ip", "-j", "route", "get", literal])
    if not isinstance(toward, list) or not toward or not isinstance(toward[0], dict) or not toward[0].get("dev"):
        return "unknown", "ip could not show the route"
    dev = str(toward[0]["dev"])
    if toward[0].get("type") == "local" or dev == "lo":
        return "local", ""                      # one of this box's own addresses
    link = _json(["ip", "-j", "route", "get", fw]) if fw else None
    addrs = _json(["ip", "-j", "addr", "show"])
    if not isinstance(link, list) or not link or not isinstance(link[0], dict) or not isinstance(addrs, list):
        return "unknown", "ip could not show the route to the firewall"
    on_link = next((a for a in addrs if isinstance(a, dict) and a.get("ifname") == link[0].get("dev")), None)
    direct = any(i.get("prefixlen") in (30, 31) for i in (on_link or {}).get("addr_info", []) if i.get("family") == "inet")
    if not direct:
        return "via", dev
    return ("link" if dev == link[0].get("dev") else "other"), dev


def check_model(pairing: dict | None = None, routes: Check | None = None) -> Check:
    """What the agent itself last saw of its model, never a request of the doctor's own: the doctor runs as root,
    outside the unit's address allow-list, and the model's URL is the firewall's choice. Whether it answers is the
    daemon's last probe (`model_ok` in state.json); where it is comes from the word the agent wrote for its
    allow-list (`allow-request`). No probe result yet: skip. The way the kernel would send traffic to that address
    (`ip route get`, a name through the resolver) is named in the line; on a direct link a model reached over
    another interface than the one toward the firewall is never OK."""
    from .allow import dropin_allows, read_request
    st = agent_state()
    answers = st.get("model_ok")
    if not isinstance(answers, bool):
        return Check("model", "skip", "the agent has no probe result for a model (none is set, it has not probed "
                                      "yet, or the Anthropic API, which is never probed)")
    entry = read_request()
    where = where_of(entry)
    host = "a host name" if entry == "any" else (entry or "an unknown address")
    kind, dev = model_path(pairing, entry, st.get("model_host") if isinstance(st.get("model_host"), str) else None)

    def done(level: str, detail: str, fix: str = "") -> Check:
        """The rating of what the probe and the address say, with the way it went: an answer over another interface
        than the link is never plain OK, and is as bad as `routes` says the box's way out is."""
        if kind == "other":
            worse = "fail" if routes is not None and routes.level == "fail" else "warn"
            level = worse if LEVELS.index(worse) > LEVELS.index(level) else level
            note = f"over {dev}, round the firewall: see routes"
            return Check("model", level, f"the model answers, but {note} ({detail})" if answers else f"{detail}; {note}",
                         (fix + "; " if fix else "") + "fix what `routes` names: the brain's traffic to the model must leave over "
                         "the interface toward the firewall")
        if kind in ("link", "via"):
            detail += f" (reached via {dev})"
        elif level == "ok" and kind == "unknown":
            detail += f" (path not checked: {dev})"
        return Check("model", level, detail, fix)

    if answers is False and entry and dropin_allows(entry) is False:
        # Not the model's fault: the unit's allow-list does not let the agent reach it
        return done("warn", f"the agent may not reach its model ({host}): the unit's allow-list "
                                      "(10-addresses.conf) does not hold the model's address, so the brain runs "
                                      "without words and acts only by rule",
                     "sudo systemctl restart swirlagent (at its start the agent asks for the address again); if it "
                     "stays: sudo rm /var/lib/swirlagent/allow-request, then sudo systemctl restart swirlagent")
    if answers is False:
        return done("warn", f"the model ({host}) did not answer the agent's last probe: the brain runs "
                                      "without words and acts only by rule",
                     "start the model server; on this box: is it listening where the URL on Add-ons → Brain → Model "
                     "says? journalctl -u swirlagent")
    unlisted = st.get("model_unlisted")
    if isinstance(unlisted, str) and unlisted:          # it answers, but its list does not name the model
        name = "".join(c for c in unlisted if c.isprintable())[:64]
        outside = ", and it is outside your network: what the brain is shown goes there" if where == "external" else ""
        return done("warn", f"the model endpoint ({host}) answers, but does not list {name}: calls may fail "
                                      f"or reach another model{outside}",
                     "check the model name on Add-ons → Brain → Model against what the server serves "
                     "(curl <url>/models); a server that ignores the name or lists an alias is fine"
                     + ("; run the model on the brain or on your network" if outside else ""))
    if where == "external":
        return done("warn", f"the model is at {host}, outside your network: what the brain is shown goes there",
                     "run the model on the brain or on your network, or take devices, dns and traffic out of the "
                     "modes' groups on Add-ons → Brain")
    if where == "on-brain":
        return done("ok", "the model is on this box and answers: nothing leaves this box")
    if where == "private":
        return done("ok", f"the model is on your network ({host}) and answers: what the brain is shown stays "
                                    "on your network")
    return done("ok", "the model answers (where it is: no allow-list request yet)")


def _firewall_time(answer: dict) -> float | None:
    raw = answer.get("time")
    if not isinstance(raw, str):
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def check_clock(answer: dict | None, now: float | None = None) -> Check:
    if answer is None:
        return Check("clock", "skip", "no heartbeat to compare with")
    theirs = _firewall_time(answer)
    if theirs is None:
        return Check("clock", "skip", "the firewall's heartbeat carries no time")
    off = (time.time() if now is None else now) - theirs
    if abs(off) > CLOCK_MAX_S:
        return Check("clock", "warn", f"this box's clock is {abs(off):.0f} s {'ahead of' if off > 0 else 'behind'} "
                                      "the firewall's", "turn on time sync: timedatectl set-ntp true, with a time "
                                                        "server this box can reach (on a direct link: the "
                                                        "firewall's link address, with the link's network in "
                                                        "[ntp] serve on the firewall)")
    return Check("clock", "ok", f"within {CLOCK_MAX_S} s of the firewall's ({off:+.0f} s)")


def run_all(root: Path = Path("/"), now: float | None = None) -> list[Check]:
    _PROBED.clear()
    try:
        pairing, error = paths.load_pairing(), None
    except paths.PairingError as e:
        pairing, error = None, str(e)
    unit = check_unit()
    chan, answer = check_channel(pairing, stopped=unit.level == "fail" and unit.detail.endswith(STOPPED))
    routes = check_routes(pairing)
    return [check_pairing(pairing, error), chan, unit, check_listen(), routes,
            check_ssh(root), check_sudo(root), check_updates(root, now, pairing), check_agent_updates(pairing), check_disk(),
            check_model(pairing, routes), check_clock(answer, now)]


def worst(checks: list[Check]) -> str:
    return max((c.level for c in checks), key=LEVELS.index, default="ok")


def exit_code(checks: list[Check]) -> int:
    """0 everything ok or skipped, 1 a warning, 2 a failure."""
    return EXIT[worst(checks)]


def report(checks: list[Check], as_json: bool = False) -> tuple[str, int]:
    """Text (or JSON) for the CLI, and its exit code."""
    if as_json:
        return json.dumps([asdict(c) for c in checks], indent=2), exit_code(checks)
    lines = []
    for c in checks:
        lines.append(f"{c.level.upper():5} {c.name:8} {c.detail}")
        if c.fix and c.level not in ("ok", "skip"):
            lines.append(f"{'':5} {'':8} → {c.fix}")
    return "\n".join(lines), exit_code(checks)


def saved(checks: list[Check], now: float | None = None) -> str:
    """doctor.json: when, and every check."""
    return json.dumps({"at": int(time.time() if now is None else now), "checks": [asdict(c) for c in checks]}) + "\n"


__all__ = ["Check", "run_all", "report", "exit_code", "saved", "parse_ss", "where_of"]

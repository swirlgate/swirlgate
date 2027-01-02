"""swirlgate.toml: load, validate, save.

The config is parsed into plain dataclasses. Parsing never raises on bad content: every problem
becomes a `ConfigError` with a dotted path (`network[2].address`), so the console can show all of
them at once next to the field they belong to. Only a file that is not TOML at all raises.
"""
from __future__ import annotations

import contextvars
import ipaddress
import json
import os
import re
import socket
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

import tomli_w

from swirlgate import confignorm, expected, fsio, netparse, sshkeys

DEFAULT_PATH = Path("/etc/swirlgate/swirlgate.toml")

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,9}\Z")       # fits IFNAMSIZ with a "br-" prefix
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")
HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
PORTSPEC_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*\Z", re.ASCII)       # nft reads no other digits
RULE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")   # lands in nft comments: no quotes
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d\Z", re.ASCII)       # systemd reads no other digits
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
PORTRANGE_RE = re.compile(r"^\d{1,5}(-\d{1,5})?\Z", re.ASCII)
ZERO_LED_PORT_RE = re.compile(r"(?<![0-9])0[0-9]")
ZERO_LED_PORT = 'write a port without a leading zero ("443", not "0443"): nft reads a number that starts with 0 as octal'


def zero_led_port(spec) -> bool:
    """A port spec with a number written with a leading zero ("0443", "80,0090"): nft would read it as octal."""
    return isinstance(spec, str) and ZERO_LED_PORT_RE.search(spec) is not None


def unicast_mac(mac) -> bool:
    """A MAC that can be a device's own: not all zeros and without the group bit (multicast, broadcast).
    A `[[quarantine]]` of ff:ff:ff:ff:ff:ff would drop every ARP broadcast between the box's bridged ports."""
    m = str(mac).lower()
    return bool(MAC_RE.match(m)) and m != "00:00:00:00:00:00" and not int(m[:2], 16) & 1


NOT_UNICAST = "a device's own MAC: not multicast or broadcast (the first byte's lowest bit set), not all zeros"


def _ranges_ascend(spec: str) -> bool:
    """Every range of a port spec must go up ("90-80" would pass validate and be refused only by nft)."""
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        if hi and int(lo) > int(hi):
            return False
    return True
WG_NAME_RE = re.compile(r"^wg\d{1,4}\Z")
# An IPsec tunnel is an interface too: "xfrm-<name>". It must fit IFNAMSIZ (15), so the name is at
# most 10 characters, like NAME_RE but with '-' instead of '_'.
IPSEC_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,9}\Z")
IPSEC_PROPOSALS = ("modern", "compatible")
# An IKE identity: an address or a name. swanctl writes it into a quoted conf.d value, so nothing
# outside these shapes is accepted.
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}\Z")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\Z")
NOTIFY_EVENTS = ("system", "actions", "brain")
NOTIFY_SEVERITIES = ("info", "warn", "urgent")    # lowest first
NOTIFY_MAX = 8
FEED_NAME_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")   # also keys the cache file name: keep it path-safe
FEED_AUTH = ("basic", "bearer")
BUILTIN_FEEDS = ("ai-services",)     # lists that ship with the package: a feed's url is `builtin:<name>`
BUILTIN_PREFIX = "builtin:"
# An IANA zone name as under /usr/share/zoneinfo: Area/Location, sometimes three levels. The shape is
# only a guard; whether it is a zone is decided by the file on this box (ZONE_DIR below).
# `+` is allowed because tzdata has Etc/GMT+3 (which is UTC-3: POSIX signs are inverted) and GMT+0.
ZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z][A-Za-z0-9_+-]*){0,2}\Z")
ZONE_DIR = "usr/share/zoneinfo"
# An XKB layout with an optional variant (us, tr:f). Config only refuses shapes setupcon could not write.
KEYMAP_RE = re.compile(r"^[a-z]{2,8}(:[a-z0-9_-]{1,20})?\Z")
DOH_NAME_RE = re.compile(r"^[a-z0-9-]{1,32}\Z")    # the name lands in dnscrypt-proxy.toml as a server name
# https://<name>[:port]/<path>, a dotted lower-case name and never an IP literal: the TLS certificate
# is checked against the host in the URL, and dnscrypt-proxy sends it as Host/SNI. The bounds matter:
# the stamp writes host and path with a one-byte length prefix, so a longer one cannot be encoded
# (and a config that validates must never crash a render).
DOH_URL_RE = re.compile(
    r"^https://(?P<host>(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})"
    r"(?::(?P<port>[1-9]\d{0,4}))?(?P<path>/[A-Za-z0-9._~%/?=&+-]*)\Z")
DOH_HOST_MAX = 248                 # 253 for a name, minus ":port" — fits the stamp's length byte
DOH_PATH_MAX = 250
# Names answered NXDOMAIN for every device when DoH is on, so that other DoH clients (Firefox,
# iCloud Private Relay) step aside. A local record for one of them would undo that.
DOH_CANARIES = ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z")
# A name a block list may hold (feeds, a policy's own names): at least two labels and a TLD that starts with a
# letter, which keeps a bare label or an address out. NEVER_BLOCK are the names no list may take.
_BLOCK_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
BLOCK_NAME_RE = re.compile(rf"^(?:{_BLOCK_LABEL}\.)+[a-z][a-z0-9-]{{0,62}}\Z")
NEVER_BLOCK = frozenset({"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
                         "ip6-loopback"})
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}:\d{1,5}\Z")
LEASE_RE = re.compile(r"^(?:\d+[mhd]|infinite)\Z", re.ASCII)       # nor does dnsmasq
# The export feeds' collector: an IPv4 address or a DNS name, and a port. An address keeps working
# when DNS does not; a name follows the collector when its address changes. pmacctd resolves a name
# when it starts, systemd-journal-upload at each connect.
HOST_PORT_RE = re.compile(r"^(?P<host>[A-Za-z0-9.-]+):(?P<port>\d{1,5})\Z")
EXPORT_URL_RE = re.compile(r"^https?://(?P<host>[A-Za-z0-9.-]+):(?P<port>\d{1,5})/?\Z")

POLICIES = ("accept", "reject", "drop")
PROTOS = ("static", "dhcp", "none", "pppoe")
PPPOE_USER_RE = re.compile(r"^[A-Za-z0-9@._+-]{1,64}\Z")
RULE_PROTOS = ("tcp", "udp", "icmp", "any")
# IPv6 per network: off | dhcpv6 (the uplink: RA + DHCPv6 with prefix delegation) |
# static (address6; with gateway6 the uplink, without it an inside /64 announced by RA) |
# delegated (an inside network: one /64 of the uplink's delegated prefix, plus the ULA /64)
IPV6_MODES = ("off", "dhcpv6", "static", "delegated")
# A backup inside what it backs up, or on a filesystem that vanishes at boot, is no backup.
BACKUP_TIME = "03:10"       # what packaging/systemd/swirlgate-backup.timer has
BACKUP_TARGETS = {"usb": ("usb_uuid",), "nfs": ("nfs_server", "nfs_export")}      # each kind and the keys it needs
# ext4's UUID and the short serial number of vfat and exfat, as lsblk prints them
BACKUP_UUID_RE = re.compile(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}|[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}")
BACKUP_NOT_UNDER = ("/etc", "/run", "/proc", "/sys", "/dev", "/tmp", "/var/lib/swirlgate", "/usr", "/boot")


@dataclass
class ConfigError:
    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.message}"


@dataclass
class System:
    # None: swirlgate leaves the OS host name alone. Set, it becomes the OS host name on apply
    # (modules/hostname.py) and the name the console shows.
    hostname: str | None = None
    # None means "leave the OS alone": a box that got swirlgate through apt keeps whatever its owner set.
    # Set, they become the box's clock (modules/timezone.py: time rules and log lines run on it) and its
    # console keyboard (modules/keymap.py).
    timezone: str | None = None
    keymap: str | None = None
    # Where logs live. None = "auto": in RAM when the root disk is flash (SD, eMMC, USB), on disk
    # otherwise (swirlgate/storage.py). "disk" / "ram" pin it.
    logs: str | None = None
    # Once the box is up, the kernel loads no further module until the next boot (modules/module_lock.py). Switching it off
    # opens nothing before that boot.
    module_lock: bool = False


@dataclass
class Port:
    name: str
    mac: str
    # The MAC the port puts on the wire (for an ISP that only answers the old router's MAC). Absent: the
    # NIC's own. `mac` stays the permanent address, so the .link match keeps working after a clone.
    clone_mac: str | None = None


@dataclass
class Vlan:
    """A tagged VLAN on a port (802.1Q): a virtual port named `name` that a network can use like any
    other. The parent port is a trunk; it may also carry an untagged network of its own, but it
    cannot be bridged with other ports (a bridge port hands every frame to the bridge first)."""
    name: str
    port: str
    id: int


@dataclass
class Network:
    name: str
    ports: list[str]
    zone: str
    proto: str = "static"
    address: str | None = None          # "192.168.10.1/24" (interface address + prefix)
    gateway: str | None = None
    # proto = "pppoe": the ISP login (the password is not here: /etc/swirlgate/pppoe.secret) and the
    # PPP MTU (default 1492). The address and the default route come from the ISP.
    username: str | None = None
    mtu: int | None = None
    # IPv6. Absent = "off": the network has no IPv6 at all.
    ipv6: str = "off"
    address6: str | None = None         # "2001:db8:0:10::1/64" (ipv6 = "static")
    gateway6: str | None = None         # the v6 default route (static uplink only)
    pd_length: int | None = None        # ipv6 = "dhcpv6": delegated prefix size to ask for (default 56)
    subnet_id: int | None = None        # ipv6 = "delegated": which /64 (absent: networkd picks)
    # Drop packets whose source address would not be routed back out of this network (strict reverse
    # path, both families). false only for asymmetric routing the admin knows about.
    antispoof: bool = True
    # Several uplinks ([multiwan]). On an uplink: `weight` is its share of the new connections in balance mode (0 =
    # standby: used only when no uplink with a weight is up) and `priority` its place in failover (lower first; also
    # the order of standby uplinks and of the box's own traffic). On an inside network: `uplink` pins its new
    # connections to that uplink, `fallback` says what happens while the uplink is down ("any": the other uplinks
    # take them, "block": they are refused).
    weight: int | None = None
    priority: int | None = None
    uplink: str | None = None
    fallback: str | None = None
    # A restricted uplink (a metered mobile line behind a fibre one) takes no part in the weights or the failover order:
    # a connection leaves by it only when a rule (or a pin) names it. Nothing else does, the box's own traffic included.
    restricted: bool | None = None

    @property
    def link(self) -> str:
        """The layer-2 device: the bridge, or the single port."""
        return f"br-{self.name}" if len(self.ports) > 1 else self.ports[0]

    @property
    def device(self) -> str:
        """The kernel interface this network's address lives on (the ppp device for PPPoE)."""
        return f"ppp-{self.name}" if self.proto == "pppoe" else self.link

    @property
    def interface(self) -> ipaddress.IPv4Interface | None:
        """None without an address, and for one that is none: `validate` names that one and has to get past it."""
        try:
            return ipaddress.IPv4Interface(self.address) if self.address else None
        except ValueError:
            return None

    @property
    def interface6(self) -> ipaddress.IPv6Interface | None:
        try:
            return ipaddress.IPv6Interface(self.address6) if self.address6 else None
        except ValueError:
            return None

    @property
    def v6_uplink(self) -> bool:
        """The network IPv6's default route leaves by: dhcpv6, or static with a gateway6."""
        return self.ipv6 == "dhcpv6" or (self.ipv6 == "static" and self.gateway6 is not None)

    @property
    def v6_inside(self) -> bool:
        """An inside network swirlgate announces a prefix on (router advertisements)."""
        return self.ipv6 == "delegated" or (self.ipv6 == "static" and self.gateway6 is None)


@dataclass
class Route:
    target: str
    via: str


@dataclass
class Zone:
    name: str
    input: str = "reject"
    output: str = "accept"
    forward: str = "reject"
    masquerade: bool = False
    # DNS forcing: plain DNS (53) from this zone goes to swirlgate's own resolver whatever address the
    # device asked; DNS-over-TLS (853) out of the zone is rejected. (DoH on 443 cannot be told apart.)
    force_dns: bool = False
    # The big public DoH/DoT resolvers, by name (NXDOMAIN) and by address (443/853 rejected on the way
    # out): a device's own encrypted DNS falls back to swirlgate's (swirlgate/doh_block.py).
    block_doh: bool = False


@dataclass
class Forwarding:
    src: str
    dest: str


@dataclass
class Rule:
    name: str
    src: str
    target: str
    dest: str | None = None             # None: traffic to the box itself
    proto: str = "any"
    src_ip: str | None = None
    dest_ip: str | None = None
    dest_port: str | None = None
    # Time rules: the rule only matches inside this window (local time of the box). start > stop
    # crosses midnight ("22:00" → "07:00"). weekdays: mon tue wed thu fri sat sun (absent = every day).
    start_time: str | None = None
    stop_time: str | None = None
    weekdays: list[str] | None = None


@dataclass
class Quarantine:
    """A device cut off by MAC: nothing it sends is forwarded, and only DHCP reaches the box (between the
    box's own bridged ports too, through `table bridge swirlgate`)."""
    mac: str
    name: str
    note: str = ""


@dataclass
class SshKey:
    """An SSH public key that may log in as `user` (rendered to /run/swirlgate/ssh/<user>.keys, which
    sshd reads next to ~/.ssh/authorized_keys). Checked by swirlgate/sshkeys.py: no options, no DSA,
    RSA only from 3072 bits."""
    user: str
    key: str


@dataclass
class Redirect:
    """Port forwarding (DNAT): traffic arriving in zone `src` for `src_dport` goes to dest_ip[:dest_port]."""
    name: str
    proto: str                          # tcp | udp
    src_dport: str                      # one port or a range "8000-8100"
    dest_ip: str
    src: str = "wan"
    dest_port: str | None = None        # default: same as src_dport


@dataclass
class Wireguard:
    """A WireGuard interface (systemd-networkd). The private key lives in
    /etc/swirlgate/wireguard/<name>.key (root, 0600), created on first apply; never in this file."""
    name: str
    address: str                        # "10.8.0.1/24"
    zone: str
    listen_port: int | None = None
    address6: str | None = None         # optional second address, "fd00:8::1/64"


@dataclass
class WireguardPeer:
    interface: str
    name: str
    public_key: str
    allowed_ips: list[str]
    endpoint: str | None = None         # "host:port" for peers swirlgate dials
    keepalive: int | None = None
    # Only with [multiwan] and an endpoint: the uplink the tunnel to this peer leaves by, or a list (the first that is
    # up). While none of them is up the tunnel is down. Unset, the tunnel follows the box's own traffic.
    uplink: str | list[str] | None = None
    # A second secret, and like the private key it is not in this file: the key itself lives in
    # /etc/swirlgate/wireguard/<interface>.<peer>.psk (modules/wireguard_keys.py). This only says the
    # peer has one.
    preshared_key: bool = False


@dataclass
class Ipsec:
    """An IPsec site-to-site tunnel. Route-based: the tunnel is an XFRM interface
    "xfrm-<name>" in a zone, like a WireGuard interface, so the firewall and DNS forcing work with
    no IPsec-specific rule. The pre-shared key is not here: /etc/swirlgate/ipsec/<name>.psk
    (modules/ipsec.py), written by `swirlgate ipsec-psk NAME`.

    local_subnets / remote_subnets are the tunnel's two ends: they become the child SA's traffic
    selectors, the routes on the interface and the netdev's [Route] lines. `initiate = true` means
    this box dials (start_action = start); false waits for the peer."""
    name: str                           # "office" → interface xfrm-office, ≤ 15 chars
    zone: str
    remote: str                         # the peer: an address or a DNS name
    local_subnets: list[str] = field(default_factory=list)
    remote_subnets: list[str] = field(default_factory=list)
    initiate: bool = True
    proposals: str = "modern"           # "modern" | "compatible" (see modules/ipsec.py)
    local_id: str | None = None         # default: this box's address
    remote_id: str | None = None        # default: remote


@dataclass
class Dhcp:
    start: int = 100
    limit: int = 150
    lease: str = "12h"


@dataclass
class Host:
    name: str
    mac: str
    ip: str


@dataclass
class Feed:
    """One blocklist source: a named https URL, or `builtin:<name>` for a list that ships with the
    package (BUILTIN_FEEDS). Can be switched off without deleting it."""
    name: str
    url: str
    enabled: bool = True


@dataclass
class DohServer:
    """One DNS over HTTPS server. `url`'s host is a name (TLS checks the certificate against it),
    `ip` is how we reach it without asking DNS first — no bootstrap resolver anywhere."""
    name: str
    url: str                          # https://<host>[:port]/<path>
    ip: str                           # IPv4, required


@dataclass
class DnsPolicy:
    """Networks whose DNS uses these feeds' block lists instead of the default (enabled) ones: a second
    dnsmasq on its own port, which nft sends those networks' queries to."""
    name: str
    networks: list[str]
    feeds: list[str] = field(default_factory=list)
    block: list[str] = field(default_factory=list)   # names of its own, blocked with everything below them


@dataclass
class Dns:
    upstream: list[str] = field(default_factory=list)
    rebind_domains: list[str] = field(default_factory=list)
    blocklists: list[str] = field(default_factory=list)   # another spelling of feed: turned into it on load, never written
    feed: list[Feed] = field(default_factory=list)        # [[dns.feed]]: hosts, domain or ||adblock^ lists
    allow: list[str] = field(default_factory=list)        # never blocked, subdomains included
    doh: list[DohServer] = field(default_factory=list)    # [[dns.doh]]: DoH servers (dnscrypt-proxy)
    doh_fallback: str = "none"                            # "none" | "plain"; means something only with DoH
    # dnsmasq logs every query (name, type, asking device) to the journal, where the console's DNS tool
    # and [journal_export] pick it up. Off by default: it is per-device browsing history.
    log_queries: bool = False
    # dnsmasq's stop-dns-rebind drops an upstream answer in a private range. 127.0.0.0/8 and 0.0.0.0
    # are let through by default because filtering resolvers answer a blocked name that way and
    # DNS block lists answer 127.0.0.x; off drops those answers too.
    rebind_localhost_ok: bool = True
    policy: list[DnsPolicy] = field(default_factory=list)  # [[dns.policy]]
    # Names this box answers NXDOMAIN for, itself: the name and everything below it. A short
    # hand-written list, unlike the blocklists, which are feeds. The one that matters on a real
    # network is resolver.arpa (RFC 9462): without it a device discovers an encrypted resolver and
    # starts asking it directly, behind the box's back.
    nxdomain: list[str] = field(default_factory=list)


@dataclass
class Ntp:
    """Time. Absent section = swirlgate leaves chrony on Debian's defaults (the Debian pool)."""
    servers: list[str] = field(default_factory=list)    # upstream: IPv4 or host names; preferred over the pool
    serve: list[str] = field(default_factory=list)      # networks whose devices may ask swirlgate for the time


@dataclass
class SqmLine:
    """The same shaper for one more uplink ([[sqm.also]], only with [multiwan]): each line has its own rates."""
    network: str
    download: int                       # Mbit/s
    upload: int                         # Mbit/s
    overhead: int | None = None


@dataclass
class Sqm:
    """Smart queue management (cake) on the uplink: egress shaped on the network's port, ingress
    through ifb-<network>. Rates a little under the line's real speed. With several uplinks ([multiwan]) `also`
    adds the others, each with its own rates."""
    network: str
    download: int                       # Mbit/s
    upload: int                         # Mbit/s
    overhead: int | None = None         # bytes per packet the line adds; None = cake's own
                                        # `conservative` (packaging/lib/sqm), not someone's line
    also: list[SqmLine] = field(default_factory=list)


@dataclass
class Netflow:
    """NetFlow v9 or IPFIX export to a flow collector. Defaults: v9, at most 16384 flows, maxlife 300.
    IPv4 only: IPv6 flows are filtered out. No sampling, not as an option either: a sampled
    feed breaks a collector that counts flows silently."""
    collector: str                                # "192.0.2.10:2055" or "flows.example:2055"
    networks: list[str] = field(default_factory=list)    # static networks to watch; at least one
    version: int = 9                              # 9 = NetFlow v9, 10 = IPFIX (pmacct nfprobe_version)
    max_flows: int = 16384                        # flows tracked at once, per watched network
    maxlife: int = 300                            # seconds: a long flow is exported at least this often


@dataclass
class Mdns:
    """The mDNS reflector: avahi-daemon carries mDNS/DNS-SD between these networks, so a Chromecast on one
    finds a sender on another. At least two networks; never a network in the zone the IPv4 default route
    leaves by (that would reflect onto the uplink)."""
    networks: list[str] = field(default_factory=list)


@dataclass
class Canary:
    """A decoy address and decoy ports that no device has a reason to touch (swirlgate/canary.py). Nothing
    listens on them: nftables log rules only, and the box's own policy still answers. `address`: an unused
    address inside one of the networks. `tcp_ports` / `udp_ports` ("23", "23,3389", "5000-5010"): ports on the
    box's own address in each of `networks`, which no service of the box uses. `wan_tcp_ports`: the same towards
    the internet, on every uplink; with CrowdSec on, a source that tries one is banned."""
    address: str | None = None
    tcp_ports: str | None = None
    udp_ports: str | None = None
    networks: list[str] = field(default_factory=list)
    wan_tcp_ports: str | None = None


@dataclass
class Upnp:
    """Port mapping for the devices of the listed networks: UPnP IGD, and NAT-PMP with PCP (miniupnpd). A device
    asks the box to forward an external port to itself and no other address; the box refuses ports outside
    `ports` and ports it serves itself. Off unless the section exists. IPv4 only. `protocols` names what answers:
    `upnp`, and `natpmp`, which is NAT-PMP and PCP together (the engine has one switch for both)."""
    networks: list[str] = field(default_factory=list)
    ports: str = "1024-65535"                     # the external ports a device may ask for: one port or "low-high"
    max_lifetime: int = 86400                     # seconds a PCP mapping may last (120 to 86400)
    protocols: list[str] = field(default_factory=lambda: ["upnp"])
    network: str | None = None                    # the uplink mappings are made on; required with several uplinks


@dataclass
class JournalExport:
    """Every log line swirlgate writes, pushed to a log collector (systemd-journal-upload)."""
    url: str                                      # http(s)://<IPv4>:<port> — no path, no credentials


@dataclass
class DnsRecord:
    """A name swirlgate's DNS answers itself, never asking upstream. subdomains = true: the name and
    everything below it (dnsmasq address=/name/ip); false: that one name, with its reverse lookup
    (host-record=name,ip)."""
    name: str                           # "printer.lan", "nas.example"
    ip: str
    subdomains: bool = False


@dataclass
class BlockFeed:
    """A named URL returning addresses, loaded into an nft set without an apply.
    kind "ip": IPv4/IPv6 addresses and prefixes, dropped both ways; kind "mac": MAC addresses that join
    the quarantine (DHCP only). `every`: how often it is fetched, "1m" to "7d". `auth`: how the box signs in to the
    server; the credential is not in this file but in /etc/swirlgate/sources/block_feed/<name>.secret, set with
    `swirlgate block-feed-secret NAME`."""
    name: str
    url: str
    kind: str = "ip"
    every: str = "1d"
    enabled: bool = True
    auth: str | None = None                       # basic | bearer


@dataclass
class IntelFeed:
    """One [[zeek.intel]] table: a named list of indicators (addresses, networks, domains, URLs, file hashes) that Zeek
    looks for in the traffic. The section belongs to the add-on, so the table lives in `extra["zeek"]`; `zeek_intel`
    reads it. The credential of a feed with `auth` is /etc/swirlgate/sources/zeek_intel/<name>.secret, set with
    `swirlgate zeek-intel-secret NAME`."""
    name: str
    url: str                                      # https:// only
    every: str = "1d"
    auth: str | None = None                       # basic | bearer


@dataclass
class Notify:
    """A channel the box tells its owner things through. The secret (a Telegram bot token, or a webhook's
    optional bearer token) is not in this file: it lives in /etc/swirlgate/notify/<name>.secret, set with
    `swirlgate-priv notify-secret NAME`. `events`: which classes of message it wants (NOTIFY_EVENTS);
    `min_severity`: the lowest severity it wants."""
    name: str
    kind: str                                     # telegram | webhook
    chat: str | None = None                       # telegram only: the chat id
    url: str | None = None                        # webhook only
    min_severity: str = "warn"
    events: list[str] = field(default_factory=lambda: list(NOTIFY_EVENTS))
    enabled: bool = True


@dataclass
class Geoip:
    """Block whole countries. `countries`: ISO 3166-1 alpha-2 codes, upper case, checked against the fixed
    list in swirlgate/geoip.py. `direction` "in" drops traffic *from* those countries, "both" also
    traffic *to* them. `every`: how often the DB-IP Lite country file is downloaded; same shape as a
    [[block_feed]]'s, but at least a day (the file is monthly). The parser takes m/h/d only: a week is "7d"."""
    countries: list[str] = field(default_factory=list)
    direction: str = "in"
    every: str = "7d"


@dataclass
class ExpectedFlow:
    """A flow its owner expects ([[actions.expected]], swirlgate/expected.py). `source` opens the connection: an address, a
    prefix, a MAC, or an inside network or WireGuard interface by name. Without `destination` (an address or a prefix) it
    is every destination, without `port` every port there."""
    source: str
    destination: str | None = None
    port: int | None = None
    note: str = ""


@dataclass
class Actions:
    """Timed actions (swirlgate/actions.py). `protected`: addresses, prefixes and MACs no timed action may
    ever target (an address inside a protected prefix is protected too). `testers`: the hosts the owner
    declares as authorised testers (addresses, MACs, prefixes no wider than /24, IPv6 /120); the brain
    reports their alerts and never acts against them (it learns both from brain_config). `expected`: the flows whose
    alerts of policy and informational classes open no incident of the brain."""
    protected: list[str] = field(default_factory=list)
    testers: list[str] = field(default_factory=list)
    expected: list[ExpectedFlow] = field(default_factory=list)


@dataclass
class Backup:
    """Nightly backup of the box's own state (swirlgate.toml, its history, the secrets in /etc/swirlgate,
    the console's accounts) as one tar.gz, either into `dir`, a directory the admin provides and mounts, or onto a
    `target` the box mounts itself for the length of the run (swirlgate/backup_target.py): the USB disk with the
    filesystem `usb_uuid`, or the NFS share `nfs_export` of `nfs_server`, there in the directory `folder` (None: the
    host name). The newest `keep` archives stay. `time`: when it runs, "HH:MM" on the box's own clock."""
    dir: str | None = None
    keep: int = 14
    time: str = BACKUP_TIME
    target: str | None = None
    usb_uuid: str | None = None
    nfs_server: str | None = None
    nfs_export: str | None = None
    folder: str | None = None


BRAIN_MODES = ("management", "monitoring", "defense")   # low to high
# The permission groups an owner may tick for a mode; `brain` (what every paired brain has) is not
# among them. swirlgate/mcp_tokens.py builds a token's scopes from the same names.
GROUPS_READ = ("health", "config", "alerts", "devices", "dns", "traffic")
GROUPS_SAY = ("notify",)
GROUPS_DRAFT = ("propose",)      # prepares something a person may apply; changes nothing itself
GROUPS_ACT = ("maintain", "block", "isolate")
GRANTABLE = GROUPS_READ + GROUPS_SAY + GROUPS_DRAFT + GROUPS_ACT
CONSOLE_PORT = 8443         # where the console listens (packaging/systemd/swirlgate-web.service)
# How many connections one address may hold open to the console at once. A browser keeps about six, an MCP client
# and the brain one or two each; without a cap a single device can hold every connection the console has and lock
# the owner out of it. The firewall refuses the ones over it (modules/firewall.py).
# A connection that both ends have closed no longer counts; one that is half closed counts until it times out.
CONSOLE_CONNECTIONS_PER_ADDRESS = 64
# DNS over TCP: dnsmasq answers each connection from a process of its own and has DNS_TCP_CONNECTIONS of them (its
# own default is 20). A connection that sends half a question holds its process until dnsmasq gives up on it, so
# without a cap one device holding that many keeps every other device from an answer over TCP (a long answer, a
# DNSSEC one). The firewall refuses the ones over DNS_TCP_CONNECTIONS_PER_ADDRESS (modules/firewall.py); a resolver
# asks over TCP one or two at a time. Questions over UDP are not touched by either figure.
DNS_TCP_CONNECTIONS = 128
DNS_TCP_CONNECTIONS_PER_ADDRESS = 16
# DNS over UDP: dnsmasq keeps a record for every question it has passed on and not yet had answered, DNS_FORWARD_MAX
# of them (its own default is 150), and holds one for DNS_FORWARD_HELD seconds when no answer comes. Past that
# number it refuses every question it would have to pass on, from every device. So without a cap one device asking
# for a few dozen names a second that nobody answers keeps the names of all the others from resolving. The firewall
# drops the questions of one address over DNS_QUERIES_PER_ADDRESS a second, after a burst of DNS_QUERIES_BURST
# (modules/firewall.py); an IPv6 /64 counts as one address, a device has all of it. The three figures go together:
# the records one address can hold stay under DNS_FORWARD_MAX with room for everyone else (a test holds them to it).
DNS_FORWARD_MAX = 3000
DNS_FORWARD_HELD = 10
DNS_QUERIES_PER_ADDRESS = 150
DNS_QUERIES_BURST = 600


@dataclass
class BrainGrants:
    """The permission groups of each mode (`[brain.grants]`). A mode left out grants nothing."""
    management: list[str] = field(default_factory=list)
    monitoring: list[str] = field(default_factory=list)
    defense: list[str] = field(default_factory=list)


BRAIN_APIS = ("openai", "anthropic")
# What the agent lets the model's answers do, low to high (swirlagent/powers.py), and the setting that leaves it to a measurement
BRAIN_LEVELS = ("explains", "judges", "full")
BRAIN_LEVEL_UNMEASURED = "judges"
BRAIN_POWERS = ("measured", *BRAIN_LEVELS)
BRAIN_FALLBACKS = ("act", "notify")
BRAIN_POLL_KEYS = ("poll_management", "poll_monitoring", "poll_defense")   # seconds between polls, per mode
BRAIN_WINDOW_MIN = 15                 # the shortest daily window, minutes
_WINDOW_RE = re.compile(r"^(\d\d:\d\d)-(\d\d:\d\d)\Z")


def brain_window(window) -> tuple[int, int] | None:
    """`[brain] window` as (start, end) in minutes after midnight, or None when it is not a valid one: two
    times "HH:MM-HH:MM" that differ, at least BRAIN_WINDOW_MIN apart going forward (the end may be on the next day)."""
    m = _WINDOW_RE.match(window) if isinstance(window, str) else None
    if m is None or not all(TIME_RE.match(t) for t in m.groups()):
        return None
    start, end = (int(t[:2]) * 60 + int(t[3:]) for t in m.groups())
    if start == end or (end - start) % 1440 < BRAIN_WINDOW_MIN:
        return None
    return start, end
MODEL_NAME_RE = re.compile(r"^[!-~]{1,128}\Z")
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
                       "198.18.0.0/15"))       # the benchmarking range: the internet does not route it
_MODEL_URL_RE = re.compile(r"^(?P<scheme>https?)://(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::(?P<port>\d{1,5}))?"
                           r"(?P<path>/[A-Za-z0-9._~%/+-]*)?$")


@dataclass
class BrainModel:
    """The owner's model (`[brain.model]`). `url` is the base URL the agent on this box calls. The API key is not
    here: /etc/swirlgate/brain-model.secret (`swirlgate-priv brain-model-key`). The model never runs on
    this box (model_refusal). An endpoint outside the
    owner's network (`external`) needs `allow_external`, which the console stages only after showing what
    would leave the network."""
    api: str
    url: str
    model: str
    context_tokens: int = 32768
    allow_external: bool = False
    temperature: float = 0.2          # what the agent asks the model with (0-2); a server's own default is not used
    powers: str = "measured"          # what the agent lets its answers do: BRAIN_POWERS
    request: dict = field(default_factory=dict)       # fields the agent adds to every request: model_request_problem


# `[brain.model] request`: fields of the model server's own (a cap on thinking, a sampling setting the server names in
# its own way) that the agent adds to every request as they are written. Not the fields the agent itself sets.
MODEL_REQUEST_RESERVED = ("model", "messages", "system", "tools", "tool_choice", "functions", "function_call", "stream",
                          "max_tokens", "max_completion_tokens", "temperature", "n", "response_format")
MODEL_REQUEST_KEYS, MODEL_REQUEST_TEXT, MODEL_REQUEST_BYTES = 16, 200, 1024
_MODEL_REQUEST_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}\Z")
MODEL_REQUEST_SHAPE = (f"a table of at most {MODEL_REQUEST_KEYS} fields of the model server's own: each name a letter, then "
                       "letters, digits and '_' (at most 64), each value a number, true or false, a text of at most "
                       f"{MODEL_REQUEST_TEXT} characters, or one table of such values; at most {MODEL_REQUEST_BYTES} bytes as JSON")


def _request_value(v, deep: bool) -> bool:
    if isinstance(v, bool) or (isinstance(v, int) and abs(v) < 2 ** 53):
        return True
    if isinstance(v, float):
        return v == v and abs(v) != float("inf")
    if isinstance(v, str):
        return len(v) <= MODEL_REQUEST_TEXT and not any(_control_character(ch) for ch in v)
    return (deep and isinstance(v, dict) and 0 < len(v) <= MODEL_REQUEST_KEYS
            and all(isinstance(k, str) and _MODEL_REQUEST_KEY_RE.match(k) and _request_value(x, False) for k, x in v.items()))


def model_request_problem(request) -> tuple[str, str] | None:
    """What is wrong with `[brain.model] request`, as (the key's path below `brain.model`, the words), or None."""
    if not isinstance(request, dict):
        return "request", MODEL_REQUEST_SHAPE
    for key in request:
        if isinstance(key, str) and key in MODEL_REQUEST_RESERVED:
            return f"request.{key}", ("the brain sets this field of a request itself"
                                      + (": use [brain.model] temperature" if key == "temperature" else
                                         ": use [brain.model] model" if key == "model" else ""))
    if len(request) > MODEL_REQUEST_KEYS:
        return "request", MODEL_REQUEST_SHAPE
    for key, value in request.items():
        if not isinstance(key, str) or not _MODEL_REQUEST_KEY_RE.match(key) or not _request_value(value, True):
            return f"request.{key}" if isinstance(key, str) and _MODEL_REQUEST_KEY_RE.match(key) else "request", MODEL_REQUEST_SHAPE
    if len(json.dumps(request, separators=(",", ":")).encode()) > MODEL_REQUEST_BYTES:
        return "request", MODEL_REQUEST_SHAPE
    return None


def model_endpoint(url) -> tuple[str, int, str] | None:
    """(host, port, scheme) of a model URL, or None when it has not the shape. The host is lower case, an
    IPv6 literal without its brackets; the port defaults to the scheme's."""
    m = _MODEL_URL_RE.match(url) if isinstance(url, str) else None
    if m is None or (m["port"] is not None and not 1 <= int(m["port"]) <= 65535):
        return None
    host = m["host"].strip("[]").lower()
    if m["host"].startswith("[") and _ip(host, (6,)) is None:
        return None
    return host, int(m["port"] or (443 if m["scheme"] == "https" else 80)), m["scheme"]


MODEL_URL_SHAPE = ("an http(s):// base URL: a host (or an address) with an optional port and path, "
                   "e.g. http://192.0.2.20:8081/v1")
MODEL_ON_BOX = ("localhost, the loopback addresses and the unspecified address are the firewall's own services, and the "
                "model runs on another machine: write that machine's address")
MODEL_NOT_UNICAST = ("a multicast or link-local address cannot be a model's: write the address the machine has on your "
                     "network")
MODEL_HOST_NAME = "the host is neither a plain address nor a full host name like api.example.net"
_THIS_HOST = ipaddress.ip_network("0.0.0.0/8")          # Linux connects to the box itself for these


def model_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address a model URL's host is, None for a name. An IPv4-mapped IPv6 address is its IPv4 address: that is
    where the kernel sends the packets, as IPv4."""
    a = _ip(host, BOTH)
    return (a.ipv4_mapped or a) if a is not None and a.version == 6 else a


def _model_host_problem(host: str) -> str | None:
    """Why this host can never be the model's, from the URL alone."""
    a = model_address(host)
    if a is None:
        # RFC 6761: every name under localhost is the loopback
        if host == "localhost" or host.endswith((".localhost", "localhost.localdomain")):
            return MODEL_ON_BOX
        # The C library also reads `127.1`, `2130706433` and `0x7f.1` as addresses; none of them is a full host name,
        # whose last label starts with a letter
        return None if len(host) <= 253 and FQDN_RE.fullmatch(host) else MODEL_HOST_NAME
    if a.is_loopback or a.is_unspecified or (a.version == 4 and a in _THIS_HOST):
        return MODEL_ON_BOX
    return MODEL_NOT_UNICAST if a.is_multicast or a.is_link_local else None


def _own_static_addresses(cfg: Config):
    """(address, the network or tunnel, its key) for every address the configuration gives this box. One that is no
    address is left out: its own key names it."""
    for kind, items in (("network", cfg.networks), ("wireguard", cfg.wireguard)):
        for i, n in enumerate(items):
            for key in ("address", "address6"):
                try:
                    yield ipaddress.ip_interface(getattr(n, key)).ip, n.name, f"{kind}[{i}].{key}"
                except (ValueError, TypeError):
                    continue


def model_refusal(cfg: Config, url) -> str | None:
    """Why `url` cannot be the model's in this configuration, None when it can. A new config is refused with this sentence
    (model_refusal_errors), and what renders the agent's way out renders none for such a URL."""
    ep = model_endpoint(url)
    if ep is None:
        return MODEL_URL_SHAPE
    problem = _model_host_problem(ep[0])
    if problem is not None:
        return problem
    a = model_address(ep[0])
    for own, name, key in _own_static_addresses(cfg) if a is not None else ():
        if own == a:
            return (f"{a} is this box's own address on '{name}' ({key}): the box's addresses are the firewall's own "
                    "services, and the model runs on another machine")
    return None


def model_refusal_errors(cfg: Config) -> list["ConfigError"]:
    """`[brain.model] url` that can never be the model's (model_refusal). Asked for a new config only
    (swirlgate/addons/ai.py `config_errors`): one that is in effect may hold such a URL and must keep booting, rolling back
    and reactivating; the agent then has no way out. A URL without the shape has an error of its own (`validate`)."""
    m = cfg.brain.model if cfg.brain is not None else None
    if m is None or model_endpoint(m.url) is None:
        return []
    why = model_refusal(cfg, m.url)
    return [ConfigError("brain.model.url", why)] if why is not None else []


def model_location(url) -> str | None:
    """Where the endpoint is, decided from the URL's host only (a name can resolve anywhere, so every full host name
    is `external`): `on-box` (localhost, a loopback address, 0.0.0.0/8), `private` (a literal RFC 1918 / ULA address, or
    one of the benchmarking range), `external` (anything else). None: no URL a model can have. A new config with an
    `on-box` endpoint is refused (model_refusal_errors)."""
    ep = model_endpoint(url)
    if ep is None:
        return None
    problem = _model_host_problem(ep[0])
    if problem is not None:
        return "on-box" if problem == MODEL_ON_BOX else None
    a = model_address(ep[0])
    if a is None:
        return "external"
    if any(a in n for n in _PRIVATE_NETS if n.version == a.version):
        return "private"
    return "external"


# The counts behind the brain's scan, failed-sign-in, alert, refusal and DNS signals (`[brain.thresholds]`), with the bounds the
# console accepts and why each end is where it is. The defaults are what swirlagent/signals.py uses when the
# firewall sends none; tests/test_brain_thresholds.py keeps the two in step.
BRAIN_THRESHOLDS = {
    # key: (default, lowest, highest, why the two ends are where they are)
    "scan_hosts": (10, 5, 1000, "inside hosts one device reached in 10 minutes. Below 5 a device that only looks "
                                "for a few hosts that are off would be a scan; above 1000 it would take more hosts "
                                "than an inside network has (the firewall records 1024 per device per minute)"),
    "scan_ports": (50, 10, 2000, "ports of one inside host one device tried in 10 minutes. Below 10 an ordinary "
                                 "client of a busy server would be a port scan; above 2000 the firewall's record "
                                 "(2048 ports of a host per minute) could not show it"),
    "scan_unanswered_percent": (70, 50, 100, "percent of the device's connections to inside hosts that got no "
                                             "answer. Below 50 a busy device whose connections mostly succeed "
                                             "would be a scan; 100 is every one of them"),
    "login_failures": (10, 5, 200, "failed sign-ins in the window. The console refuses a sixth try within a "
                                   "minute, so below 5 one person who forgot a password would be an incident; "
                                   "above 200 only a flood of failed SSH logins or many addresses reaches it"),
    "login_window_minutes": (5, 2, 10, "minutes the failed sign-ins are counted over. Under 2 the console's own "
                                       "limit of 5 tries a minute would count as a burst by itself; over 10 the "
                                       "slips of a whole morning would add up to one incident"),
    "login_probes": (8, 5, 100, "tries within the window for a name that is no account on the box (failed, or "
                                "refused by the console's limit). Below 5 one person who mistyped their own "
                                "name would be an incident; above 100 it could not fire before login_failures "
                                "(200 at most) is nearly reached anyway"),
    "alert_rules": (5, 3, 50, "different Suricata rules that alerted for one inside host within 10 minutes. Below 3 "
                              "one application that trips two rules at once would be an incident; above 50 it "
                              "could not fire, as the answer lists at most 50 rules per host"),
    "alert_targets": (10, 5, 250, "different inside hosts one inside host was the source of alerts toward within "
                                  "10 minutes. Below 5 a server that answers a handful of clients would be a "
                                  "spread; above 250 it would take more hosts than a /24 network holds"),
    "alert_repeat_seconds": (30, 15, 600, "seconds one inside host's severe alerts at other hosts must go on, "
                                          "from the first to the newest, to count as an attack that goes on. Below 15 "
                                          "one request and its retry would count as one; above 600 an attack "
                                          "would go on for more than 10 minutes before the rule saw it"),
    "brain_refusals": (3, 3, 50, "calls of the brain the firewall refused within 10 minutes. Below 3 one call "
                                 "refused because a person changed the mode a moment before would be an incident; "
                                 "above 50 it would need a refusal every 12 seconds for 10 minutes, a flood the "
                                 "other signals show long before"),
    "dns_queries_per_round": (500, 200, 50000, "names one client asked within one poll round, which must also be "
                                               "10 times its own average. Below 200 a client that opens a busy "
                                               "page or starts a download would be a burst; above 50000 it could "
                                               "not fire, as the firewall reads at most 50000 query lines"),
}


@dataclass
class BrainThresholds:
    """`[brain.thresholds]`: the counts that decide whether the scan, failed-sign-in, alert, refusal and DNS-burst
    signals exist. A key left out has its default; the signals' weights are not settings."""
    scan_hosts: int = 10
    scan_ports: int = 50
    scan_unanswered_percent: int = 70
    login_failures: int = 10
    login_window_minutes: int = 5
    login_probes: int = 8
    alert_rules: int = 5
    alert_targets: int = 10
    alert_repeat_seconds: int = 30
    brain_refusals: int = 3
    dns_queries_per_round: int = 500


@dataclass
class Brain:
    """The brain: the agent (`swirlagent`) that runs on this box, reads it and acts within the limits set here.
    Every key has a default, so an empty `[brain]` is valid."""
    may_enter: str = "defense"        # the highest mode the brain may set itself
    defense_minutes: int = 60         # defense falls back to monitoring after this unless renewed
    grants: BrainGrants | None = None # absent: no mode grants anything
    fallback: str = "act"             # the model does not answer in time: act | notify (the agent reads it)
    model: BrainModel | None = None   # the owner's model; absent: the brain runs with no model
    thresholds: BrainThresholds | None = None   # absent: every threshold at its default
    digest_hour: int = 7              # the hour (0-23, this box's local time) of the brain's daily digest
    poll_management: int = 30         # seconds between the brain's polls in each mode (5-3600)
    poll_monitoring: int = 30
    poll_defense: int = 10
    actions_per_hour: int = 20        # the most timed actions of any kind the brain may start in any rolling hour (1-200)
    max_action_minutes: int = 240     # the longest lifetime the brain may ask for (1-1440); above it is refused, not clamped
    start_minutes: int = 15           # how long the model may take to answer after a switch online (1-60) before it is told
    window: str | None = None         # "HH:MM-HH:MM", the firewall's local time, may cross midnight: online inside
    wake_mac: str | None = None       # the model's machine: a unicast MAC, sent a Wake-on-LAN packet at a switch online
    incident_reads: bool = False      # `host_view` of a triggered address holds every section, in any mode (swirlgate/mcp.py)



# Keys `[brain]` had while the agent ran on a machine of its own: how the firewall reached that machine and what its
# apt might fetch. A config that is in effect may still hold them, so reading one is no error: a box must boot, roll
# back and reactivate with what it has.
RETIRED_BRAIN_KEYS = ("link", "network", "address", "updates", "update_hosts", "update_https_hosts",
                      "update_inside_hosts")
RETIRED_KEY = "the brain now runs on this box, so this key means nothing any more: remove it"


def retired_key_errors(cfg: "Config") -> list["ConfigError"]:
    """One error per retired key the file holds. Asked for a new config only (swirlgate/addons/ai.py `config_errors`)."""
    return [ConfigError(key, RETIRED_KEY) for key in cfg.retired]


def without_retired_keys(text: str) -> str:
    """`text` with the retired keys taken out, every other key kept as it is. Unchanged (comments and layout too) when it
    holds none, or is not TOML."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return text
    brain = data.get("brain")
    if not isinstance(brain, dict) or not any(k in brain for k in RETIRED_BRAIN_KEYS):
        return text
    data["brain"] = {k: v for k, v in brain.items() if k not in RETIRED_BRAIN_KEYS}
    return tomli_w.dumps(data)


RULE_MINUTES = 30        # what the brain's rules and the model's default ask for (swirlagent/defense.py DEFAULT_MINUTES)


def brain_limit_warnings(cfg: "Config") -> list[str]:
    """Settings that are valid but quietly weaken defense, in words an owner understands.
    `swirlgate validate` prints them, the doctor's `brain-limits` check warns with them."""
    b = cfg.brain
    if b is None or b.max_action_minutes >= RULE_MINUTES:
        return []
    granted = sorted({g for mode in BRAIN_MODES for g in (getattr(b.grants, mode, []) if b.grants else [])
                      if g in ("block", "isolate")})
    if not granted:
        return []
    return [f"brain.max_action_minutes: {b.max_action_minutes} is below the {RULE_MINUTES} minutes the brain's rules and "
            f"the model ask for by default ({', '.join(granted)} granted): the brain then asks for "
            f"{b.max_action_minutes} minutes, so every isolation it makes ends after {b.max_action_minutes} minutes "
            f"and an attacker that keeps going is cut off again only when it is noticed again"]

CONSOLE_TLS = ("self-signed", "acme", "file")
HOST_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z")
FQDN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\Z")
CERT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/+-]{1,200}\Z")


@dataclass(frozen=True)
class AcmeProvider:
    """One DNS provider certbot can answer a DNS-01 challenge through. A provider is one row of
    ACME_PROVIDERS: `package` is Debian's certbot plugin for it, `flag` the prefix of its certbot options
    (`--<flag>`, `--<flag>-credentials`), `secret_key` the line in /etc/swirlgate/acme.secret that holds
    the API token, `propagation` how many seconds certbot waits for the TXT record to spread."""
    title: str
    package: str
    flag: str
    secret_key: str
    propagation: int = 30


ACME_PROVIDERS = {
    "cloudflare": AcmeProvider("Cloudflare", "python3-certbot-dns-cloudflare", "dns-cloudflare",
                               "dns_cloudflare_api_token", 30),
}


@dataclass
class Console:
    """The certificate the console (and the MCP endpoint on the same port) presents. `self-signed`
    (the default, and what a box without this section does): the certificate made at install time.
    `acme`: a certificate from Let's Encrypt for `name`, proved by a DNS-01 challenge through
    `provider`'s API (the console is LAN-only: port 80 is never opened); the API token is not here but in
    /etc/swirlgate/acme.secret. `file`: a certificate and key the admin supplies (any CA, an internal
    one); `name` is optional there and only checked against what the certificate says. `docs_public` is
    independent of the certificate: it lets /docs answer without a sign-in. `allowed_hosts`: names the console
    answers to besides its own (host name, `name`, the DNS records, the rebind domains), such as a reverse
    proxy's; a request under any other name is refused (swirlgate/web/hostcheck.py)."""
    tls: str = "self-signed"
    name: str | None = None
    provider: str = "cloudflare"          # acme only
    staging: bool = False                 # acme only: Let's Encrypt's staging CA (untrusted, for trying)
    email: str | None = None              # acme only: the contact address Let's Encrypt may write to
    cert: str | None = None               # file only: the certificate chain (PEM)
    key: str | None = None                # file only: its private key (PEM)
    docs_public: bool = False             # serve /docs to a client that has not signed in
    allowed_hosts: list[str] = field(default_factory=list)   # more names the console answers to (a proxy's)


@dataclass(frozen=True)
class DdnsProvider:
    """One provider the dynamic DNS updater can talk to (swirlgate/ddns.py has the client for each key)."""
    title: str


DDNS_PROVIDERS = {
    "cloudflare": DdnsProvider("Cloudflare"),
}


@dataclass
class Ddns:
    """Keeps one public name pointed at the uplink's own IPv4 address, through `provider`'s API; the API token
    is not here but in /etc/swirlgate/ddns.secret. `zone`: the provider's zone when it is not simply the
    name's registrable suffix (found by asking the provider otherwise). `network`: which uplink's address is
    published; it may be left out when the box has exactly one uplink."""
    name: str
    provider: str = "cloudflare"
    zone: str | None = None
    network: str | None = None


MULTIWAN_MODES = ("balance", "failover")
MULTIWAN_FALLBACKS = ("any", "block")
# Public anycast resolvers by address: reachable from every provider, and never a name that needs DNS to resolve.
MULTIWAN_PROBE_TARGETS = ("1.1.1.1", "9.9.9.9", "8.8.8.8")
MULTIWAN_INTERVAL = (1, 60)           # seconds between probe rounds
MULTIWAN_ROUNDS = (1, 20)             # failed / good rounds in a row before an uplink changes state
MULTIWAN_MAX_UPLINKS = 8


MULTIWAN_RULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,23}\Z")       # also the name of an nft counter and set
MULTIWAN_MAX_RULES = 64
MULTIWAN_MAX_DOMAINS = 256


@dataclass
class MultiwanRule:
    """Which uplink a new connection takes, by who starts it and where it goes ([[multiwan.rule]]). Rules are
    tried in file order, after the networks' own pins; the first that matches decides, and a connection no rule
    matches is shared by weight. A rule has at most one source (`network`, `host`, `src_mac` or `src_ip`) and any of a
    destination (`dest`, an address or network, or `domains`) and a service (`proto`, `dest_port`); what it names is
    ANDed. `fallback` is what happens while `uplink` is down: "any" lets the next rule or the weights decide, "block"
    refuses the connection at once. Unset it is "block" for a rule with a destination (an address that accepts one exit
    address is of no use from another) and "any" for the others (a game PC is better on the other line than off)."""
    name: str
    uplink: str | list[str]             # one uplink, or a list: the first that is up (the rest are its backups)
    fallback: str | None = None
    network: str | None = None          # an inside network
    host: str | None = None             # a [[host]] by name: its MAC (and its address) at render time
    src_mac: str | None = None
    src_ip: str | None = None           # an address or a network
    dest: str | None = None             # an address or a network
    domains: list[str] = field(default_factory=list)      # names, and everything below them
    proto: str | None = None
    dest_port: str | None = None


@dataclass
class Multiwan:
    """Several uplinks used together (swirlgate/multiwan.py). `mode = "balance"`: each new connection leaves by an
    uplink chosen by weight, and stays on it; `"failover"`: new connections use the first uplink by priority that is
    up. `sticky`: all connections of one client to one destination address use the same uplink (a site that ties a
    session to one source address); off, connections spread one by one, which is what makes a multi-connection
    transfer add the uplinks up. The probe asks `probe_targets` through each uplink every `probe_interval` seconds;
    an uplink is down after `down_after` failed rounds in a row and up again after `up_after` good ones."""
    mode: str = "balance"
    sticky: bool = False
    probe_targets: list[str] = field(default_factory=lambda: list(MULTIWAN_PROBE_TARGETS))
    probe_interval: int = 3
    down_after: int = 3
    up_after: int = 5
    restricted_probe_interval: int = 30       # seconds between probe rounds of a restricted uplink while another one carries
    rule: list[MultiwanRule] = field(default_factory=list)


@dataclass
class Ipv6:
    """Box-wide IPv6 settings. ula_prefix: a ULA /48 (fd00::/8); every ipv6 = "delegated" network
    also gets <ula>:<subnet>::1/64, stable when the ISP's prefix changes or there is none."""
    ula_prefix: str | None = None


@dataclass
class Config:
    system: System = field(default_factory=System)
    ipv6: Ipv6 | None = None
    ports: list[Port] = field(default_factory=list)
    vlans: list[Vlan] = field(default_factory=list)
    networks: list[Network] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    zones: list[Zone] = field(default_factory=list)
    forwardings: list[Forwarding] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    dhcp: dict[str, Dhcp] = field(default_factory=dict)     # keyed by network name
    hosts: list[Host] = field(default_factory=list)
    dns: Dns = field(default_factory=Dns)
    dns_records: list[DnsRecord] = field(default_factory=list)
    ntp: Ntp | None = None
    sqm: Sqm | None = None
    netflow: Netflow | None = None
    mdns: Mdns | None = None
    canary: Canary | None = None
    upnp: Upnp | None = None
    journal_export: JournalExport | None = None
    geoip: Geoip | None = None
    actions: Actions | None = None
    backup: Backup | None = None
    console: Console | None = None
    ddns: Ddns | None = None
    multiwan: Multiwan | None = None
    brain: Brain | None = None
    quarantine: list[Quarantine] = field(default_factory=list)
    redirects: list[Redirect] = field(default_factory=list)
    wireguard: list[Wireguard] = field(default_factory=list)
    wireguard_peers: list[WireguardPeer] = field(default_factory=list)
    ipsec: list[Ipsec] = field(default_factory=list)
    ssh_keys: list[SshKey] = field(default_factory=list)
    block_feeds: list[BlockFeed] = field(default_factory=list)
    notify: list[Notify] = field(default_factory=list)
    # Sections owned by add-on modules ([suricata], [zeek], ...): kept as plain tables here and
    # validated by the module that owns them (swirlgate.addons.SECTIONS lists which names are allowed).
    extra: dict[str, dict] = field(default_factory=dict)
    # Keys of the file that no longer mean anything (RETIRED_BRAIN_KEYS), dotted, with the values it holds. Nothing
    # renders from them; a new config that has one is refused (`retired_key_errors`).
    retired: dict = field(default_factory=dict, compare=False, repr=False)
    # What `parse` rewrote into a plain form while reading (see swirlgate.confignorm); not part of the file.
    normalised: list[str] = field(default_factory=list, compare=False, repr=False)

    def network(self, name: str) -> Network | None:
        return next((n for n in self.networks if n.name == name), None)

    def zone(self, name: str) -> Zone | None:
        return next((z for z in self.zones if z.name == name), None)

    def networks_in(self, zone: str) -> list[Network]:
        return [n for n in self.networks if n.zone == zone]

    def v6_uplink(self) -> Network | None:
        return next((n for n in self.networks if n.v6_uplink), None)

    def devices_in(self, zone: str) -> list[str]:
        """Every kernel interface in a zone: the networks' devices, the WireGuard interfaces, the
        IPsec tunnels' XFRM interfaces and the OpenVPN server's ovpn0."""
        out = ([n.device for n in self.networks_in(zone)]
               + [w.name for w in self.wireguard if w.zone == zone]
               + [ipsec_device(t.name) for t in self.ipsec if t.zone == zone])
        # [openvpn] is an add-on section (cfg.extra); its tun device is always ovpn0
        ovpn = self.extra.get("openvpn")
        if isinstance(ovpn, dict) and ovpn.get("zone") == zone:
            out.append("ovpn0")
        return out


def backup_path(d: str) -> str:
    """`dir` as the kernel reads it: `//etc`, `/./etc` and `/etc/` are all /etc."""
    return os.path.normpath("/" + d.lstrip("/"))


def _backup_dir_ok(d: object) -> bool:
    if not isinstance(d, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,200}", d) or "/.." in d:
        return False
    path = backup_path(d)
    return path != "/" and not any(path == x or path.startswith(x + "/") for x in BACKUP_NOT_UNDER)


def _check_backup_place(b: Backup, err) -> None:
    """Where the nightly backup goes: exactly one of `dir` and `target`, and only the keys of the kind chosen."""
    kinds = ", ".join(BACKUP_TARGETS)
    if b.target is None:
        if b.dir is None:
            err("backup.dir", f"required: a directory you mounted, or `target` ({kinds}) for a place swirlgate mounts itself")
        for key in ("usb_uuid", "nfs_server", "nfs_export", "folder"):
            if getattr(b, key) is not None:
                err(f"backup.{key}", f"belongs to a `target` ({kinds}), and there is no backup.target")
        return
    if b.target not in BACKUP_TARGETS:
        err("backup.target", f"one of {kinds}")
        return
    if b.dir is not None:
        err("backup.dir", f'contradicts backup.target = "{b.target}": the archives go to one place, take one of the two out')
    for kind, keys in BACKUP_TARGETS.items():
        for key in keys:
            if kind == b.target and getattr(b, key) is None:
                err(f"backup.{key}", f'required with backup.target = "{b.target}"')
            elif kind != b.target and getattr(b, key) is not None:
                err(f"backup.{key}", f'contradicts backup.target = "{b.target}": it belongs to target = "{kind}"')
    if b.usb_uuid is not None and not BACKUP_UUID_RE.fullmatch(b.usb_uuid):
        err("backup.usb_uuid", "the UUID of the disk's filesystem as `lsblk -f` prints it, never a /dev name")
    if b.nfs_server is not None and not HOST_NAME_RE.match(b.nfs_server) and _ip(b.nfs_server, BOTH) is None:
        err("backup.nfs_server", "the server's name (lower case) or address")
    if b.nfs_export is not None and (not re.fullmatch(r"/[A-Za-z0-9._/@+-]{0,200}", b.nfs_export) or "/.." in b.nfs_export):
        err("backup.nfs_export", "the path the server exports, e.g. /export/backup")
    if b.folder is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", b.folder):
        err("backup.folder", "one directory name: letters, digits, '.', '_' and '-', starting with a letter or digit")


def _check_fetch_url(url, path: str, err) -> None:
    """A URL the box itself connects to: https://, or http:// only to a private address."""
    m = re.match(r"^(?P<scheme>https?)://(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:\d{1,5})?(/\S*)?\Z",
                 url if isinstance(url, str) else "")
    if m is None:
        err(path, "an https:// URL (http:// only to a private address)")
    elif m["scheme"] == "http":
        a = _ip(m["host"].strip("[]"), BOTH)
        # The library's own is_loopback covers an IPv4-mapped address too (::ffff:127.0.0.1), which is why no
        # separate unwrapping is done here.
        if a is None or not a.is_private or a.is_loopback:
            err(path, "http:// only to a private address (a box on your own network); otherwise https://")


def _check_feed_auth(f, path: str, command: str, err) -> None:
    """`auth` of a feed (BlockFeed, IntelFeed). `command`: the one that stores its credential."""
    if f.auth is None:
        return
    if f.auth not in FEED_AUTH:
        err(f"{path}.auth", '"basic" (user and password) or "bearer" (a token)')
    elif isinstance(f.url, str) and re.match(r"https?://[^/?#]*@", f.url):
        err(f"{path}.auth", "auth and a user name in url contradict each other: take the user name and password out "
                            f"of url and store them with `swirlgate {command}`")
    elif isinstance(f.url, str) and f.url.startswith("http://"):
        err(f"{path}.auth", "auth and an http:// url contradict each other: the credential would cross the network "
                            "in the clear; use https://, or take auth out")


def zeek_intel(cfg: "Config") -> list[IntelFeed]:
    """The [[zeek.intel]] feeds."""
    return list(zeek_intel_at(cfg).values())


def zeek_intel_at(cfg: "Config", errors: "list[ConfigError] | None" = None) -> dict[str, IntelFeed]:
    """The [[zeek.intel]] feeds by their place in the file (`zeek.intel[0]`). One that is no table of the right keys and types, or whose name could not be a file's, is
    left out; `errors` collects why."""
    section = cfg.extra.get("zeek")
    raw = section.get("intel", []) if isinstance(section, dict) else []
    errors = [] if errors is None else errors
    if not isinstance(raw, list):
        errors.append(ConfigError("zeek.intel", "must be an array of tables ([[zeek.intel]])"))
        return {}
    out = {}
    for i, r in enumerate(raw):
        f = _build(IntelFeed, r, f"zeek.intel[{i}]", errors)
        # Not a dash first: a lone "-" is how Zeek's reader writes a field that is not set.
        if f is not None and (not FEED_NAME_RE.match(f.name) or f.name.startswith("-")):
            errors.append(ConfigError(f"zeek.intel[{i}].name", "lowercase letters, digits and dashes, up to 32, a letter "
                                                               "or a digit first"))
        elif f is not None:
            out[f"zeek.intel[{i}]"] = f
    return out


def names_this_box(url) -> bool:
    """Does the host of `url` name the box itself: an address of the loopback, the unspecified address (a connect
    to 0.0.0.0 or :: reaches the loopback on Linux), either one wrapped as an IPv4-mapped address, or
    `localhost`? A name that only resolves to such an address is not seen here."""
    m = re.match(r"^https?://(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])", url if isinstance(url, str) else "")
    if m is None:
        return False
    host = m["host"].strip("[]").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    a = _ip(host, BOTH)
    if a is None and re.fullmatch(r"[0-9a-fx.]+", host):
        try:                        # the short and the hex forms the resolver reads as an address: 0, 127.1, 0x7f.1
            a = ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            a = None
    if a is None:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_loopback or a.is_unspecified


def address_in_disguise(host: str) -> str | None:
    """The IPv4 address the resolver reads `host` as, when it is not written as one; None for a plain address and for a
    name. The C library takes fewer than four parts, a bare number, hex and octal parts: `10.1`, `3232235786`,
    `0xc0.0.2.10`, and `192.0.2.010` is 192.0.2.8. Nothing is looked up."""
    if _ip(host, BOTH) is not None or not re.fullmatch(r"[0-9A-Fa-fXx.]+", host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


def _read_as_another(host) -> str | None:
    address = address_in_disguise(host) if isinstance(host, str) else None
    return None if address is None else (f"the resolver reads the host '{host}' as the address {address}: write the "
                                         "address you mean in its plain form, four decimal numbers without leading zeros")


def fetch_url_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """A URL the box fetches as root (a webhook channel, a block feed, a DNS feed) must not name the box itself:
    the services that listen on the loopback only are not for whoever can set a URL in the console. Nor may the host of
    such a URL, or of the log export's, be a text host_errors refuses: the rule is one for both. Checked for
    a new config only, with the other new-config checks and never in `validate`, which also runs at boot: a running config
    that already has such a URL keeps booting, and that URL is let through."""
    def fetched(c):
        return ([(f"notify[{i}].url", n.url) for i, n in enumerate(c.notify)]
                + [(f"block_feed[{i}].url", f.url) for i, f in enumerate(c.block_feeds)]
                + [(f"dns.feed[{i}].url", f.url) for i, f in enumerate(c.dns.feed)]
                + [(f"{p}.url", f.url) for p, f in zeek_intel_at(c).items()])

    def posted(c):                      # `validate` refuses the box itself here
        return [("journal_export.url", c.journal_export.url)] if c.journal_export is not None else []
    had = {u for _, u in fetched(running) + posted(running)} if running is not None else set()
    out = [ConfigError(path, "the address is this box itself; a URL the box fetches names another machine")
           for path, u in fetched(cfg) if u not in had and names_this_box(u)]
    named = {e.path for e in out}
    for path, u in fetched(cfg) + posted(cfg):
        m = re.match(r"https?://([A-Za-z0-9.-]+)", u) if isinstance(u, str) and u not in had else None
        why = _read_as_another(m[1]) or not_quite_an_address(m[1]) if m is not None and path not in named else None
        if why is not None:
            out.append(ConfigError(path, why))
    return out


def not_quite_an_address(host) -> str | None:
    """What is wrong with a host of digits and dots only that is no IPv4 address, None for anything else. Such a text has
    the shape of a host name, and the C library reads it its own way: 192.0.2.010 is 192.0.2.8 there, 192.0.2 is
    192.0.0.2."""
    if not isinstance(host, str) or not re.fullmatch(r"[0-9.]+", host) or _ip(host) is not None:
        return None
    why = ("a part has a leading zero, and the resolver reads that part as octal"
           if any(len(part) > 1 and part[0] == "0" for part in host.split("."))
           else "an address is four numbers from 0 to 255")
    return f"'{host}' looks like an IPv4 address but is not one: {why}"


def host_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """The settings that take a host name or an address, with a value that is no plain address and that the resolver
    would read as one (`address_in_disguise`), or that only looks like one (`not_quite_an_address`). Checked for a
    new config only, with the other new-config checks and never in `validate`, which also runs at boot: a running config
    that already has such a value keeps booting, and that value is let through."""
    def hosts(c):
        if c is None:
            return []
        out = [(f"ntp.servers[{i}]", s) for i, s in enumerate(c.ntp.servers)] \
            if c.ntp is not None and isinstance(c.ntp.servers, list) else []
        out += [(f"wireguard_peer[{i}].endpoint", p.endpoint.rpartition(":")[0])
                for i, p in enumerate(c.wireguard_peers) if isinstance(p.endpoint, str)]
        # `validate` refuses some of these two already, also in a running config: what it says is not said twice
        out += [(f"ipsec[{i}].remote", t.remote) for i, t in enumerate(c.ipsec)
                if isinstance(t.remote, str) and _peer_ok(t.remote)]
        if c.netflow is not None and _collector_problem(c.netflow.collector) is None:
            out.append(("netflow.collector", c.netflow.collector.rpartition(":")[0]))
        if c.backup is not None:
            out.append(("backup.nfs_server", c.backup.nfs_server))
        for section, key in (("ups", "server"), ("openvpn", "host")):
            s = c.extra.get(section)
            if isinstance(s, dict):
                out.append((f"{section}.{key}", s.get(key)))
        return out
    had = {h for _, h in hosts(running)}
    return [ConfigError(path, why) for path, h in hosts(cfg)
            if (why := not_quite_an_address(h) or _read_as_another(h)) is not None and h not in had]


def argument_name_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """A name the console hands the root helper as an argument must not start with `-`: the helper's socket
    refuses such an argument, so the channel's Test and secret buttons could never work. Only `[[notify]]`
    names allow it (FEED_NAME_RE). Checked for a new config only, never in `validate`, which also runs at
    boot: a running config that already has such a name keeps booting."""
    had = {n.name for n in running.notify} if running is not None else set()
    return [ConfigError(f"notify[{i}].name", "must start with a letter or a digit (the console hands it to the root "
                                             "helper, which refuses an argument that starts with '-')")
            for i, n in enumerate(cfg.notify) if isinstance(n.name, str) and n.name.startswith("-")
            and n.name not in had]


def duplicate_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """Two WireGuard peers with one name on one interface: the name keys the peer's preshared key file and
    the console's edit and delete, so the second would shadow the first. Checked for a new config only (the
    console's edit, `swirlgate validate`, apply), never in `validate`, which also runs at boot, rollback and
    reactivate: a config that an older release accepted keeps booting, and a duplicate the running config
    already has is let through (so an unrelated change still applies). Duplicate static leases, interface
    names and the rest are `validate`'s own."""
    def counts(c):
        found: dict = {}
        for q in (c.wireguard_peers if c is not None else []):
            found[(q.interface, q.name)] = found.get((q.interface, q.name), 0) + 1
        return found
    had, now = counts(running), counts(cfg)
    return [ConfigError("wireguard_peer", f"name '{name}' used twice on {iface}")
            for (iface, name), n in sorted(now.items(), key=str) if n > 1 and n > had.get((iface, name), 0)]


def unreachable(url) -> bool:
    """A URL whose host or port no connection can be made to, though it has the shape `validate` asks for: brackets
    without an IPv6 address in them, a port that is not 1-65535, or one in other digits than 0-9."""
    m = re.match(r"https?://(?P<host>[^/\[\]:]*|\[[^\]]*\])(?::(?P<port>[^/]*))?(?:/|\Z)", url if isinstance(url, str) else "")
    if m is None:
        return False
    if m["host"].startswith("[") and _ip(m["host"][1:-1], (6,)) is None:
        return True
    return m["port"] is not None and not (re.fullmatch(r"[0-9]{1,5}", m["port"]) and 1 <= int(m["port"]) <= 65535)


def unreachable_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """The URLs the box connects to and the export feeds' collectors that `unreachable` is true for. Checked for a new
    config only, with the other new-config checks and never in `validate`, which also runs at boot: a box whose feed
    never worked keeps booting."""
    def urls(c):
        if c is None:
            return []
        out = [(f"notify[{i}].url", n.url) for i, n in enumerate(c.notify)]
        out += [(f"block_feed[{i}].url", f.url) for i, f in enumerate(c.block_feeds)]
        out += [(f"dns.feed[{i}].url", f.url) for i, f in enumerate(c.dns.feed)]
        out += [(f"{p}.url", f.url) for p, f in zeek_intel_at(c).items()]
        if c.journal_export is not None:
            out.append(("journal_export.url", c.journal_export.url))
        if c.netflow is not None and isinstance(c.netflow.collector, str):
            out.append(("netflow.collector", f"http://{c.netflow.collector}"))
        return out
    had = {u for _, u in urls(running)}
    return [ConfigError(path, "nothing can be reached there: an IPv6 address in brackets, a port from 1 to 65535")
            for path, u in urls(cfg) if u not in had and unreachable(u)]


def wake_network(cfg: "Config") -> "Network | None":
    """The network the model's machine is in, where a Wake-on-LAN packet for it goes out: the one of the box's own
    networks (with a fixed IPv4 address) that holds the address in `[brain.model] url`. None when there is no model, its
    host is a name (the box cannot tell where that leads), the box itself, or an address behind some router."""
    m = cfg.brain.model if cfg.brain is not None else None
    ep = model_endpoint(m.url) if m is not None else None
    ip = _ip(ep[0]) if ep is not None else None
    if ip is None:
        return None
    own = [n for n in cfg.networks if n.interface is not None]
    if any(ip == n.interface.ip for n in own):
        return None
    return next((n for n in own if ip in n.interface.network), None)


def _wake_error(cfg: "Config", running: "Config | None") -> str | None:
    """`wake_mac` beside a model no Wake-on-LAN packet can reach. Let through while the running config holds the same."""
    b = cfg.brain
    if b is None or b.wake_mac is None or wake_network(cfg) is not None:
        return None
    if running is not None and running.brain is not None and running.brain.wake_mac == b.wake_mac \
            and wake_network(running) is None:
        return None
    why = "it wakes the machine the model runs on, "
    if b.model is None:
        return why + "and there is no [brain.model]: set the model first, or leave wake_mac out"
    ep = model_endpoint(b.model.url)
    if ep is None:                              # the URL has an error of its own
        return None
    nets = ", ".join(f"{n.name} {n.interface.network}" for n in cfg.networks if n.interface is not None)
    return (why + f"and brain.model.url ('{ep[0]}') is not the IPv4 address of another machine in one of this box's own "
                  f"networks ({nets or 'none has a fixed address'}), so the packet has no network to go out on: write "
                  "that machine's address into the URL, or leave wake_mac out")


def new_mac_errors(cfg: "Config", running: "Config | None" = None) -> list["ConfigError"]:
    """MAC rules checked for a new config only (the console's edit, `swirlgate validate`, apply), never in
    `validate`, which also runs at boot, rollback and reactivate: a config that an older release accepted
    keeps booting, and an entry the running config already has is let through. Rules: a port's own MAC has
    no group bit; a device's MAC (protected, testers, [[host]], [[quarantine]]) is not multicast, broadcast
    or all zeros; [brain] wake_mac names a machine whose model is in one of the box's own networks."""
    out: list[ConfigError] = []
    had = running

    def err(path, msg):
        out.append(ConfigError(path, msg))

    def mac(x):
        return isinstance(x, str) and bool(MAC_RE.match(x.lower()))
    old_ports = {str(p.mac).lower() for p in had.ports} if had is not None else set()
    for i, p in enumerate(cfg.ports):
        if mac(p.mac) and int(p.mac[:2], 16) & 1 and p.mac.lower() not in old_ports:
            # A port's own address never has the group bit (the kernel refuses to give one to a NIC).
            # All zeros is left alone: some NICs report it before their firmware sets one.
            err(f"port[{i}].mac", "a multicast MAC cannot be a port's address")
    a, old_a = cfg.actions, (had.actions if had is not None else None)
    for key in ("protected", "testers"):
        old = {str(x).lower() for x in (getattr(old_a, key, None) or [])} if old_a is not None else set()
        items = getattr(a, key, None) if a is not None else None
        for item in items if isinstance(items, list) else []:
            if mac(item) and not unicast_mac(item) and item.lower() not in old:
                err(f"actions.{key}", f"'{item}': {NOT_UNICAST}")
    old = {str(x.source).lower() for x in old_a.expected} if old_a is not None else set()
    for i, x in enumerate(a.expected if a is not None else []):
        if mac(x.source) and not unicast_mac(x.source) and x.source.lower() not in old:
            err(f"actions.expected[{i}].source", f"'{x.source}': {NOT_UNICAST}")
    old_hosts = {str(h.mac).lower() for h in had.hosts} if had is not None else set()
    for i, h in enumerate(cfg.hosts):
        if mac(h.mac) and not unicast_mac(h.mac) and h.mac.lower() not in old_hosts:
            err(f"host[{i}].mac", NOT_UNICAST)
    if (why := _wake_error(cfg, had)) is not None:
        err("brain.wake_mac", why)
    old_q = {str(q.mac).lower() for q in had.quarantine} if had is not None else set()
    for i, q in enumerate(cfg.quarantine):
        if mac(q.mac) and not unicast_mac(q.mac) and q.mac.lower() not in old_q:
            # ff:ff:ff:ff:ff:ff quarantined would drop ARP between the bridged ports.
            err(f"quarantine[{i}].mac", NOT_UNICAST)
    return out


def _validate_notify(cfg: "Config", err) -> None:
    for name in _dupes(cfg.notify, lambda n: n.name):
        err("notify", f"name '{name}' used twice")
    if len(cfg.notify) > NOTIFY_MAX:
        err("notify", f"at most {NOTIFY_MAX} channels")
    for i, n in enumerate(cfg.notify):
        p = f"notify[{i}]"
        if not isinstance(n.name, str) or not FEED_NAME_RE.match(n.name):
            err(f"{p}.name", "lowercase letters, digits and dashes, up to 32")
        if n.kind not in ("telegram", "webhook"):
            err(f"{p}.kind", '"telegram" or "webhook"')
        if n.kind == "telegram":
            if not isinstance(n.chat, str) or not re.fullmatch(r"-?[0-9]{1,20}", n.chat):
                err(f"{p}.chat", 'the Telegram chat id: digits, an optional leading "-", as a string')
            if n.url is not None:
                err(f"{p}.url", "only for a webhook channel")
        elif n.kind == "webhook":
            _check_fetch_url(n.url, f"{p}.url", err)
            if n.chat is not None:
                err(f"{p}.chat", "only for a telegram channel")
        if n.min_severity not in NOTIFY_SEVERITIES:
            err(f"{p}.min_severity", " | ".join(NOTIFY_SEVERITIES))
        if (not isinstance(n.events, list) or not n.events
                or any(e not in NOTIFY_EVENTS for e in n.events) or len(set(n.events)) != len(n.events)):
            err(f"{p}.events", f"a non-empty list of {', '.join(NOTIFY_EVENTS)}, each once")
        if not isinstance(n.enabled, bool):
            err(f"{p}.enabled", "true or false")



_TABLES = {"port": Port, "vlan": Vlan, "network": Network, "route": Route, "zone": Zone,
           "forwarding": Forwarding, "rule": Rule, "host": Host, "quarantine": Quarantine,
           "redirect": Redirect, "wireguard": Wireguard, "wireguard_peer": WireguardPeer,
           "ipsec": Ipsec,
           "dns_record": DnsRecord, "ssh_key": SshKey, "block_feed": BlockFeed,
           "notify": Notify}
_LISTS = {"port": "ports", "vlan": "vlans", "network": "networks", "route": "routes", "zone": "zones",
          "forwarding": "forwardings", "rule": "rules", "host": "hosts", "quarantine": "quarantine",
          "redirect": "redirects", "wireguard": "wireguard", "wireguard_peer": "wireguard_peers",
          "ipsec": "ipsec",
          "dns_record": "dns_records", "ssh_key": "ssh_keys", "block_feed": "block_feeds",
          "notify": "notify"}
_KNOWN = set(_TABLES) | {"system", "ipv6", "dhcp", "dns", "ntp", "sqm", "netflow", "mdns", "upnp",
                         "canary", "journal_export", "geoip", "actions", "backup", "brain", "console", "ddns",
                         "multiwan"}


_TYPE_WORDS = {"str": "text (a quoted string)", "int": "a whole number", "bool": "true or false", "list[str]": "a list of quoted strings",
               "dict[str, str]": "a table of quoted strings"}


def _type_problem(annotation: str, value) -> str | None:
    """What a value must be for a dataclass field of this annotation, or None when it is one. Only the plain shapes
    the config uses are judged (text, a whole number, true or false, a list of text, a table of text); the field's
    own validation judges what the value says. A bool is not a number here."""
    base = annotation.split("#")[0].strip().removesuffix("| None").strip()
    if base not in _TYPE_WORDS:
        return None
    if value is None:
        return None
    if base == "str":
        ok = isinstance(value, str)
    elif base == "int":
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif base == "bool":
        ok = isinstance(value, bool)
    elif base == "list[str]":
        # a value that is no list at all is for the field's own check, which names what the key takes
        ok = not isinstance(value, list) or all(isinstance(v, str) for v in value)
    else:
        ok = not isinstance(value, dict) or all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())
    return None if ok else _TYPE_WORDS[base]


def _build(cls, raw, path: str, errors: list[ConfigError]):
    if not isinstance(raw, dict):
        errors.append(ConfigError(path, "must be a table"))
        return None
    fields = cls.__dataclass_fields__
    unknown = sorted(set(raw) - set(fields))
    for key in unknown:
        errors.append(ConfigError(f"{path}.{key}", "unknown key"))
    kwargs = {k: v for k, v in raw.items() if k in fields}
    wrong: set[str] = set()
    for key in list(kwargs):
        kwargs[key] = confignorm.number(str(fields[key].type), kwargs[key], f"{path}.{key}", _NOTES.get())
        problem = _type_problem(str(fields[key].type), kwargs[key])
        if problem:
            errors.append(ConfigError(f"{path}.{key}", problem))
            wrong.add(key)
            del kwargs[key]
    try:
        return cls(**kwargs)
    except TypeError as e:
        missing = [k for k in re.findall(r"'(\w+)'", str(e)) if k not in wrong]
        for key in missing or ([] if wrong else ["?"]):
            errors.append(ConfigError(f"{path}.{key}", "required"))
        return None


def _control_character(ch: str) -> bool:
    return confignorm.control(ch)


def _control_errors(value, path: str) -> list[ConfigError]:
    """Every string in the document, keys included, that holds a control character (a line break, a tab, NUL,
    ESC) or a Unicode line or paragraph separator. The rendered files (nftables, dnsmasq, systemd units, the
    Suricata, Zeek and CrowdSec files, the VPN files) are line-oriented, and a string that carries a line break
    into one of them writes a line of its own: refusing it here guards every field at once, whatever a module
    checks after it."""
    out: list[ConfigError] = []
    if isinstance(value, str):
        if any(_control_character(c) for c in value):
            out.append(ConfigError(path, "contains a control character or a line break"))
    elif isinstance(value, dict):
        for k, v in value.items():
            where = f"{path}.{k}" if path else str(k)
            if isinstance(k, str) and any(_control_character(c) for c in k):
                out.append(ConfigError(path or "?", "a key contains a control character or a line break"))
            else:
                out += _control_errors(v, where)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out += _control_errors(v, f"{path}[{i}]")
    return out


_NOTES: contextvars.ContextVar[list] = contextvars.ContextVar("config_normalised", default=[])


def parse(data: dict) -> tuple[Config, list[ConfigError]]:
    """Turn a TOML document (already decoded) into a Config plus every problem found. Forms of a value with one
    obvious meaning that the checks below would refuse (`swirlgate.confignorm`) are rewritten first, and listed in
    `Config.normalised`."""
    data, notes = confignorm.normalise(data)
    token = _NOTES.set(notes)
    try:
        cfg, errors = _parse(data)
    finally:
        _NOTES.reset(token)
    cfg.normalised = notes
    return cfg, errors


def _parse(data: dict) -> tuple[Config, list[ConfigError]]:
    errors: list[ConfigError] = _control_errors(data, "")
    cfg = Config()
    from swirlgate.addons import SECTIONS     # late: addons imports config
    for key in sorted(set(data) - _KNOWN):
        if key in SECTIONS:
            if isinstance(data[key], dict):
                cfg.extra[key] = dict(data[key])
            else:
                errors.append(ConfigError(key, "must be a table"))
            continue
        errors.append(ConfigError(key, "unknown section"))
    if "system" in data:
        cfg.system = _build(System, data["system"], "system", errors) or System()
    if "dns" in data:
        cfg.dns = _build(Dns, data["dns"], "dns", errors) or Dns()
        if not isinstance(cfg.dns.feed, list):
            errors.append(ConfigError("dns.feed", "must be an array of tables ([[dns.feed]])"))
            cfg.dns.feed = []
        cfg.dns.feed = [f for f in (_build(Feed, raw, f"dns.feed[{i}]", errors)
                                    for i, raw in enumerate(cfg.dns.feed)) if f is not None]
        if not isinstance(cfg.dns.doh, list):
            errors.append(ConfigError("dns.doh", "must be an array of tables ([[dns.doh]])"))
            cfg.dns.doh = []
        cfg.dns.doh = [d for d in (_build(DohServer, raw, f"dns.doh[{i}]", errors)
                                   for i, raw in enumerate(cfg.dns.doh)) if d is not None]
        if not isinstance(cfg.dns.policy, list):
            errors.append(ConfigError("dns.policy", "must be an array of tables ([[dns.policy]])"))
            cfg.dns.policy = []
        cfg.dns.policy = [d for d in (_build(DnsPolicy, raw, f"dns.policy[{i}]", errors)
                                      for i, raw in enumerate(cfg.dns.policy)) if d is not None]
        if not isinstance(cfg.dns.blocklists, list):
            errors.append(ConfigError("dns.blocklists", "a list of https:// URLs"))
            cfg.dns.blocklists = []
        if cfg.dns.blocklists and cfg.dns.feed:
            errors.append(ConfigError("dns", "use either blocklists or [[dns.feed]], not both"))
        elif cfg.dns.blocklists:
            cfg.dns.feed = [Feed(name=f"block-{i}", url=u) for i, u in enumerate(cfg.dns.blocklists, 1)]
            cfg.dns.blocklists = []
    if "ipv6" in data:
        cfg.ipv6 = _build(Ipv6, data["ipv6"], "ipv6", errors) or Ipv6()
    if "ntp" in data:
        cfg.ntp = _build(Ntp, data["ntp"], "ntp", errors) or Ntp()
    if "sqm" in data:
        raw_sqm = data["sqm"]
        also = raw_sqm.pop("also", []) if isinstance(raw_sqm, dict) else []
        cfg.sqm = _build(Sqm, raw_sqm, "sqm", errors)
        if cfg.sqm is not None:
            if not isinstance(also, list):
                errors.append(ConfigError("sqm.also", "must be an array of tables ([[sqm.also]])"))
                also = []
            cfg.sqm.also = [x for x in (_build(SqmLine, raw, f"sqm.also[{i}]", errors)
                                        for i, raw in enumerate(also)) if x is not None]
    if "netflow" in data:
        cfg.netflow = _build(Netflow, data["netflow"], "netflow", errors)
    if "mdns" in data:
        cfg.mdns = _build(Mdns, data["mdns"], "mdns", errors)
    if "canary" in data:
        cfg.canary = _build(Canary, data["canary"], "canary", errors)
    if "upnp" in data:
        cfg.upnp = _build(Upnp, data["upnp"], "upnp", errors)
    if "journal_export" in data:
        cfg.journal_export = _build(JournalExport, data["journal_export"], "journal_export", errors)
    if "geoip" in data:
        cfg.geoip = _build(Geoip, data["geoip"], "geoip", errors)
    if "actions" in data:
        raw_actions = dict(data["actions"]) if isinstance(data["actions"], dict) else data["actions"]
        flows = raw_actions.pop("expected", []) if isinstance(raw_actions, dict) else []
        cfg.actions = _build(Actions, raw_actions, "actions", errors)
        if cfg.actions is not None:
            if not isinstance(flows, list):
                errors.append(ConfigError("actions.expected", "must be an array of tables ([[actions.expected]])"))
                flows = []
            cfg.actions.expected = [f for f in (_build(ExpectedFlow, raw, f"actions.expected[{i}]", errors)
                                                for i, raw in enumerate(flows)) if f is not None]
    if "backup" in data:
        cfg.backup = _build(Backup, data["backup"], "backup", errors)
    if "console" in data:
        cfg.console = _build(Console, data["console"], "console", errors)
    if "ddns" in data:
        cfg.ddns = _build(Ddns, data["ddns"], "ddns", errors)
    if "multiwan" in data:
        raw_mw = dict(data["multiwan"]) if isinstance(data["multiwan"], dict) else data["multiwan"]
        rules = raw_mw.pop("rule", []) if isinstance(raw_mw, dict) else []
        cfg.multiwan = _build(Multiwan, raw_mw, "multiwan", errors)
        if cfg.multiwan is not None:
            if not isinstance(rules, list):
                errors.append(ConfigError("multiwan.rule", "must be an array of tables ([[multiwan.rule]])"))
                rules = []
            cfg.multiwan.rule = [r for r in (_build(MultiwanRule, raw, f"multiwan.rule[{i}]", errors)
                                             for i, raw in enumerate(rules)) if r is not None]
    if "brain" in data:
        raw_brain = data["brain"]
        if isinstance(raw_brain, dict):
            cfg.retired = {f"brain.{k}": raw_brain[k] for k in RETIRED_BRAIN_KEYS if k in raw_brain}
            raw_brain = {k: v for k, v in raw_brain.items() if k not in RETIRED_BRAIN_KEYS}
        cfg.brain = _build(Brain, raw_brain, "brain", errors)
        if cfg.brain is not None and cfg.brain.grants is not None:
            cfg.brain.grants = _build(BrainGrants, cfg.brain.grants, "brain.grants", errors)
        if cfg.brain is not None and cfg.brain.model is not None:
            cfg.brain.model = _build(BrainModel, cfg.brain.model, "brain.model", errors)
        if cfg.brain is not None and cfg.brain.thresholds is not None:
            cfg.brain.thresholds = _build(BrainThresholds, cfg.brain.thresholds, "brain.thresholds", errors)
    for key, cls in _TABLES.items():
        items = data.get(key, [])
        if not isinstance(items, list):
            errors.append(ConfigError(key, f"must be an array of tables ([[{key}]])"))
            continue
        for i, raw in enumerate(items):
            obj = _build(cls, raw, f"{key}[{i}]", errors)
            if obj is not None:
                getattr(cfg, _LISTS[key]).append(obj)
    dhcp = data.get("dhcp", {})
    if isinstance(dhcp, dict):
        for net, raw in dhcp.items():
            obj = _build(Dhcp, raw, f"dhcp.{net}", errors)
            if obj is not None:
                cfg.dhcp[net] = obj
    else:
        errors.append(ConfigError("dhcp", "must be a table of [dhcp.<network>]"))
    errors.extend(validate(cfg))
    return cfg, errors


DEPTH_MAX = 32               # tables and lists inside one another; the deepest key of the config is a few levels down


def document(text: str) -> dict:
    """The TOML document in `text`. Raises tomllib.TOMLDecodeError for every text that is none. The library lets the
    errors of Python itself out for a number too long to convert and for lists nested past the stack, and it takes a
    dotted key of any length, which nests deeper than what walks the document can follow."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise
    except RecursionError:
        raise tomllib.TOMLDecodeError("nested too deeply") from None
    except ValueError:
        raise tomllib.TOMLDecodeError("a number with too many digits") from None
    level: list = [data]
    for _ in range(DEPTH_MAX):
        level = [v for x in level for v in (x.values() if isinstance(x, dict) else x) if isinstance(v, (dict, list))]
        if not level:
            return data
    raise tomllib.TOMLDecodeError("nested too deeply")


def loads(text: str) -> tuple[Config, list[ConfigError]]:
    """The answer depends on the text alone, except for one check of the box: whether `[system] timezone` has its tzdata
    file. The console keeps answers by the text (swirlgate/web/staging.py) and asks that one again."""
    return parse(document(text))


_AT_RE = re.compile(r"\s*\(at line (\d+), column (\d+)\)\s*$")


def syntax_error(e: tomllib.TOMLDecodeError, path=None) -> str:
    """One line for a file that is not TOML: the file, the line and column, what is wrong, and that nothing
    was applied."""
    text = str(e)
    m = _AT_RE.search(text)
    line, col = getattr(e, "lineno", None), getattr(e, "colno", None)       # Python 3.14 names them
    if m is not None:
        line, col, text = line or int(m[1]), col or int(m[2]), text[:m.start()]
    text = getattr(e, "msg", None) or text
    where = (f"line {line}, column {col}: " if line and col else "")
    return f"{path + ': ' if path else ''}{where}{text} (a TOML syntax error; nothing was applied)"


def load(path: Path = DEFAULT_PATH) -> tuple[Config, list[ConfigError]]:
    return loads(path.read_text())



def _collector_problem(value) -> str | None:
    """`host:port` for an export collector: an IPv4 address or a DNS name, a port 1-65535, and not
    this machine (no loopback, no localhost). None when it is fine, else what is wrong."""
    m = HOST_PORT_RE.match(value if isinstance(value, str) else "")
    if m is None or not 1 <= int(m["port"]) <= 65535:
        return "an IPv4 address or a name, and a port 1-65535"
    host = m["host"].lower()
    if re.fullmatch(r"[0-9.]+", host):
        a = _ip(host)
        if a is None:
            return "not an IPv4 address"
        if a.is_loopback or a.is_unspecified:
            return "the collector is another machine: not 127.0.0.0/8, not 0.0.0.0"
        return None
    if not DOMAIN_RE.match(host):
        return "not a valid host name"
    if host == "localhost" or host.endswith(".localhost"):
        return "the collector is another machine: not localhost"
    if re.fullmatch(r"[0-9a-fx.]+", host):
        # what looks like a name and the resolver reads as an address: 0x7f.1, 0x7f000001
        try:
            a = ipaddress.IPv4Address(socket.inet_aton(host))
        except (OSError, ValueError):
            return None
        if a.is_loopback or a.is_unspecified:
            return "the collector is another machine: not 127.0.0.0/8, not 0.0.0.0"
    return None


def _ip(value, version_ok=(4,)) -> ipaddress.IPv4Address | None:
    """An address, or None. Plain text only: an IPv6 scope id (`fe80::1%eth0`, or worse) is refused, so no
    configured address can carry text into a rendered file (swirlgate/netparse.py)."""
    try:
        if not netparse.is_plain(value):
            return None
        a = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None
    return a if a.version in version_ok else None


def multiwan_dests(value) -> list[str] | None:
    """`dest` of a [[multiwan.rule]] as its addresses and networks: one, or several separated by commas (a space after a
    comma is allowed). None when any part is not a plain IPv4 address or network."""
    if not isinstance(value, str) or not value.strip():
        return None
    parts = [x.strip(" ") for x in value.split(",")]
    return parts if all(_net(x) is not None for x in parts) else None


def _net(value, version_ok=(4,)) -> ipaddress.IPv4Network | None:
    try:
        if not netparse.is_plain(value):
            return None
        n = ipaddress.ip_network(value, strict=True)
    except (ValueError, TypeError):
        return None
    return n if n.version in version_ok else None


BOTH = (4, 6)
TESTER_PREFIX = {4: 24, 6: 120}         # [actions] testers: hosts, never a network


def expected_text(x: ExpectedFlow) -> str:
    """An entry in a message: `'192.0.2.40' to '192.0.2.10' port 443`."""
    return (f"'{x.source}' to " + (f"'{x.destination}'" if x.destination is not None else "any address")
            + (f" port {x.port}" if x.port is not None else ""))


def _check_expected(cfg: Config, err) -> None:
    """[[actions.expected]]. Two settings that contradict each other are refused with both named: a source that is a
    tester (nothing of a tester is acted on, which is wider already), and an entry another one covers."""
    listed = cfg.actions.expected
    if len(listed) > expected.MAX:
        err("actions.expected", f"at most {expected.MAX} entries")
        return
    testers = [(t, t.lower() if MAC_RE.match(t.lower()) else _net(t, BOTH)) for t in cfg.actions.testers if isinstance(t, str)]
    good: list[tuple[int, expected.Flow]] = []
    for i, x in enumerate(listed):
        p, bad = f"actions.expected[{i}]", False
        if x.destination is not None and _net(x.destination, BOTH) is None:
            err(f"{p}.destination", f"'{x.destination}' is not an address or a prefix (leave it out for every destination)")
            bad = True
        if x.port is not None and not 1 <= x.port <= 65535:
            err(f"{p}.port", "1-65535")
            bad = True
        if len(x.note) > expected.NOTE_MAX:
            err(f"{p}.note", f"at most {expected.NOTE_MAX} characters")
        f = expected.flow(ExpectedFlow(x.source), cfg)
        if f is None:
            if x.source in {n.name for n in cfg.networks}:
                err(f"{p}.source", f"'{x.source}' is an uplink: name an inside network or a WireGuard interface")
            else:
                err(f"{p}.source", f"'{x.source}' is not an address, a prefix, a MAC (aa:bb:cc:dd:ee:ff) or the name of an "
                                   "inside network or a WireGuard interface")
            continue
        if f.mac is None and not f.nets:
            err(f"{p}.source", f"the network '{x.source}' has no address of its own here: write its prefix")
            continue
        for text, t in testers:
            if (t == f.mac if isinstance(t, str) else t is not None and f.nets
                    and all(expected.within(n, t) for n in f.nets)):
                err(f"{p}.source", f"'{x.source}' is in actions.testers ('{text}'), which covers more already: "
                                   "remove it from one of the two")
                break
        if bad:
            continue
        f = expected.flow(x, cfg)
        if f.to is not None and f.nets and all(n.version != f.to.version for n in f.nets):
            err(f"{p}.destination", f"'{x.destination}' and the source '{x.source}' are not of one IP version: "
                                    "no connection goes between them")
            continue
        for j, other in good:
            if other.covers(f) or f.covers(other):
                err(p, f"{expected_text(x)} and actions.expected[{j}] ({expected_text(listed[j])}) cover the same flows: "
                       "keep the wider one")
                break
        good.append((i, f))


def _family(value) -> int | None:
    """4 or 6 for an address or a network of either family, None for anything else."""
    x = _ip(value, BOTH) or _net(value, BOTH)
    return x.version if x is not None else None


def every_seconds(text) -> int | None:
    """"1m".."7d" → seconds; None when outside 60..604800 or not of that shape."""
    m = re.fullmatch(r"(\d{1,4})([mhd])", text) if isinstance(text, str) else None
    if m is None:
        return None
    n = int(m[1]) * {"m": 60, "h": 3600, "d": 86400}[m[2]]
    return n if 60 <= n <= 604800 else None


def _dupes(items, key) -> set:
    seen, dup = set(), set()
    for it in items:
        k = key(it)
        (dup if k in seen else seen).add(k)
    return dup


def zone_ok(name, root: Path = Path("/")) -> bool:
    """Is `name` a time zone this box actually has? The answer is the tzdata file:
    `<root>/usr/share/zoneinfo/<name>` is exactly what `timedatectl list-timezones` walks. The shape
    comes first so a name with `..` or a leading `/` never reaches the path."""
    if not isinstance(name, str) or not ZONE_RE.match(name):
        return False
    try:
        return (Path(root) / ZONE_DIR / name).is_file()
    except OSError:                       # a name too long for the file system is not a zone
        return False


UPNP_PROTOCOLS = ("upnp", "natpmp")
UPNP_LIFETIME = (120, 86400)         # what the engine accepts for max_lifetime, in seconds
UPNP_FIRST_PORT = 1024


def upnp_ports(spec) -> list[tuple[int, int]] | None:
    """`ports` of [upnp] as (low, high) spans, sorted and merged: single ports and ranges separated by commas
    ("27015", "27000-27999", "1050,1051,2000-65000"; a space after a comma is allowed), nothing below 1024, plain
    digits only. None for anything else."""
    if not isinstance(spec, str) or not spec.strip():
        return None
    spans = []
    for part in spec.split(","):
        m = re.fullmatch(r"([1-9][0-9]{0,4})(?:-([1-9][0-9]{0,4}))?", part.strip(" "))
        if m is None:
            return None
        lo = int(m[1])
        hi = int(m[2]) if m[2] is not None else lo
        if lo < UPNP_FIRST_PORT or hi > 65535 or lo > hi:
            return None
        spans.append((lo, hi))
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(spans):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def uplink_networks(cfg: Config) -> list[Network]:
    """The networks the IPv4 default route leaves by: the one with a gateway, a PPPoE one (which has one by
    definition), and, when nothing claims the default route, a dhcp network (networkd takes the server's routes)."""
    claimed = [n for n in cfg.networks if n.gateway or n.proto == "pppoe"]
    return claimed or [n for n in cfg.networks if n.proto == "dhcp"]


def uplinks(cfg: Config) -> list[Network]:
    """Every network the box reaches the internet through, in file order: a PPPoE session, a DHCP client, a static
    network with a gateway. `uplink_networks` above is the older, narrower reading (the networks holding "the" default
    route); with `[multiwan]` this is the list that counts."""
    return [n for n in cfg.networks
            if n.proto in ("pppoe", "dhcp") and not getattr(n, "management_only", False) or n.gateway]


def wan_uplinks(cfg: Config) -> list[Network]:
    """The uplinks a setting that names "the uplink" chooses among: every uplink with `[multiwan]`, else the older
    reading of `uplink_networks` (which keeps what a box without the section has always been told)."""
    return uplinks(cfg) if cfg.multiwan is not None else uplink_networks(cfg)


def multiwan_on(cfg: Config) -> bool:
    """Several uplinks are used together: a [multiwan] section and at least two uplinks (validation refuses the
    section with fewer, so a rendered config that has it has them)."""
    return cfg.multiwan is not None and len(uplinks(cfg)) >= 2


def uplink_table(cfg: Config, name: str) -> int:
    """The routing table of an uplink: 100 + its place among the uplinks, counted from 1."""
    return 100 + 1 + [n.name for n in uplinks(cfg)].index(name)


def uplink_mark(cfg: Config, name: str) -> int:
    """The connection mark of an uplink: its place among the uplinks, counted from 1, in bits 16-23."""
    return (1 + [n.name for n in uplinks(cfg)].index(name)) << 16


MULTIWAN_MASK = 0x00FF0000
MULTIWAN_BLOCK_MARK = 0xFF << 16


def uplink_weight(n: Network) -> int:
    return 1 if n.weight is None else n.weight


def uplink_order(cfg: Config) -> list[Network]:
    """The uplinks by priority (an unset priority is its place in the file after those that have one)."""
    ups = uplinks(cfg)
    return sorted(ups, key=lambda n: (n.priority if n.priority is not None else 10_000 + ups.index(n)))


def _port_spans(spec) -> list[tuple[int, int]]:
    """A port spec ("80,443", "8000-9000") as ranges; what is not one is skipped (its own key names it)."""
    out = []
    for part in str(spec or "").split(","):
        lo, _, hi = part.strip().partition("-")
        if lo.isascii() and lo.isdigit() and (not hi or (hi.isascii() and hi.isdigit())):
            a, b = int(lo), int(hi or lo)
            if 0 < a <= b <= 65535:
                out.append((a, b))
    return out


def upnp_admin_ports(cfg: Config) -> list[tuple[int, int, str]]:
    """The external ports the administrator's own settings use on the uplink, each with the setting that uses it:
    [[redirect]] and [[rule]] of the uplink's zone, a WireGuard listen port, the OpenVPN server's port."""
    wan = {n.zone for n in (wan_uplinks(cfg))}
    out = []
    for r in cfg.redirects:
        if r.src in wan:
            out += [(a, b, f"[[redirect]] '{r.name}' (src_dport {r.src_dport})") for a, b in _port_spans(r.src_dport)]
    for r in cfg.rules:
        if r.src in wan and r.proto in ("any", "tcp", "udp"):
            out += [(a, b, f"[[rule]] '{r.name}' (dest_port {r.dest_port})") for a, b in _port_spans(r.dest_port)]
    for w in cfg.wireguard:
        if isinstance(w.listen_port, int) and not isinstance(w.listen_port, bool):
            out.append((w.listen_port, w.listen_port, f"[[wireguard]] '{w.name}' (listen_port {w.listen_port})"))
    ovpn = cfg.extra.get("openvpn")
    if isinstance(ovpn, dict):
        port = ovpn.get("port", 1194)
        if isinstance(port, int) and not isinstance(port, bool):
            out.append((port, port, f"[openvpn] (port {port})"))
    return out


def _validate_upnp(cfg: Config, err) -> None:
    """[upnp]: the listed networks are inside networks with an address of their own, the one uplink is known,
    and the values are ones the engine takes."""
    u = cfg.upnp
    if not isinstance(u.networks, list) or not u.networks or any(not isinstance(x, str) for x in u.networks):
        err("upnp.networks", "a non-empty list of network names")
    else:
        wan = {n.zone for n in (wan_uplinks(cfg))}
        for name in u.networks:
            net = cfg.network(name)
            if net is None:
                err("upnp.networks", f"no network named '{name}'")
            elif net.proto != "static" or net.interface is None or net.gateway:
                err("upnp.networks", f"network '{name}' is not an inside network with an address of its own: "
                                     "devices ask for a mapping on the address swirlgate answers from")
            elif net.zone in wan:
                err("upnp.networks", f"network '{name}' is in zone '{net.zone}', which the default route leaves by: "
                                     "the uplink cannot be a place where devices ask for mappings")
        if len(set(u.networks)) != len(u.networks):
            err("upnp.networks", "a network is listed twice")
    ups = wan_uplinks(cfg)
    if not ups:
        err("upnp", "needs an uplink: no network holds the default route, so there is no external address to map")
    elif len(ups) > 1 and cfg.multiwan is None:
        err("upnp", "needs exactly one uplink: more than one network holds the default route")
    spans = upnp_ports(u.ports)
    if zero_led_port(u.ports):
        err("upnp.ports", ZERO_LED_PORT)
    elif spans is None:
        err("upnp.ports", f'ports and ranges separated by commas, such as "{UPNP_FIRST_PORT}-65535" or '
                          f'"27015,27016,30000-40000"; nothing below {UPNP_FIRST_PORT}')
    else:
        # two settings of the administrator's that cannot both hold: refused, naming both, never settled in silence
        for a, b, what in upnp_admin_ports(cfg):
            if any(a <= hi and b >= lo for lo, hi in spans):
                err("upnp.ports", f'"{u.ports}" overlaps {what}: narrow the range to leave that port out, '
                                  "or remove the other setting")
    lo, hi = UPNP_LIFETIME
    if isinstance(u.max_lifetime, bool) or not isinstance(u.max_lifetime, int) or not lo <= u.max_lifetime <= hi:
        err("upnp.max_lifetime", f"a number of seconds from {lo} to {hi}")
    if not isinstance(u.protocols, list) or not u.protocols or any(x not in UPNP_PROTOCOLS for x in u.protocols):
        err("upnp.protocols", 'a non-empty list of "upnp" and "natpmp" ("natpmp" is NAT-PMP and PCP together)')
    elif len(set(u.protocols)) != len(u.protocols):
        err("upnp.protocols", "a protocol is listed twice")


def validate(cfg: Config, root: Path = Path("/")) -> list[ConfigError]:
    e: list[ConfigError] = []

    def err(path, msg):
        e.append(ConfigError(path, msg))

    if cfg.system.hostname is not None and (not isinstance(cfg.system.hostname, str)
                                            or not HOSTNAME_RE.match(cfg.system.hostname)):
        err("system.hostname", "lowercase letters, digits and '-', at most 63 characters")
    if cfg.system.timezone is not None and not zone_ok(cfg.system.timezone, root):
        err("system.timezone", "an IANA time zone such as Europe/Berlin "
                               "(see timedatectl list-timezones)")
    if cfg.system.keymap is not None and (not isinstance(cfg.system.keymap, str)
                                          or not KEYMAP_RE.match(cfg.system.keymap)):
        err("system.keymap", "an XKB layout such as us or de, with an optional variant (tr:f)")
    if cfg.system.logs is not None and cfg.system.logs not in ("auto", "disk", "ram"):
        err("system.logs", "auto, disk or ram")
    if not isinstance(cfg.system.module_lock, bool):
        err("system.module_lock", "true or false")

    for name in _dupes(cfg.ports, lambda p: p.name):
        err("port", f"name '{name}' used twice")
    for mac in _dupes(cfg.ports, lambda p: str(p.mac).lower()):
        err("port", f"MAC {mac} used twice")
    for i, p in enumerate(cfg.ports):
        if not isinstance(p.name, str) or not NAME_RE.match(p.name):
            err(f"port[{i}].name", "1-10 chars: a-z, 0-9, '_', starting with a letter")
        if not isinstance(p.mac, str) or not MAC_RE.match(p.mac.lower()):
            err(f"port[{i}].mac", "must look like aa:bb:cc:dd:ee:ff")
        if p.clone_mac is not None:
            cm = str(p.clone_mac).lower()
            if not isinstance(p.clone_mac, str) or not MAC_RE.match(cm):
                err(f"port[{i}].clone_mac", "must look like aa:bb:cc:dd:ee:ff")
            elif int(cm[:2], 16) & 1:
                # the group bit set: switches never learn such an address, so the port would go quiet
                err(f"port[{i}].clone_mac", "a multicast MAC cannot be a port's address")
            elif cm == "00:00:00:00:00:00":
                err(f"port[{i}].clone_mac", "not 00:00:00:00:00:00")
            else:
                for q in cfg.ports:
                    if q is p:
                        continue
                    if cm == str(q.mac).lower():
                        err(f"port[{i}].clone_mac", f"'{cm}' is the MAC of port '{q.name}'")
                # one MAC on two ports: say it once, on the port that came second
                for q, other in ((q, cfg.ports[j]) for j, q in enumerate(cfg.ports) if j < i):
                    if q.clone_mac is not None and cm == str(q.clone_mac).lower():
                        err(f"port[{i}].clone_mac", f"'{cm}' is already {other.name}'s MAC on the wire")
    port_names = {p.name for p in cfg.ports}
    for name in _dupes(cfg.vlans, lambda v: v.name):
        err("vlan", f"name '{name}' used twice")
    for pair in _dupes(cfg.vlans, lambda v: (v.port, v.id)):
        err("vlan", f"VLAN {pair[1]} is on port '{pair[0]}' twice")
    vlan_names = set()
    for i, v in enumerate(cfg.vlans):
        p = f"vlan[{i}]"
        if not isinstance(v.name, str) or not NAME_RE.match(v.name):
            err(f"{p}.name", "1-10 chars: a-z, 0-9, '_', starting with a letter")
        elif v.name in port_names:
            err(f"{p}.name", "already a port")
        else:
            vlan_names.add(v.name)
        if v.port not in port_names:
            err(f"{p}.port", f"no port named '{v.port}'")
        if isinstance(v.id, bool) or not isinstance(v.id, int) or not 1 <= v.id <= 4094:
            err(f"{p}.id", "1-4094")
    trunks = {v.port for v in cfg.vlans}
    for i, n in enumerate(cfg.networks):
        if isinstance(n.ports, list) and len(n.ports) > 1:
            for port in sorted(trunks & set(n.ports)):
                err(f"network[{i}].ports", f"port '{port}' carries VLANs and cannot be bridged; "
                                           "bridge its VLAN instead")
    port_names = port_names | vlan_names
    zone_names = {z.name for z in cfg.zones}

    for name in _dupes(cfg.zones, lambda z: z.name):
        err("zone", f"name '{name}' used twice")
    for i, z in enumerate(cfg.zones):
        if not isinstance(z.name, str) or not NAME_RE.match(z.name):
            err(f"zone[{i}].name", "1-10 chars: a-z, 0-9, '_', starting with a letter")
        for attr in ("input", "output", "forward"):
            if getattr(z, attr) not in POLICIES:
                err(f"zone[{i}].{attr}", f"one of {', '.join(POLICIES)}")
        if not isinstance(z.masquerade, bool):
            err(f"zone[{i}].masquerade", "true or false")

    for name in _dupes(cfg.networks, lambda n: n.name):
        err("network", f"name '{name}' used twice")
    used_ports: dict[str, str] = {}
    subnets: list[tuple[int, ipaddress.IPv4Network]] = []
    for i, n in enumerate(cfg.networks):
        p = f"network[{i}]"
        if not isinstance(n.name, str) or not NAME_RE.match(n.name):
            err(f"{p}.name", "1-10 chars: a-z, 0-9, '_', starting with a letter")
        if not isinstance(n.ports, list) or not n.ports:
            err(f"{p}.ports", "at least one port")
        else:
            for port in n.ports:
                if port not in port_names:
                    err(f"{p}.ports", f"no port named '{port}'")
                elif port in used_ports:
                    err(f"{p}.ports", f"port '{port}' is already in network '{used_ports[port]}'")
                else:
                    used_ports[port] = n.name
        if n.zone not in zone_names:
            err(f"{p}.zone", f"no zone named '{n.zone}'")
        if n.proto not in PROTOS:
            err(f"{p}.proto", f"one of {', '.join(PROTOS)}")
        if n.proto == "static":
            try:
                iface = ipaddress.IPv4Interface(n.address)
            except (ValueError, TypeError):
                err(f"{p}.address", "an IPv4 address with prefix, e.g. 192.168.10.1/24")
            else:
                if iface.ip in (iface.network.network_address, iface.network.broadcast_address) \
                        and iface.network.prefixlen < 31:
                    err(f"{p}.address", "is the network or broadcast address")
                subnets.append((i, iface.network))
                if n.gateway is not None:
                    gw = _ip(n.gateway)
                    if gw is None:
                        err(f"{p}.gateway", "an IPv4 address")
                    elif gw not in iface.network or gw == iface.ip:
                        err(f"{p}.gateway", f"must be another address inside {iface.network}")
        elif n.address is not None:
            err(f"{p}.address", "only for proto = \"static\"")
        if n.proto != "static" and n.gateway is not None:
            err(f"{p}.gateway", "only for proto = \"static\"")
        if n.proto == "pppoe":
            if isinstance(n.ports, list) and len(n.ports) != 1:
                err(f"{p}.ports", "a PPPoE network runs on exactly one port (or VLAN)")
            if not isinstance(n.username, str) or not PPPOE_USER_RE.match(n.username):
                err(f"{p}.username", "the ISP login: 1-64 chars, letters, digits, '@', '.', '_', '+', '-'")
            if n.mtu is not None and (isinstance(n.mtu, bool) or not isinstance(n.mtu, int)
                                      or not 1280 <= n.mtu <= 1492):
                err(f"{p}.mtu", "1280-1492")
        else:
            if n.username is not None:
                err(f"{p}.username", "only for proto = \"pppoe\"")
            if n.mtu is not None:
                err(f"{p}.mtu", "only for proto = \"pppoe\"")
    for a in range(len(subnets)):
        for b in range(a + 1, len(subnets)):
            (ia, na), (ib, nb) = subnets[a], subnets[b]
            if na.overlaps(nb):
                err(f"network[{ib}].address", f"overlaps network[{ia}] ({na})")
    subnets6 = _validate_ipv6(cfg, err)
    for name in _dupes(cfg.block_feeds, lambda f: f.name):
        err("block_feed", f"name '{name}' used twice")
    if len(cfg.block_feeds) > 16:
        err("block_feed", "at most 16 feeds")
    for i, f in enumerate(cfg.block_feeds):
        p = f"block_feed[{i}]"
        if not isinstance(f.name, str) or not FEED_NAME_RE.match(f.name):
            err(f"{p}.name", "lowercase letters, digits and dashes, up to 32")
        if f.kind not in ("ip", "mac"):
            err(f"{p}.kind", '"ip" or "mac"')
        if every_seconds(f.every) is None:
            err(f"{p}.every", 'from "1m" to "7d", e.g. "15m", "1h", "1d"')
        if not isinstance(f.enabled, bool):
            err(f"{p}.enabled", "true or false")
        _check_fetch_url(f.url, f"{p}.url", err)
        _check_feed_auth(f, p, "block-feed-secret", err)
    _validate_notify(cfg, err)
    if cfg.geoip is not None:
        from swirlgate.geoip import COUNTRIES
        g = cfg.geoip
        if not isinstance(g.countries, list):
            err("geoip.countries", 'a list of two-letter country codes, e.g. ["RU", "CN"]')
            g.countries = []
        for code in g.countries:
            if not isinstance(code, str) or code not in COUNTRIES:
                err("geoip.countries", f"'{code}' is not a two-letter ISO 3166-1 code (upper case)")
        if _dupes(g.countries, lambda c: c):
            err("geoip.countries", "a country is listed twice")
        if not g.countries:
            err("geoip.countries", "at least one country; remove the [geoip] section to turn country blocking off")
        if g.direction not in ("in", "both"):
            err("geoip.direction", '"in" (traffic from those countries) or "both" (also traffic to them)')
        s = every_seconds(g.every)
        if s is None or s < 86400:
            err("geoip.every", 'from "1d" to "7d" (the DB-IP Lite file is updated monthly)')
    if cfg.actions is not None:
        a = cfg.actions
        if not isinstance(a.protected, list) or len(a.protected) > 64:
            err("actions.protected", "a list of at most 64 addresses, prefixes or MACs")
            a.protected = []
        for item in a.protected:
            if not isinstance(item, str) or not (MAC_RE.match(item.lower()) or _net(item, BOTH) is not None):
                err("actions.protected", f"'{item}' is not an address, a prefix or a MAC (aa:bb:cc:dd:ee:ff)")
        if _dupes(a.protected, lambda x: str(x).lower()):
            err("actions.protected", "an entry is listed twice")
        if not isinstance(a.testers, list) or len(a.testers) > 64:
            err("actions.testers", "a list of at most 64 addresses, MACs or prefixes of at most /24 (IPv6: /120)")
            a.testers = []
        for item in a.testers:
            n = _net(item, BOTH) if isinstance(item, str) else None
            if not isinstance(item, str) or not (MAC_RE.match(item.lower()) or n is not None):
                err("actions.testers", f"'{item}' is not an address, a prefix or a MAC (aa:bb:cc:dd:ee:ff)")
            elif n is not None and n.prefixlen < TESTER_PREFIX[n.version]:
                err("actions.testers", f"'{item}' is wider than /{TESTER_PREFIX[n.version]}: a tester list "
                                       "names hosts, not a network")
        if _dupes(a.testers, lambda x: str(x).lower()):
            err("actions.testers", "an entry is listed twice")
        _check_expected(cfg, err)
    if cfg.backup is not None:
        _check_backup_place(cfg.backup, err)
        if cfg.backup.dir is not None and not _backup_dir_ok(cfg.backup.dir):
            err("backup.dir", "an absolute path outside the system's own directories, e.g. /srv/backup/swirlgate")
        if isinstance(cfg.backup.keep, bool) or not isinstance(cfg.backup.keep, int) or not 1 <= cfg.backup.keep <= 365:
            err("backup.keep", "1-365")
        if not isinstance(cfg.backup.time, str) or not TIME_RE.match(cfg.backup.time):
            err("backup.time", 'a time of day as "HH:MM", 00:00 to 23:59')
    if cfg.console is not None:
        _validate_console(cfg.console, err)
    if cfg.ddns is not None:
        _validate_ddns(cfg, cfg.ddns, err)
    if cfg.brain is not None:
        _validate_brain_modes(cfg.brain, err)
        if cfg.brain.model is not None:
            _validate_brain_model(cfg.brain.model, err, cfg.retired.get("brain.address"))
    gateways = [n.name for n in cfg.networks if n.gateway or n.proto == "pppoe"]
    if len(gateways) > 1 and cfg.multiwan is None:
        err("network", f"only one network may have a gateway (default route; a PPPoE network has one): "
                       f"{', '.join(gateways)}")
    _validate_multiwan(cfg, err)
    _validate_tunnel_uplinks(cfg, err)

    for i, r in enumerate(cfg.routes):
        target, via = _net(r.target, BOTH), _ip(r.via, BOTH)
        if target is None:
            err(f"route[{i}].target", "a network, e.g. 10.8.0.0/24 or 2001:db8:5::/48")
        if via is None:
            err(f"route[{i}].via", "an address")
        elif target is not None and via.version != target.version:
            err(f"route[{i}].via", f"an IPv{target.version} address, like the target")
        elif not any(via in n for _, n in (subnets if via.version == 4 else subnets6)):
            err(f"route[{i}].via", "is not inside any network" if via.version == 4
                else "is not inside any network's address6")

    for i, f in enumerate(cfg.forwardings):
        for attr in ("src", "dest"):
            if getattr(f, attr) not in zone_names:
                err(f"forwarding[{i}].{attr}", f"no zone named '{getattr(f, attr)}'")
        if f.src == f.dest:
            err(f"forwarding[{i}]", "src and dest are the same zone (use the zone's forward policy)")
    for pair in _dupes(cfg.forwardings, lambda f: (f.src, f.dest)):
        err("forwarding", f"{pair[0]} → {pair[1]} listed twice")

    for name in _dupes(cfg.rules, lambda r: r.name):
        err("rule", f"name '{name}' used twice")
    for i, r in enumerate(cfg.rules):
        p = f"rule[{i}]"
        if not isinstance(r.name, str) or not RULE_NAME_RE.match(r.name):
            err(f"{p}.name", "1-32 chars: letters, digits, '_', '.', '-'")
        if r.src not in zone_names:
            err(f"{p}.src", f"no zone named '{r.src}'")
        if r.dest is not None and r.dest not in zone_names:
            err(f"{p}.dest", f"no zone named '{r.dest}'")
        if r.target not in POLICIES:
            err(f"{p}.target", f"one of {', '.join(POLICIES)}")
        if r.proto not in RULE_PROTOS:
            err(f"{p}.proto", f"one of {', '.join(RULE_PROTOS)}")
        fams = set()
        for attr in ("src_ip", "dest_ip"):
            v = getattr(r, attr)
            if v is not None:
                fam = _family(v)
                if fam is None:
                    err(f"{p}.{attr}", "an IPv4 or IPv6 address or network")
                fams.add(fam)
        if len(fams - {None}) > 1:
            err(f"{p}.dest_ip", "src_ip and dest_ip are of different families (IPv4 and IPv6)")
        if r.dest_port is not None:
            if r.proto not in ("tcp", "udp"):
                err(f"{p}.dest_port", "needs proto tcp or udp")
            elif zero_led_port(r.dest_port):
                err(f"{p}.dest_port", ZERO_LED_PORT)
            elif not isinstance(r.dest_port, str) or not PORTSPEC_RE.match(r.dest_port) \
                    or any(not 1 <= int(x) <= 65535 for x in re.split(r"[,-]", r.dest_port)):
                err(f"{p}.dest_port", "ports 1-65535 like \"443\", \"80,443\" or \"8000-8100\"")
            elif not _ranges_ascend(r.dest_port):
                err(f"{p}.dest_port", "a range goes up: \"80-90\", not \"90-80\"")

    for net, d in cfg.dhcp.items():
        p = f"dhcp.{net}"
        n = cfg.network(net)
        if n is None:
            err(p, f"no network named '{net}'")
            continue
        if n.proto != "static" or n.interface is None:
            err(p, "DHCP needs a network with proto = \"static\"")
            continue
        size = n.interface.network.num_addresses
        if not isinstance(d.start, int) or not isinstance(d.limit, int) or d.start < 1 or d.limit < 1:
            err(p, "start and limit must be positive integers")
        elif d.start + d.limit > size - 1:
            err(p, f"start + limit runs past the end of {n.interface.network}")
        if not isinstance(d.lease, str) or not LEASE_RE.match(d.lease):
            err(f"{p}.lease", "like \"12h\", \"30m\", \"1d\" or \"infinite\"")

    for name in _dupes(cfg.hosts, lambda h: h.name):
        err("host", f"name '{name}' used twice")
    for mac in _dupes(cfg.hosts, lambda h: str(h.mac).lower()):
        err("host", f"MAC {mac} used twice")
    for ip in _dupes(cfg.hosts, lambda h: h.ip):
        err("host", f"IP {ip} used twice")
    for i, h in enumerate(cfg.hosts):
        p = f"host[{i}]"
        if not isinstance(h.name, str) or not HOSTNAME_RE.match(h.name):
            err(f"{p}.name", "a hostname (lowercase letters, digits, '-')")
        if not isinstance(h.mac, str) or not MAC_RE.match(h.mac.lower()):
            err(f"{p}.mac", "must look like aa:bb:cc:dd:ee:ff")
        ip = _ip(h.ip)
        if ip is None:
            err(f"{p}.ip", "an IPv4 address")
        elif not any(ip in cfg.network(net).interface.network for net in cfg.dhcp
                     if cfg.network(net) and cfg.network(net).interface):
            err(f"{p}.ip", "is not inside a network that has DHCP")

    if not isinstance(cfg.dns.upstream, list) or any(_ip(u, BOTH) is None for u in cfg.dns.upstream):
        err("dns.upstream", "a list of IPv4 or IPv6 addresses")
    if not isinstance(cfg.dns.rebind_domains, list) or any(
            not isinstance(d, str) or not re.match(r"^[a-z0-9.-]+\Z", d) for d in cfg.dns.rebind_domains):
        err("dns.rebind_domains", "a list of domain names")
    if not isinstance(cfg.dns.blocklists, list) or any(
            not isinstance(u, str) or not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?/\S*\Z", u) for u in cfg.dns.blocklists):
        err("dns.blocklists", "a list of https:// URLs")
    if not isinstance(cfg.dns.allow, list) or any(
            not isinstance(d, str) or not re.match(r"^[a-z0-9.-]+\Z", d) for d in cfg.dns.allow):
        err("dns.allow", "a list of domain names")
    for i, f in enumerate(cfg.dns.feed):
        p = f"dns.feed[{i}]"
        if not isinstance(f.name, str) or not FEED_NAME_RE.match(f.name):
            err(f"{p}.name", "lowercase letters, digits and dashes, up to 32")
        if isinstance(f.url, str) and f.url.startswith(BUILTIN_PREFIX):
            if f.url[len(BUILTIN_PREFIX):] not in BUILTIN_FEEDS:
                err(f"{p}.url", f"a built-in list is one of: {', '.join(BUILTIN_PREFIX + n for n in BUILTIN_FEEDS)}")
        elif not isinstance(f.url, str) or not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?/\S*\Z", f.url):
            err(f"{p}.url", "an https:// URL, or a built-in list such as " + BUILTIN_PREFIX + BUILTIN_FEEDS[0])
        if not isinstance(f.enabled, bool):
            err(f"{p}.enabled", "true or false")
    for name in _dupes(cfg.dns.feed, lambda f: f.name):
        err("dns.feed", f"name '{name}' used twice")
    for i, d in enumerate(cfg.dns.doh):
        p = f"dns.doh[{i}]"
        if not isinstance(d.name, str) or not DOH_NAME_RE.match(d.name):
            err(f"{p}.name", "lowercase letters, digits and dashes, up to 32")
        if not isinstance(d.url, str) or not (m := DOH_URL_RE.match(d.url)):
            err(f"{p}.url", "an https://<name>[:port]/<path> URL; the host must be a name, not an address")
        elif len(m["host"]) > DOH_HOST_MAX or len(m["path"]) > DOH_PATH_MAX:
            err(f"{p}.url", "the name and path must stay under 250 characters: the stamp cannot hold more")
        elif m["port"] and not 1 <= int(m["port"]) <= 65535:
            err(f"{p}.url", "ports 1-65535")
        if _ip(d.ip) is None:
            err(f"{p}.ip", "an IPv4 address")
    for name in _dupes(cfg.dns.doh, lambda d: d.name):
        err("dns.doh", f"name '{name}' used twice")
    for name in _dupes(cfg.dns.policy, lambda d: d.name):
        err("dns.policy", f"name '{name}' used twice")
    if len(cfg.dns.policy) > 8:
        err("dns.policy", "at most 8 policies")
    feed_names = {f.name for f in cfg.dns.feed}
    in_policy: dict[str, str] = {}
    for i, d in enumerate(cfg.dns.policy):
        p = f"dns.policy[{i}]"
        if not isinstance(d.name, str) or not re.fullmatch(r"[a-z0-9-]{1,16}", d.name):
            err(f"{p}.name", "1-16 lowercase letters, digits and dashes")
        if not isinstance(d.networks, list) or not d.networks:
            err(f"{p}.networks", "at least one network")
        else:
            for x in d.networks:
                if cfg.network(x) is None:
                    err(f"{p}.networks", f"no network named '{x}'")
                elif x not in cfg.dhcp:
                    err(f"{p}.networks", f"network '{x}' has no DHCP: swirlgate answers DNS only where it runs DHCP")
                elif x in in_policy:
                    err(f"{p}.networks", f"network '{x}' is already in policy '{in_policy[x]}'")
                else:
                    in_policy[x] = d.name
        if not isinstance(d.feeds, list) or any(f not in feed_names for f in d.feeds):
            err(f"{p}.feeds", f"names of [[dns.feed]]: {', '.join(sorted(feed_names)) or 'none defined'}")
        if not isinstance(d.block, list) or len(d.block) > 256:
            err(f"{p}.block", "a list of at most 256 names")
        else:
            for j, name in enumerate(d.block):
                if isinstance(name, str) and name in NEVER_BLOCK:
                    err(f"{p}.block[{j}]", f"'{name}' is never blocked")
                elif not isinstance(name, str) or not BLOCK_NAME_RE.match(name) or len(name) > 253:
                    err(f"{p}.block[{j}]", "a lower-case name like ads.example.org")
            for name in _dupes([n for n in d.block if isinstance(n, str)], lambda n: n):
                err(f"{p}.block", f"'{name}' listed twice")
            # [dns] allow wins over every block list, so a name it covers would be accepted here and never blocked:
            # two settings that say opposite things are refused with both named, not settled in silence
            allowed = [a.lower().rstrip(".") for a in cfg.dns.allow if isinstance(a, str)]
            for j, name in enumerate(d.block):
                if isinstance(name, str):
                    for a in allowed:
                        if a and (name == a or name.endswith("." + a)):
                            err(f"{p}.block[{j}]", f"'{name}' cannot be blocked: [dns] allow lists '{a}', which is "
                                                   "never blocked with everything below it; take one of the two out")
                            break
    if not isinstance(cfg.dns.log_queries, bool):
        err("dns.log_queries", "true or false")
    if not isinstance(cfg.dns.rebind_localhost_ok, bool):
        err("dns.rebind_localhost_ok", "true or false")
    if cfg.dns.doh and cfg.dns.doh_fallback not in ("none", "plain"):
        err("dns.doh_fallback", '"none" (fail when DoH is down) or "plain" (fall back to upstream)')
    if cfg.dns.doh and cfg.dns.doh_fallback == "plain" and not cfg.dns.upstream:
        err("dns.doh_fallback", '"plain" needs dns.upstream servers to fall back to')
    for i, rec in enumerate(cfg.dns_records):
        p = f"dns_record[{i}]"
        if not isinstance(rec.name, str) or not DOMAIN_RE.match(rec.name):
            err(f"{p}.name", "a lower-case name like printer.lan or nas.example")
        elif cfg.dns.doh and (rec.name in DOH_CANARIES
                              or rec.subdomains and any(c.endswith(f".{rec.name}") for c in DOH_CANARIES)):
            err(f"{p}.name", f"'{rec.name}' is answered NXDOMAIN for every device when DoH is on")
        if _ip(rec.ip, BOTH) is None:
            err(f"{p}.ip", "an IPv4 or IPv6 address")
        if not isinstance(rec.subdomains, bool):
            err(f"{p}.subdomains", "true or false")
    for name in _dupes(cfg.dns_records, lambda r: r.name):
        err("dns_record", f"name '{name}' has two records")
    # [dns] nxdomain: names answered NXDOMAIN here, the name and everything below it.
    if not isinstance(cfg.dns.nxdomain, list):
        err("dns.nxdomain", "a list of names")
    else:
        if len(cfg.dns.nxdomain) > 64:
            err("dns.nxdomain", "at most 64 names")
        for i, name in enumerate(cfg.dns.nxdomain):
            p = f"dns.nxdomain[{i}]"
            if not isinstance(name, str) or not DOMAIN_RE.match(name):
                err(p, "a lower-case name like resolver.arpa")
                continue
            # The same name as a record says two things at once: refused. A record *below* an
            # NXDOMAIN name is allowed and answers (dnsmasq answers a host-record under local=/name/):
            # a carve-out, e.g. one name kept alive under a domain that is otherwise cut off.
            for rec in cfg.dns_records:
                if rec.name == name:
                    err(p, f"'{name}' is also a local record: a name either answers or is NXDOMAIN, not both")
        for name in _dupes(cfg.dns.nxdomain, lambda n: n):
            err("dns.nxdomain", f"'{name}' listed twice")
    if cfg.ntp is not None:
        servers, serve = cfg.ntp.servers, cfg.ntp.serve
        if not isinstance(servers, list) or len(servers) > 8 or any(
                not isinstance(x, str) or (_ip(x) is None and not DOMAIN_RE.match(x)) for x in servers):
            err("ntp.servers", "up to 8 IPv4 addresses or host names")
        elif len(set(servers)) != len(servers):
            err("ntp.servers", "a server is listed twice")
        if not isinstance(serve, list) or any(not isinstance(x, str) for x in serve):
            err("ntp.serve", "a list of network names")
        else:
            for x in serve:
                n = cfg.network(x)
                if n is None:
                    err("ntp.serve", f"no network named '{x}'")
                elif n.proto != "static":
                    err("ntp.serve", f"network '{x}' has no static address to answer on")
            if len(set(serve)) != len(serve):
                err("ntp.serve", "a network is listed twice")
    if cfg.sqm is not None:
        q = cfg.sqm
        if cfg.network(q.network) is None:
            err("sqm.network", f"no network named '{q.network}'")
        for attr in ("download", "upload"):
            v = getattr(q, attr)
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 10000:
                err(f"sqm.{attr}", "Mbit/s, 1-10000")
        if q.overhead is not None:
            if isinstance(q.overhead, bool) or not isinstance(q.overhead, int) or not 0 <= q.overhead <= 256:
                err("sqm.overhead", "whole bytes 0-256, or leave the key out for cake's conservative")
        if q.also and cfg.multiwan is None:
            err("sqm.also", "only with a [multiwan] section: one shaper is for one uplink")
        seen = {q.network}
        for i, x in enumerate(q.also):
            p = f"sqm.also[{i}]"
            if cfg.network(x.network) is None:
                err(f"{p}.network", f"no network named '{x.network}'")
            elif x.network in seen:
                err(f"{p}.network", f"'{x.network}' is shaped twice (also by [sqm] or an earlier [[sqm.also]])")
            elif cfg.multiwan is not None and x.network not in {n.name for n in uplinks(cfg)}:
                err(f"{p}.network", f"'{x.network}' is not an uplink")
            seen.add(x.network)
            for attr in ("download", "upload"):
                v = getattr(x, attr)
                if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 10000:
                    err(f"{p}.{attr}", "Mbit/s, 1-10000")
            if x.overhead is not None and (isinstance(x.overhead, bool) or not isinstance(x.overhead, int)
                                           or not 0 <= x.overhead <= 256):
                err(f"{p}.overhead", "whole bytes 0-256, or leave the key out for cake's conservative")
    if cfg.netflow is not None:
        nf = cfg.netflow
        problem = _collector_problem(nf.collector)
        if problem:
            err("netflow.collector", problem + ', e.g. "192.0.2.10:2055"')
        if nf.version not in (9, 10) or isinstance(nf.version, bool):
            err("netflow.version", "9 (NetFlow v9) or 10 (IPFIX)")
        if isinstance(nf.max_flows, bool) or not isinstance(nf.max_flows, int) or not 1024 <= nf.max_flows <= 1048576:
            err("netflow.max_flows", "a number of flows, 1024-1048576")
        if isinstance(nf.maxlife, bool) or not isinstance(nf.maxlife, int) or not 60 <= nf.maxlife <= 86400:
            err("netflow.maxlife", "seconds, 60-86400")
        if not isinstance(nf.networks, list) or not nf.networks or any(
                not isinstance(x, str) for x in nf.networks):
            err("netflow.networks", "a non-empty list of network names")
        else:
            for name in nf.networks:
                net = cfg.network(name)
                if net is None:
                    err("netflow.networks", f"no network named '{name}'")
                elif net.proto in ("dhcp", "pppoe"):
                    err("netflow.networks", f"network '{name}' is an uplink: every flow behind it carries "
                                            "swirlgate's own address, so the export would say nothing")
                elif net.proto != "static" or net.interface is None:
                    err("netflow.networks", f"network '{name}' has no static address: pmacctd builds "
                                            "its filter from a subnet")
            if len(set(nf.networks)) != len(nf.networks):
                err("netflow.networks", "a network is listed twice")
    if cfg.mdns is not None:
        nets = cfg.mdns.networks
        if not isinstance(nets, list) or any(not isinstance(x, str) for x in nets):
            err("mdns.networks", "a list of network names")
        else:
            if len(nets) < 2:
                err("mdns.networks", "at least two networks: reflecting onto the network it came from "
                                     "is not reflection")
            for name in nets:
                net = cfg.network(name)
                if net is None:
                    err("mdns.networks", f"no network named '{name}'")
                elif net.proto not in ("static", "dhcp"):
                    # avahi binds to the interface and answers from its address: a network with no
                    # address of its own (none, or pppoe's, which no mDNS client can reach) is out.
                    err("mdns.networks", f"network '{name}' has no IPv4 address of its own: avahi "
                                         "reflects between interfaces that have one")
            if len(set(nets)) != len(nets):
                err("mdns.networks", "a network is listed twice")
            # The zone the IPv4 default route leaves by is out. Network validation names it the same
            # way (one network may have a gateway; a PPPoE network has one by definition). A dhcp
            # network brings a default route too (networkd takes the server's routes), so when nothing
            # else claims the default route, a dhcp network's zone is out as well. A dhcp network that
            # is not the way out (a management port behind another router) keeps its place, which is
            # why the section allows proto = "dhcp" at all. Reflecting onto the uplink puts every
            # .local query on the ISP.
            wan_zones = {n.zone for n in cfg.networks if n.gateway or n.proto == "pppoe"}
            if not wan_zones:
                wan_zones = {n.zone for n in cfg.networks if n.proto == "dhcp"}
            for name in nets:
                net = cfg.network(name)
                if net is not None and net.zone in wan_zones:
                    err("mdns.networks", f"network '{name}' is in zone '{net.zone}', which the default "
                                         "route leaves by: the reflector would carry mDNS onto the uplink")
    if cfg.canary is not None:
        from swirlgate import canary
        for path, msg in canary.problems(cfg):
            err(path, msg)
    if cfg.upnp is not None:
        _validate_upnp(cfg, err)
    if cfg.journal_export is not None:
        m = EXPORT_URL_RE.match(cfg.journal_export.url if isinstance(cfg.journal_export.url, str) else "")
        if m is None:
            err("journal_export.url", "http(s)://<IPv4 or name>:<port>, no path, no password")
        elif problem := _collector_problem(f"{m['host']}:{m['port']}"):
            err("journal_export.url", problem)
    if cfg.dns_records and not cfg.dhcp:
        err("dns_record", "swirlgate answers DNS only where it runs DHCP: turn DHCP on for a network first")
    if cfg.dns.nxdomain and not cfg.dhcp:
        err("dns.nxdomain", "swirlgate answers DNS only where it runs DHCP: turn DHCP on for a network first")

    for i, z in enumerate(cfg.zones):
        if not isinstance(z.block_doh, bool):
            err(f"zone[{i}].block_doh", "true or false")
        if not isinstance(z.force_dns, bool):
            err(f"zone[{i}].force_dns", "true or false")
        elif z.force_dns:
            # swirlgate's dnsmasq answers only on networks with DHCP: forcing DNS anywhere else would
            # redirect every query into a closed port.
            for n in cfg.networks_in(z.name):
                if n.name not in cfg.dhcp:
                    err(f"zone[{i}].force_dns", f"network '{n.name}' has no DHCP/DNS service on swirlgate")

    for i, r in enumerate(cfg.rules):
        p = f"rule[{i}]"
        for attr in ("start_time", "stop_time"):
            v = getattr(r, attr)
            if v is not None and (not isinstance(v, str) or not TIME_RE.match(v)):
                err(f"{p}.{attr}", "a time like \"22:00\"")
        if (r.start_time is None) != (r.stop_time is None):
            err(p, "start_time and stop_time go together")
        elif r.start_time is not None and r.start_time == r.stop_time:
            err(p, "start_time and stop_time are the same")
        if r.weekdays is not None:
            if not isinstance(r.weekdays, list) or not r.weekdays or any(d not in WEEKDAYS for d in r.weekdays):
                err(f"{p}.weekdays", f"a non-empty list of {', '.join(WEEKDAYS)}")
            elif len(set(r.weekdays)) != len(r.weekdays):
                err(f"{p}.weekdays", "a day is listed twice")

    seen_keys: set[tuple[str, str]] = set()
    for i, k in enumerate(cfg.ssh_keys):
        p = f"ssh_key[{i}]"
        if not isinstance(k.user, str) or not sshkeys.USER_RE.match(k.user):
            err(f"{p}.user", "a login name: lower-case letters, digits, '_' and '-', at most 32")
        elif k.user == "root":
            err(f"{p}.user", "not root: log in as an admin user (SSH refuses root logins on swirlgate)")
        try:
            norm = sshkeys.normalize(k.key)
        except sshkeys.SshKeyError as x:
            err(f"{p}.key", str(x))
            continue
        except Exception:                               # a non-string from a hand-edited file
            err(f"{p}.key", "must be a key line: '<type> <key> [comment]'")
            continue
        if (k.user, norm.split()[1]) in seen_keys:
            err(f"{p}.key", f"this key is listed twice for {k.user}")
        seen_keys.add((k.user, norm.split()[1]))

    for mac in _dupes(cfg.quarantine, lambda q: str(q.mac).lower()):
        err("quarantine", f"MAC {mac} listed twice")
    for i, q in enumerate(cfg.quarantine):
        if not isinstance(q.mac, str) or not MAC_RE.match(q.mac.lower()):
            err(f"quarantine[{i}].mac", "must look like aa:bb:cc:dd:ee:ff")
        if not isinstance(q.name, str) or not RULE_NAME_RE.match(q.name):
            err(f"quarantine[{i}].name", "1-32 chars: letters, digits, '_', '.', '-'")
        if not isinstance(q.note, str) or len(q.note) > 200 or any(c in q.note for c in '"\n\\'):
            err(f"quarantine[{i}].note", "at most 200 characters, no quotes or line breaks")
    for i, p_ in enumerate(cfg.ports):
        if any(str(q.mac).lower() == str(p_.mac).lower() for q in cfg.quarantine):
            err(f"port[{i}].mac", "is quarantined: that would cut off one of swirlgate's own ports")

    for name in _dupes(cfg.redirects, lambda r: r.name):
        err("redirect", f"name '{name}' used twice")
    for i, r in enumerate(cfg.redirects):
        p = f"redirect[{i}]"
        if not isinstance(r.name, str) or not RULE_NAME_RE.match(r.name):
            err(f"{p}.name", "1-32 chars: letters, digits, '_', '.', '-'")
        if r.proto not in ("tcp", "udp"):
            err(f"{p}.proto", "tcp or udp")
        if r.src not in zone_names:
            err(f"{p}.src", f"no zone named '{r.src}'")
        for attr in ("src_dport", "dest_port"):
            v = getattr(r, attr)
            if v is None and attr == "dest_port":
                continue
            if zero_led_port(v):
                err(f"{p}.{attr}", ZERO_LED_PORT)
            elif not isinstance(v, str) or not PORTRANGE_RE.match(v) \
                    or any(not 1 <= int(x) <= 65535 for x in v.split("-")):
                err(f"{p}.{attr}", "a port or a range like \"8000-8100\"")
            elif not _ranges_ascend(v):
                err(f"{p}.{attr}", "a range goes up: \"8000-8100\", not \"8100-8000\"")
        ip = _ip(r.dest_ip)
        if ip is None:
            err(f"{p}.dest_ip", "an IPv4 address")
        elif not any(ip in n for _, n in subnets):
            err(f"{p}.dest_ip", "is not inside any network")
    for pair in _dupes(cfg.redirects, lambda r: (r.src, r.proto, r.src_dport)):
        err("redirect", f"{pair[1]} {pair[2]} from '{pair[0]}' is forwarded twice")

    taken = {p_.name for p_ in cfg.ports} | {v.name for v in cfg.vlans} | {n.device for n in cfg.networks if isinstance(n.ports, list) and n.ports}
    for name in _dupes(cfg.wireguard, lambda w: w.name):
        err("wireguard", f"name '{name}' used twice")
    wg_names = set()
    for i, w in enumerate(cfg.wireguard):
        p = f"wireguard[{i}]"
        if not isinstance(w.name, str) or not WG_NAME_RE.match(w.name):
            err(f"{p}.name", "an interface name like wg0 (wg + up to 4 digits)")
        elif w.name in taken:
            err(f"{p}.name", "already a port or network device")
        else:
            wg_names.add(w.name)
        if w.zone not in zone_names:
            err(f"{p}.zone", f"no zone named '{w.zone}'")
        try:
            iface = ipaddress.IPv4Interface(w.address)
        except (ValueError, TypeError):
            err(f"{p}.address", "an IPv4 address with prefix, e.g. 10.8.0.1/24")
        else:
            for _, n in subnets:
                if iface.network.overlaps(n):
                    err(f"{p}.address", f"overlaps {n}")
        if w.address6 is not None:
            try:
                if not netparse.is_plain(w.address6):
                    raise ValueError("not plain")
                iface6 = ipaddress.IPv6Interface(w.address6)
            except (ValueError, TypeError):
                err(f"{p}.address6", "an IPv6 address with prefix, e.g. fd00:8::1/64")
            else:
                if iface6.ip.is_link_local or iface6.ip.is_multicast:
                    err(f"{p}.address6", "not a link-local or multicast address")
                for _, n in subnets6:
                    if iface6.network.overlaps(n):
                        err(f"{p}.address6", f"overlaps {n}")
        if w.listen_port is not None and (not isinstance(w.listen_port, int) or not 1 <= w.listen_port <= 65535):
            err(f"{p}.listen_port", "1-65535")
    for i, peer in enumerate(cfg.wireguard_peers):
        p = f"wireguard_peer[{i}]"
        if peer.interface not in wg_names:
            err(f"{p}.interface", f"no wireguard interface named '{peer.interface}'")
        if not isinstance(peer.name, str) or not RULE_NAME_RE.match(peer.name):
            err(f"{p}.name", "1-32 chars: letters, digits, '_', '.', '-'")
        elif peer.name in (".", ".."):
            # The name goes into a file name (/etc/swirlgate/wireguard/<interface>.<peer>.psk).
            # Everything RULE_NAME_RE allows is safe there (no slash, no space, no shell metacharacter,
            # cannot start with '-' or be empty) except these two, which are paths, not names.
            err(f"{p}.name", "'.' and '..' are not names")
        if not isinstance(peer.public_key, str) or not WG_KEY_RE.match(peer.public_key):
            err(f"{p}.public_key", "a WireGuard public key (44 base64 characters)")
        if not isinstance(peer.allowed_ips, list) or not peer.allowed_ips or any(_net(a, BOTH) is None for a in peer.allowed_ips):
            err(f"{p}.allowed_ips", "a non-empty list of networks, e.g. [\"10.8.0.2/32\", \"fd00:8::2/128\"]")
        if peer.endpoint is not None and (not isinstance(peer.endpoint, str) or not ENDPOINT_RE.match(peer.endpoint)):
            err(f"{p}.endpoint", "host:port")
        if peer.keepalive is not None and (not isinstance(peer.keepalive, int) or not 1 <= peer.keepalive <= 3600):
            err(f"{p}.keepalive", "seconds, 1-3600")
        if not isinstance(peer.preshared_key, bool):
            err(f"{p}.preshared_key", "true or false")
    for key in _dupes(cfg.wireguard_peers, lambda q: q.public_key):
        err("wireguard_peer", "a public key is used twice")

    # ipsec: each [[ipsec]] is a tunnel whose XFRM interface lives in a zone
    for name in _dupes(cfg.ipsec, lambda t: t.name):
        err("ipsec", f"name '{name}' used twice")
    for i, t in enumerate(cfg.ipsec):
        p = f"ipsec[{i}]"
        if not isinstance(t.name, str) or not IPSEC_NAME_RE.match(t.name):
            err(f"{p}.name", "an interface name like office (a-z, 0-9, '-', at most 10: xfrm-<name> fits 15)")
        if t.zone not in zone_names:
            err(f"{p}.zone", f"no zone named '{t.zone}'")
        if not isinstance(t.remote, str) or not _peer_ok(t.remote):
            err(f"{p}.remote", "an IP address or a host name")
        local = _subnets(t.local_subnets, p, "local_subnets", err)
        remote = _subnets(t.remote_subnets, p, "remote_subnets", err)
        for a in local:
            for b in remote:
                if a.overlaps(b):
                    err(f"{p}.local_subnets", f"{a} overlaps remote_subnets {b}")
                    break
        if not isinstance(t.initiate, bool):
            err(f"{p}.initiate", "true or false")
        if t.proposals not in IPSEC_PROPOSALS:
            err(f"{p}.proposals", f"one of {', '.join(IPSEC_PROPOSALS)}")
        for attr in ("local_id", "remote_id"):
            v = getattr(t, attr)
            if v is not None and (not isinstance(v, str) or not ID_RE.match(v)):
                err(f"{p}.{attr}", "an address or a name (as in an IKE id)")
    return e


def _validate_console(c: Console, err) -> None:
    """[console]. Which keys belong to which mode is checked here; whether the files named by
    `cert` and `key` exist and match is the module's to say at apply (modules/console_tls.py)."""
    if not isinstance(c.docs_public, bool):
        err("console.docs_public", "true or false")
    if (not isinstance(c.allowed_hosts, list) or len(c.allowed_hosts) > 32
            or any(not isinstance(n, str) or len(n) > 253 or not HOST_NAME_RE.match(n) for n in c.allowed_hosts)):
        err("console.allowed_hosts", "a list of at most 32 lower-case host names (no port, no address)")
    if c.tls not in CONSOLE_TLS:
        err("console.tls", " | ".join(f'"{t}"' for t in CONSOLE_TLS))
        return
    if c.name is not None and (not isinstance(c.name, str) or len(c.name) > 253 or not FQDN_RE.match(c.name)):
        err("console.name", "a lower-case fully qualified name such as swirlgate.example.net")
    if c.tls == "acme":
        if c.name is None:
            err("console.name", 'required when tls = "acme": the name the certificate is issued for')
        if c.provider not in ACME_PROVIDERS:
            err("console.provider", " | ".join(f'"{p}"' for p in ACME_PROVIDERS))
        if not isinstance(c.staging, bool):
            err("console.staging", "true or false")
        if c.email is not None and (not isinstance(c.email, str) or not EMAIL_RE.match(c.email)):
            err("console.email", "an e-mail address, or leave it out")
    else:
        for key, default in (("staging", False), ("email", None)):
            if getattr(c, key) != default:
                err(f"console.{key}", 'only for tls = "acme"')
        if c.provider != "cloudflare":
            err("console.provider", 'only for tls = "acme"')
    if c.tls == "file":
        for key in ("cert", "key"):
            v = getattr(c, key)
            if not isinstance(v, str) or not CERT_PATH_RE.match(v) or "/.." in v:
                err(f"console.{key}", 'required when tls = "file": an absolute path, e.g. /srv/certs/console.pem')
        if c.cert is not None and c.cert == c.key:
            err("console.key", "must be a different file from cert")
    else:
        for key in ("cert", "key"):
            if getattr(c, key) is not None:
                err(f"console.{key}", 'only for tls = "file"')


def _int_in(value, lo: int, hi: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and lo <= value <= hi


def _validate_multiwan(cfg: Config, err) -> None:
    """[multiwan] and the keys that only mean something with it. Two settings that cannot both hold are refused with
    both named; nothing is settled by guessing."""
    ups = uplinks(cfg)
    up_names = {n.name for n in ups}
    mw = cfg.multiwan
    keys = (("weight", "weight"), ("priority", "priority"), ("uplink", "uplink"), ("fallback", "fallback"),
            ("restricted", "restricted"))
    for i, n in enumerate(cfg.networks):
        p = f"network[{i}]"
        if mw is None:
            for attr, label in keys:
                if getattr(n, attr) is not None:
                    err(f"{p}.{label}", "only with a [multiwan] section")
            continue
        is_up = n.name in up_names
        if n.weight is not None:
            if not is_up:
                err(f"{p}.weight", f"'{n.name}' is not an uplink (proto dhcp or pppoe, or a gateway): a weight is an uplink's share")
            elif not _int_in(n.weight, 0, 100):
                err(f"{p}.weight", "0-100 (0: a standby uplink, used only when no uplink with a weight is up)")
            elif mw.mode == "failover":
                err(f"{p}.weight", f'[multiwan] mode is "failover", which orders uplinks by priority; '
                                   f'a weight on network \'{n.name}\' only means something with mode = "balance"')
        if n.priority is not None:
            if not is_up:
                err(f"{p}.priority", f"'{n.name}' is not an uplink: a priority orders the uplinks")
            elif not _int_in(n.priority, 1, 99):
                err(f"{p}.priority", "1-99, lower first")
        if n.restricted is not None:
            if not is_up:
                err(f"{p}.restricted", f"'{n.name}' is not an uplink")
            elif not isinstance(n.restricted, bool):
                err(f"{p}.restricted", "true or false")
            elif n.restricted:
                for key in ("weight", "priority"):
                    if getattr(n, key) is not None:
                        err(f"{p}.{key}", f"'{n.name}' is restricted: it takes no part in the weights or the failover order, "
                                          f"so a {key} means nothing")
                if n.v6_uplink:
                    err(f"{p}.restricted", f"'{n.name}' has IPv6: IPv6 is not restricted, and traffic over it would reach the "
                                           "internet whatever the rules say")
        if n.uplink is not None:
            if is_up:
                err(f"{p}.uplink", f"'{n.name}' is an uplink itself: only an inside network is pinned to an uplink")
            elif not isinstance(n.uplink, str) or n.uplink not in up_names:
                err(f"{p}.uplink", "the name of an uplink" + (": " + ", ".join(n.name for n in ups) if ups else ""))
        if n.fallback is not None:
            if n.uplink is None:
                err(f"{p}.fallback", f"only with uplink: network '{n.name}' is not pinned to an uplink")
            elif n.fallback not in MULTIWAN_FALLBACKS:
                err(f"{p}.fallback", " | ".join(f'"{f}"' for f in MULTIWAN_FALLBACKS))
    if cfg.upnp is not None and cfg.upnp.network is not None:
        if not isinstance(cfg.upnp.network, str) or cfg.upnp.network not in up_names:
            err("upnp.network", "the name of an uplink" + (": " + ", ".join(n.name for n in ups) if ups else ""))
    if mw is None:
        return
    if len(ups) < 2:
        err("multiwan", "needs at least two uplinks (networks with proto dhcp or pppoe, or a gateway); this box has "
                        f"{len(ups)}")
    elif len(ups) > MULTIWAN_MAX_UPLINKS:
        err("multiwan", f"at most {MULTIWAN_MAX_UPLINKS} uplinks")
    zones = {n.zone: n.name for n in reversed(ups)}
    if len(zones) > 1:
        first = ups[0]
        other = next(n for n in ups if n.zone != first.zone)
        err("multiwan", f"uplinks are in different zones ('{first.name}' in '{first.zone}', '{other.name}' in "
                        f"'{other.zone}'): a connection is balanced to any of them, and the zone's rules and "
                        "forwardings would then differ per line; put them in one zone")
    free = [n for n in ups if not n.restricted]
    if ups and not free:
        err("multiwan", "every uplink is restricted: one has to carry what no rule names")
    if not _int_in(mw.restricted_probe_interval, 3, 3600):
        err("multiwan.restricted_probe_interval", "3-3600 seconds")
    for what, nn in (("ddns", cfg.ddns.network if cfg.ddns is not None else None),
                     ("upnp", cfg.upnp.network if cfg.upnp is not None else None)):
        if nn is not None and any(n.name == nn and n.restricted for n in ups):
            err(f"{what}.network", f"'{nn}' is restricted: a metered line is not for a name's address or for port mappings")
    if mw.mode not in MULTIWAN_MODES:
        err("multiwan.mode", " | ".join(f'"{m}"' for m in MULTIWAN_MODES))
    if not isinstance(mw.sticky, bool):
        err("multiwan.sticky", "true or false")
    elif mw.sticky and mw.mode == "failover":
        err("multiwan.sticky", 'mode is "failover", which sends every connection to one uplink anyway: '
                               'sticky only means something with mode = "balance"')
    if not _int_in(mw.probe_interval, *MULTIWAN_INTERVAL):
        err("multiwan.probe_interval", "%d-%d seconds" % MULTIWAN_INTERVAL)
    for key in ("down_after", "up_after"):
        if not _int_in(getattr(mw, key), *MULTIWAN_ROUNDS):
            err(f"multiwan.{key}", "%d-%d rounds" % MULTIWAN_ROUNDS)
    targets = mw.probe_targets
    if not isinstance(targets, list) or any(not isinstance(t, str) for t in targets):
        err("multiwan.probe_targets", "a list of IPv4 addresses")
    else:
        if len(targets) < 2 or len(targets) > 8:
            err("multiwan.probe_targets", "two to eight addresses: one target alone would decide for the whole line")
        if len(set(targets)) != len(targets):
            err("multiwan.probe_targets", "an address is listed twice")
        own = [n.interface.network for n in cfg.networks if n.interface is not None]
        for t in targets:
            ip = _ip(t)
            if ip is None or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
                err("multiwan.probe_targets", f"'{t}' is not a usable IPv4 address (an address the line can reach)")
            elif any(ip in net for net in own):
                err("multiwan.probe_targets", f"'{t}' is inside network {next(n for n in own if ip in n)}: "
                                              "a probe must cross the uplink")
    if mw.mode == "balance" and ups and all(uplink_weight(n) == 0 for n in ups):
        err("multiwan", 'mode is "balance" and every uplink has weight 0: nothing would carry a new connection; '
                        "give at least one uplink a weight")
    prios = [(n.priority, n.name) for n in ups if n.priority is not None]
    for pr in {p for p, _ in prios}:
        names = [nm for p, nm in prios if p == pr]
        if len(names) > 1:
            err("multiwan", f"uplinks {' and '.join(names)} have the same priority ({pr}): the order would be a guess")
    v6 = [n.name for n in ups if n.v6_uplink]
    if len(v6) > 1:
        err("multiwan", f"IPv6 on more than one uplink ({' and '.join(v6)}): IPv6 is not balanced; give "
                        "ipv6 to one uplink only, its traffic follows that line")
    for i, r in enumerate(cfg.routes):
        t = _net(r.target)
        if t is not None and t.prefixlen == 0:
            err(f"route[{i}].target", f"a default route ({r.target}) and [multiwan] cannot both hold: the routing policy "
                                      "sends every connection by its uplink's table and leaves the main table's defaults "
                                      "out of its way, so this route would be ignored; remove it, or remove [multiwan]")
    _validate_multiwan_rules(cfg, ups, err)
    if cfg.upnp is not None and len(ups) > 1 and cfg.upnp.network is None:
        err("upnp.network", "several uplinks: name the one mappings are made on (" + ", ".join(n.name for n in ups) + ")")


def multiwan_rule_uplinks(r: MultiwanRule) -> list[str]:
    """The uplinks a rule may use, in order of preference."""
    return [r.uplink] if isinstance(r.uplink, str) else [u for u in (r.uplink or []) if isinstance(u, str)]


def multiwan_rule_fallback(r: MultiwanRule) -> str:
    """What a rule does while its uplink is down: what it says, else "block" for a rule with a destination and "any"."""
    return r.fallback or ("block" if r.dest or r.domains else "any")


def multiwan_rule_shadows(cfg: Config) -> list[tuple[str, str]]:
    """(later, earlier) for each rule that an earlier rule always catches first: the earlier one names the same or less
    (its source, destination and service each unset, equal, or wider), so the later one decides nothing. Order is
    the administrator's tool, so this is for the doctor to say, not for validation to refuse."""
    rules = cfg.multiwan.rule if cfg.multiwan is not None else []

    def source(r):
        mac = (r.src_mac or next((h.mac for h in cfg.hosts if h.name == r.host), None) or "").lower() or None
        return r.network, mac, r.src_ip

    def covers(a: MultiwanRule, b: MultiwanRule) -> bool:
        sa, sb = source(a), source(b)
        for x, y, net_ok in zip(sa, sb, (False, False, True)):
            if x is not None and x != y:
                if not (net_ok and y is not None and _net(x) is not None and _net(y) is not None and _net(y).subnet_of(_net(x))):
                    return False
        if a.dest is not None:
            na, nb = _net(a.dest), _net(b.dest) if b.dest else None
            if na is None or nb is None or not nb.subnet_of(na):
                return False
        if a.domains:
            if not b.domains or not all(any(d == e or d.endswith("." + e) for e in a.domains) for d in b.domains):
                return False
        if a.proto is not None and a.proto != b.proto:
            return False
        if a.dest_port is not None:
            sp, sq = _port_spans(a.dest_port), _port_spans(b.dest_port) if b.dest_port else []
            if not sq or not all(any(lo <= x and y <= hi for lo, hi in sp) for x, y in sq):
                return False
        return True

    out = []
    for j, later in enumerate(rules):
        for earlier in rules[:j]:
            if covers(earlier, later):
                out.append((later.name, earlier.name))
                break
    return out


def tunnel_rule_name(i: int) -> str:
    """The name of the rule made from wireguard_peer[i]'s `uplink`. Upper case, which a [[multiwan.rule]] name cannot
    be, so the two never meet as the name of an nft counter or set."""
    return f"WG{i}"


def tunnel_rule_label(cfg: Config, name: str) -> str:
    """What the rule of a tunnel is called in the journal, `swirlgate uplinks` and the doctor."""
    peer = cfg.wireguard_peers[int(name[2:])]
    return f"tunnel {peer.interface}/{peer.name}"


def multiwan_tunnel_rules(cfg: Config) -> list[MultiwanRule]:
    """A rule for each tunnel that names its uplink: the box's own connections to the peer's endpoint (its address, or
    its name as `domains`, and its UDP port) leave by that uplink, and are refused while it is down. They are tried
    before the [[multiwan.rule]] tables and match nothing the box forwards."""
    out = []
    for i, peer in enumerate(cfg.wireguard_peers):
        if peer.uplink is None or not isinstance(peer.endpoint, str) or not ENDPOINT_RE.match(peer.endpoint):
            continue
        host, _, port = peer.endpoint.rpartition(":")
        r = MultiwanRule(name=tunnel_rule_name(i), uplink=peer.uplink, fallback="block", proto="udp", dest_port=port)
        if _net(host) is not None:
            r.dest = host
        else:
            r.domains = [host.lower()]
        out.append(r)
    return out


def _validate_tunnel_uplinks(cfg: Config, err) -> None:
    """`uplink` on a tunnel the box dials. What contradicts it is refused with both named: no [multiwan], no endpoint,
    another peer at the same endpoint by another uplink, a [[multiwan.rule]] without a source that sends the same
    endpoint elsewhere."""
    up_names = [n.name for n in uplinks(cfg)]
    seen: dict[str, tuple[int, list[str]]] = {}
    for i, peer in enumerate(cfg.wireguard_peers):
        if peer.uplink is None:
            continue
        p = f"wireguard_peer[{i}]"
        if not multiwan_on(cfg):
            err(f"{p}.uplink", "only with a [multiwan] section and two uplinks")
            continue
        if peer.endpoint is None:
            err(f"{p}.uplink", "needs endpoint: an uplink is chosen for a tunnel this box dials, and a peer without an "
                               "endpoint is answered on the uplink it came in by")
            continue
        if not isinstance(peer.endpoint, str) or not ENDPOINT_RE.match(peer.endpoint):
            continue                                              # endpoint is refused where it is checked
        named = [peer.uplink] if isinstance(peer.uplink, str) else \
            [u for u in peer.uplink if isinstance(u, str)] if isinstance(peer.uplink, list) else []
        if not named or (isinstance(peer.uplink, list) and len(named) != len(peer.uplink)) or any(u not in up_names for u in named):
            err(f"{p}.uplink", "the name of an uplink, or a list of them (the first that is up): " + ", ".join(up_names))
            continue
        if len(set(named)) != len(named):
            err(f"{p}.uplink", "an uplink is listed twice")
            continue
        host, _, port = peer.endpoint.rpartition(":")
        host = host.lower()
        if _net(host) is None and not any(n.name in cfg.dhcp for n in cfg.networks):
            err(f"{p}.uplink", f"the endpoint is a name ({host}): names are learnt from the box's resolver, which runs only "
                               "with a DHCP network ([dhcp.<name>]); there is none. Write the endpoint as an address")
        key = f"{host}:{int(port)}"
        if key in seen and seen[key][1] != named:
            err(f"{p}.uplink", f"wireguard_peer[{seen[key][0]}] has the same endpoint ({peer.endpoint}) and names "
                               f"'{', '.join(seen[key][1])}': one endpoint leaves by one uplink")
        seen.setdefault(key, (i, named))
        addr = _net(host)
        for j, r in enumerate(cfg.multiwan.rule):
            if _rule_sources(r) or not isinstance(r.domains, list):
                continue
            dests = multiwan_dests(r.dest) if r.dest is not None else None
            names = [d for d in r.domains if isinstance(d, str)]
            if addr is not None:
                at_peer = bool(dests) and any(addr.subnet_of(_net(d)) for d in dests)
            else:
                at_peer = any(host == d or host.endswith("." + d) for d in names)
            if not at_peer or r.proto == "tcp":
                continue
            if r.dest_port is not None and not any(lo <= int(port) <= hi for lo, hi in _port_spans(r.dest_port)):
                continue
            if multiwan_rule_uplinks(r) != named:
                err(f"{p}.uplink", f"multiwan.rule[{j}] ('{r.name}') sends the box's connections to {host} by "
                                   f"'{', '.join(multiwan_rule_uplinks(r))}' and this peer names '{', '.join(named)}': "
                                   "name the same uplinks in both, or take one of the two away")


def _rule_sources(r: MultiwanRule) -> list[str]:
    return [k for k in ("network", "host", "src_mac", "src_ip") if getattr(r, k) is not None]


def _validate_multiwan_rules(cfg: Config, ups: list[Network], err) -> None:
    rules = cfg.multiwan.rule
    if len(rules) > MULTIWAN_MAX_RULES:
        err("multiwan.rule", f"at most {MULTIWAN_MAX_RULES} rules")
    if sum(len(r.domains) for r in rules if isinstance(r.domains, list)) > MULTIWAN_MAX_DOMAINS:
        err("multiwan.rule", f"at most {MULTIWAN_MAX_DOMAINS} domain names over all rules")
    up_names = {n.name for n in ups}
    inside = [n for n in cfg.networks if n.name not in up_names]
    own_nets = [(n, n.interface.network) for n in cfg.networks if n.interface is not None]
    seen: dict[str, int] = {}
    keys: dict[tuple, int] = {}
    for i, r in enumerate(rules):
        p = f"multiwan.rule[{i}]"
        if not isinstance(r.name, str) or not MULTIWAN_RULE_NAME_RE.match(r.name):
            err(f"{p}.name", "1-24 chars: a-z, 0-9, '_', starting with a letter")
        elif r.name in seen:
            err(f"{p}.name", f"'{r.name}' is the name of multiwan.rule[{seen[r.name]}] too")
        else:
            seen[r.name] = i
        named = multiwan_rule_uplinks(r)
        if not named or len(named) != (1 if isinstance(r.uplink, str) else len(r.uplink)) or any(u not in up_names for u in named):
            err(f"{p}.uplink", "the name of an uplink, or a list of them (the first that is up): "
                              + ", ".join(n.name for n in ups))
        elif len(set(named)) != len(named):
            err(f"{p}.uplink", "an uplink is listed twice")
        if r.fallback is not None and r.fallback not in MULTIWAN_FALLBACKS:
            err(f"{p}.fallback", " | ".join(f'"{f}"' for f in MULTIWAN_FALLBACKS))
        if not isinstance(r.domains, list) or any(not isinstance(d, str) for d in r.domains):
            err(f"{p}.domains", "a list of names such as example.org")
            continue
        sources = _rule_sources(r)
        if len(sources) > 1:
            err(f"{p}.{sources[1]}", f"a rule has one source: {sources[0]} is set as well")
        if not sources and not r.dest and not r.domains and not r.proto and r.dest_port is None:
            err(p, "names nothing to match: give a source, a destination or a service, or pin a whole network with "
                   "`uplink` on the network")
        if r.network is not None:
            if cfg.network(r.network) is None:
                err(f"{p}.network", f"no network named '{r.network}'")
            elif r.network in up_names:
                err(f"{p}.network", f"'{r.network}' is an uplink: a source is an inside network")
        if r.host is not None and not any(h.name == r.host for h in cfg.hosts):
            err(f"{p}.host", f"no [[host]] named '{r.host}'" + (": " + ", ".join(h.name for h in cfg.hosts) if cfg.hosts else ""))
        if r.src_mac is not None and (not isinstance(r.src_mac, str) or not MAC_RE.match(r.src_mac.lower())):
            err(f"{p}.src_mac", "must look like aa:bb:cc:dd:ee:ff")
        if r.src_ip is not None:
            n = _net(r.src_ip) if isinstance(r.src_ip, str) else None
            if n is None:
                err(f"{p}.src_ip", "an IPv4 address or network, e.g. 192.168.10.20 or 192.168.10.0/28")
            elif not any(n.subnet_of(o) for nw, o in own_nets if nw.name in {x.name for x in inside}):
                err(f"{p}.src_ip", "is not inside any of the box's inside networks")
        if r.dest is not None:
            parts = multiwan_dests(r.dest)
            if parts is None:
                err(f"{p}.dest", "IPv4 addresses or networks separated by commas, e.g. 203.0.113.9 or "
                                 "203.0.113.9, 198.51.100.0/24 (names are `domains`)")
            else:
                if len(set(parts)) != len(parts):
                    err(f"{p}.dest", "an address is listed twice")
                for part in parts:
                    n = _net(part)
                    hit = next(((net, o) for net, o in own_nets if n.overlaps(o)), None)
                    if hit is not None:
                        err(f"{p}.dest", f"{part} is inside network '{hit[0].name}' ({hit[1]}): that never leaves by an uplink")
            if r.domains:
                err(f"{p}.domains", "dest is set as well: a rule has an address or names, not both")
        for d in r.domains:
            if not DOMAIN_RE.match(d) or "." not in d:
                err(f"{p}.domains", f"'{d}' is not a name such as example.org")
        if r.domains and not any(n.name in cfg.dhcp for n in cfg.networks):
            err(f"{p}.domains", "names are learnt from the box's resolver, which runs only with a DHCP network ([dhcp.<name>]); "
                               "there is none")
        if r.proto is not None and r.proto not in ("tcp", "udp"):
            err(f"{p}.proto", '"tcp" or "udp"')
        if r.dest_port is not None:
            if r.proto is None:
                err(f"{p}.dest_port", "needs proto (tcp or udp)")
            elif zero_led_port(r.dest_port):
                err(f"{p}.dest_port", ZERO_LED_PORT)
            elif not isinstance(r.dest_port, str) or not r.dest_port.strip() \
                    or len(_port_spans(r.dest_port)) != len(r.dest_port.split(",")):
                err(f"{p}.dest_port", 'ports such as "443", "80,443" or "10000-20000"')
        key = (r.network, r.host, r.src_mac and r.src_mac.lower(), r.src_ip, r.dest, tuple(sorted(r.domains)), r.proto,
               r.dest_port)
        if key in keys and multiwan_rule_uplinks(rules[keys[key]]) != multiwan_rule_uplinks(r):
            err(f"{p}.uplink", f"multiwan.rule[{keys[key]}] has the same matchers and names "
                               f"'{', '.join(multiwan_rule_uplinks(rules[keys[key]]))}': this one could never match")
        keys.setdefault(key, i)


def _validate_ddns(cfg: "Config", d: Ddns, err) -> None:
    """[ddns]: the name, the provider, and which uplink's address is published."""
    if not isinstance(d.name, str) or len(d.name) > 253 or not FQDN_RE.match(d.name):
        err("ddns.name", "a lower-case fully qualified name such as home.example.org")
    if d.provider not in DDNS_PROVIDERS:
        err("ddns.provider", " | ".join(f'"{p}"' for p in DDNS_PROVIDERS))
    if d.zone is not None:
        if not isinstance(d.zone, str) or len(d.zone) > 253 or not FQDN_RE.match(d.zone):
            err("ddns.zone", "a lower-case zone name such as example.org, or leave it out")
        elif isinstance(d.name, str) and d.name != d.zone and not d.name.endswith("." + d.zone):
            err("ddns.zone", f"'{d.name}' is not inside the zone '{d.zone}'")
    ups = wan_uplinks(cfg)
    if d.network is not None:
        if not isinstance(d.network, str) or not any(n.name == d.network for n in ups):
            err("ddns.network", "the name of an uplink network (one with a gateway, a PPPoE session or DHCP)"
                                + (": " + ", ".join(n.name for n in ups) if ups else ""))
    elif not ups:
        err("ddns.network", "this box has no uplink network whose address could be published")
    elif len(ups) > 1:
        err("ddns.network", "more than one uplink: name the one whose address is published ("
                            + ", ".join(n.name for n in ups) + ")")


def _validate_brain_modes(b: Brain, err) -> None:
    """may_enter, defense_minutes and [brain.grants] (only the three modes, only grantable groups)."""
    if b.may_enter not in BRAIN_MODES:
        err("brain.may_enter", f"one of {', '.join(BRAIN_MODES)}")
    if isinstance(b.defense_minutes, bool) or not isinstance(b.defense_minutes, int) \
            or not 10 <= b.defense_minutes <= 1440:
        err("brain.defense_minutes", "10-1440")
    if b.fallback not in BRAIN_FALLBACKS:
        err("brain.fallback", f"one of {', '.join(BRAIN_FALLBACKS)}")
    if isinstance(b.digest_hour, bool) or not isinstance(b.digest_hour, int) or not 0 <= b.digest_hour <= 23:
        err("brain.digest_hour", "0-23")
    for key in BRAIN_POLL_KEYS:
        v = getattr(b, key)
        if isinstance(v, bool) or not isinstance(v, int) or not 5 <= v <= 3600:
            err(f"brain.{key}", "5-3600 seconds")
    for key, top in (("actions_per_hour", 200), ("max_action_minutes", 1440), ("start_minutes", 60)):
        v = getattr(b, key)
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= top:
            err(f"brain.{key}", f"1-{top}")
    if b.window is not None and brain_window(b.window) is None:
        err("brain.window", f'two times like "07:00-08:30" (the firewall\'s local time; the end may be after midnight), '
                            f"different, at least {BRAIN_WINDOW_MIN} minutes apart")
    if b.wake_mac is not None:
        mac = str(b.wake_mac).lower()
        if not isinstance(b.wake_mac, str) or not MAC_RE.match(mac):
            err("brain.wake_mac", "must look like aa:bb:cc:dd:ee:ff")
        elif int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            err("brain.wake_mac", "a unicast MAC: the network card of the machine the model runs on (not multicast, not broadcast, not zero)")
    if not isinstance(b.incident_reads, bool):
        err("brain.incident_reads", "true or false")
    if b.thresholds is not None:
        _validate_brain_thresholds(b.thresholds, err)
    if b.grants is None:
        return
    for mode in BRAIN_MODES:
        groups = getattr(b.grants, mode)
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            err(f"brain.grants.{mode}", "a list of group names")
            continue
        for g in groups:
            if g not in GRANTABLE:
                err(f"brain.grants.{mode}", f"'{g}' is not a group one can grant (one of {', '.join(GRANTABLE)})")
        if len(set(groups)) != len(groups):
            err(f"brain.grants.{mode}", "a group is listed twice")


def _validate_brain_thresholds(t: BrainThresholds, err) -> None:
    """[brain.thresholds]: whole numbers inside BRAIN_THRESHOLDS' bounds, each refused with what it counts."""
    for key, (_, low, high, why) in BRAIN_THRESHOLDS.items():
        v = getattr(t, key)
        if isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high:
            err(f"brain.thresholds.{key}", f"{low}-{high}, {why}")


def _validate_brain_model(m: BrainModel, err, retired_address=None) -> None:
    """[brain.model]. The class comes from the URL's host (model_location); a host that can never be the model's is
    refused in a new config only (model_refusal_errors). `retired_address`: an endpoint at the address a config in
    effect still names as the brain's was never asked for `allow_external`, and that config must keep loading; once
    the key is gone the endpoint is judged like any other."""
    if m.api not in BRAIN_APIS:
        err("brain.model.api", f"one of {', '.join(BRAIN_APIS)}")
    if not isinstance(m.model, str) or not MODEL_NAME_RE.match(m.model):
        err("brain.model.model", "1-128 printable characters, no spaces")
    if isinstance(m.context_tokens, bool) or not isinstance(m.context_tokens, int) \
            or not 4096 <= m.context_tokens <= 2000000:
        err("brain.model.context_tokens", "4096-2000000")
    if isinstance(m.temperature, bool) or not isinstance(m.temperature, (int, float)) \
            or not 0 <= m.temperature <= 2:
        err("brain.model.temperature", "0-2 (a number); the Anthropic API takes at most 1, so the agent sends "
                                       "min(temperature, 1) there")
    if m.powers not in BRAIN_POWERS:
        err("brain.model.powers", f"one of {', '.join(BRAIN_POWERS)}")
    if (problem := model_request_problem(m.request)) is not None:
        err(f"brain.model.{problem[0]}", problem[1])
    if not isinstance(m.allow_external, bool):
        err("brain.model.allow_external", "true or false")
        return
    ep = model_endpoint(m.url)
    if ep is None:
        err("brain.model.url", MODEL_URL_SHAPE)
        return
    where = model_location(m.url)
    if where == "external" and ep[0] != retired_address:
        if ep[2] != "https":
            err("brain.model.url", "an endpoint outside your network needs https://")
        if not m.allow_external:
            err("brain.model.allow_external", f"'{ep[0]}' is outside your network (a host name could resolve "
                                              "anywhere): setting it needs allow_external = true, which the "
                                              "console stages after a warning")


def ipsec_device(name: str) -> str:
    """The XFRM interface of an ipsec tunnel: the tunnel is an interface, like a WireGuard one, so zones,
    the firewall and DNS forcing work with no IPsec-specific rule."""
    return f"xfrm-{name}"


def _peer_ok(value: str) -> bool:
    """The peer of an IPsec tunnel: an IPv4 address or a host name. IPv6 is refused for now — the
    tunnel only carries IPv4, and an IPv6 peer would need v6 input rules that nothing renders yet."""
    if re.fullmatch(r"[0-9.]+", value):        # looks like an address: it has to be one
        return _ip(value, (4,)) is not None
    return bool(DOMAIN_RE.match(value.lower()))


def _subnets(value, path: str, key: str, err) -> list[ipaddress.IPv4Network]:
    """One of an ipsec tunnel's subnet lists: a non-empty list of IPv4 networks (strict), no IPv6.
    Returns the ones that parsed, so the overlap check has something real to compare."""
    if not isinstance(value, list) or not value:
        err(f"{path}.{key}", "a non-empty list of IPv4 networks, e.g. [\"192.168.40.0/24\"]")
        return []
    out, seen_bad = [], False
    for item in value:
        n = _net(item, (4,))
        if n is None:
            if not seen_bad and _net(item, (6,)) is not None:
                err(f"{path}.{key}", "IPv4 only for now")
            else:
                err(f"{path}.{key}", f"'{item}' is not an IPv4 network")
            seen_bad = True
        else:
            out.append(n)
    return out


def _validate_ipv6(cfg: Config, err) -> list[tuple[int, ipaddress.IPv6Network]]:
    """[ipv6] and the networks' IPv6 keys. Returns the static address6 prefixes, for routes and WireGuard
    to check against."""
    ula = None
    if cfg.ipv6 is not None and cfg.ipv6.ula_prefix is not None:
        ula = _net(cfg.ipv6.ula_prefix, (6,))
        if ula is None or ula.prefixlen != 48 or not ula.subnet_of(ipaddress.IPv6Network("fd00::/8")):
            err("ipv6.ula_prefix", "a ULA /48 inside fd00::/8, e.g. fd12:3456:789a::/48")
            ula = None
    subnets6: list[tuple[int, ipaddress.IPv6Network]] = []
    ids: dict[int, str] = {}
    for i, n in enumerate(cfg.networks):
        p = f"network[{i}]"
        if n.ipv6 not in IPV6_MODES:
            err(f"{p}.ipv6", f"one of {', '.join(IPV6_MODES)}")
            continue
        if not isinstance(n.antispoof, bool):
            err(f"{p}.antispoof", "true or false")
        if n.ipv6 != "off" and n.proto == "none":
            err(f"{p}.ipv6", 'a network with proto = "none" has no addresses, IPv6 neither')
        if n.ipv6 == "static":
            try:
                if not netparse.is_plain(n.address6):
                    raise ValueError("not plain")
                iface = ipaddress.IPv6Interface(n.address6)
            except (ValueError, TypeError):
                err(f"{p}.address6", "an IPv6 address with prefix, e.g. 2001:db8:0:10::1/64")
            else:
                if iface.ip.is_link_local or iface.ip.is_multicast or iface.ip.is_unspecified \
                        or iface.ip == iface.network.network_address and iface.network.prefixlen < 127:
                    err(f"{p}.address6", "a global or ULA host address (not link-local, multicast or the prefix itself)")
                else:
                    subnets6.append((i, iface.network))
                if n.gateway6 is None and iface.network.prefixlen != 64:
                    err(f"{p}.address6", "an inside network (no gateway6) is announced for SLAAC: a /64")
                if n.gateway6 is not None:
                    gw = _ip(n.gateway6, (6,))
                    if gw is None:
                        err(f"{p}.gateway6", "an IPv6 address")
                    elif not gw.is_link_local and (gw not in iface.network or gw == iface.ip):
                        err(f"{p}.gateway6", f"a link-local fe80:: address or another address inside {iface.network}")
        else:
            if n.address6 is not None:
                err(f"{p}.address6", 'only for ipv6 = "static"')
            if n.gateway6 is not None:
                err(f"{p}.gateway6", 'only for ipv6 = "static"')
        if n.pd_length is not None:
            if n.ipv6 != "dhcpv6":
                err(f"{p}.pd_length", 'only for ipv6 = "dhcpv6"')
            elif isinstance(n.pd_length, bool) or not isinstance(n.pd_length, int) or not 48 <= n.pd_length <= 64:
                err(f"{p}.pd_length", "48-64")
        if n.subnet_id is not None:
            if n.ipv6 != "delegated":
                err(f"{p}.subnet_id", 'only for ipv6 = "delegated"')
            elif isinstance(n.subnet_id, bool) or not isinstance(n.subnet_id, int) or not 0 <= n.subnet_id <= 0xffff:
                err(f"{p}.subnet_id", "0-65535")
            elif n.subnet_id in ids:
                err(f"{p}.subnet_id", f"already used by network '{ids[n.subnet_id]}'")
            else:
                ids[n.subnet_id] = n.name
    for a in range(len(subnets6)):
        for b in range(a + 1, len(subnets6)):
            (ia, na), (ib, nb) = subnets6[a], subnets6[b]
            if na.overlaps(nb):
                err(f"network[{ib}].address6", f"overlaps network[{ia}] ({na})")
    uplinks = [n.name for n in cfg.networks if n.ipv6 in IPV6_MODES and n.v6_uplink]
    if len(uplinks) > 1:
        err("network", f"only one network may be the IPv6 uplink (dhcpv6, or static with gateway6): "
                       f"{', '.join(uplinks)}")
    delegated = [i for i, n in enumerate(cfg.networks) if n.ipv6 == "delegated"]
    has_pd = any(n.ipv6 == "dhcpv6" for n in cfg.networks)
    for i in delegated:
        if not has_pd and ula is None:
            err(f"network[{i}].ipv6", '"delegated" needs an ipv6 = "dhcpv6" uplink or [ipv6] ula_prefix')
        if ula is not None and cfg.networks[i].subnet_id is None:
            err(f"network[{i}].subnet_id", "required with [ipv6] ula_prefix: it picks this network's ULA /64")
    return subnets6



def _clean(obj) -> dict:
    return {k: v for k, v in asdict(obj).items() if v is not None}


def dumps(cfg: Config, keep_retired: bool = False) -> str:
    """The config as swirlgate writes it. A retired key is not written, so a config that is saved loses it;
    `keep_retired` writes it as the file had it, to compare two files or to rewrite one nobody asked to change."""
    data: dict = {"system": _clean(cfg.system)}
    if data["system"].get("module_lock") is False:
        del data["system"]["module_lock"]     # the default stays out of the file
    if cfg.ipv6 is not None:
        data["ipv6"] = _clean(cfg.ipv6)
    for key, attr in _LISTS.items():
        items = getattr(cfg, attr)
        if items:
            data[key] = [_clean(x) for x in items]
    for z in data.get("zone", []):
        if z.get("block_doh") is False:
            del z["block_doh"]                # the default stays out of the file
    for net in data.get("network", []):       # defaults stay out of the file
        if net.get("ipv6") == "off":
            del net["ipv6"]
        if net.get("antispoof") is True:
            del net["antispoof"]
    for n in data.get("notify", []):
        if n.get("min_severity") == "warn":
            del n["min_severity"]
        if n.get("events") == list(NOTIFY_EVENTS):
            del n["events"]
        if n.get("enabled") is True:
            del n["enabled"]
    for peer in data.get("wireguard_peer", []):
        if peer.get("preshared_key") is False:
            del peer["preshared_key"]         # the default: a peer without one says nothing about keys
    if cfg.dhcp:
        data["dhcp"] = {k: _clean(v) for k, v in cfg.dhcp.items()}
    dns_data = _clean(cfg.dns)
    dns_data.pop("blocklists", None)          # a spelling the loader accepts, never written back
    feeds = dns_data.pop("feed", [])
    doh = dns_data.pop("doh", [])
    policies = dns_data.pop("policy", [])
    if not doh:
        dns_data.pop("doh_fallback", None)    # means nothing without DoH servers: keep it out of the file
    if dns_data.get("log_queries") is False:
        del dns_data["log_queries"]           # the default stays out of the file
    if dns_data.get("rebind_localhost_ok") is True:
        del dns_data["rebind_localhost_ok"]
    data["dns"] = dns_data
    if cfg.ntp is not None:
        data["ntp"] = {"servers": list(cfg.ntp.servers), "serve": list(cfg.ntp.serve)}
    if cfg.sqm is not None:
        data["sqm"] = _clean(cfg.sqm)
        data["sqm"].pop("also", None)          # written as [[sqm.also]] tables below, like [[dns.feed]]
    if cfg.netflow is not None:
        nf = _clean(cfg.netflow)
        for key, default in (("version", 9), ("max_flows", 16384), ("maxlife", 300)):
            if nf.get(key) == default:
                del nf[key]
        data["netflow"] = nf
    if cfg.mdns is not None:
        data["mdns"] = {"networks": list(cfg.mdns.networks)}
    if cfg.canary is not None:
        data["canary"] = {k: v for k, v in _clean(cfg.canary).items() if k != "networks" or v}
    if cfg.upnp is not None:
        up = _clean(cfg.upnp)
        for key, default in (("ports", "1024-65535"), ("max_lifetime", 86400), ("protocols", ["upnp"])):
            if up.get(key) == default:
                del up[key]
        data["upnp"] = up
    if cfg.journal_export is not None:
        data["journal_export"] = _clean(cfg.journal_export)
    if cfg.geoip is not None:
        data["geoip"] = _clean(cfg.geoip)
    if cfg.actions is not None:
        data["actions"] = {k: v for k, v in _clean(cfg.actions).items() if k != "testers" or v}
        data["actions"].pop("expected", None)      # written as [[actions.expected]] tables below
    if cfg.backup is not None:
        data["backup"] = _clean(cfg.backup)
        if data["backup"].get("time") == BACKUP_TIME:
            del data["backup"]["time"]                # the default stays out of the file
    if cfg.console is not None:
        data["console"] = _clean(cfg.console)
        for key, default in (("provider", "cloudflare"), ("staging", False), ("docs_public", False),
                             ("allowed_hosts", [])):
            if data["console"].get(key) == default:
                del data["console"][key]
    if cfg.ddns is not None:
        data["ddns"] = _clean(cfg.ddns)
        if data["ddns"].get("provider") == "cloudflare":
            del data["ddns"]["provider"]
    if cfg.multiwan is not None:
        data["multiwan"] = _clean(cfg.multiwan)
        data["multiwan"].pop("rule", None)         # written as [[multiwan.rule]] tables below, like [[sqm.also]]
        for key, default in (("mode", "balance"), ("sticky", False), ("probe_targets", list(MULTIWAN_PROBE_TARGETS)),
                             ("probe_interval", 3), ("down_after", 3), ("up_after", 5)):
            if data["multiwan"].get(key) == default:
                del data["multiwan"][key]             # the defaults stay out of the file
    if cfg.brain is not None:
        kept = {k.removeprefix("brain."): v for k, v in cfg.retired.items()} if keep_retired else {}
        data["brain"] = {**kept, **_clean(cfg.brain)}
        for key, default in (("may_enter", "defense"), ("defense_minutes", 60), ("fallback", "act"), ("digest_hour", 7),
                             ("poll_management", 30), ("poll_monitoring", 30), ("poll_defense", 10),
                             ("actions_per_hour", 20), ("max_action_minutes", 240), ("start_minutes", 15),
                             ("incident_reads", False)):
            if data["brain"].get(key) == default:
                del data["brain"][key]
        if isinstance(data["brain"].get("model"), dict) and data["brain"]["model"].get("temperature") == 0.2:
            del data["brain"]["model"]["temperature"]                 # the default stays out of the file
        if isinstance(data["brain"].get("model"), dict) and data["brain"]["model"].get("powers") == "measured":
            del data["brain"]["model"]["powers"]
        if isinstance(data["brain"].get("model"), dict) and not data["brain"]["model"].get("request"):
            data["brain"]["model"].pop("request", None)               # an empty table stays out of the file
        th = data["brain"].get("thresholds")
        if th is not None:
            th = {k: v for k, v in th.items() if v != BRAIN_THRESHOLDS[k][0]}
            if th:                                  # all defaults: the table stays out of the file
                data["brain"]["thresholds"] = th
            else:
                del data["brain"]["thresholds"]
    for key, table in cfg.extra.items():
        data[key] = table
    text = tomli_w.dumps(data)
    for x in (cfg.actions.expected if cfg.actions is not None else []):
        text += "\n[[actions.expected]]\n" + tomli_w.dumps({k: v for k, v in _clean(x).items() if k != "note" or v})
    for r in (cfg.multiwan.rule if cfg.multiwan is not None else []):
        rd = _clean(r)
        if not rd.get("domains"):
            rd.pop("domains", None)
        text += "\n[[multiwan.rule]]\n" + tomli_w.dumps(rd)
    for x in (cfg.sqm.also if cfg.sqm is not None else []):
        text += "\n[[sqm.also]]\n" + tomli_w.dumps(_clean(x))
    for f in feeds:                           # tomli_w writes inline arrays; this file uses tables
        text += "\n[[dns.feed]]\n" + tomli_w.dumps(f)
    for d in doh:
        text += "\n[[dns.doh]]\n" + tomli_w.dumps(d)
    for d in policies:
        if not d.get("block"):
            d.pop("block", None)              # no names of its own: the key stays out of the file
        text += "\n[[dns.policy]]\n" + tomli_w.dumps(d)
    return text


def save(cfg: Config, path: Path) -> None:
    """Write atomically and to the disk before the rename: a half-written config, or a rename that outlives the
    data it points at after a power cut, is a box that boots without a network."""
    fsio.atomic_write(path, dumps(cfg))

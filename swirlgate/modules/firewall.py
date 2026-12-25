"""firewall: zones, forwardings and rules → one nftables table, `inet swirlgate` (plus `bridge` and `netdev` tables).

The file starts with `table inet swirlgate` + `delete table inet swirlgate` (and the same for `bridge
swirlgate`), so `nft -f` replaces the whole table in one transaction: there is never a moment with half a
ruleset, and other tables (Docker, fail2ban, …) are left alone.

Traffic between two ports of the same bridge (`br-<network>` of a network with two or more ports) never reaches
the inet table's forward hook (no br_netfilter, on purpose). So when the config has such a bridge, a second
table `bridge swirlgate` holds its own `act_isolate`, `quarantine` and `quarantine_feed` sets (a bridge-family
table cannot use the inet table's sets) and a forward chain that drops `ether saddr` and `ether daddr` in each
of them: an isolated or quarantined device is cut off from the box's other LAN ports too. Its `input` chain
drops the ARP such a device sends to the box itself, which the inet table never sees; otherwise the device
could keep the box's neighbour entry for another host's address on its own MAC. Whatever fills an inet set
fills the bridge set in the same nft transaction (swirlgate/actions.py, swirlgate/blockfeed.py). The delete
pair is always written, so a config that loses its last multi-port bridge also loses the table.

Traffic the box routes or sends itself *towards* an isolated or quarantined MAC cannot be dropped by the inet
hooks: in forward and output the destination MAC is not known yet (the neighbour lookup comes after them).
It is dropped where the frame has its final header:
  bridge     `table bridge swirlgate`'s `output` chain: what the box sends into a bridge of its own ports
             passes the bridge's local-out hook with its destination MAC
  one port   `table netdev swirlgate`: the same MAC sets, and per device an `egress` chain (the netdev egress
             hook sees the finished frame). The kernel refuses a netdev chain on a device that does not exist
             (and with it the whole transaction), and a VLAN or a NIC named by udev appears after the ruleset:
             so this file carries the table and its sets only, and EGRESS holds one block per device that
             `python3 -m swirlgate.egress attach` loads on its own, after this file and whenever udev adds or
             renames a device
In both, the box's own DHCP replies (from the network's own address, 67 -> 68) and its ARP pass, the rest to the
MAC is dropped. By MAC, so an address the device takes later changes nothing. Broadcast and multicast the box
sends to a whole network (DHCP and ARP broadcasts, mDNS reflection) are not to the MAC and still reach it.

Shape (OpenWrt fw4, simplified):
  input / forward / output   base chains: loopback, established/related, invalid, then a jump per
                             interface to the zone chain of that interface
  input_<zone>               rules with src=zone and no dest, then the zone's input policy
  forward_<zone>             rules with src=zone and a dest, the zone's forwardings, then the zone's
                             forward policy (which also covers traffic between its own networks)
  output_<zone>              the zone's output policy
  reject_any                 TCP reset for TCP, ICMP port-unreachable for the rest
  antispoof                  strict reverse-path for both families on every network with
                             antispoof = true (default), on every WireGuard interface and ovpn0; the DHCP
                             discover and IPv6 DAD/solicitation from :: pass first (only if any)
  block_v4/v6, quarantine_feed  sets filled from [[block_feed]] caches after each nft -f (only
                             with feeds); listed addresses dropped first in input and forward
  act_block_v4/v6, act_isolate  timed actions (swirlgate/actions.py), always declared while zones
                             exist. Elements carry a timeout, so the kernel drops them; refilled from the
                             ledger after each nft -f. Matched next to block_* and quarantine
  brain link                 with [brain] link = "direct", right after established/invalid in input, before
                             any zone dispatch: the brain's address may reach the console's port (and ping,
                             NTP when [ntp] serve names the link's network, and the update proxy's port
                             with [brain] updates), to the link's own address; everything else arriving on
                             that port is dropped, and the link's address is dropped from everywhere else; in
                             forward the port is dropped both ways. The zone's own policy never gets a say
                             on that wire
  brain agent                first in output, on the user id of the brain's agent on this box: TCP to the model's address
                             and port (a literal address, or the sets `agent_model_v4`/`_v6` that the box fills with
                             what the model's name answers), everything else rejected, the loopback included
                             (swirlgate/brain_egress.py). Rendered on every box that has the user, brain or none
  loopback from outside      right after `lo` in input: a packet from the network with a loopback address is dropped
  brain updates              local/inside next in output, while the brain's update proxy runs: squid's own
                             connections (uid 13) on 80/443 to any local address of the box are reset, and,
                             while no name is in [brain] update_inside_hosts, to any inside address: the
                             kernel's copy of squid's own `to_box` and `inside` refusals
  brain model egress         on a direct link, the brain reaches the model's endpoint and nothing else.
                             `private`: one forward rule to that address and port, and masquerade for that
                             flow. `external`: the same against a literal address, or against the set
                             `brain_model_v4` (timeout) that the main dnsmasq fills when the brain resolves
                             the model's host name (that DNS query is the one thing the brain may send to
                             port 53 of its link address). A model on the brain itself needs nothing; a
                             `lan` link gets nothing (the firewall cannot hold a host on a shared network to
                             one destination)
  counters                   while zones exist: one named counter per network (`net_<name>_in` /
                             `net_<name>_out`) and a dynamic set `device_bytes` keyed by MAC with a
                             counter per element. The counting rules sit first in forward, before
                             `ct state established`, so established traffic is counted too. A rule
                             whose only statement is a counter has no verdict, so it changes nothing
                             about what is allowed. `delete table` resets them on every apply: the
                             figures are "since the last apply". Per device only the upload side is
                             countable in forward (the source MAC of a download is the router's).
  upnp                       with [upnp] (modules/upnp.py): three empty chains for the engine's per-mapping rules,
                             jumped to from dstnat, srcnat and forward for traffic of the uplink only (forward:
                             only for translated connections); the engine's ports open to the listed networks
                             and refused to every other interface
  metrics                    with [metrics] (modules/metrics.py), right before the zones in input: the exporters' two
                             ports from the listed networks (from `allow` only, when set), then dropped on those
                             addresses for everybody else
  dstnat                     DNS forcing (force_dns) and the port forwardings ([[redirect]])
  srcnat                     masquerade out of zones with masquerade = true (only if any)
  mangle_forward             TCP MSS clamped to the route MTU on a PPPoE device (only with PPPoE): its
                             MTU is 1492, and without clamping big TCP segments vanish (PMTU blackholes)
Base chain policies are drop (input, forward) and accept (output): an interface swirlgate does not
manage cannot talk to or through the box.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from swirlgate import brain_egress, brain_model, netparse
from swirlgate import config as _config
from swirlgate.config import Config, ConfigError, Rule, Zone
from swirlgate.modules import upnp as _upnp

PATH = Path("/run/swirlgate/nftables.nft")
# Which feeds the rendered sets hold, for `swirlgate.blockfeed load`. Read from here, not from
# swirlgate.toml: during an apply the new config is still pending and the old one is in /etc.
FEEDS = Path("/run/swirlgate/blockfeed.json")
BRIDGE_TABLE = "bridge swirlgate"
NETDEV_TABLE = "netdev swirlgate"             # the MAC sets of the single-port networks' egress chains
EGRESS = Path("/run/swirlgate/nftables-egress.nft")    # one block per device, loaded by `python3 -m swirlgate.egress attach`
EGRESS_HEAD = "# device "
# Nft by its path: a udev RUN program has no PATH.
NFT = "/usr/sbin/nft"
# What a boot that cannot render the config loads before the network comes up: nothing in, nothing out, nothing
# forwarded, except on the loopback. The table has the real ruleset's name and starts the same way, so the ruleset
# of the configuration that runs instead replaces it in one transaction.
LOCKED = "\n".join([
    "# swirlgate: the configuration could not be rendered at boot; everything but the loopback is dropped until a",
    "# configuration that can be rendered is activated.",
    "",
    "table inet swirlgate",
    "delete table inet swirlgate",
    "",
    "table inet swirlgate {",
    "    chain input { type filter hook input priority filter; policy drop; iifname \"lo\" accept; }",
    "    chain forward { type filter hook forward priority filter; policy drop; }",
    "    chain output { type filter hook output priority filter; policy drop; oifname \"lo\" accept; }",
    "}", ""])
HEADER = "# Generated by swirlgate from /etc/swirlgate/swirlgate.toml. Do not edit: changes are lost on the next apply."


def _is_v4(value) -> bool:
    """A literal IPv4 address (an ipsec peer is either one or a DNS name)."""
    try:
        return ipaddress.ip_address(value).version == 4
    except (ValueError, TypeError):
        return False


def _ifset(devs: list[str]) -> str:
    quoted = [f'"{d}"' for d in devs]
    return quoted[0] if len(quoted) == 1 else "{ " + ", ".join(quoted) + " }"


def bridged(cfg: Config) -> bool:
    """The config has a bridge of two or more of the box's own ports, so the bridge table is rendered."""
    return bool(cfg.zones) and any(len(n.ports) > 1 for n in cfg.networks)


def egress_networks(cfg: Config) -> list:
    """The networks whose isolated devices only a netdev egress chain can cut off: an inside network (no
    uplink) on one port or VLAN. A bridge of several ports is the bridge table's."""
    return [n for n in cfg.networks if len(n.ports) == 1 and n.proto not in ("dhcp", "pppoe") and not n.gateway
            and not n.v6_uplink] if cfg.zones else []


def _mac_sets(cfg: Config, mac_feed: bool) -> tuple[list[str], list[tuple[str, str]]]:
    """The MAC sets as a bridge or netdev table declares them (the inet table's are its own), and (set, why) for
    the rules."""
    L, sets = [], []
    if cfg.quarantine:
        L += ["\tset quarantine {", "\t\ttype ether_addr", "\t\telements = {"]
        L += [f'\t\t\t{q.mac.lower()} comment "{q.name}",' for q in cfg.quarantine]
        L[-1] = L[-1].rstrip(",")
        L += ["\t\t}", "\t}", ""]
        sets.append(("quarantine", "quarantine"))
    if mac_feed:
        L += ["\tset quarantine_feed {", "\t\ttype ether_addr", "\t}", ""]
        sets.append(("quarantine_feed", "quarantine"))
    L += ["\tset act_isolate {", "\t\ttype ether_addr", "\t\tflags timeout", "\t}", ""]
    sets.append(("act_isolate", "action"))
    return L, sets


def _towards(sets: list[tuple[str, str]], addresses: list[str]) -> list[str]:
    """What the box sends to a MAC in one of `sets`: its own DHCP replies (from one of `addresses`, the
    networks' own) and its ARP pass, everything else is dropped."""
    src = (addresses[0] if len(addresses) == 1 else "{ " + ", ".join(addresses) + " }") if addresses else None
    out = []
    for name, why in sets:
        if src is not None:
            out.append(f'ether daddr @{name} ip saddr {src} udp sport 67 udp dport 68 accept comment "{why}: DHCP only"')
        out += [f'ether daddr @{name} ether type arp accept comment "{why}: ARP"',
                f'ether daddr @{name} drop comment "{why}"']
    return out


def _bridge_table(cfg: Config, mac_feed: bool) -> list[str]:
    """`table bridge swirlgate`: the same MAC sets as the inet table, dropped both ways between bridged ports,
    and in `output` what the box itself sends into the bridge (routed, or its own) towards them."""
    body, sets = _mac_sets(cfg, mac_feed)
    L = [f"table {BRIDGE_TABLE} {{", *body]
    L += ["\tchain forward {", "\t\ttype filter hook forward priority filter; policy accept;"]
    for name, why in sets:
        L += [f'\t\tether saddr @{name} drop comment "{why}"', f'\t\tether daddr @{name} drop comment "{why}"']
    L += ["\t}", ""]
    # The inet input chain drops an isolated device's IP (and NDP) traffic to the box, but ARP is not IP:
    # its replies could keep the box's neighbour entry for an address it impersonated on its own MAC, so the
    # box's answers went to the isolated MAC and were dropped. The counter shows in
    # `nft list chain bridge swirlgate input` that the drop bites.
    L += ["\tchain input {", "\t\ttype filter hook input priority filter; policy accept;"]
    L += [f'\t\tether saddr @{name} ether type arp counter drop comment "{why}: ARP"' for name, why in sets]
    L += ["\t}", ""]
    own = [str(n.interface.ip) for n in cfg.networks if len(n.ports) > 1 and n.interface is not None]
    L += ["\tchain output {", "\t\ttype filter hook output priority filter; policy accept;"]
    L += [f"\t\t{line}" for line in _towards(sets, own)]
    L += ["\t}", "}"]
    return L


def _netdev_table(cfg: Config, mac_feed: bool) -> list[str]:
    """`table netdev swirlgate`: the MAC sets only (no chain: a chain names a device, see the module's text)."""
    body, _ = _mac_sets(cfg, mac_feed)
    if body and body[-1] == "":
        body = body[:-1]
    return [f"table {NETDEV_TABLE} {{", *body, "}"]


def chain_name(device: str) -> str:
    return f"egress_{device}"


def egress_blocks(cfg: Config, mac_feed: bool) -> list[tuple[str, list[str]]]:
    """Per single-port network, its device and the nft commands of its egress chain (one transaction each:
    add the chain, flush it, its rules), so loading a block again changes nothing."""
    _, sets = _mac_sets(cfg, mac_feed)
    out = []
    for n in egress_networks(cfg):
        dev, ch = n.link, chain_name(n.link)
        own = [str(n.interface.ip)] if n.interface is not None else []
        out.append((dev, [f'add chain {NETDEV_TABLE} {ch} {{ type filter hook egress device "{dev}" priority filter; '
                          'policy accept; }', f"flush chain {NETDEV_TABLE} {ch}",
                          *(f"add rule {NETDEV_TABLE} {ch} {line}" for line in _towards(sets, own))]))
    return out


def _egress_file(cfg: Config, mac_feed: bool) -> str:
    L = [HEADER, "# One block per device, each loaded on its own by `python3 -m swirlgate.egress attach`"]
    for dev, lines in egress_blocks(cfg, mac_feed):
        L += ["", EGRESS_HEAD + dev, *lines]
    return "\n".join(L) + "\n"


def _verdict(policy: str) -> str:
    return "jump reject_any" if policy == "reject" else policy


# IPv6 needs these whatever the zone policies say (RFC 4890 §4.3-4.4). They only go in
# when some network speaks IPv6. Echo requests are not here: they stay under the zone policy.
V6_ND = ('icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } '
         'ip6 hoplimit 255 accept comment "ipv6 nd"')
V6_MLD = ('icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } '
          'ip6 saddr fe80::/10 accept comment "ipv6 mld"')
V6_ERRORS = ('icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } '
             'accept comment "ipv6 errors"')


def _ports(spec: str) -> str:
    parts = spec.split(",")
    return parts[0] if len(parts) == 1 else "{ " + ", ".join(parts) + " }"


DAY_NAMES = {"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday",
             "fri": "Friday", "sat": "Saturday", "sun": "Sunday"}


def _time_matches(rule: Rule) -> list[list[str]]:
    """The day and hour matches that go after the other matches, before the verdict: day first,
    then hours. One entry per nft line: a window that crosses midnight cannot be one nft range
    ("Range negative size"), so it becomes two lines carrying the same day match."""
    day = []
    if rule.weekdays:
        days = [f'"{DAY_NAMES[d]}"' for d in rule.weekdays]
        day.append(f"meta day {days[0]}" if len(days) == 1 else "meta day { " + ", ".join(days) + " }")
    if not rule.start_time:
        return [day]
    if rule.start_time < rule.stop_time:
        return [day + [f'meta hour >= "{rule.start_time}" meta hour < "{rule.stop_time}"']]
    # start > stop: the window runs past midnight, and nft refuses a range with a negative size,
    # so it becomes two lines: from start to the end of the day, and from midnight to stop.
    return [day + [f'meta hour >= "{rule.start_time}"'], day + [f'meta hour < "{rule.stop_time}"']]


def _family(value: str) -> int:
    """4 or 6: config has already accepted src_ip/dest_ip as an address or network of one family."""
    return ipaddress.ip_network(value, strict=False).version


def _written(value: str) -> str:
    """The address or network as validation read it and not as it was written: nft reads the prefix length /024 as
    octal, a /20, and takes no netmask."""
    return netparse.net_text(netparse.parse_net(value))


def _match(rule: Rule) -> list[str]:
    out = []
    fams = set()
    if rule.src_ip:
        fam = _family(rule.src_ip)
        fams.add(fam)
        out.append(("ip saddr " if fam == 4 else "ip6 saddr ") + _written(rule.src_ip))
    if rule.dest_ip:
        fam = _family(rule.dest_ip)
        fams.add(fam)
        out.append(("ip daddr " if fam == 4 else "ip6 daddr ") + _written(rule.dest_ip))
    if rule.proto in ("tcp", "udp"):
        out.append(f"{rule.proto} dport {_ports(rule.dest_port)}" if rule.dest_port
                   else f"meta l4proto {rule.proto}")
    elif rule.proto == "icmp":
        # A rule that names an address is one family, so its icmp is that family's; with no
        # address it is both.
        if fams == {4}:
            out.append("meta l4proto icmp")
        elif fams == {6}:
            out.append("meta l4proto ipv6-icmp")
        else:
            out.append("meta l4proto { icmp, ipv6-icmp }")
    return out


class Firewall:
    name = "firewall"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if not cfg.zones:
            # No zones = swirlgate does not manage the firewall. A table here would be
            # input-policy-drop with nothing allowed: a fresh box would lock itself out.
            return {}
        devs = {z.name: cfg.devices_in(z.name) for z in cfg.zones}
        live = [z for z in cfg.zones if devs[z.name]]
        L: list[str] = [HEADER, "", "table inet swirlgate", "delete table inet swirlgate",
                        f"table {BRIDGE_TABLE}", f"delete table {BRIDGE_TABLE}",
                        f"table {NETDEV_TABLE}", f"delete table {NETDEV_TABLE}", "", "table inet swirlgate {"]

        # Counters: one named counter per network and direction; `in` is the traffic that went *into* the
        # network (what its devices downloaded), `out` what came out of it. Per device a dynamic set keyed
        # by MAC whose elements carry a counter; only the upload side can be keyed by MAC in forward.
        # The set is not named `devices`: nft's parser keeps that word for flowtables.
        # `inside` = the networks whose devices' uploads are worth counting: not the one holding
        # the IPv4 default route, not the IPv6 uplink (its "uploads" are swirlgate's own traffic).
        inside = [n for n in cfg.networks
                  if n.proto not in ("dhcp", "pppoe") and not n.gateway and not n.v6_uplink]
        for n in cfg.networks:
            L += [f"\tcounter net_{n.name}_in {{}}", f"\tcounter net_{n.name}_out {{}}"]
        if inside:
            L += ["", "\tset device_bytes {", "\t\ttype ether_addr", "\t\tsize 4096",
                  "\t\tflags dynamic, timeout", "\t\ttimeout 1d", "\t\tcounter", "\t}"]
        L.append("")

        if cfg.quarantine:
            L += ["\tset quarantine {", "\t\ttype ether_addr", "\t\telements = {"]
            L += [f'\t\t\t{q.mac.lower()} comment "{q.name}",' for q in cfg.quarantine]
            L[-1] = L[-1].rstrip(",")
            L += ["\t\t}", "\t}", ""]
        feeds = [f for f in cfg.block_feeds if f.enabled]
        mac_feed = any(f.kind == "mac" for f in feeds)
        if feeds:
            # Filled by `python3 -m swirlgate.blockfeed load` after this file, never listed here
            L += ["\tset block_v4 {", "\t\ttype ipv4_addr", "\t\tflags interval", "\t\tauto-merge", "\t}", "",
                  "\tset block_v6 {", "\t\ttype ipv6_addr", "\t\tflags interval", "\t\tauto-merge", "\t}", ""]
        if mac_feed:
            L += ["\tset quarantine_feed {", "\t\ttype ether_addr", "\t}", ""]
        if cfg.geoip is not None:
            # The same, filled from the DB-IP Lite cache by `python3 -m swirlgate.blockfeed load`
            L += ["\tset geo_v4 {", "\t\ttype ipv4_addr", "\t\tflags interval", "\t\tauto-merge", "\t}", "",
                  "\tset geo_v6 {", "\t\ttype ipv6_addr", "\t\tflags interval", "\t\tauto-merge", "\t}", ""]
        if any(z.block_doh for z in cfg.zones):
            from swirlgate import doh_block
            L += ["\tset doh4 {", "\t\ttype ipv4_addr", f"\t\telements = {{ {', '.join(doh_block.V4)} }}", "\t}", "",
                  "\tset doh6 {", "\t\ttype ipv6_addr", f"\t\telements = {{ {', '.join(doh_block.V6)} }}", "\t}", ""]
        # The timed-action sets, filled by `python3 -m swirlgate.actions load`. Empty sets cost
        # nothing, and declaring them always means a timed action works wherever there are zones.
        L += ["\tset act_block_v4 {", "\t\ttype ipv4_addr", "\t\tflags interval, timeout", "\t}", "",
              "\tset act_block_v6 {", "\t\ttype ipv6_addr", "\t\tflags interval, timeout", "\t}", "",
              "\tset act_isolate {", "\t\ttype ether_addr", "\t\tflags timeout", "\t}", ""]
        # One element per address that has a connection to the console open; the kernel counts them and drops the
        # element with the last one.
        L += ["\tset console_conn_v4 {", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t}", "",
              "\tset console_conn_v6 {", "\t\ttype ipv6_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t}", ""]
        # Before every accept in input, so it holds for a zone, a rule and the brain's link alike. Only a new
        # connection is refused: the ones already open keep working.
        cap = _config.CONSOLE_CONNECTIONS_PER_ADDRESS
        console_cap = [f"tcp dport {_config.CONSOLE_PORT} ct state new add @console_conn_v{v} "
                       f"{{ {fam} saddr ct count over {cap} }} reject with tcp reset "
                       'comment "console: connections per address"' for v, fam in ((4, "ip"), (6, "ip6"))]
        # The same for DNS over TCP (config.DNS_TCP_CONNECTIONS says why); `force_dns` redirects arrive here too.
        L += ["\tset dns_conn_v4 {", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t}", "",
              "\tset dns_conn_v6 {", "\t\ttype ipv6_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t}", ""]
        from swirlgate.modules.dhcp import policy_port as _dns_port      # a [[dns.policy]] instance has its own port
        dns_ports = ", ".join(str(n) for n in [53, *(_dns_port(i) for i in range(len(cfg.dns.policy)))])
        dns_ports = f"{{ {dns_ports} }}" if cfg.dns.policy else "53"
        console_cap += [f"tcp dport {dns_ports} ct state new add @dns_conn_v{v} "
                        f"{{ {fam} saddr ct count over {_config.DNS_TCP_CONNECTIONS_PER_ADDRESS} }} reject with tcp reset "
                        'comment "dns: tcp connections per address"' for v, fam in ((4, "ip"), (6, "ip6"))]
        # And for DNS over UDP, by questions a second (config.DNS_FORWARD_MAX says why). An address that has asked
        # nothing for a minute is forgotten; a full set lets a new address through uncounted.
        for v in (4, 6):
            L += [f"\tset dns_rate_v{v} {{", f"\t\ttype ipv{v}_addr", "\t\tsize 65535", "\t\tflags dynamic, timeout",
                  "\t\ttimeout 1m", "\t}", ""]
        # Before the accept of established flows: a resolver asks from one port, and that flow is established with
        # its first answer.
        # The counter is what `nft list chain inet swirlgate input` shows of it.
        dns_rate = [f"udp dport {dns_ports} add @dns_rate_v{v} {{ {key} limit rate over "
                    f"{_config.DNS_QUERIES_PER_ADDRESS}/second burst {_config.DNS_QUERIES_BURST} packets }} counter drop "
                    'comment "dns: questions per address"'
                    for v, key in ((4, "ip saddr"), (6, "ip6 saddr & ffff:ffff:ffff:ffff::"))]
        from swirlgate.modules import metrics as _metrics
        L += _metrics.set_lines(cfg)
        from swirlgate import canary
        if canary.needs_inet(cfg):
            L += canary.set_lines(cfg)
        eg = brain_model.egress(cfg)
        if eg is not None and eg.by_name:
            L += [f"\tset {brain_model.SET_V4} {{", "\t\ttype ipv4_addr", "\t\tflags timeout", "\t}", ""]
        L += brain_egress.set_lines(cfg)
        quarantine_in, quarantine_fwd = [], []
        for q_set in (["@quarantine"] if cfg.quarantine else []) + (["@quarantine_feed"] if mac_feed else []):
            quarantine_in += [f"ether saddr {q_set} udp dport 67 accept comment \"quarantine: DHCP only\"",
                              f"ether saddr {q_set} drop comment \"quarantine\""]
            quarantine_fwd += [f"ether saddr {q_set} drop comment \"quarantine\""]
        quarantine_in += ['ether saddr @act_isolate udp dport 67 accept comment "action: DHCP only"',
                          'ether saddr @act_isolate drop comment "action"']
        quarantine_fwd += ['ether saddr @act_isolate drop comment "action"']
        # Listed addresses are dropped both ways, before established: an open connection dies too
        block_in = ['ip saddr @block_v4 drop comment "block_feed"',
                    'ip6 saddr @block_v6 drop comment "block_feed"'] if feeds else []
        block_fwd = ['ip saddr @block_v4 drop comment "block_feed"', 'ip daddr @block_v4 drop comment "block_feed"',
                     'ip6 saddr @block_v6 drop comment "block_feed"', 'ip6 daddr @block_v6 drop comment "block_feed"'] \
            if feeds else []
        block_in += ['ip saddr @act_block_v4 drop comment "action"', 'ip6 saddr @act_block_v6 drop comment "action"']
        block_fwd += ['ip saddr @act_block_v4 drop comment "action"', 'ip daddr @act_block_v4 drop comment "action"',
                      'ip6 saddr @act_block_v6 drop comment "action"', 'ip6 daddr @act_block_v6 drop comment "action"']
        # The country sets. `in` drops what arrives from those countries (input and forward);
        # `both` adds what leaves for them (forward and output — output is swirlgate's own traffic).
        # Same place as the block feeds: before `ct state established`, so an open session dies too.
        geo = [] if cfg.geoip is None else ['ip saddr @geo_v4 drop comment "geoip"',
                                            'ip6 saddr @geo_v6 drop comment "geoip"']
        geo_out = [] if cfg.geoip is None or cfg.geoip.direction != "both" else \
            ['ip daddr @geo_v4 drop comment "geoip"', 'ip6 daddr @geo_v6 drop comment "geoip"']

        def chain(name: str, body: list[str], hook: str | None = None) -> None:
            L.append(f"\tchain {name} {{")
            if hook:
                L.append(f"\t\t{hook}")
            L.extend(f"\t\t{line}" for line in body)
            L.append("\t}")
            L.append("")

        v6 = [n for n in cfg.networks if n.ipv6 != "off"]
        v6_in, v6_fwd = ([V6_ND, V6_MLD, V6_ERRORS], [V6_ERRORS]) if v6 else ([], [])
        up6 = next((n for n in cfg.networks if n.ipv6 == "dhcpv6"), None)
        if up6:
            v6_in.append(f'iifname "{up6.device}" ip6 saddr fe80::/10 udp sport 547 udp dport 546 '
                         'accept comment "dhcpv6 client"')

        # A route-based tunnel still needs its control channel: IKE (UDP 500, plus 4500 for NAT-T) and ESP
        # on the uplink's input hook. They name the peer when `remote` is a literal address; with a DNS
        # name, or a dynamic uplink, they have to match from anywhere. The XFRM interface itself needs no
        # rule: its traffic is forwarded through its zone like any other interface.
        ipsec_in = []
        if cfg.ipsec:
            uplinks = [n for n in cfg.networks
                       if n.proto in ("dhcp", "pppoe") or n.gateway or n.v6_uplink]
            uplink_devs = list(dict.fromkeys(n.device for n in uplinks))
        for t in cfg.ipsec:
            where = f'iifname {_ifset(uplink_devs)} ' if uplink_devs else ""
            peer = f"ip saddr {t.remote} " if _is_v4(t.remote) else ""
            ipsec_in.append(f'{where}{peer}udp dport {{ 500, 4500 }} accept comment "ipsec ike"')
            ipsec_in.append(f'{where}{peer}meta l4proto esp accept comment "ipsec esp"')

        # The brain's reserved port (validated: one port, a zone of its own). `lan` adds nothing.
        brain_in, brain_fwd, brain_nat, brain_out = [], [], [], []
        b = cfg.brain
        bnet = cfg.network(b.network) if b is not None and b.link == "direct" else None
        if bnet is not None:
            dev = f'iifname "{bnet.device}"'
            # only through the link's own address: never another address of the box
            to = f"ip saddr {b.address} ip daddr {bnet.interface.ip}"
            brain_in = [f'{dev} {to} tcp dport {_config.CONSOLE_PORT} accept comment "brain"',
                        f'{dev} {to} icmp type echo-request accept comment "brain"',
                        f'{dev} drop comment "brain link"']
            # The time from this box, only when [ntp] serve names the link's network
            from swirlgate.modules.ntp import served as _served
            if any(n.name == bnet.name for n in _served(cfg)):
                brain_in.insert(-1, f'{dev} {to} udp dport 123 accept comment "brain ntp"')
            # The brain's apt reaches its update proxy on the link's own address (modules/brain_proxy.py);
            # nothing in forward changes: the proxy's own connections are this box's output
            from swirlgate.modules.brain_proxy import backstop as _backstop, backstop_local as _local, enabled as _proxy_on
            if _proxy_on(cfg):
                brain_in.insert(-1, f'{dev} {to} tcp dport {_config.BRAIN_PROXY_PORT} accept comment "brain updates"')
            # The proxy's own connections to inside addresses, reset in output (first, before
            # lo: a name resolving to this box leaves through lo), unless a name is opted in (brain_proxy.backstop)
            brain_out = [r for r in [_local(cfg), _backstop(cfg)] if r]
            brain_fwd = [f'{dev} drop comment "brain link"', f'oifname "{bnet.device}" drop comment "brain link"']
            if eg is not None:
                # The one way out. The first rule is the whole permission; the others only let its
                # replies back (and, for a set that empties as the DNS answer expires, the open connection finish).
                dest = f"@{brain_model.SET_V4}" if eg.by_name else eg.host
                flow = f"{dev} ip saddr {b.address} ip daddr {dest} tcp dport {eg.port}"
                brain_fwd = [f'{flow} accept comment "brain model"',
                             *([f'{dev} ip saddr {b.address} ct state established,related accept comment "brain model"']
                               if eg.by_name else []),
                             f'oifname "{bnet.device}" ip daddr {b.address} ct state established,related '
                             'accept comment "brain model"', *brain_fwd]
                if eg.by_name:
                    brain_in.insert(-1, f'{dev} {to} meta l4proto {{ tcp, udp }} th dport 53 accept comment "brain dns"')
                if eg.where == "private":      # the model's host needs no route back to the link
                    brain_nat = [f'{flow} masquerade comment "brain model"']
            # The link's address exists only on the link. Everything arriving on the link has
            # had its verdict above (one of the brain's accepts, or the link's drop), so this sees only traffic to that
            # address from elsewhere: a zone whose input accepts could otherwise reach the proxy, the console's port,
            # NTP and ping there. The box's own connections to it come through lo, accepted first.
            brain_in.append(f'ip daddr {bnet.interface.ip} drop comment "brain link address"')

        def dispatch(kind: str, key: str) -> list[str]:
            return [f"{key} {_ifset([d])} jump {kind}_{z.name}" for z in live for d in devs[z.name]]

        from swirlgate.modules.dhcp import policy_port as _pport
        policy_in = [f"iifname {_ifset([cfg.network(n).device for n in pol.networks if cfg.network(n)])} "
                     f'meta l4proto {{ tcp, udp }} th dport {_pport(i)} accept comment "dns policy {pol.name}"'
                     for i, pol in enumerate(cfg.dns.policy) if any(cfg.network(n) for n in pol.networks)]
        # Counting rules, first in forward after the drops. A counter has no verdict, so the packet
        # keeps going; being before `ct state established` is what counts established traffic too.
        # Dropped traffic (quarantine, block feeds) is not counted.
        count_rules = [f'iifname "{n.device}" counter name "net_{n.name}_out"' for n in cfg.networks]
        count_rules += [f'oifname "{n.device}" counter name "net_{n.name}_in"' for n in cfg.networks]
        if inside:
            count_rules.append(f"iifname {_ifset([n.device for n in inside])} "
                               f"update @device_bytes {{ ether saddr }}")

        # The OpenVPN server's port, on the uplink(s) — where remote clients arrive. A box with
        # no uplink in its config (a lab) takes it on every interface; tls-crypt drops anything
        # without the key before the TLS handshake starts.
        from swirlgate.modules import openvpn
        ovpn = openvpn.settings(cfg)
        ovpn_in = []
        if ovpn is not None:
            ups = openvpn.uplinks(cfg)
            where = f"iifname {_ifset(ups)} " if ups else ""
            ovpn_in = [f'{where}{ovpn.proto} dport {ovpn.port} accept comment "openvpn"']
        # [upnp] (modules/upnp.py): the engine listens on every address (its HTTP and discovery sockets are not
        # bound to one), so any interface but the listed networks' is refused its ports here, ahead of every
        # zone. A mapping's accept rule is the engine's own, in a chain of this table; only connections that came
        # in on the uplink and were translated are sent to it.
        upnp_nets = _upnp.listed(cfg)
        upnp_devs = {z.name: [n.device for n in upnp_nets if n.zone == z.name] for z in cfg.zones}
        upnp_up = _upnp.uplink_devices(cfg) if cfg.upnp is not None else []
        upnp_in, upnp_fwd = [], []
        if upnp_nets and upnp_up:
            only = f"iifname != {_ifset([n.device for n in upnp_nets])}"
            upnp_in = [f'{only} tcp dport {_upnp.HTTP_PORT} drop comment "upnp"',
                       f'{only} udp dport {{ {_upnp.SSDP_PORT}, {_upnp.NATPMP_PORT} }} drop comment "upnp"']
            upnp_fwd = [f'iifname {_ifset(upnp_up)} ct status dnat meta nfproto ipv4 jump {_upnp.FORWARD_CHAIN} '
                        'comment "upnp"']
        # [metrics] (modules/metrics.py): the exporters' two ports, open from the listed networks (or `allow`) and
        # closed on those addresses for every other source, whatever a zone's input says.
        chain("input", ['iif "lo" accept', *brain_egress.input_guard(), *quarantine_in, *block_in, *geo, *dns_rate,
                        "ct state established,related accept", "ct state invalid drop",
                        *console_cap, *brain_in, *v6_in, *ipsec_in, *upnp_in, *policy_in, *ovpn_in, *_metrics.input_rules(cfg),
                        *dispatch("input", "iifname")],
              "type filter hook input priority filter; policy drop;")
        chain("forward", [*quarantine_fwd, *block_fwd, *geo, *geo_out, *brain_fwd, *count_rules,
                          *canary.forward_rules(cfg), "ct state established,related accept",
                          "ct state invalid drop", *v6_fwd, *upnp_fwd, *dispatch("forward", "iifname")],
              "type filter hook forward priority filter; policy drop;")
        chain("output", [*brain_egress.output_rules(cfg), *brain_out, 'oif "lo" accept', *geo_out, "ct state established,related accept",
                         *dispatch("output", "oifname")],
              "type filter hook output priority filter; policy accept;")
        chain("reject_any", ["meta l4proto tcp reject with tcp reset",
                             "reject with icmpx type port-unreachable"])
        if upnp_nets and upnp_up:
            for name in _upnp.CHAINS:       # the engine fills these, one rule per mapping
                chain(name, [])

        # Suricata inline (ips mode): a separate base chain at priority filter + 10, so only packets the
        # forward chain accepted reach the queue. One rule per direction over the listed networks'
        # devices; `queue` ends the chain, so a packet is queued once. `flags bypass` is the fail-open:
        # with no Suricata listening the packet goes through, so a crashed inspector does not cut the
        # network off. The queue numbers are the 0..N-1 the unit opens with -q (modules/suricata.py).
        from swirlgate.modules import suricata
        if suricata.ips_on(cfg):
            qnets = [cfg.network(n).device for n in suricata.watched(cfg) if cfg.network(n)]
            last_q = suricata.queue_count() - 1
            fanout = ",fanout" if last_q else ""
            queues = f"0-{last_q}" if last_q else "0"
            chain("ips", [f"{key} {_ifset(qnets)} queue flags bypass{fanout} to {queues}"
                          for key in ("iifname", "oifname")],
                  "type filter hook forward priority filter + 10; policy accept;")

        # Strict reverse path (fib saddr . iif oif missing), both families. Exceptions come first: a DHCP
        # client without an address asks from 0.0.0.0, DAD/MLD report from ::, and swirlgate's own DHCP
        # clients on the uplink have no route to the server before the first lease; none has a route back.
        spoof = ([n.device for n in cfg.networks if n.antispoof] + [w.name for w in cfg.wireguard]
                 + [_config.ipsec_device(t.name) for t in cfg.ipsec])
        if ovpn is not None:
            spoof.append(openvpn.DEVICE)
        # With several uplinks ([multiwan]) the way back to an address depends on the connection's mark, which the
        # table `ip swirlgate_multiwan` (swirlgate/multiwan.py) has already restored at an earlier priority: a reply on
        # the second uplink is looked up with its mark, through that uplink's table. Without the mark the lookup
        # would use the main table's one default and drop every reply that came in on the other uplink.
        fib = "fib saddr . mark . iif oif" if _config.multiwan_on(cfg) else "fib saddr . iif oif"
        if spoof:
            chain("antispoof", [
                'ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept comment "dhcp discover"',
                'udp sport 67 udp dport 68 accept comment "dhcp server reply"',
                'udp sport 547 udp dport 546 accept comment "dhcpv6 server reply"',
                'ip6 saddr :: icmpv6 type { nd-neighbor-solicit, mld2-listener-report } accept comment "ipv6 dad"',
                f"iifname {_ifset(spoof)} {fib} missing drop comment \"antispoof\"",
            ], "type filter hook prerouting priority mangle; policy accept;")

        redirect_zones = {r.src for r in cfg.redirects}
        from swirlgate.modules.mdns import reflected
        from swirlgate.modules.ntp import served
        ntp_devs = {z.name: [n.device for n in served(cfg) if n.zone == z.name] for z in cfg.zones}
        # The reflector (modules/mdns.py) only listens on the devices the section lists, so only
        # those may carry mDNS to it — the other networks in the same zone stay as they were.
        mdns_devs = {z.name: [n.device for n in reflected(cfg) if n.zone == z.name] for z in cfg.zones}
        # `portscan` zones log what their input policy is about to drop (rate-limited)
        # for the port-scan scenario; `remote` networks may reach the local API on tcp 8080.
        cs = cfg.extra.get("crowdsec")
        cs = cs if isinstance(cs, dict) else None
        scan_zones = set(cs.get("portscan") or []) if cs else set()
        lapi_devs = {z.name: [n.device for n in cfg.networks if n.zone == z.name
                              and n.name in (cs.get("remote") or [])] for z in cfg.zones} if cs else {}
        for z in cfg.zones:
            forced = ['meta l4proto { tcp, udp } th dport 53 accept comment "force_dns"'] if z.force_dns else []
            ntp = ([f'iifname {_ifset(ntp_devs[z.name])} udp dport 123 accept comment "ntp"']
                   if ntp_devs[z.name] else [])
            mdns = ([f'iifname {_ifset(mdns_devs[z.name])} udp dport 5353 accept comment "mdns"']
                    if mdns_devs[z.name] else [])
            lapi = ([f'iifname {_ifset(lapi_devs[z.name])} tcp dport 8080 accept comment "crowdsec lapi"']
                    if lapi_devs.get(z.name) else [])
            upnp = []
            if upnp_devs[z.name] and upnp_up:
                udp = [_upnp.SSDP_PORT] + ([_upnp.NATPMP_PORT] if "natpmp" in _upnp.protocols(cfg) else [])
                where = f"iifname {_ifset(upnp_devs[z.name])}"
                upnp = [f'{where} tcp dport {_upnp.HTTP_PORT} accept comment "upnp"',
                        f'{where} udp dport {udp[0] if len(udp) == 1 else "{ " + ", ".join(map(str, udp)) + " }"} '
                        'accept comment "upnp"']
            scan = (['limit rate 20/second burst 50 packets log prefix "swirlgate-drop " level info comment "crowdsec portscan"']
                    if z.name in scan_zones and z.input != "accept" else [])
            chain(f"input_{z.name}", [*canary.input_rules(cfg, z.name), *forced, *ntp, *self._rules(cfg, z, devs, dest=False), *mdns, *lapi, *upnp,
                                      *scan, _verdict(z.input)])
            fwd = ['tcp dport 853 jump reject_any comment "force_dns: no DNS-over-TLS"'] if z.force_dns else []
            if z.block_doh:
                # swirlgate/doh_block.py: a reset, not a drop, so the client falls back at once
                fwd += ['meta l4proto { tcp, udp } th dport 853 jump reject_any comment "block_doh: DoT, DoQ"',
                        'ip daddr @doh4 meta l4proto { tcp, udp } th dport 443 jump reject_any comment "block_doh"',
                        'ip6 daddr @doh6 meta l4proto { tcp, udp } th dport 443 jump reject_any comment "block_doh"']
            if z.name in redirect_zones:
                fwd.append('ct status dnat accept comment "redirects"')
            fwd += self._rules(cfg, z, devs, dest=True)
            for f in cfg.forwardings:
                if f.src == z.name and devs[f.dest]:
                    fwd.append(f'oifname {_ifset(devs[f.dest])} accept comment "forwarding {f.src} -> {f.dest}"')
            fwd.append(_verdict(z.forward))
            chain(f"forward_{z.name}", fwd)
            chain(f"output_{z.name}", [_verdict(z.output)])

        # A policy's networks ask their own dnsmasq. Queries to swirlgate itself go there always; with
        # force_dns on the zone, queries to any other server too. These come before the zone's own
        # force_dns line, which would otherwise send them to the main instance.
        from swirlgate.modules.dhcp import policy_port
        # A mapping's DNAT rule (modules/upnp.py) comes first: its chain only ever holds rules of the engine.
        dnat = ([f'iifname {_ifset(upnp_up)} meta nfproto ipv4 jump {_upnp.DNAT_CHAIN} comment "upnp"']
                if upnp_nets and upnp_up else [])
        for i, pol in enumerate(cfg.dns.policy):
            pdevs = [cfg.network(n).device for n in pol.networks if cfg.network(n)]
            forced = [cfg.network(n).device for n in pol.networks
                      if cfg.network(n) and (z := cfg.zone(cfg.network(n).zone)) and z.force_dns]
            if pdevs:
                dnat.append(f"iifname {_ifset(pdevs)} meta l4proto {{ tcp, udp }} th dport 53 fib daddr type local "
                            f'redirect to :{policy_port(i)} comment "dns policy {pol.name}"')
            if forced:
                dnat.append(f"iifname {_ifset(forced)} meta l4proto {{ tcp, udp }} th dport 53 "
                            f'redirect to :{policy_port(i)} comment "dns policy {pol.name} (force_dns)"')
        dnat += [f"iifname {_ifset(devs[z.name])} meta l4proto {{ tcp, udp }} th dport 53 redirect to :53 "
                 f'comment "force_dns {z.name}"' for z in cfg.zones if z.force_dns and devs[z.name]]
        dnat += [f"iifname {_ifset(devs[r.src])} {r.proto} dport {_ports(r.src_dport)} "
                 f"dnat ip to {r.dest_ip}{':' + r.dest_port if r.dest_port else ''} "
                 f'comment "{r.name}"' for r in cfg.redirects if devs.get(r.src)]
        if dnat:
            chain("dstnat", dnat, "type nat hook prerouting priority dstnat; policy accept;")
        masq = [d for z in cfg.zones if z.masquerade for d in devs[z.name]]
        upnp_snat = ([f'meta nfproto ipv4 oifname {_ifset(upnp_up)} jump {_upnp.SNAT_CHAIN} comment "upnp"']
                     if upnp_nets and upnp_up else [])
        if masq or brain_nat or upnp_snat:
            # meta nfproto ipv4: masquerade on IPv6 would be NAT66, which swirlgate does not do.
            chain("srcnat", [*brain_nat, *upnp_snat,
                             *([f"meta nfproto ipv4 oifname {_ifset(masq)} masquerade"] if masq else [])],
                  "type nat hook postrouting priority srcnat; policy accept;")
        ppp = [n.device for n in cfg.networks if n.proto == "pppoe"]
        if ppp:
            chain("mangle_forward",
                  [f"{d} {_ifset(ppp)} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu "
                   f'comment "pppoe mss"' for d in ("oifname", "iifname")],
                  "type filter hook forward priority mangle; policy accept;")
        L.pop()     # no blank line before the closing brace
        L.append("}")
        if bridged(cfg):
            L += ["", *_bridge_table(cfg, mac_feed)]
        if egress_networks(cfg):
            L += ["", *_netdev_table(cfg, mac_feed)]
        out = {PATH: "\n".join(L) + "\n", EGRESS: _egress_file(cfg, mac_feed)}
        arp = canary.render_file(cfg)
        if arp is not None:
            out[canary.FILE] = arp
        if feeds or cfg.geoip is not None:
            from swirlgate import brain_host
            from swirlgate.blockfeed import own_networks
            out[FEEDS] = json.dumps({"feeds": [{"name": f.name, "kind": f.kind} for f in feeds],
                                     "geoip": cfg.geoip is not None,
                                     "bridge": bridged(cfg),         # quarantine_feed in both tables
                                     "netdev": bool(egress_networks(cfg)),   # and in the netdev one
                                     "own": [str(n) for n in own_networks(cfg)],
                                     "brain": brain_host.rendered(cfg)}) + "\n"   # spared by a MAC feed
        return out

    @staticmethod
    def _rules(cfg: Config, zone: Zone, devs: dict[str, list[str]], dest: bool) -> list[str]:
        out = []
        for r in cfg.rules:
            if r.src != zone.name or (r.dest is not None) != dest:
                continue
            parts = []
            if dest:
                if not devs[r.dest]:
                    continue        # destination zone has no interface: the rule cannot match
                parts.append(f"oifname {_ifset(devs[r.dest])}")
            parts += _match(r)
            verdict = _verdict(r.target)
            for tail in _time_matches(r):
                out.append(" ".join([*parts, *tail, verdict]) + f' comment "{r.name}"')
        return out

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # Replacing the table empties the block-feed sets: refill them from the caches right after,
        # then the timed actions that are still running (from their ledger, swirlgate/actions.py),
        # then the egress chains of the single-port networks, which the replacement removed.
        # All in one transaction (swirlgate/egress.py reload): never a moment without them.
        cmds = [["python3", "-m", "swirlgate.egress", "reload"]] if PATH in changed or EGRESS in changed else []
        # The ARP table is a file of its own (swirlgate/canary.py): an inet ruleset cannot see ARP. `changed` also holds
        # a file that is gone: `load` then removes the table
        from swirlgate import canary
        if canary.FILE in changed:
            cmds.append(["python3", "-m", "swirlgate.canary", "load"])
        return cmds


MODULE = Firewall()

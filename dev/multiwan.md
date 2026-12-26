# Multi-WAN: design notes

Two or more uplinks on one box: **per-connection** balancing by weight, or failover by priority, with return
traffic always leaving the way it came. One connection uses one line; the capacity adds up across
connections, never within one. Everything below is IPv4. Statements about kernel, networkd or pppd
behaviour are either quoted from the man pages on the build machine (`ip-rule(8)`, `ip-route(8)`, `nft(8)`,
`systemd.network(5)`, `pppd(8)`, `dnsmasq(8)`) or marked **inferred, verify on the bench**.

## What exists today, and what breaks with two uplinks

| Place | Today | With two uplinks |
|---|---|---|
| `config.uplink_networks` | defined twice (identical); returns the networks with a gateway or PPPoE, and DHCP networks only when none of those exist | a PPPoE plus a DHCP uplink reports one; replaced by one definition and `config.uplinks` (all of them) |
| `pppoe.py` | exactly one PPPoE network, one `pppoe.options`, `defaultroute replacedefaultroute` | several sessions need one options file and one unit each; pppd must not touch the main table's default |
| `network.py` | DHCP/static default route goes to the main table (metric 1024 each), so two uplinks give two defaults of equal metric: the first one wins and the second is never used | per-uplink table, main default owned by the runtime service |
| `firewall.py` | masquerade/MSS/dstnat/antispoof are by device and already work for several devices; the **antispoof** rule (`fib saddr . iif oif missing`) drops replies that arrive on the non-default uplink | `fib saddr . mark . iif oif` and a mark per connection |
| `sqm.py` | one `[sqm]` for one network | one shaper per uplink |
| uplink DNS | one merged list in `uplink-resolv.conf` | per-uplink list, each server queried through its own uplink |
| `[upnp]` | refuses more than one uplink (via `uplink_networks`) | needs a named uplink |
| `[ddns]` | already takes `network` | unchanged; refuses an unnamed uplink among several |
| doctor | judges "the uplink" | judges each uplink |

A box with several default-route networks and **no `[multiwan]` section** renders byte-identically to today
(a golden test over every example and golden config, plus synthetic two-uplink configs). The feature switches
on only with the section. Today's two-default-route behaviour (first default wins, no failover, replies of
connections that arrived on the second uplink dropped by antispoof) is kept for those configs.

## Config shape

```toml
[multiwan]
mode = "balance"                  # "balance" | "failover"
sticky = false                    # true: all connections of one client to one destination use one uplink
probe_targets = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
probe_interval = 3                # seconds between rounds
down_after = 3                    # failed rounds in a row before an uplink is marked down
up_after = 5                      # successful rounds in a row before it is marked up again

[[network]]                       # an uplink: proto dhcp | pppoe | static with a gateway
name = "wan1"
weight = 1                        # balance: share of new connections; 0 = standby, used when no weighted uplink is up
priority = 1                      # failover order (lower first); also the tie-break and the box's own default

[[network]]                       # an inside network
name = "iot"
uplink = "wan2"                   # pin: new connections of this network leave by wan2
fallback = "any"                  # "any" | "block": what happens while wan2 is down
```

Why keys on `[[network]]` and not a `[[multiwan.uplink]]` list: the uplink *is* a network (device, zone, MTU, IPv6, antispoof are
already keys there), a second list would have to repeat the name and could name a network that is not an
uplink, and the console's network editor already edits these rows. `[multiwan]` carries only what is box-wide.
Defaults: `mode = "balance"`, every uplink `weight = 1`, `priority` = order in the file, so two uplinks plus
`[multiwan]` with no key balance equally.

Validation (each refusal names both settings): fewer than two uplinks; `weight`/`priority`/`uplink`/
`fallback` on a network that is the wrong kind; an `uplink` that is not an uplink or is the network
itself; every weight 0 in balance mode; duplicate `priority`; uplinks in different zones; IPv6 on more than one
uplink; `[upnp]` or `[ddns]` with several uplinks and no uplink named; fewer than two probe targets, a target
that is not an IPv4 address or is inside the box's own networks; intervals out of range; `fallback` without
`uplink`.
SQM that covers only some uplinks is a doctor warning, not a refusal: it is a choice (an unshaped line is
valid).

## Kernel objects, for two uplinks

Names used below: uplink *i* (1-based, file order) has table `100+i`, mark `i<<16`; the mark mask is
`0x00ff0000` so other users of the mark's low and high bits are left alone. `BLOCK` mark is `0xff<<16`.

### Routing policy (`ip rule`), owned by the runtime service

```
100:  from all lookup main suppress_prefixlength 0      # connected, VPN and static routes win whatever the mark
110:  from all fwmark 0xff0000/0xff0000 unreachable      # BLOCK: a pinned network whose uplink is down
160:  from all oif ppp-wan1 lookup 101                   # sockets bound to the device (probe, dnsmasq server=@dev)
161:  from all oif ppp-wan2 lookup 102
170:  from 203.0.113.17 lookup 101                        # sockets bound to the uplink's address
171:  from 198.51.100.9 lookup 102
200:  from all fwmark 0x10000/0xff0000 lookup 101         # connections balanced or pinned to uplink 1
201:  from all fwmark 0x20000/0xff0000 lookup 102
300:  from all fwmark 0x10000/0xff0000 unreachable        # uplink 1 has no route (down): clients get ICMP at once
301:  from all fwmark 0x20000/0xff0000 unreachable
32766: from all lookup main                               # the box's own traffic: the preferred uplink's default
```

(`suppress_prefixlength 0` is in `ip-rule(8)`: "reject routing decisions that have a prefix length of NUMBER or less".
The priority bands 100-399 are reserved for the service; it deletes only rules in the band that it did not
put there itself.) `oif NAME` selects "the outgoing interface which the route lookup will be restricted to": in `ip-rule(8)`.
A route lookup with an output interface set skips nexthops on other devices: **inferred, verify on the
bench** (so a dead table 101 never sends a probe bound to uplink 1 out of uplink 2).

The service reads the band from the kernel at every pass and `ip monitor` wakes it on a rule change: networkd removes
every routing policy rule it did not make when a reload reconfigures a link (`ManageForeignRoutingPolicyRules=`,
on by default in `networkd.conf(5)`), which an apply that changes a network file causes. Without the rules a reply on
any uplink but the best one fails the reverse path check, so that uplink's probes go unanswered and it reads as down.
The journal line is `rules put back, another program had removed them: …`. Measured on a box: gone for under half a second.

### A PPP uplink's address a second time, on the loopback device

For each PPPoE uplink the service keeps `ADDRESS/32 dev lo scope host label lo:uplink`. The kernel's WireGuard keeps the
source address and device it learnt from a peer's packet only while `inet_confirm_addr()` knows the address, and that
function compares against the peer address of a point-to-point address, so a PPP address never passes: the handshake reply
then leaves from the best default's address, by the wrong uplink, and the peer never sees it. Seen on a box with a DHCP
uplink as the best one and the peer dialling the PPPoE uplink; with the loopback copy the handshake completes. Host scope
keeps it out of source address selection, and nothing is routed by it.

### Tables

* Table `100+i` holds only `default` of uplink *i*. The connected routes and every LAN/VPN route are found
  through rule 100.
* **DHCP uplink:** networkd, `[DHCPv4] RouteTable=100+i` and `RouteMetric=`; networkd then writes the lease's
  default (and the prefix route) into that table by itself and keeps it right at every renewal
  (`systemd.network(5)`: "The table identifier for DHCP routes"). Nothing in the main table.
* **Static uplink:** `[Route] Gateway=... Table=100+i` in place of `[Network] Gateway=`.
* **PPPoE uplink:** pppd drops `defaultroute replacedefaultroute` (`pppd(8)`: *defaultroute* "Add a default route
  to the system routing tables, using the peer as the gateway"; omitted, it adds none). The runtime service
  writes `default dev ppp-<net> table 100+i` whenever the device has an IPv4 address; the peer address changing
  at a redial changes nothing here because the route is by device.
* **Main table:** the service keeps one default per healthy uplink, copied from its table with `onlink`
  (`ip-route(8)`: "pretend that the nexthop is directly attached to this link") and `proto 250`, metric
  `100 + 100*rank` (rank by priority among healthy uplinks, an unhealthy but present uplink gets `900 + rank`: every
  uplink has its own metric, because `ip route replace` in one table is keyed by prefix and metric, not by device, so two
  defaults of one metric are one route; in balance mode an uplink with weight 0 ranks behind every healthy one that has a
  weight, so the box's own traffic leaves by a standby only when none of those is up). The
  best one carries the box's own traffic. A hard failure (carrier lost, ppp gone) removes the kernel's route and the
  next metric takes over **without** the service. `proto 250` marks routes the service wrote; it only touches those.
  *Why not ECMP in main:* the box's own flows (DNS, NTP, apt, ACME, tunnels) are few, and a source
  address chosen before a later hash picks the other line is the classic ECMP trap; one predictable line with a
  working second beats a clever one.
* Gateways of DHCP uplinks live in their own table, so the main copy needs `onlink`. Whether the kernel accepts a
  gateway route in table N whose connected route is also in N (the usual recipe) and the `onlink` copy in main:
  **inferred, verify on the bench**.

### nftables: a separate table, `table ip swirlgate_multiwan`

It is loaded and replaced by the service only, so `delete table inet swirlgate` of every apply, rollback and
firewall reload never touches it, and no rebuild after those is needed (the problem the UPnP engine solves by
`PartOf=`). The service (re)loads it whenever it starts and whenever a state changes; `swirlgate-multiwan.service`
is restarted by the module's `reload` when its settings file changes (so a changed weight or a pinned network takes
effect with Apply, and a rollback restores them the same way).

```
table ip swirlgate_multiwan {
    counter new_wan1 {}  counter rx_wan1 {}  counter tx_wan1 {}      # per uplink, kept across table replacements
    chain prerouting {                                    # after conntrack (-200), before mangle (-150) where antispoof sits
        type filter hook prerouting priority -160; policy accept;
        ct state new iifname "ppp-wan1" ct mark set ct mark & 0xff00ffff | 0x10000      # arrived on an uplink: its replies leave there
        ct state new iifname "ppp-wan2" ct mark set ct mark & 0xff00ffff | 0x20000
        # only what will leave by an uplink: the route the destination has with no mark ends on an uplink device
        ct state new ct mark & 0x00ff0000 == 0 fib daddr oifname { "ppp-wan1", "ppp-wan2" } iifname "br-iot" ct mark set ... | 0x20000   # pin
        ct state new ct mark & 0x00ff0000 == 0 fib daddr oifname { "ppp-wan1", "ppp-wan2" } meta l4proto { tcp, udp } th dport 53 ... numgen inc mod 2 ...      # lookups
        ct state new ct mark & 0x00ff0000 == 0 fib daddr oifname { "ppp-wan1", "ppp-wan2" } ct mark set ct mark & 0xff00ffff | numgen inc mod 2 map { 0 : 0x10000, 1 : 0x20000 }
        ct mark & 0x00ff0000 != 0 meta mark set ct mark & 0x00ff0000
        ... counters by mark
    }
    chain output {                                        # type route: the kernel looks the route up again when the mark changed
        type route hook output priority -160; policy accept;
        ct state new oifname "ppp-wan1" ct mark set ... | 0x10000      # a connection the box starts is tagged with the uplink it leaves by
        ct state new oifname "ppp-wan2" ct mark set ... | 0x20000
        ct mark & 0x00ff0000 != 0 meta mark set ct mark & 0x00ff0000
    }
}
```

`type route hook output` makes the kernel look the route up again when the mark changed (`nft(8)`, chain types).
Why the box's own connections are tagged by their egress device: their replies arrive on that uplink with a connection mark
of 0 otherwise, and the reverse-path check, which looks the route back up with the mark, would drop every reply that came in
on the uplink that is not the main table's best (a probe bound to the second uplink, a DNS server asked through it).
The tag also keeps such a connection on its own uplink after the main default moves, and when its uplink is gone rule 300
answers at once instead of letting a packet with the wrong source address out.

Why the `fib daddr oifname` guard on the lines that pick an uplink: every new connection that reaches prerouting would
otherwise move the round-robin counter, including DNS queries to the box and traffic between inside networks. A device that
makes a query between every two connections would then send all its connections down one line. A query to a server outside
does pass the guard, also one that `force_dns` turns to the box afterwards (the redirect runs later than this chain), so
port 53 has a line of its own ahead of the general one, with its own `numgen` and so its own counter. Broadcasts and
multicasts on a LAN pass the guard too (their route is the default one), hence `fib daddr type unicast` on both lines.

With weights 2:1 the map is `{ 0-1 : A, 2 : B }`; with sticky the selector is `jhash ip saddr . ip daddr mod N` instead of
`numgen inc`. A down uplink is simply not in the map. Pinned with `fallback = "block"` while the pinned uplink is down: the
connection gets the `BLOCK` mark and rule 110 answers with ICMP unreachable. `fallback = "any"` while down: the pin line is
omitted and the network is balanced. In failover mode the map has one entry (the best healthy uplink).

**Spreading:** `numgen inc` gives exact weighted round-robin over new forwarded connections, so a speed test
that opens 8 connections gets 4 and 4 (random would give 4/4 only 27 % of the time). The cost: the counter is
shared, so interleaved connections of other clients shift the phase; over many connections it is as even as
random. `sticky = true` is the opposite trade: stateless `jhash` of (client, destination) keeps a client's
connections to one site on one address (banking, signed CDN URLs) and by construction **puts a speed test from one
client to one server on one line**; that is why it is off by default. A time-window variant (a dynamic map with
timeout) was not built: it needs a map that is rebuilt on every state change and gives the same effect only for
destinations contacted repeatedly.

**Antispoof:** the existing chain `antispoof` (prerouting, mangle priority) changes to
`fib saddr . mark . iif oif missing` on a multi-WAN box. At priority -160 the mark is already restored, so a
reply on uplink 2 is looked up with mark 2 → table 102 → `default dev ppp-wan2` → output interface equals input
interface. The `fib ... mark` flag is in `nft(8)` ("FIB_TUPLE := { saddr | daddr} [ . { iif | oif } . mark ]").
Whether `fib` with `iif` and a `suppress_prefixlength` rule gives the expected result: **inferred, verify on the bench**.
`rp_filter` is `2` (loose) in `packaging/sysctl/90-swirlgate.conf`: "some route back" is satisfied by the main default,
so loose rp_filter drops nothing here.

**Masquerade and MSS:** `srcnat` matches `oifname` of the zone's devices, so each connection leaves with the
address of the uplink the routing sent it to; `mangle_forward` clamps by the route's MTU (`rt mtu`) after routing and
already lists every PPPoE device: both work per uplink unchanged. `[[redirect]]`/dstnat match `iifname` of every
device in the zone, so a forward works on all uplinks (all uplinks are one zone, refused otherwise). No per-uplink
restriction key now. The forwarding rule an uplink needs (`lan → wan`) is a zone rule; with all uplinks in one zone
a balanced connection can never land in a zone that has no forwarding.

## Packet walks

**(a) New outbound connection from a LAN client.** SYN arrives on `br-lan`, conntrack creates the entry (`new`).
`swirlgate_multiwan prerouting`: not from an uplink, no mark, not pinned → `numgen` picks uplink 2, `ct mark` saved,
`meta mark` = 2. `antispoof`: `fib saddr . mark . iif oif`: lookup of the LAN source with mark 2 → rule 100 finds
`br-lan` → oif = iif, passes. Routing of the destination: rule 100 has no non-default match, rule 200/201
`fwmark 2 → table 102` → `default dev ppp-wan2`. Forward chain, `oifname ppp-wan2`: masquerade takes wan2's
address; MSS clamp. Confidence: medium (policy rule order and fib behaviour inferred).

**(b) Its return traffic.** Arrives on `ppp-wan2`. conntrack finds the entry (reply direction); the `ct mark`
rule copies mark 2 to the packet. `antispoof`: the server's address with mark 2 → table 102 → `ppp-wan2`
= iif → passes (without the mark it would be looked up through main's best default and dropped when that is
`ppp-wan1`). Un-masquerade, then routing for the client's address: rule 100 → `br-lan`. Confidence: high apart
from the fib caveat above.

**(c) Inbound connection to a port forward on uplink 2, and its replies.** SYN arrives on `ppp-wan2`;
`ct state new iifname "ppp-wan2"` stamps `ct mark` 2 (and the packet), `antispoof` passes as in (b), dstnat
rewrites the destination, routing goes to the LAN host through rule 100, forward accepts (`ct status dnat`). The
host's reply enters on `br-lan` as an established reply: `ct mark` 2 restored, `fwmark 2 → table 102`, so it leaves on
`ppp-wan2`; un-DNAT puts the forward's public address back as source. Without the restore the reply would take
main's default (uplink 1) with uplink 2's address as source and be dropped by the provider. Confidence: high.

**(d) Traffic the box originates.** No mark: rule 32766 → main → the best healthy uplink's `onlink` default, source
chosen by that route, no NAT. DNS to a server learned from uplink *i* is bound to the device (`server=addr@ppp-wan1`):
rule 160/161 sends it into table `100+i` whatever the main default is. DoH, NTP, apt, ACME
and DDNS' API call follow the main default (the best healthy line) and move on failover; DDNS still
publishes the named uplink's own address, read from its device. A WireGuard/IPsec **client** tunnel to an outside
endpoint stays on the best healthy line and moves with it. WireGuard caches the source address it used for a peer;
if the line fails without its address vanishing the tunnel can need its next handshake to pick a new source
address: **inferred, verify on the bench**; no per-tunnel `uplink` key now. Rule 170/171 (`from <address>`) covers
sockets bound to an uplink's address (a daemon with `bind` to it): they leave by that uplink.

**(e) A WireGuard / OpenVPN / IPsec server reached on uplink 2.** The first packet from the peer arrives on `ppp-wan2`
(UDP is tracked), the entry gets mark 2; the server socket's answers are the entry's reply direction: in
`output` the mark is restored (type route re-routes) and the datagram leaves by `ppp-wan2` with wan2's address as
source (the address the peer sent to, which the kernel uses for a reply on an unconnected UDP socket when the
socket is not bound: **inferred, verify on the bench** for WireGuard and OpenVPN `float`). IKE and ESP: the same
(ESP is tracked by the generic protocol tracker): **inferred, verify**. The firewall rules that open the VPN ports
already match `iifname` of all uplinks (`ipsec_in`, `ovpn_in`); a WireGuard listener is opened by a zone rule on its
zone and is unchanged.

**(f) A connection balanced to uplink 1 when uplink 1 dies.** The probe state flips after `down_after` failed rounds,
or at once when the link or address vanishes. The service rewrites the nft table without uplink 1 and, once
that is loaded, flushes the conntrack entries whose mark is 1 (`conntrack -D --mark 0x10000/0xff0000`) so the
client's next packet is `invalid` or new instead of a segment on a dead source address; rule 300 answers anything
still marked 1 with ICMP unreachable. Existing connections cannot survive (their source address was uplink 1's); clients
reconnect on uplink 2. `conntrack` (package `conntrack`) becomes a `Depends` of the package.
When **all uplinks are down** the service changes nothing (last tables, last maps), marks every uplink down in the
status file, logs once per round at error level, sends one notice, and does not flush: the connections of the uplink that
went down last are not ended at once.
At the first pass of a run the service deletes its own `proto 250` routes that no longer belong to the layout: a default or
prefix in main for a device that is not an uplink, a route in tables 101-108 for a device other than the one its table's
uplink has. Routes of any other protocol are never touched. Each pass also reads the counters from the nft table; when that
read says the table is not there the text it holds is dropped and the table is written again.

## The runtime service: `swirlgate-multiwan.service`

A long-running unit (not a timer: it holds hysteresis counters and wakes on netlink events); the pattern of
`swirlgate-watch`/`swirlgate-uplink-dns` (a unit plus `.path` triggers) does not fit because probes are
sub-minute and the state must be remembered between rounds.

Loop: wake on `ip monitor link address route` output or every `probe_interval`; **reconcile** (idempotent: read, diff,
write only the difference): per-uplink device/address, PPPoE tables, main defaults, `ip rule` band; run probes;
advance the state machine; when the set of up uplinks (or a pin's reachability) changed, rebuild the nft table
and load it with one `nft -f`; flush conntrack for uplinks that went down; write `/run/swirlgate/multiwan.json`
atomically; emit a notice per transition.

Apply renders `/run/swirlgate/multiwan-settings.json` (config → settings, a pure function, so the golden
tests cover it); the service writes `/run/swirlgate/multiwan.json` (state). Apply never reads state, and a rollback needs nothing restored because state is always rebuilt from the
settings, the kernel and the probes. Hardening: `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW` (routes, rules and nft
need the first; the ICMP probe's raw socket and `SO_BINDTODEVICE` the second), `AmbientCapabilities` the same,
`ProtectSystem=strict`, `ReadWritePaths=/run/swirlgate`, `RestrictAddressFamilies=AF_INET AF_NETLINK AF_UNIX`
(`ip`, `nft`, `conntrack` run as children; the notice path is the existing file-based one).

Probes: every target of an uplink at once, each by an ICMP echo from a raw socket bound to the device
(`SO_BINDTODEVICE`) and, when that is silent, by a TCP connect to port 443 (the provider may filter ICMP), all inside one
deadline of `ROUND_DEADLINE` (1.5 s); the uplinks are probed concurrently. The first answer is a good round. A target set
of at least two diverse addresses is validated, but one slow target never decides. Volume in the good case: one echo per
target per uplink per interval (three packets per three seconds by default). The rounds run on a fixed cadence, so
a dead line costs a round the same as a live one. The probe is exempt from balancing by construction: it is box-originated, unmarked, and the device
binding plus rule 160 puts it into the uplink's own table; it is never forwarded.

State machine per uplink: `up` or `down`; the first probe round an uplink gets sets its state at once, whatever it was
before (not there, no address), and the counts apply to changes after that; a missing
device, a missing IPv4 address or an empty table is `down` immediately (no counting); otherwise `down_after`
consecutive failed rounds flip `up`→`down`, `up_after` consecutive good rounds flip `down`→`up`; a round of the
opposite result resets the counter (flap damping by hysteresis only).

### Detection time

With the defaults (`probe_interval` 3, `down_after` 3, `up_after` 5) a line that goes silent is marked down at the third
failed round: 3 x 3 s = 9 s after the first lost round, plus at most one round deadline (1.5 s) for that round's own
answer, so 9 to 10.5 s from the last good packet, and during that time about half the new connections still go to it.
A cable pulled, a ppp session gone, or a lost address is down at once (the next netlink event, under a second): for a PPPoE
uplink the carrier of the port under the session is watched, because the ppp device keeps its flags until pppd times the
session out (about a minute with `lcp-echo-interval 10`, `failure 6`). Coming back:

* **down for a reason the box could see** (device or port gone, no carrier, no address, no route): when the reason is gone
  the uplink is probed in the same pass, not at the next round of the cadence: a fresh probe, sent after the table, the rules
  and the address are written (`reconcile` writes them before it probes). It takes its share at the second good round in a
  row (`RETURN_ROUNDS` = 2, one cadence later), so a line that answers once while it is still coming up carries nothing. If
  the probe fails it is down for probe failure and counts. The way back after a cable pull is the session's own time plus the
  fresh probe (under 1.5 s) plus one cadence (3 s). The first probe of an uplink the box never probed (the boot) still
  decides at once: the box needs a way out.
* **down because its probes failed** (a flapping upstream behind a line that is itself there): `up_after` good rounds, 15 s.

### A provider that is silent for the first seconds of a session

A session's gateway can answer at once while an address beyond it gets no reply for a while (about 24 s seen on one fibre line:
each request left, nothing came back, no reverse-path drop). The probes then fail through no fault of the box. The consecutive-rounds rule
is what keeps connections off the line meanwhile: the returning uplink's first fresh probe may answer by luck, and it takes its
share only at the second good round in a row; a probe that fails after the return is a change of cause (down for a reason
the box could see, now down because its probes fail), which is one history entry and one journal line, and from then on the
usual `up_after` good rounds apply. The way back is the session time, plus the provider's silence, plus those rounds.

### A line that answers once and then not

An uplink marked up by its first probe after a return can fail the rounds after it, with the session and the port up
throughout. Read from the code, the first probe is fresh: `reconcile` writes the PPPoE table and
the rules (the `oif` rule, the mark rule and the source-address rule) before it probes, and the output chain tags the probe's
connection by its egress device whether or not the uplink is in the pick, so the reply passes the reverse-path look-up. What
`PROBE` showed during the down period was the last answer from before the pull: `Health.last_probe` was never cleared; it was
a display fault and did not feed any decision. Candidates for probes that fail for a while after the session is up, none
confirmed by reading:

* the provider's side does not carry the session's traffic for some seconds after IPCP (the box cannot tell; the probes then
  fail through no fault of its own);
* the table or the rules written for the new session differ from what the probe needs (ruled out: the same pass writes them
  first; `ip route get <target> oif <device>` is now run on a failed round and logged);
* conntrack: the flush of the returning uplink's entries (`conntrack -D --reply-dst`), the claim of existing connections
  (`conntrack -U -d`) and the reload of the table at the transition act on entries with that mark or that address; a probe's
  own entries have the same mark. Neither is known to drop a reply, and the log lines record that each ran;
* a returned address that differs from the old one while a stale conntrack entry of the old address exists (ruled out for
  the probe: the entry's tuple has the old address).

What is logged now to settle it on the box: every transition, one line, with the reason, per target what happened to it in the
failed rounds (`icmp: no reply, tcp 443: errno N text`), the route the kernel gives a probe through that uplink at that
moment, and the share after; lines for a changed address, rewritten rules, a rewritten table and the connections ended or
claimed. `journalctl -u swirlgate-multiwan` shows them; the status file keeps the last five changes of each uplink with
their reasons.

### Boot and first apply: the timeline

Every pass does the same things in the same order: read the kernel (device, address, the uplink's own table, the PPPoE
table is written when the device has an address, the connected prefix is added to the table when missing); write the rule
band (so the probe has its route and its reply its way back); on the first pass load a provisional nft table for every
uplink that has a route and write main defaults for those that have none yet (at the sick metrics from 900, or at the order a
running service left); then probe; then move states; then the real table and metrics.

| Time | What exists |
|---|---|
| boot, before the service | the firewall's table with the mark-aware reverse-path check, no marks; networkd's tables; no default in main (nothing wrote one) |
| service start, pass 1, before any probe | rules 100-399; table 10N for PPPoE; main defaults at 900 for each uplink with a route; the nft table over the uplinks that have a route; existing connections to an uplink's own address are given its mark |
| pass 1, after the probe round (about 1.5 s) | each probed uplink is up or down at once; the table and metrics follow the answer |
| pass 2 and later | hysteresis: `down_after` failed rounds, `up_after` good ones |

The gap between the firewall (reverse-path check on) and the service is the time `swirlgate-multiwan.service` takes to
start after networkd; replies of forwarded connections need the marks, so no connection can start in it that does not get
them. On the first apply that adds `[multiwan]` the same pass 1 runs against a box that is already online: networkd's
`RouteTable=` moves the DHCP default out of main at the next `networkctl reload`, which runs before the service restart,
so for that moment main has no default of the DHCP uplink (inferred, verify on the bench); the provisional pass restores one within the service's start
(under a second plus the first probe round). `tests/test_multiwan_runtime.py` drives this with the fake clock and fails
if any pass leaves a present uplink without a default in main.

### Where networkd puts the connected prefix

Whether `[DHCPv4] RouteTable=N` also moves the connected (subnet) route to table N is not known from the man page. The
service does not depend on the answer: it keeps each DHCP or static uplink's prefix in main (`proto 250`, metric 1000, behind
the kernel's own if that exists) and in the uplink's own table, and the nft table sends a connection to an address inside an
uplink's subnet to that uplink whatever the weights say (a verdict map `own_subnet`, rebuilt when an address changes).
The map is an interval map and nft refuses one that has the same key twice or two keys that overlap, so each key has one
owner: the first uplink in order that is up (the first in order when none is) names it, a later uplink's overlapping prefix
or resolver is left out, and the journal says which uplink was left out once. The same owner rule decides which uplink's
prefix is written into main and which `from <address>` rule (priority 250+i) exists when two uplinks have the same address.
A resolver is in the map only while its uplink is up: with the uplink down a connection to it follows the ordinary choice.
The output chain applies the map, and a destination rule, only to a packet that carries no uplink mark of its own (a probe
bound to one uplink keeps it), and a destination rule only to a connection whose route leaves by an uplink (`oifname { uplink
devices }`): a tunnel's AllowedIPs or a static route that carries the address is not the rule's.
Which way networkd behaves: `ip -4 route show table main; ip -4 route show table 101` on the box (run it with the service
stopped).

### A static default route in main

The policy rule `lookup main suppress_prefixlength 0` skips every default route in main, the box's own included, so a
default the administrator has in main would be ignored. The config can express one (`[[route]]` with target `0.0.0.0/0`);
`[multiwan]` with such a route is refused, naming both. A VPN client's full-tunnel default cannot be expressed by the config
today (networkd does not install a WireGuard peer's routes without `RouteTable=`, which swirlgate does not set).

### Boot, apply, rollback, reconnect

* **Boot:** the unit is enabled by postinst and conditioned on the settings file; networkd's wait-online already uses
  `--any`. The service starts without waiting for uplinks and reconciles as they appear (the `ip monitor` wake).
* **Apply / rollback:** the module's `reload` restarts the unit when the settings file changed or was removed; the unit's
  `ExecStopPost` deletes the nft table, the rule band and the main routes of `proto 250`, so removing `[multiwan]` leaves
  nothing behind. The firewall's table replacement does not touch `swirlgate_multiwan` (different table), but the
  base chains of both tables run side by side, so a new connection is always marked.
* **ppp reconnect:** the device vanishes and returns; the monitor wake rebuilds table `100+i` and the `from
  <address>` rule; the probe state goes `down` (no address) and back `up` after `up_after` good rounds.

## The box's own lookups to a provider's resolver: the packet walk

The box asks a resolver an uplink learnt (it still can, when `/etc/resolv.conf` names one): the socket's first route lookup
(no mark, main's best default) chooses the source address of the *other* uplink. The output chain sees the new connection,
`ip daddr vmap @own_subnet` sets the connection's mark to the resolver's uplink, `meta mark set ct mark & mask` changes the packet's
mark, and the `type route` hook looks the route up again. That lookup keeps the source address, and the rule that matches
first decides the table: the **mark rule (200) must come before the source-address rule (250)**, otherwise a packet from
uplink 1's address marked for uplink 2 matches `from <uplink 1 address> lookup 101` and leaves by uplink 1, where nothing
answers. With the mark first the packet leaves the
resolver's uplink with a foreign source address; `srcnat` (masquerade by `oifname`, the zone's rule) rewrites it for the
new connection, which applies to the box's own packets too; the reply arrives on that uplink with the connection's
mark restored, passes the reverse-path look-up (`fib saddr . mark . iif oif`: the resolver, mark 2, table 102, the uplink's own
device), is un-NAT'ed to the first address in prerouting and is delivered to the socket, which sent from that address.
This needs the uplinks' zone to masquerade; without masquerade the packet would leave with the other uplink's address.
`tests/test_multiwan_render.py` pins the order of the two rules; the walk itself is for the hardware.

The first line of defence is not to ask a provider directly at all: the PPPoE step and the unit keep `/etc/resolv.conf` on the
box's own dnsmasq. `swirlgate-uplink-dns.service` does it after every change of a PPPoE session (`swirlgate/ppp_state.py`; the hooks themselves only
leave a note, see `dev/NOTES-pppd-hooks.md`); the unit does it at its start with a `+` step, and asks
`swirlgate-multiwan-resolver.service` to when it finds the file rewritten. The unit itself only reads the file: writing it
takes `/etc`, far wider than the one file needs. Nothing on a swirlgate box rewrites `/etc/resolv.conf` on a lease renewal: networkd alone does
not (it writes under `/run/systemd/resolve` only when `systemd-resolved` runs, which the package does not install), and the
package depends on neither `resolvconf`, `isc-dhcp-client` nor NetworkManager.

## Policy rules

`[[multiwan.rule]]`: the first rule that matches a new connection decides its uplink. Source (`network` = the network's device
by `iifname`, `host` = the `[[host]]`'s MAC by `ether saddr`, `src_mac`, `src_ip` = `ip saddr`), destination (`dest` = `ip daddr`,
`domains` = `ip daddr @dom_<rule>`), service (`tcp dport`, `udp dport`, or `meta l4proto`), ANDed in one nft rule. A device is
matched by MAC: it survives a new lease, and the box's inside networks are one layer-2 hop away, so the frame's source
is the device's. At most one source key, validated.

**Placement.** In prerouting: the arrival tags, the own-subnet/resolver map, the networks' pins, the rules in file order, the
weights. A pin stays a key on the network (a rule with only a source network, tried first); folding it into the rules was
not worth moving a setting that has run on hardware. In the output chain the rules without a source follow the own-subnet
map and come before the egress tags; a source means nothing for the box's own connections, so such a rule is left out
of that chain (documented, not refused: one rule may serve a LAN device and the same destination for the box).

**Packet walk, a LAN client.** `ct state new`, ct mark unset, `fib daddr oifname {uplinks}` (the destination leaves by an uplink),
the rule's matchers, then `counter name "rule_<n>" jump pick_<uplink>`: the pick chain sets the connection's uplink bits; the
last rule of the chain copies them to the packet mark; routing follows the mark rule to that uplink's table; masquerade by
`oifname`. A later rule or the weights see the mark set and skip. **Box-originated:** the same, without the source and the
`fib` guard, in the type-route output chain: setting the mark makes the kernel look the route up again, the packet leaves by the
rule's uplink, masquerade fixes its source.

**Fallback.** `pick` in the table is a function of the uplinks that are up: a rule whose uplink is up jumps to its pick chain; down
with `block` it sets the block mark (rule 110 answers unreachable at once, the way a pin does); down with `any` it is not rendered,
so the next rule or the weights decide. The default `fallback` depends on the matcher (`block` with a destination, `any`
otherwise): an address that accepts one exit address is useless from the other line, a game PC is better on the other line
than off; one explicit default would be wrong for one of the two. The service logs `rule <n>: active -> fallback|blocking`
once per change and publishes each rule's state, since, connections and (names) the number of addresses.

**Names (dnsmasq 2.91 here; Debian 13 ships it with `nftset`).** `dnsmasq --version` lists `nftset` in the compile-time options;
`man dnsmasq`: `--nftset=/<domain>/.../[(6|4)#[<family>#]<table>#<set>]` "similar to --ipset, ... these sets must already
exist". Each rule with names has the line `nftset=/d1/d2/4#ip#swirlgate_multiwan#dom_<rule>` in every dnsmasq instance (the main one
and each `[[dns.policy]]` instance, which share `_dns_lines`), with DoH too (dnsmasq still answers the clients and forwards to
dnscrypt-proxy). The set lives in the service's table (`type ipv4_addr`, `flags timeout`, `timeout 1h`): dnsmasq adds an
element with the answer's TTL when the set has the timeout flag. The table is created by the service, so a lookup before
the service is up finds no set and is logged by dnsmasq; the next lookup adds the address. When the table is replaced
for a state change the addresses are read back (`nft -j list set`) and written into the new table with the time they have left, so
a client sees nothing. That the address is in the set before the client's first packet depends on dnsmasq adding it before it sends
the answer on; dnsmasq's documentation does not say so, so the guide says the first connection can race the lookup.
New nft constructs to load on the box before use: a named set `type ipv4_addr; flags timeout; timeout 1h` with `elements = {
a timeout 3600s expires Ns }`, `ip daddr @set`, `ether saddr <mac>` in the `ip` family prerouting, `counter name` followed by
`jump <chain>` in one rule, `tcp dport { 80, 443 }` and `udp dport 10000-20000` (all single-register compares and lookups).

## A restricted uplink

A metered line behind an ordinary one. `restricted = true` on an uplink's network: it is left out of `carrying` (the weights and
the failover order) and of the ranking of main's defaults; its main default stays, at metric 950, behind every other, because
the rules' `fib daddr oifname {uplinks}` guard needs a route to find, and the pick for a rule's connection needs the line to be
in the table. Two lines refuse what no rule named: in prerouting a last rule `ct state new, ct mark unset, fib daddr oifname
{restricted}` sets the block mark (rule 110: unreachable at once), and in the output chain, before the egress tags, `ct mark
unset, meta mark unset, oifname {restricted}` does the same for the box's own connections. Three things get through: a connection
a rule marked (its mark is set before either line), the learnt resolvers of the line (they are in the own-subnet map, which
comes first: DNS is the one exemption, lookups are tiny and the company's names have to resolve and fill their sets), and the
probes, whose sockets carry the uplink's own mark (`SO_MARK`; the service has `CAP_NET_ADMIN`).

A rule's `uplink` is one name or a list, the first that is up wins; the fallback applies when none is up. A list is the
generalisation of `fallback = "any"` toward a named line, and a single name stays a list of one, so the three earlier cases read
as before (a second key naming the backup would have been a second way to say the same thing). Rule states: `active` (the
first), `backup` (a later one carries), `fallback`, `blocking`.

Probing: a restricted uplink that is not carrying is probed every `restricted_probe_interval` (30 s) and in the round it first
becomes usable; while no ordinary uplink is up it is probed like any other. Notices: one when the box has only restricted
uplinks up ("On the restricted uplink", with the number of rules whose traffic passes), one when an ordinary uplink carries
again. Validation: restricted only on an uplink; not with a weight or a priority; at least one uplink that is not restricted;
not for `[ddns]` or `[upnp]`; not with IPv6 (IPv6 is not restricted and would leave by it).

A running connection over the restricted line is left to finish when the fibre comes back: ending it would break a transfer the
company asked for, and the data is already spent.

## How a refusal reaches the client, and the settings file's format

Routing a connection to the block mark makes rule 110 answer "unreachable", which for a forwarded packet is an ICMP error
the kernel sends at a limited rate per destination (`icmp_ratelimit`, `icmp_ratemask`, default types 3, 4, 11 and 12): the first few
attempts are answered and the rest wait for the client's own timeout. So the service's table says the refusal itself: after the
mark is copied to the packet, `ct state new meta mark & mask == block meta l4proto tcp reject with tcp reset` and, for the rest,
`reject with icmp type net-unreachable`, in the prerouting chain (a reset is not rate limited; the ICMP error for UDP still is, which
a reset cannot replace) and, for the box's own connections, in the output chain ahead of the re-route the mark would cause
(a local socket gets the refusal at once). The lines exist only where a block is possible: a pin or a rule with `block`
whose uplinks are down, or a restricted uplink. Rule 110 stays as the backstop. The reject has to be in prerouting: a forwarded
packet whose route is "unreachable" never reaches the forward hook.

The settings file has a `format` number (`SETTINGS_FORMAT`). A file that is not JSON, has another format, or has a key this version
does not know or lacks, is one log line ("written by another version", the key) and the service waits, with the kernel's state as
it is, looking again every 5 s; the render that follows rewrites it. The package's `try-restart` is after the re-render.

## The DNS step and a change that lands while it runs

`systemd.path(5)`: `PathChanged=` fires when a file open for writing is closed (inside a watched directory too), and when a service
the path unit started ends, the monitored paths are looked at again; nothing says that a change that arrived while the
service was running is remembered, and the trigger limit is 200 per 2 s by default (not reached here). A ppp hook's file
that lands after the step has read the directory and before the service ends starts nothing. A boot can do it: the
step writes the DHCP uplink's server, the hook's file for the PPPoE session lands a fraction of a second later, and nobody
runs the step again, on a single-uplink box as much as on a two-uplink one (`uplink-resolv.conf` is fed the same way). Closed
twice: the ppp hooks make a marker last, which the path unit looks for again each time the step has ended and the step takes
away before it reads (so a change during a run starts it again), and the step reads its inputs once more before it exits and goes round again, up to four times,
when they changed under it. The doctor compares the uplinks' own files with the per-uplink file and names the uplink whose
servers it lacks.

## The per-uplink servers file and the sweep

dnsmasq reads `/run/swirlgate/uplink-servers.conf` (`servers-file=`) and has no other upstream. The file is made by
`swirlgate.uplink_dns`, not rendered, so an apply's sweep of `/run/swirlgate` (everything not rendered and not on the keep list in
`apply.Paths.managed`) deleted it on every apply and every package upgrade's re-render; nothing made it again until an uplink's
servers changed. Both it and the service's state file are on the keep list now. Other places checked: the settings file is
written with `fsio.atomic_write` (a rename), so it is never absent between two renders, and a rollback to a configuration
without `[multiwan]` removes it for good (then dnsmasq's config no longer names the servers file either). At boot the render
runs before dnsmasq (`swirlgate-render.service` is `Before=` it), whose `ExecStartPre` runs the DNS step (a file with no
servers yet), and the ppp hook's file and networkd's link state wake `swirlgate-uplink-dns.path`, which runs it again and sends
dnsmasq a SIGHUP. As belts: the DNS step makes the file whenever the rendered dnsmasq config reads it, whatever the settings
file says at that moment; the multiwan module's reload and the unit's start run the step too.

## The box's own name resolution

With one uplink, `swirlgate/ppp_state.py` writes the session's two servers into `/etc/resolv.conf`, as Debian's ppp hook would (and
like it does nothing when `resolvconf` is installed or `systemd-resolved` runs). On a single-uplink box that is right: the session is the
main default. With two uplinks glibc's lookups (apt, ACME, DDNS, list fetches) ask that provider by the main default, which
may be the other uplink, and are not answered. The service therefore owns the file while `[multiwan]` is on: `nameserver
127.0.0.1` (the box's dnsmasq, which asks each learnt server through its own uplink with `server=addr@dev`), the old content
kept in `/var/lib/swirlgate/multiwan/resolv.conf.orig`, put back by the next pass after something wrote it, and restored when the
settings file is gone (`ExecStopPost`, so a rollback undoes it). Only a regular file is touched, and only when a dnsmasq config is
rendered. dnsmasq never reads `/etc/resolv.conf` (`no-resolv` or its own `resolv-file`), so there is no loop; it listens on
`lo` by an explicit `interface=lo`. Without `[multiwan]` nothing here runs and no byte changes.

The second line: the table's `own_subnet` map also holds every learnt resolver (`/32`, skipped when inside a listed subnet), in
the prerouting chain for forwarded queries and in the output chain for the box's own, so anything that still asks a provider's
resolver directly reaches it by that provider's uplink. It is in nft and not an `ip rule` because a rule would lose to the
connection's mark rule (priority 200) for a balanced client, and a connection routed by one uplink while marked for another
fails the reverse-path check.

## What the shaper does on a PPPoE uplink

Read from `packaging/lib/sqm` and `tc-cake(8)`; none of it is a measurement.

* Egress: `cake` on `net.link`, the Ethernet port below the ppp device. The packet has been through conntrack, so `nat`
  works; flow hashing sees the PPPoE session frame (`flow_dissector` reads through it: verify on the box).
* Ingress: `matchall … mirred egress redirect` from the same port to `ifb-<net>`, `cake … ingress wash` there. The frame is
  still PPPoE-encapsulated and has no conntrack entry yet, so `nat` cannot help on download: flows are isolated by the
  addresses they arrive with. Fairness between connections is unaffected; fairness between inside hosts on download is.
* Overhead: the default `conservative` is `overhead 48 atm` (`tc-cake(8)`, "Failsafe Overhead Keywords"). On a fibre
  PPPoE line ATM accounting is wrong: 1514 bytes becomes 33 cells x 53 = 1749 (x1.155), a 66-byte acknowledgement 3 cells = 159
  (x2.4), so the shaped rate is about 13 % under what was set for bulk traffic. A numeric `overhead` never switches ATM on, so
  the script is right for a fibre line when `overhead` is set; the default is only right when nothing is known.
* The cake documentation's recommended keywords for PPPoE (`pppoe-ptm`, `pppoe-vcmux`) are for DSL framings; none
  describes a fibre PPPoE line, where the Ethernet figures apply.
* Not changed: nothing in the script is plainly wrong for PPPoE by the documentation. To measure on the box: per uplink, upload
  and download of a multi-connection test with cake off, with the default, and with an explicit `overhead`; `tc -s qdisc show dev
  <port>` and `ifb-<net>` before and after each; whether the PPPoE port's egress qdisc ever has a backlog under load (if it
  does not, the shaper is not what limits the line).

## PPPoE passwords and the shaper

Two PPPoE logins have two passwords, so with several sessions each has its own file (`/etc/swirlgate/pppoe-<network>.secret`,
`swirlgate pppoe-password --network NAME`, the verb `pppoe-network-password`) and its own unit instance
(`swirlgate-pppoe@<network>.service`, conditioned on its file). `[[sqm.also]]` adds one cake setup per further uplink: a
`sqm-<network>.env` beside the first, one `ifb-<network>` each.

A mark is an uplink's place in the file, so adding or removing an uplink moves the marks of the ones after it: the
connections open at that apply are cut (their replies would be routed by another uplink's mark).

## Per-uplink DNS

`uplink_dns` keeps writing `uplink-resolv.conf` as today. With `[multiwan]` it also writes `uplink-servers.conf`
(`server=<addr>@<device>` per server learned on each uplink) which dnsmasq reads with `servers-file=` in place of
`resolv-file=` (`dnsmasq(8)`: `--servers-file` is re-read on SIGHUP; the uplink-dns service sends it). DHCP servers are
read from networkd's per-link state files, which carry the link; PPPoE servers from the ip-up hook files named by
device. Used only while `[dns] upstream` is empty and DoH is off, exactly as today. With `[dns] upstream` set the
queries are box-originated and follow the main default.

## Every place that says "the uplink"

See the table in the user-facing guide; in short: `[upnp]` needs `network = "<uplink>"` (mappings on that uplink
only; refused otherwise); `[ddns]` already names its uplink and is refused when unnamed among several;
`[canary]` is inside networks only; VPN server rules use every uplink device (already); GeoIP/block feeds/CrowdSec/portscan
are keyed on the zone, which holds all uplinks; Suricata/Zeek watch the networks named in their own sections;
NetFlow's own-network filter lists inside networks; the wait-online drop-in already says `--any`; IPv6: the
delegated prefix comes from one uplink named by its `ipv6` key (refused on two), no NAT66, IPv6 traffic follows that
uplink and stops with it; a pinned network, a rule (including `fallback = "block"` and `domains`) and a restricted uplink do not
cover IPv6, so a client with an IPv6 address from one uplink reaches the internet over it whatever they say; doctor judges each uplink; the Status page shows one card per uplink; the first-login wizard
stays single-uplink.

## Order of work

Design → config and validation → rendering (network, pppoe, firewall, settings) → runtime (state machine, probe, rules,
nft, conntrack, status) → per-uplink DNS → doctor and CLI → docs → console page → pinning UI → status cards.

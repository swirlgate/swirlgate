# Firewall

The firewall is built from **zones**. Every network, VPN interface and IPsec tunnel is in exactly
one zone, and the zone decides what its traffic may do. swirlgate writes one nftables ruleset from
the config; nothing else touches it.

![Firewall → Zones & forwarding](../images/console/firewall.png#gh-light-mode-only)
![Firewall → Zones & forwarding](../images/console/firewall-dark.png#gh-dark-mode-only)

## Zones

```toml
[[zone]]
name = "wan"
input = "drop"       # nothing from the internet reaches the box
forward = "drop"
masquerade = true    # inside networks leave with the box's address

[[zone]]
name = "lan"
input = "accept"     # your devices may reach the console and SSH
forward = "reject"   # but only where a forwarding allows

[[zone]]
name = "guest"
input = "reject"
force_dns = true
```

Each policy is `accept`, `reject` (answer with a refusal, so the device knows at once) or `drop` (say
nothing). `input` is traffic to the box itself, `forward` traffic through it, `output` traffic from it.
Use `drop` towards the internet and `reject` inside, where a quick refusal saves a device waiting for
a timeout.

## Forwardings

Nothing crosses from one zone to another until a `[[forwarding]]` allows it. Replies to an allowed
connection always come back.

```toml
[[forwarding]]
src = "lan"
dest = "wan"     # lan may reach the internet

[[forwarding]]
src = "guest"
dest = "wan"     # so may guest — and nothing else
```

## Rules

A `[[rule]]` is an exception, checked in the order written. A zone whose `input` is `reject` needs
rules for the box's own services, or its devices get no address and no DNS:

```toml
[[rule]]
name = "guest-dhcp-dns"
src = "guest"
proto = "udp"
dest_port = "53,67"
target = "accept"
```

Without `dest` the rule is about traffic to the box; with `dest` it is about traffic through it.
`src_ip` and `dest_ip` narrow it to addresses.

### Time rules

`start_time`, `stop_time` and `weekdays` make a rule match only part of the day, on the box's clock:

```toml
[[rule]]
name = "kids-night"
src = "lan"
dest = "wan"
src_ip = "192.168.10.64/28"
start_time = "22:00"
stop_time = "07:00"      # a start later than the stop crosses midnight
weekdays = ["sun", "mon", "tue", "wed", "thu"]
target = "reject"
```

## Port forwarding

A `[[redirect]]` sends connections that arrive for a port of the box to a machine inside:

```toml
[[redirect]]
name = "camera-https"
proto = "tcp"
src_dport = "8443"
dest_ip = "192.168.30.50"
dest_port = "443"
```

`src` is the zone they arrive from, `wan` unless you say otherwise.

## DNS forcing

`force_dns = true` on a zone sends every plain DNS query from it (port 53) to the box's own resolver,
whatever server the device asked, and rejects DNS over TLS (port 853) out of the zone. The block
lists then apply to devices that set their own DNS. DNS over HTTPS looks like any HTTPS and cannot be
told apart by port; that is what `block_doh` is for.

## Blocking encrypted DNS (DoH)

A device with its own encrypted DNS — a browser's "secure DNS", Android's "private DNS", an app with
a resolver built in — never asks the box, so the block lists do not apply to it. Suricata shows it as
an alert such as *ET INFO Observed Google DNS over HTTPS Domain*. `block_doh = true` on a zone (the
**Block DoH** box on **Firewall → Zones & forwarding**) refuses the big public resolvers (Google, Cloudflare,
Quad9, OpenDNS, AdGuard, CleanBrowsing, Mullvad, NextDNS, Control D and a few more):

- their names answer NXDOMAIN on the box's DNS, together with the names that tell Firefox and iCloud
  Private Relay to use the network's DNS instead;
- 443 (TCP and UDP) to their addresses and 853 (DNS over TLS and QUIC) to anywhere are rejected on
  the way out of the zone, with a reset, so the device falls back at once to the DNS it got from
  DHCP — the box's.

```toml
[[zone]]
name = "lan"
force_dns = true
block_doh = true
```

The names are refused in the box's one DNS service, so for every network it serves; the address
rules are per zone. The box's own encrypted upstream ([DNS](dns.md)) is not affected: it is the box's
own traffic, not forwarded. A private or self-hosted DoH server is not on the list.

## Quarantine

A device cut off by its MAC address: nothing it sends is forwarded, only DHCP reaches the box, and
nothing reaches it but the box's DHCP replies and ARP (also what the box would route to it from another
network or the internet, and what the box itself sends). This holds **also between the box's own LAN ports**: when a network bridges two or more of the box's
ports (`ports = ["lan1", "lan2", "lan3"]`), a quarantined device on one port cannot reach the devices
on the others either. The **Firewall → Quarantine** page adds and releases them. A MAC block feed's
devices are treated the same way. A device on a switch or access point behind one of the box's ports still
reaches its neighbours there: see [What isolation can and cannot cut](#what-isolation-can-and-cannot-cut).

```toml
[[quarantine]]
mac = "02:00:00:00:66:01"
name = "old-camera"
note = "phones home to an unknown server"
```

## Block feeds and countries

A `[[block_feed]]` is a list of addresses fetched from a URL on a schedule and dropped in both
directions, without an apply (**Firewall → Block feeds**; the *Add a feed* form opens with its arrow).
`[geoip]` drops whole countries (**Firewall → Block countries**, [Block countries](geoip.md)).
[CrowdSec](crowdsec.md) adds addresses that attack the box, and those of the community list.

An apply that replaces the ruleset refills the feed and country sets from the copies the box keeps on disk, in
the same step (a download that fails keeps the last good copy). Unlike the timed actions (below), nothing of the
kernel's earlier content is carried over: a feed whose copy on disk cannot be read at that moment comes back
**empty**, and every feed does when the list of feeds rendered with the ruleset cannot be read. The feeds' timer
refills the sets from the copies every minute, so they are back once the copies can be read again, or after the
next download that works (`sudo swirlgate-priv blockfeed-update` fetches every feed now). **Firewall → Block feeds** shows each feed's
entries and last error.

![Firewall → Block feeds](../images/console/feeds.png#gh-light-mode-only)
![Firewall → Block feeds](../images/console/feeds-dark.png#gh-dark-mode-only)

## Timed actions

![Firewall → Actions](../images/console/actions.png#gh-light-mode-only)
![Firewall → Actions](../images/console/actions-dark.png#gh-dark-mode-only)

A timed action blocks an address or isolates a device **for a while**, 1 minute to 24 hours, and then
ends by itself. It is not configuration: it takes effect at once, with no apply, and it never changes
`swirlgate.toml`.

- **Block an address** drops an IPv4 or IPv6 address (or a prefix no wider than /16, IPv6 /32) in
  both directions, the same places a block feed's list is dropped.
- **Isolate a device** treats a MAC address like a quarantine entry: it keeps its DHCP lease and
  nothing else. Nothing it sends is forwarded, and nothing reaches it, in either direction: not from
  the devices on the box's other bridged LAN ports, not what the box routes to it (the replies of a
  connection it had open, a port forwarding, another network), not the box's own traffic. Only the
  box's DHCP replies and its ARP still reach it. By MAC, so an address the device takes later changes
  nothing. Open connections stop at once in both directions.

The time is kept by the kernel, so an action ends on time even if every swirlgate process has died.
A running action **survives an apply and a reboot** until its time is up: the apply and the boot
put it back with the time it has left. Nothing lasts longer than 24 hours; for something permanent
use a quarantine or a block feed.

![Firewall → Actions](../images/console/actions.png#gh-light-mode-only)
![Firewall → Actions](../images/console/actions-dark.png#gh-dark-mode-only)

**Firewall → Actions** lists what is *Running* (the target, a device name when the address or MAC is a
lease or a static lease, the time left, who started it and why), adds one (what, address or MAC,
10 minutes to 24 hours, a reason) and shows the last 50 that *Ended* and how: expired, or released by
someone. *Release* ends one now. Only administrators add and release; viewers see the tables. A name
a device announced itself is marked as the device's own word. The page does not refresh by itself.

The **Status** page says "N timed actions running" and links here while there are any. Two
shortcuts start one without typing: **Isolate 30 min** on a device in **Network → DHCP**'s leases, and
**Block 30 min** on an alert in **Add-ons → Suricata** (on the address that is not one of the box's
own networks; no button when both are inside).

**Protected targets.** An address or prefix in `[actions] protected` is never blocked by an action, and a MAC
address in it is never isolated (list a device's address and its MAC to cover both), and neither are the box's own
addresses and ports and loopback.
The list is configuration, so it is staged like any other edit (the form at the bottom of the
Actions page, one value per line) and applied; a target inside a protected prefix is protected from a block too.
The page refuses a protected target with a message and has no way around it. An administrator who
needs one anyway uses `--force` on the command line.

**The brain's own host.** With a [brain](brain.md) paired, its address (`[brain] address`) and its network
card are never blocked or isolated by an action, not even with `--force`, and a `[[quarantine]]` or a MAC block
feed cannot cut it off either: an isolated device also loses what the box sends towards it, so the brain would
be silenced both ways. Its network card is the MAC it paired from (the firewall records it when the pairing
succeeds), `[brain] wake_mac`, and on a direct link whatever is on that cable. To take the brain out, switch it
offline or unpair it on **Add-ons → Brain**.

```toml
[actions]
protected = ["192.0.2.10", "198.51.100.0/24", "02:00:00:00:00:01"]
```

**Testers.** Beside it, `[actions] testers` names the hosts you allow to test the network (a
scanner, a penetration-testing machine): addresses, MACs or prefixes of at most /24. A person can
still act on them; the [brain](brain.md#testers-and-attacks-on-protected-hosts) reports their
alerts and never blocks or isolates them.

From a shell on the box (as root, with no apply either):

```sh
swirlgate action list
swirlgate action block 203.0.113.9 --minutes 30 --reason "scanning the web server"
swirlgate action isolate 02:00:00:00:00:02 --minutes 240
swirlgate action release 3
```

Adding and releasing an action writes an audit line with who did it, and sends a notification of
the `actions` class ([Notifications](notifications.md)): a `warn` when one starts ("Blocked
203.0.113.9 for 30 min", with who and why; `urgent` when the brain started it), an `info` when a
person releases one. An action that
runs out says nothing.

**How it holds, and its limits.** The routing firewall (`table inet swirlgate`) drops what an isolated
or quarantined MAC sends. What goes *to* it is dropped where the frame is finished and its destination
MAC is known: on a network that bridges two or more of the box's ports, in a second table (`table
bridge swirlgate`), which also drops traffic between the bridged ports in both directions; on a
network on one port (or VLAN), in an `egress` chain of that port (`table netdev swirlgate`).

The
egress chains are loaded with the ruleset: an apply that changes the ruleset replaces it, puts every
chain back and refills the isolation and block-feed sets in one step, so there is no moment with the new
ruleset and without them; and they are loaded when a network device appears or is renamed (a udev rule),
before the network brings the link up.

A device that goes away while that step is being loaded (a VLAN
deleted during an apply) makes the kernel refuse the whole step, which changes nothing: the box looks again
and loads it again without that device, up to four times. Only a refusal for another reason (or a device
that keeps coming and going) loads it in parts, and even then the new ruleset never comes up with empty
sets: the ruleset with every refilled set first, the egress chains a few milliseconds after. The apply then
answers `reload failed: … loaded in steps` and the change stays waiting for confirmation, so you see it.

If the console's database cannot be read at that moment (another program holds it, or it is damaged), the
sets keep the isolations and blocks the kernel held, with the time each had left, and the apply fails and
says so; the hourly doctor watch loads the ledger into the sets again once it can be read and tells you.

An apply that changes nothing in the ruleset leaves the chains and
their record alone.

A chain is tied to the
device itself, not to its name: when a device goes away (a VLAN or a USB NIC removed, a virtual device
made again) the kernel keeps its chain without a device and does not tie it to a new device of the
same name, so the udev rule makes that chain again for the new device. A renamed device keeps its chain until a
new device takes its old name; then the chain moves to the new one, and the renamed device (no network of the
configuration any more: no address, no route) has none.

Whatever starts, releases
or restores an isolation writes every table in one step; `swirlgate doctor` (`actions-sync`) fails if
they ever disagree, if the sets differ from the ledger of running actions (or the ledger cannot be read), or
if a port of a single-port network has no egress chain or one that is not bound
to that very device (it names the device; `sudo python3 -m swirlgate.egress attach` makes the chain
again), and the hourly doctor watch tells you when that check starts failing. There is no
minute-by-minute repair behind it on purpose: a repair that ran silently would hide why the udev rule
did not do its job.

At boot the running
actions are back in their sets before the network brings up a bridge or a link (the ruleset and the
ledger both load before `network-pre.target`), so an isolated device is never forwarded for a moment
after a reboot.

On a single-port network, something on the box itself that sends to an isolated device
gets an error instead of silence: `ping` from the box prints *sendmsg: No buffer space available*
(`ENOBUFS`), because the kernel tells the box's own sender that its packet was dropped on the way out. That
is the isolation working, not a full buffer. What it cannot do:

- A device behind a **separate switch** (one cable from a box port to an unmanaged switch) still
  reaches its neighbours on that switch: their traffic never reaches the box (see
  [What isolation can and cannot cut](#what-isolation-can-and-cannot-cut)).
- **ARP towards the box.** ARP is not IP, so the IP rules never see it. On a network that bridges two or more
  of the box's ports, the ARP an isolated or quarantined device sends to the box itself is dropped (`table
  bridge swirlgate`, chain `input`; each drop rule has a counter, so `sudo nft list chain bridge swirlgate input`
  shows that it bites); on a **single-port network** the box still hears it.

    When an isolation
  starts, or an apply adds a MAC to `[[quarantine]]`, the box also forgets every neighbour entry that points at that MAC and asks again: a device that
  answered ARP for another device's address (an impersonator) would otherwise keep the box sending that
  address's traffic to the isolated MAC, where it is dropped — the other device then looks cut off too. On a
  single-port network an impersonator that keeps answering can win that question again; on a bridge it cannot.
  The same goes for the [brain](brain.md#the-brain-on-a-lan-link) on a `lan` link.

- **Block an address** acts only on traffic through the box: an inside address blocked by an action
  still reaches the devices on the box's other bridged ports. To cut off a device inside, isolate its
  MAC.
- **Broadcast and multicast** the box sends to a whole network (DHCP and ARP broadcasts, the mDNS
  reflector when it is on) are not addressed to the device, so it still hears them; so are the
  broadcasts of its neighbours on the same bridge.

## What isolation can and cannot cut

An isolation (a timed action) and a `[[quarantine]]` act on **traffic that passes through this box**. That
is a lot, but it is not everything a device on your network can do.

**Cut:** everything the device sends through the box and everything the box would deliver to it: the
internet, DNS and the console (only the box's DHCP replies and ARP still pass), the device's way to your other
networks and VLANs, and, on a network that bridges two or more of the box's own ports, the traffic between
those ports in both directions.
On such a bridge its ARP to the box is dropped too, so it cannot keep the box's neighbour entry for another
device's address on its own MAC (see the list above for a single-port network).

**Not cut, and not seen:** traffic between two devices on the **same switch or access point behind one port
of the box**. Those frames go from one device to the other inside that switch; they never reach the box, so
the box can neither drop them nor inspect them. An infected device on such a segment can still reach every
neighbour on it while it is isolated.

**The same limit holds for detection.** Suricata and Zeek read what crosses the box's networks, each
network at its device. Traffic between two of the box's own ports on one bridge does cross the bridge
device: Suricata in its default `ids` mode sees it (measured), in `ips` mode it does not (only routed
traffic is queued), see [Suricata](suricata.md). A device that scans or attacks its neighbours behind the
same external switch or access point produces nothing the box or the [brain](brain.md) can see; only what
it sends through the box shows up.
And the box sees network behaviour, never what happens on a device's own disk: a device that is compromised
but quiet on the network looks like any other.

**What to do about it:**

- **Put devices on the box's own ports.** On a network that bridges several of the box's ports, the box
  stands between them, and an isolation cuts the device off from the others
  ([Several ports as one switch](networks.md#several-ports-as-one-switch-bridge)).
- **Split the network** into separate networks by trust (IoT, guest, work), each on its own port or
  [VLAN](networks.md#vlans), in their own [zones](#zones). Traffic between them goes through the box: it is
  filtered by your rules, seen by Suricata and Zeek, and cut by an isolation.
- **Client isolation on your access point** (often called AP or client isolation) stops Wi-Fi clients from
  talking to each other directly. swirlgate does not manage access points: turn it on in the access point's
  own settings. With it on, Wi-Fi clients reach each other only through the box.

## Anti-spoofing

Every network drops packets whose source address would not be routed back out of that network
(strict reverse path, IPv4 and IPv6). Turn it off with `antispoof = false` on a network only for
asymmetric routing you know about.

## Check it

The **Firewall** pages show zones, rules, forwards, the quarantine and the timed actions. `swirlgate render` prints the
nftables ruleset itself.

# Firewall

The firewall is built from **zones**. Every network, VPN interface and IPsec tunnel is in exactly
one zone, and the zone decides what its traffic may do. Swirlgate writes one nftables ruleset from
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

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>A guest network still sees device names</strong></p>

The box's DNS answers the name of a device on any network to a client on any other network, and the address of
a device back to its name. A zone that cannot reach your other networks can still ask what is on them. There is
no setting to keep names inside their own network in this release: see
[Device names are answered on every network](dns.md#device-names-are-answered-on-every-network).

</div>

In the console, **Firewall → Zones & forwarding** lists the zones (a zone's policies are edited in its row,
**Add a zone** makes a new one). Changes are staged like any other and
take effect with the next apply.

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

In the console, **Firewall → Zones & forwarding** has the forwardings as a table with one row per source zone
and one column per destination: tick a box to open that path, untick it to close it. **Save forwardings**
replaces the whole set at once. Traffic inside one zone is not in the table; it is the zone's own `forward`
policy.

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

In the console (Firewall → Rules) the rule's name in the table opens the same form as **Add a rule**, filled
in; **Save** replaces the rule where it stands, so its place in the list, which decides which rule answers
first, does not change. The rule can be renamed. The change is staged like any other, and a value the add form
would refuse is refused with the same message. If the rule was changed or removed in another tab after the form
was opened, the save is refused and says so: open the rule again from the list.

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

In the console (Firewall → Port forwards) the name in the table opens the add form, filled in; **Save**
replaces the forwarding where it stands and may rename it. A save from a form that is out of date is refused,
as for rules.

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
on the others either. The **Firewall → Blocking → Quarantine** page adds and releases them. A MAC block feed's
devices are treated the same way. A device on a switch or access point behind one of the box's ports still
reaches its neighbours there: see [What isolation can and cannot cut](#what-isolation-can-and-cannot-cut).

On that page the device's name opens its form, filled in, for the name and the note; **Save** changes the entry
where it stands, staged like any other change, and a save from a form that is out of date is refused. The MAC
address stays: to cut off another device, release this one and quarantine that one.

```toml
[[quarantine]]
mac = "02:00:00:00:66:01"
name = "old-camera"
note = "phones home to an unknown server"
```

## Block feeds and countries

A `[[block_feed]]` is a list of addresses fetched from a URL on a schedule and dropped in both
directions, without an apply (**Firewall → Blocking → Block feeds**; the *Add a feed* form opens with its arrow).
`[geoip]` drops whole countries (**Firewall → Blocking → Block countries**, [Block countries](geoip.md)).
[CrowdSec](crowdsec.md) adds addresses that attack the box, and those of the community list.

In the console the feed's name in the table opens the add form, filled in; **Save** replaces the feed where it
stands and may rename it, staged like any other change. A renamed feed, like a new one, starts empty until it
has been fetched. A feed whose URL or kind changed is fetched within a minute of the Apply, whatever its `every`
says; if that download fails, a changed URL keeps the old list and the page shows the error. A name another feed already has is refused, and so is a save from a form that is out of date.

A feed server that takes the connection and does not answer costs a minute, no more: the other feeds are fetched in the
same run or a minute later, and the silent one is asked again when its `every` has passed. The page shows its error.

An apply that replaces the ruleset refills the feed and country sets from the copies the box keeps on disk, in
the same step (a download that fails keeps the last good copy). Unlike the timed actions (below), nothing of the
kernel's earlier content is carried over: a feed whose copy on disk cannot be read at that moment comes back
**empty**, and every feed does when the list of feeds rendered with the ruleset cannot be read. The feeds' timer
refills the sets from the copies every minute, so they are back once the copies can be read again, or after the
next download that works (`sudo swirlgate-priv blockfeed-update` fetches every feed now). **Firewall → Blocking → Block feeds** shows each feed's
last update, entries and last error, and marks as *late* one that is on and has not updated for longer than twice its
`every`; `swirlgate doctor` warns about the same feed in its `sources` line.

### A feed behind a sign-in

A list that wants a user and a password, or a token, gets `auth` in the config and its credential on the box:

```toml
[[block_feed]]
name = "vendor"
url = "https://lists.example/drop.txt"
auth = "basic"          # user and password; "bearer" for a token
```

Apply, then store the credential. The command asks for it without showing it, or reads one line from standard input:

```
sudo swirlgate block-feed-secret vendor
```

The line is `user:password` for `basic` and the token alone for `bearer`. The feed is fetched with it within a
minute, and again within a minute when you store another one. Until one is stored the feed is not fetched: its last
good list stays, the page says *no credential stored* and so does `swirlgate doctor`.

- The credential is in `/etc/swirlgate/sources/block_feed/<name>.secret` (root and the group `swirlgate`, 0640), never in
  `swirlgate.toml`, the history, a log line or a page. `swirlgate backup` carries it.
- It is sent to the feed's own server only: after a redirect to another host, port or scheme the request goes on without it.
- `auth` is refused with a user name in `url` (one of the two has to go) and with an `http://` address, where the
  credential would cross the network in the clear.
- It is removed when a confirmed config no longer has the feed, or its `auth`. A renamed feed needs it stored again.

`auth` is set in the config file; the console's form leaves it as it is.

![Firewall → Blocking → Block feeds](../images/console/feeds.png#gh-light-mode-only)
![Firewall → Blocking → Block feeds](../images/console/feeds-dark.png#gh-dark-mode-only)

## Timed actions

![Firewall → Actions](../images/console/actions.png#gh-light-mode-only)
![Firewall → Actions](../images/console/actions-dark.png#gh-dark-mode-only)

A timed action blocks an address, closes one path or isolates a device **for a while**, 1 minute to 24 hours, and then
ends by itself. It is not configuration: it takes effect at once, with no apply, and it never changes
`swirlgate.toml`.

- **Block an address** drops an IPv4 or IPv6 address (or a prefix no wider than /16, IPv6 /32) in
  both directions, the same places a block feed's list is dropped.
- **Block one path** (a pair) takes one inside address and one outside address (or an outside prefix, with the
  same limit) and drops only what goes between the two through the box, in both directions, open connections
  included. Everything else of the device goes on, and other devices still reach the outside address. The inside
  address must be in a network behind the box and the outside one must not be. A pair is tied to the device's
  address: a device that takes another address, or that also uses an IPv6 address, is not covered there. When that
  matters, isolate the device, which goes by its MAC. A pair that a running block of the outside address, or a
  running isolation of the device, covers already is refused, and the message names that action.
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

**Lengthen** beside an action you started yourself lets it run longer: for the time you pick, counted from now. It never
shortens one (that is **Release**), and the action's whole length, what has passed included, stays within 24 hours. The
target is never let through in between. The list then says who lengthened it and until when it runs, the audit trail has a
row `action.extend` with the old and the new end, and a notification says how long it runs from now. The brain can
lengthen only its own actions, within `[brain] max_action_minutes` for the whole length. After a restart of the box a
lengthened action comes back with the time it had left, like any other.

The time left is counted on the box's own steady clock (its uptime), not on the date and time it shows. It is the clock
the kernel's own timeouts run on, which stands still while the box is suspended, so the ledger and the kernel's set cannot
drift apart over a suspend. At every
look at the list (an add, a release, a look every minute while an action runs, one more when the box stops, which the
shutdown itself triggers by stopping the unit that put the actions back at boot, and the hourly check) the seconds each action has left are written down, and later what has passed since is taken from the
uptime of the same boot. A clock that is set wrong for a while and then corrected, in either direction, therefore ends
nothing early and keeps nothing alive. At boot an action comes back with the time it had left at the last look, whatever the clock shows: after a
clean shutdown nothing that had ended comes back, and after a power cut an action has the time the box was off, plus up
to a minute since the last look, more than it would have had until the first look at which the clock is set. The count runs again from the moment the actions are put back (the first look of a boot is made then). The
time the box was switched off counts too, once the clock can be believed: at the first look of the boot at which the clock
has been set by a time source (the look every minute, or the one made as the box stops), the time since the last look before the shutdown that nothing
counted is taken off each action that was running then, once, and an action whose time is used up ends. If the clock had
not been set by a time source at that last look, or is not set in this boot (no uplink, so no time source is reachable), nothing is taken off and the
action lasts longer, never shorter: by the whole time the box was down, a plain reboot's ten to twenty seconds
included. The same holds when the clock of the last looks cannot be believed: a look counts
only if a time source had set the clock at it and at the look before it in the same boot, and the clock moved like the
box's steady clock between them (within 5 seconds). So a boot with a single look takes nothing off. Two looks that both
showed a synchronised clock and disagree mean the clock was set by hand, or jumped with its host, while it still showed
as synchronised: it is wrong from then on and agrees with itself, so none of that boot's looks is carried, whatever
comes later, and the action lasts longer. A time source that corrects a wrong clock after boot (the earlier look was not
synchronised) is the ordinary case and spoils nothing. A clock a time source has set to a wrong time is not defended against. An
action whose end a look saw stays ended whatever the clock says. The look is filed under the action's number *and* its
start time, so a record about an earlier action 1 (a database that was made again, an action taken back after nft
refused it) is never read as another action 1. `swirlgate action list`, the Actions page, the brain's tools and
`swirlgate doctor` read the running actions and the time they have left the same way the reload does, so a box that
boots with its clock in the past does not list an ended action as running for years.
Until a look has named an action, `swirlgate action list` writes its time as `up to 28m41s left`: the most it can have
(what its own end on the box's clock leaves, at most its whole length), not a count.
When the box boots, the sets are empty and the kernel has nothing to say, so an action no look names is put back with
what its own dates leave (its end on the date and time the box shows now, at most its length), and not at all when that
date says it is over; an action a look names comes back with the time it had left then, as before. The next look takes the
kernel's time from there. The time each look writes down keeps its fraction of a second, so the list does not run ahead
of the kernel's own timeout over the minutes an action lasts.
An action that the look's record does not name (the record was lost, is unreadable or belongs to another action)
shows its whole length, never more: neither the date and time nor another row's date is believed about it, so a row dated in
the future (made while the clock was set ahead, or the clock was set back since) changes nothing about any other row, and
an action you start while the clock is wrong counts down from its own start like any other. No look ends it. The
kernel is asked instead: the look every minute asks it when (and only when) such an action is running, the package's
upgrade makes one look as soon as the new code is in place (an action an older version started has no record), and the
hourly check asks it too. An element its set holds gives the action the time the kernel says it has left, and an action
whose element the set no longer holds (or whose target a newer action owns) is over. `swirlgate doctor` does not excuse the
missing address of such an action as "just started": it reports it. `swirlgate action release` lifts what the kernel's set still holds, whatever the
ledger counts, unless a running action of the same target owns the element; it answers "already ended by itself" only
when the set has let go as well.

![Firewall → Actions](../images/console/actions.png#gh-light-mode-only)
![Firewall → Actions](../images/console/actions-dark.png#gh-dark-mode-only)

**Firewall → Actions** lists what is *Running* (the target, a device name when the address or MAC is a
lease or a static lease, the time left, who started it and why), adds one (what, address or MAC,
10 minutes to 24 hours, a reason; a path has its own form with the two addresses) and shows the last 50 that *Ended* and how: expired, or released by
someone. *Release* ends one now. Only administrators add and release; viewers see the tables. A name
a device announced itself is marked as the device's own word. The page does not refresh by itself.

The **Status** page says "N timed actions running" and links here while there are any. Two
shortcuts start one without typing: **Isolate 30 min** on a device in **Network → Names → DHCP**'s leases, and
**Block 30 min** on an alert in **Add-ons → Suricata** (on the address that is not one of the box's
own networks; no button when both are inside).

**Protected targets.** Addresses, prefixes and MAC addresses in `[actions] protected` are never
blocked or isolated by an action, and neither are the box's own addresses and ports and loopback.
A path is refused when either of its ends is one of them.
The list is configuration, so it is staged like any other edit (the form at the bottom of the
Actions page, one value per line) and applied; a target inside a protected prefix is protected too.
The page refuses a protected target with a message and has no way around it. An administrator who
needs one anyway uses `--force` on the command line. The list is read from the confirmed configuration and from
a change that is applied and waits for its confirmation: a host you add is protected from the apply on, a host you
remove stays protected until you confirm, and a rollback takes back what was only on trial.

A host added to the list while an action against it is running is released when you confirm the change, with *released by
[actions] protected* in the ended list. Not at the apply: a release cannot be taken back, and the change may still be
rolled back. To let the device out before that, use *Release*. A device the list protects only by an address, and whose
address the firewall does not know at that moment, stays isolated; list its MAC as well. What could not be released at
the confirm is tried again at the hourly check and at a boot.

A protected host is spared by either half of its identity. An address or prefix on the list also protects the
device that holds it: an isolation of a MAC is refused when the firewall's own tables (the DHCP leases, the
`[[host]]` entries and the neighbour table) tie that MAC to an address inside a protected address or prefix. A MAC on
the list protects the addresses the same tables give it: a block of such an address, or of a prefix that covers
it, is refused. When the list holds an address or prefix and the firewall knows no address at all for the MAC
it is asked to isolate (no lease, no `[[host]]` entry, not in the neighbour table), it cannot show that the
device is not a protected one and refuses: *no address of this device is known … nothing was started*.
The brain is told the same sentence; isolate the device once the box has seen it on the network, or use
`--force`. With only MACs on the list there is nothing to look up, and an unknown MAC is isolated.

```toml
[actions]
protected = ["192.0.2.10", "198.51.100.0/24", "02:00:00:00:00:01"]
```

**Testers.** Beside it, `[actions] testers` names the hosts you allow to test the network (a
scanner, a penetration-testing machine): addresses, MACs or prefixes of at most /24. A person can
still act on them; the [brain](brain-defense.md#testers-and-attacks-on-protected-hosts) reports their
alerts and never blocks or isolates them.

From a shell on the box (as root, with no apply either):

```sh
swirlgate action list
swirlgate action block 203.0.113.9 --minutes 30 --reason "scanning the web server"
swirlgate action pair 192.0.2.10 203.0.113.9 --minutes 30 --reason "uploads to an unknown host"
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
after a reboot. The box may boot with its clock far in the past (no battery, no time sync yet), so the ledger keeps
the time each running action had left at the last look (see above): an action that had ended is never put back, and
one that was still running comes back for the time it had left then, at most. On a boot that could not use the config
in `/etc` (the [boot fallback](updates.md#a-config-from-an-earlier-release)) the ruleset is locked until the fallback
config is activated, which loads the sets from the ledger in the same step: the running actions are in force there too. The first look of the boot is made right after that step, so
`swirlgate action list` counts down from the start of that boot and agrees with the kernel's sets. When the box is
locked (no config could be activated, nothing is enforced), `swirlgate action list` says so in its first line: the
actions are not in force until the box is repaired, and the time shown is what will be put back.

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
  talking to each other directly. Swirlgate does not manage access points: turn it on in the access point's
  own settings. With it on, Wi-Fi clients reach each other only through the box.

## Anti-spoofing

Every network drops packets whose source address would not be routed back out of that network
(strict reverse path, IPv4 and IPv6). Turn it off with `antispoof = false` on a network only for
asymmetric routing you know about.

## Check it

The **Firewall** pages show zones, rules, forwards, the quarantine and the timed actions. `swirlgate render` prints the
nftables ruleset itself.

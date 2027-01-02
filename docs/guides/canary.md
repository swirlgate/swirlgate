# Canary: a decoy address and decoy ports (`[canary]`)

A canary is an address, some ports or both that no device on your network has a reason to touch. When something
does touch one, the firewall logs it with the sender's address and MAC, the console records a hit, and the
notification channels get one message. A touch is close to a certain sign: a device that sweeps the network, a
scanner, a worm, a compromised machine looking around.

It is built in, not an add-on: it needs no package, and it is off until you set it up. Nothing listens: the firewall
only logs, and the policy that answered the packet before answers it still, so a closed port stays closed in the way
the zone says and an address nobody holds stays silent.

<br>

## Set it up


![Firewall → Blocking → Canary: the decoy address and ports](../images/console/canary.png#gh-light-mode-only)
![Firewall → Blocking → Canary: the decoy address and ports](../images/console/canary-dark.png#gh-dark-mode-only)

In the console, open **Firewall → Blocking → Canary**. The form has the decoy address, the TCP and UDP ports (`23,5000-5010`) and the networks that carry the
ports; the networks that have devices behind them are listed with their range, DHCP pool and static leases, so you can
pick an address outside them. Save stages the section like any other change: it shows on **Changes** and is applied
with Apply and Confirm. Whatever the box refuses (see [What the box refuses](#what-the-box-refuses)) comes back above
the form with what you typed kept. **Turn off**, or saving an empty form, removes the section.

The form also has the [decoy ports towards the internet](#decoy-ports-towards-the-internet).

The page says which state the canary is in: off, staged and waiting for Apply, on, or its removal staged;
the latest hits are below.

The same in the configuration file:

```toml
[canary]
address = "192.168.10.250"       # unused, inside one of your networks
tcp_ports = "23,3389"            # on the box's own address, in each of the networks below
udp_ports = "1900"
networks = ["lan"]
```

All keys are optional, but the section needs an address or ports; `networks` is for `tcp_ports` and `udp_ports`. Remove the
section to switch it off. It is IPv4 only. The keys are in
[Configuration](../reference/configuration.md#canary).

<br>

## What it catches, and what it does not

It catches a device that **sweeps or probes**. That is how most scanning, worms and ransomware that look for the next
machine to infect behave: they walk the addresses of the network or try ports one after another, and sooner or
later one is yours.

It does **not** catch a careful attacker who only talks to the real hosts, or a device that knows which
addresses are in use. A decoy proves nothing about a network that nobody sweeps, and it is no substitute for
[Suricata](suricata.md) or [CrowdSec](crowdsec.md): it complements them with a signal that has almost no false alarms.

Choosing an address and ports that nobody uses is your job, and it matters: a decoy that a device really uses
reports that device as an intruder, again and again. Pick an address outside the DHCP pool that no one has set by
hand (the last addresses of the network are a common choice), and ports that nothing on your network speaks.

<br>

## How a touch is seen

| Touch | Where it is seen | Needs |
|---|---|---|
| A device on the decoy address's own network asks who has it (ARP), which every device does before it sends anything to an address on its network: a ping, a connect, an ARP sweep | `table arp swirlgate` | the address |
| A device on another network sends to the decoy address through the box | the `forward` chain | the address |
| A new connection or datagram to a decoy port on the box's own address | the zone's `input` chain | the ports |

The firewall's main tables do not see ARP, so the address has a table of its own, loaded from
`/run/swirlgate/nftables-canary.nft` and removed again at the next Apply when you take the address out. A decoy
address that nothing answers for is never *sent to* by a device on the same network: only the who-has is visible,
which is why the ARP rule is the one that makes a sweep show up.

The three rules have no verdict, so the traffic goes on to be answered as before. Each logs with its own prefix
(`swirlgate-canary-arp`, `-address`, `-port`) at most 6 lines a minute (10 at once) per source and 20 a second for
everyone together, so a sweep or a flood cannot fill the journal. The internet side has the same limit per source and a
[lower one](#decoy-ports-towards-the-internet) for everyone together.

<br>

## Decoy ports towards the internet

```toml
[canary]
wan_tcp_ports = "23,3389"        # on the box's own address on every uplink
```

These are ports you offer to nobody on the internet. A connection attempt to one of them on an uplink is logged, and
with the [CrowdSec](crowdsec.md) add-on on, its source is **banned** for [`ban`](crowdsec.md#ban): it can then start no
connection to the box or through its port forwards. The bans are on the **CrowdSec** page, scenario
`swirlgate/wan-canary`. Without CrowdSec the hits are recorded and nothing is banned; `doctor` says so.

**What counts.** Only a TCP SYN, the first packet of a connection. UDP is never watched here, and a late reply or a
SYN+ACK is not a touch. One SYN is enough. **A source address can be forged**, and no decoy can tell: there is nothing
listening to complete a connection with. So someone can have an address banned that never tried. What that costs is
limited: a ban drops only connections the banned address *starts*, so replies to what this box and your networks open
still arrive, and it ends by itself.

**Not together with `outbound = true`.** With [`[crowdsec] outbound = true`](crowdsec.md#outbound) the box and your
networks cannot reach a banned address either, so a few forged packets could cut them off from any server they use. The
two settings are refused together: turn `outbound` off, or take `wan_tcp_ports` out.

**How many bans there can be.** Each logged attempt is one ban, and all internet sources together are logged at most
once a second (20 at once). So someone who forges a new source with every packet causes at most 3,600 bans an hour, and
no more are live than `ban` has seconds, plus 20: about 14,400 with the default `4h`. Shorten `ban` to lower that. While
such a flood lasts, most real attempts are not logged and so not banned. The box also remembers at most 65,535 sources
for ten minutes; when that is full, a new source is neither logged nor banned until older ones are forgotten.

**Never banned:**

- private and reserved source addresses (RFC 1918, `100.64.0.0/10`, loopback, link-local, multicast), so a router in
  front of this box, or its network, is not banned; the hit is still recorded;
- the box's own addresses, the gateways and the DNS servers of its uplinks: those written in the configuration, and
  those learnt by DHCP or PPPoE as they were at the last Apply. After the provider hands out a new one, Apply once to
  cover it;
- the other addresses the configuration names: the `ip` of each [DNS over HTTPS](dns.md) server,
  `[multiwan] probe_targets`, and the WireGuard endpoints and IPsec peers written as an address. A peer written as a
  host name is not in this list, nor are the name servers a resolver of your own ([Unbound](unbound.md)) asks;
- your inside and WireGuard networks and [`[crowdsec] allow`](crowdsec.md#allow). Put the addresses you administer the
  box from there.

**Hits, and no notifications.** The internet tries common ports all day and nobody can act on each try, so a touch from
the internet **never sends a notification**. All internet sources are summed into at most **one row a day** on
**Firewall → Blocking → Canary** and in the audit log: how many sources, how many attempts, which ports, and the first few addresses.
The first touch after you set the key writes a row at once; after that the next row comes a day later at the earliest
and covers everything since the one before. In between, the page says how many attempts and sources are waiting
for it. The attempts counted are the logged ones, which the [rate limits](#how-a-touch-is-seen) cap. The table
shows the latest five of these rows next to the inside hits, which they cannot push off the page. The bans themselves are on the CrowdSec page.

The decoy **address** has no internet side.

<br>

## What the box refuses

`swirlgate validate` and the console refuse a section that would make a decoy something real:

- an internet-side port that the box serves on an uplink's zone (the list below, the port-mapping engine's port, or a
  rule that accepts every port from that zone without naming a source), `wan_tcp_ports` on a box with no uplink, and
  `wan_tcp_ports` together with `[crowdsec] outbound = true`. The
  port-mapping engine never gives a decoy port to a device;
- an address that is not inside one of the box's networks with devices behind it (a static network that is not an
  uplink), that is the network or broadcast address, the box's own address, a static lease, an address in a DHCP
  pool, a port forwarding's target or a DNS record's address;
- a port that the box serves on that network's zone: the console, SSH, DNS, DHCP, NTP, mDNS,
  CrowdSec's local API, a VPN listener, a port forwarding, or a rule that accepts it from that zone. A port in a
  range counts.

`swirlgate doctor` has one more look, at the running system (check `canary`): a warning when the decoy address has
become a live device's (a DHCP lease or a neighbour entry for it), a service now listens on a decoy port, or
`wan_tcp_ports` is set while CrowdSec is not installed or off. It says nothing when there is no `[canary]`.

<br>

## Hits

`swirlgate-canary.timer` reads the kernel's lines in the journal every minute (`swirlgate.canary look`, as root).
For each source inside your networks it writes **one** hit per ten minutes, whatever it touched (the
[internet side](#decoy-ports-towards-the-internet) is summed up instead, and sends nothing):

- an entry in **Status → Audit** and a row in the **Hits** table on **Firewall → Blocking → Canary** (the latest twenty), action `canary.hit`, naming the source address, its MAC, what it touched and how
  many times, with the device's name when the DHCP leases know it (a name a device gave itself is shown cut to
  printable text);
- one `system` message to the [notification channels](notifications.md), at the `warn` level.

A device that keeps scanning is reported again ten minutes after its last report. The audit entry is also what the
brain's `events` call hands over, so a brain that reads the box's events sees it. There is no rule of the brain's own for
these hits yet.

A probe from a device that has no address yet (`0.0.0.0`) is told by its MAC.

<br>

## Limits

- IPv4 only. A decoy port is not logged for IPv6 senders.
- A decoy address is seen through the who-has a device sends for it: a device that has an entry for that address set
  by hand never asks, and is not seen.
- The journal must be readable: with `[system] logs = "ram"` a reboot forgets what was not yet read, which is at most
  a minute.
- Only the decoy ports towards the internet ban. A device that touches an inside decoy is reported, not banned.

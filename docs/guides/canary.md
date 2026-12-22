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


![System → Security → Canary: the decoy address and ports](../images/console/canary.png#gh-light-mode-only)
![System → Security → Canary: the decoy address and ports](../images/console/canary-dark.png#gh-dark-mode-only)
In the console, open **System → Security** and follow **Set up** on the Canary card. The form has the decoy address, the TCP and UDP ports (`23,5000-5010`) and the networks that carry the
ports; the networks that have devices behind them are listed with their range, DHCP pool and static leases, so you can
pick an address outside them. Save stages the section like any other change: it shows on **Changes** and is applied
with Apply and Confirm. Whatever the box refuses (see [What the box refuses](#what-the-box-refuses)) comes back above
the form with what you typed kept. **Turn off**, or saving an empty form, removes the section.

The card on **Security** says which state the canary is in: off, staged and waiting for Apply, on, or its removal staged;
the latest hits are under it.

The same in the configuration file:

```toml
[canary]
address = "192.168.10.250"       # unused, inside one of your networks
tcp_ports = "23,3389"            # on the box's own address, in each of the networks below
udp_ports = "1900"
networks = ["lan"]
```

All keys are optional, but the section needs an address, ports or both; `networks` is for the ports. Remove the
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
everyone together, so a sweep or a flood cannot fill the journal.

<br>

## What the box refuses

`swirlgate validate` and the console refuse a section that would make a decoy something real:

- an address that is not inside one of the box's networks with devices behind it (a static network that is not an
  uplink), that is the network or broadcast address, the box's own address, a static lease, an address in a DHCP
  pool, a port forwarding's target or a DNS record's address;
- a port that the box serves on that network's zone: the console, SSH, DNS, DHCP, NTP, mDNS, the update proxy,
  CrowdSec's local API, a VPN listener, a port forwarding, or a rule that accepts it from that zone. A port in a
  range counts.

`swirlgate doctor` has one more look, at the running system (check `canary`): a warning when the decoy address has
become a live device's (a DHCP lease or a neighbour entry for it) or a service now listens on a decoy port. It says
nothing when there is no `[canary]`.

<br>

## Hits

`swirlgate-canary.timer` reads the kernel's lines in the journal every minute (`swirlgate.canary look`, as root).
For each source it writes **one** hit per ten minutes, whatever it touched:

- an entry in **System → Audit** and a row in the **Canary** table on **System → Security** (the latest twenty), action `canary.hit`, naming the source address, its MAC, what it touched and how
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
- A CrowdSec scenario that bans a WAN-side source that touches a decoy is not built.

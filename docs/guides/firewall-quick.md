# Firewall: quick start

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The firewall is built from **zones**: every network, VPN interface and IPsec tunnel is in exactly one
zone, and nothing crosses from one zone to another until a forwarding allows it. On top of that you can
block addresses and cut off devices, for good or for a while. **Blocks and isolations act only on traffic
that passes through the box:** two devices behind the same switch or access point still reach each other.

</div>

This page is the short version. The [full guide](firewall.md) has every detail: time rules, how an
isolation holds and its limits, and anti-spoofing.

![Firewall → Zones & forwarding](../images/console/firewall.png#gh-light-mode-only)
![Firewall → Zones & forwarding](../images/console/firewall-dark.png#gh-dark-mode-only)

## Set it up

1. **Give each network a zone** and pick its policies: `input` (traffic to the box), `forward` (traffic
   through it).
2. **Allow what may cross** with a `[[forwarding]]`. Replies to an allowed connection always come back.
3. **Give a `reject` zone its DHCP and DNS** with a `[[rule]]`, or its devices get no address and no DNS.
4. **Optional:** `force_dns` sends the zone's plain DNS to the box's resolver; the **Block DoH** box on
   **Firewall → Zones & forwarding** refuses the big public encrypted-DNS resolvers.
5. **Changes → Apply.** `swirlgate render` prints every file the config renders to; the nftables ruleset is the one headed `/run/swirlgate/nftables.nft`.

```toml
[[zone]]
name = "lan"
input = "accept"     # your devices may reach the console and SSH
forward = "reject"   # but only where a forwarding allows

[[zone]]
name = "guest"
input = "reject"
force_dns = true

[[forwarding]]
src = "guest"
dest = "wan"         # guest may reach the internet, and nothing else

[[rule]]
name = "guest-dhcp-dns"
src = "guest"
proto = "udp"
dest_port = "53,67"
target = "accept"
```

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>A guest network still sees device names</strong></p>

The box's DNS answers the name of a device on any network to a client on any other network, and the address of
a device back to its name. A zone that cannot reach your other networks can still ask what is on them. There is
no setting to keep names inside their own network in this release: see
[Device names are answered on every network](dns.md#device-names-are-answered-on-every-network).

</div>

## The three policies

| Policy | What it does | Example |
|---|---|---|
| `accept` | lets the traffic in | `lan`'s `input`: your devices reach the console and SSH |
| `reject` | answers with a refusal, so the device knows at once | inside, where a quick refusal saves a timeout |
| `drop` | says nothing | towards the internet |

## Ways to keep something out

| Tool | Acts on | Where |
|---|---|---|
| `[[rule]]` | traffic that matches it, checked in the order written | configuration |
| Quarantine | a device, by MAC, until you release it | **Firewall → Blocking → Quarantine** |
| Block feed | addresses fetched from a URL on a schedule, dropped both ways | **Firewall → Blocking → Block feeds** |
| Block countries | whole countries | **Firewall → Blocking → Block countries** ([guide](geoip.md)) |
| [CrowdSec](crowdsec.md) | addresses that attack the box, and the community list | **Add-ons → CrowdSec** |
| Timed action | an address (block) or a device (isolate), 1 minute to 24 hours | **Firewall → Actions** |

A timed action takes effect at once, with no apply, and survives an apply and a reboot until its time is
up. Two shortcuts start one: **Isolate 30 min** on a lease in **Network → Names → DHCP**, and **Block 30 min** on an
alert in **Add-ons → Suricata**.

**Never acted on:** the addresses, prefixes and MACs in `[actions] protected`, and the box's own addresses.
A host you add there while an action against it runs is released when you confirm the change.
`[actions] testers` names your own scanners: a person can still
act on them, the [brain](brain-overview.md) never does.

## What an isolation cuts

| Cut | Not cut, and not seen |
|---|---|
| everything the device sends through the box: the internet, DNS, the console, your other networks and VLANs | traffic between devices on the **same switch or access point** behind one port of the box |
| traffic between the box's own ports on one bridged network | what happens on the device's own disk |

To put the box between devices: use the box's own ports, split the network by trust into
[networks or VLANs](networks.md#vlans), or turn on client isolation on your access point.

## When something is not as described

| You see | Read |
|---|---|
| Devices in a zone get no address or no DNS | [Rules](firewall.md#rules) |
| A device ignores the block lists | [Blocking encrypted DNS (DoH)](firewall.md#blocking-encrypted-dns-doh) |
| An isolated device still reaches its neighbours | [What isolation can and cannot cut](firewall.md#what-isolation-can-and-cannot-cut) |
| The Actions page refuses a target | [Timed actions](firewall.md#timed-actions): it is protected |
| `ping` from the box to an isolated device prints *No buffer space available* | [Timed actions](firewall.md#timed-actions): the isolation is working |
| A feed is empty or shows an error | [Block feeds and countries](firewall.md#block-feeds-and-countries) |
| Packets are dropped with asymmetric routing | [Anti-spoofing](firewall.md#anti-spoofing) |

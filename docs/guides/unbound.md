# Unbound: names without a DNS provider

With this add-on the box looks names up itself. For `www.example.org` it asks a root server who runs `org`, asks that
server who runs `example.org`, and asks that one for the address. On the way it checks the signatures (DNSSEC) of every
name that has them, and an answer whose signature is wrong is thrown away. No provider's resolver is in between: not your
internet provider's, not a public one.

Everything else about the box's [DNS](dns.md) stays as it is. dnsmasq still answers your devices: leases and local
records, block lists, policies per network, names answered NXDOMAIN, and DNS forcing. Only the question it cannot answer
itself now goes to Unbound, inside the box.

## DNS over HTTPS or Unbound

**DNS over HTTPS hides the names from your internet provider and shows them to a DNS provider.** The query leaves the box
encrypted, to one company of your choice (Cloudflare, Quad9, …). That company sees every name your home or office asks
for, and you take its answers as they come. A lookup is quick, because the provider has nearly every name in its cache.
Networks that block or redirect ordinary DNS usually let it through.

**Unbound shows no single company all the names, but nothing is encrypted.** Each name server is told only the part of the
name it needs (the root server is asked about `org`, no more), and nobody stands in the middle to log or change answers;
a signed name that somebody did change is refused. Your internet provider can still read the queries on the line. The first
lookup of a name is slower, because it takes several questions: between 0.1 and 0.3 seconds for most names on a test line,
sometimes over a second. After that the box has it in its cache.

With either one, your internet provider still sees **which addresses you connect to**, and mostly the site's name too when
the connection opens. If the point is to hide what you visit from your provider, neither does it; that takes a VPN. Take
DNS over HTTPS when you trust a DNS provider more than your line, and Unbound when you would rather trust none.

## Turning it on

1. Install the add-on: **Add-ons → Install → Unbound**, or `sudo swirlgate priv addon-install unbound`. It comes from
   Debian. Nothing changes yet, and nothing listens.
2. On **Network → Names → DNS**, remove the DNS over HTTPS servers and empty **Upstream servers**, if you have any. They name
   somebody to ask, Unbound asks nobody, so the two are refused together, with both settings named.
3. In the section **Unbound** on the same page, tick **Resolve names with Unbound**, save, apply and confirm.

```toml
[unbound]
enabled = true        # default false
```

That is the only setting. Unbound listens on the box itself (`127.0.0.1`, port 5335); no device can reach it past dnsmasq.
A WireGuard or OpenVPN server on port 5335 is refused next to it.

Servers your uplink hands out (DHCP, PPPoE) are not a contradiction: they are simply not used for your devices any more.

To go back, untick it and apply. The box then asks what it asked before you had an upstream: the uplink's servers, or the
upstream or DNS over HTTPS servers you enter again in the same change. **Remove the add-on only after that:** while
the running configuration, or one on trial, resolves with Unbound, the removal is refused, because no name would resolve
without it.

## Checking it

The section on the DNS page asks Unbound for a signed name each time you open the page, and says whether the answer came and was
validated. It shows how many queries were answered from the cache since the last start (counted every ten minutes), and for
admins the last names that failed, with Unbound's reason. `sudo swirlgate doctor` makes the same test (`unbound`).

From a computer on your network:

```sh
dig debian.org                 # an address, "status: NOERROR"
dig dnssec-failed.org          # a name kept badly signed for tests: "status: SERVFAIL"
```

`SERVFAIL` for the second one is the add-on at work: without validation it has an address. dnsmasq does not pass on the
flag that says "validated" (`ad`), so its absence in `dig` says nothing.

## When names do not resolve

- **One name fails, others work.** Its owner has probably let a signature expire or its servers are down. The table
  on the DNS page has the reason. A provider's resolver that does not validate would still answer it.
- **Nothing resolves although the uplink is up.** Some internet providers, and some routers in front of the box, block
  DNS to anyone but themselves or answer in the place of whoever you ask. Unbound cannot work behind that. Run
  `dig +norecurse @198.41.0.4 . SOA` on the box: a root server's own answer has `aa` among its flags. If it has not,
  use [DNS over HTTPS](dns.md#dns-over-https-that-reaches-no-server) instead.
- **The clock is wrong.** Signatures are valid between two dates. The box can always set its clock: the names of the time
  servers (`pool.ntp.org` and the names in `[ntp] servers`) are resolved without validation, and when the clock jumps
  Unbound starts afresh. **The exception covers everything below such a name too:** with `example.org` as a time server, no
  name in `example.org` is validated. Give the server's own name (`time.example.org`) or its address. A name of a single
  label (`org`) is refused.
- **The root key is damaged.** Every signature is checked against one key, which Unbound keeps in
  `/var/lib/unbound/root.key` and keeps current. A file it cannot read is replaced at the start by the one Debian ships.
  One that can be read and is wrong lets no signed name through: `sudo rm /var/lib/unbound/root.key`, then
  `sudo systemctl restart swirlgate-unbound`.
- **The name's own server has a private address.** The name servers of a domain are whatever its owner says, so Unbound asks
  none at a private, shared (`100.64.0.0/10`) or link-local address, and none at the box's own: otherwise any web page could
  make the box send queries to a device of yours. A server of your own at such an address is not asked either; put its names
  in as [local records](dns.md#local-records).
- **Country blocking.** `[geoip]` with `direction = "both"` also drops what the box itself sends to those countries, so
  names whose servers are all there do not resolve.

The names that failed are written to the box's journal, without the device that asked, and go where the journal goes
([Logs](logs.md)). When very many fail within half a minute, only the first few hundred are written, so that one device cannot
fill the journal; the journal then says how many lines were left out. The names that resolved are not written, unless you
turn on dnsmasq's own query log.

## What does not go through it

- **The box's own lookups** (updates, time, list downloads) ask what `/etc/resolv.conf` names, as before: with
  PPPoE the provider's servers. With [several uplinks](multiwan.md#dns-and-the-boxs-own-traffic) the box asks its own resolver, and so
  Unbound.
- **A device that brings its own encrypted DNS** (a browser's secure DNS, a phone's private DNS) never asks the box.
  `block_doh` and `force_dns` on its zone narrow that ([Firewall](firewall.md)).

## With several uplinks

Unbound's queries are the box's own traffic: they leave by the best healthy uplink and move to the next when it fails.
Swirlgate then starts Unbound afresh, so that servers which did not answer over the failed line are not avoided on the new
one; the cache starts empty, and dnsmasq's in front of it stays.

A [restricted uplink](multiwan.md#dns-and-the-boxs-own-traffic) carries only what a rule names. The servers that line
learnt are exempt from that, the internet's name servers are not. So for names to resolve while the restricted line is the
only one, name the queries in a rule (`swirlgate doctor` warns when it is missing):

```toml
[[multiwan.rule]]
name = "dns"
proto = "udp"
dest_port = "53"
uplink = ["fibre", "mobile"]
```

The rule also takes the DNS queries that devices send to outside servers themselves. A long answer is fetched over TCP:
a second rule with `proto = "tcp"` lets that through too.

## What it costs

About 20 MB of memory after the start. Its caches are limited to 48 MB, and the process can grow somewhat past that.
At 256 MB the system ends it and it starts again within seconds, with an empty cache.
CPU use is not noticeable next to routing.

How it is confined: [the services that read the network](../explanation/hardening.md#in-place-the-services-that-read-the-network).

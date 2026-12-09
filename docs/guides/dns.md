# DNS

swirlgate answers DNS (dnsmasq) on the networks where it runs DHCP, and asks `[dns] upstream` — or its
own DNS-over-HTTPS proxy, with `[[dns.doh]]` — when it does not know an answer. With neither set, it
asks the servers the uplink learnt by DHCP or PPPoE, and follows them when they change; `swirlgate
doctor` warns when there are none (a fixed-address uplink, or an uplink that is down). Three things are
answered without asking anyone: the local records, the blocklists, and the names below.

![Network → DNS](../images/console/dns.png#gh-light-mode-only)
![Network → DNS](../images/console/dns-dark.png#gh-dark-mode-only)

## Device names are answered on every network

A device that takes a DHCP lease is answered by name, and its address is answered back to its name, to a
client on any network the box serves: there is one resolver and one set of names. A client on a guest or IoT
network can therefore learn the names and addresses of devices on your other networks, although the firewall
does not let it reach them. There is no setting to keep names inside their own network.

## Local records

```toml
[[dns_record]]
name = "printer.lan"
ip = "192.0.2.30"
subdomains = false      # optional: also answer x.name, y.x.name, …
```

Answered here, never forwarded, and they win over a blocklist entry for the same name. A static
lease's name (`[[host]]`) already resolves; a record is for anything else. IPv6 addresses work too.

## Names answered NXDOMAIN

```toml
[dns]
nxdomain = ["resolver.arpa"]      # the name and everything below it
```

swirlgate answers "no such name" and never asks upstream. Up to 64 names, lower-case, no duplicates.

The one worth having is `resolver.arpa` (RFC 9462): a device that can look anything up under it
discovers an encrypted resolver (DoH/DoT) and starts asking that directly — past swirlgate's DNS, its
blocklists and its query log, without anyone deciding that. Answering it NXDOMAIN keeps every query
on the box. Any other name you want dead works the same way.

This is not a blocklist. The blocklists (`[dns] feed`, the Adblock page) are downloaded feeds with a
last-good cache and an allow list, and they can hold tens of thousands of names. `nxdomain` is the
short list you write yourself, and it is part of the config's history like the rest of it.

![Firewall → Block feeds / Adblock: the feeds and the per-network policies](../images/console/adblock.png#gh-light-mode-only)
![Firewall → Block feeds / Adblock: the feeds and the per-network policies](../images/console/adblock-dark.png#gh-dark-mode-only)

The answer comes from the config every dnsmasq instance shares, so a `[[dns.policy]]` instance
answers these names the same way its networks would expect. A name in `nxdomain` cannot also be a
local record (it would say two things at once; the config is refused). A record *below* it is allowed
and answers: a way to keep one name alive under a domain that is otherwise cut off.

The same mechanism is already at work for three names when DoH is on: `use-application-dns.net`,
`mask.icloud.com` and `mask-h2.icloud.com`, so a browser or iCloud Private Relay steps aside and uses
swirlgate's DNS instead. Those are built in; `nxdomain` is yours.

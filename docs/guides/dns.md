# DNS

Swirlgate answers DNS (dnsmasq) on the networks where it runs DHCP, and asks `[dns] upstream` — or its
own DNS-over-HTTPS proxy, with `[[dns.doh]]`, or [Unbound](unbound.md), an add-on that asks no provider at all — when
it does not know an answer. With none of them set, it
asks the servers the uplink learnt by DHCP or PPPoE, and follows them when they change; `swirlgate
doctor` warns when there are none (a fixed-address uplink, or an uplink that is down). Three things are
answered without asking anyone: the local records, the blocklists, and the names below.

![Network → Names → DNS](../images/console/dns.png#gh-light-mode-only)
![Network → Names → DNS](../images/console/dns-dark.png#gh-dark-mode-only)

The page is in three parts. **Where the answers come from** names the one in use and opens it: upstream servers,
DNS over HTTPS or Unbound. **Names this box answers itself** holds the local records and the NXDOMAIN names.
**Advanced** holds the rebind exceptions and the query log, which most boxes leave alone.

## Device names are answered on every network

**This is a limit of this release, not a setting you have missed.** The box has one resolver and one set of
names. A device that takes a DHCP lease is answered by name, and its address is answered back to its name, to a
client on any network the box serves. A client on a guest or IoT network can therefore learn the names and
addresses of devices on your other networks, although the firewall does not let it reach them. There is no
setting to keep names inside their own network.

What is answered is a lease's name, a `[[host]]` name and a `[[dns_record]]` name. A device with a static
address of its own, no lease and no such entry is not in the answers.

A device chooses the name it asks its lease under, and the newest lease to ask for a name gets it. Three names are
therefore given to no device: `wpad`, which browsers ask for their proxy settings, `localhost`, and the box's own
host name (`[system] hostname`). A device that asks for one of them, with or without a domain behind it, gets its
address and no name. A `[[host]]` or a `[[dns_record]]` of that name is yours and still answers. Any other name can
be taken by another device on a network the box serves; give a device whose name matters a `[[host]]` entry, which
no lease takes over.

The box answers its own host name itself, with its address on each network that has DHCP, so `https://swirlgate:8443`
(or the name you gave it) opens the console from a device that uses the box's DNS, and the console's own certificate
carries that name. If the config already says what the name is (a `[[dns_record]]`, a `[[host]]` or a `[dns] nxdomain`
entry of the same name), that entry holds and the box adds nothing.

When you confirm a change, the leases of a network that is no longer configured (removed, or renumbered so
that its old addresses lie in no network of the box) are dropped, so the resolver stops answering their names and
addresses. DHCP and DNS restart for that moment, and only when there is such a lease. A change that is rolled
back drops nothing, and a lease inside a network that is still configured is never touched.

## Rebind protection and loopback answers

The resolver drops an answer from upstream that points into a private range: a name on the internet that
resolves to an address inside your network is the first step of a DNS rebinding attack, where a web page
reaches devices behind the firewall. `[dns] rebind_domains` lists the names you own that may do this.

One range is let through by default: `127.0.0.0/8` and `0.0.0.0`. Filtering resolvers answer a blocked name
with `0.0.0.0` or `127.0.0.1`, and DNS block lists (DNSBL lookups) answer `127.0.0.x` for "listed". Without
the exception those answers are dropped and the client sees a failed lookup instead of the resolver's
verdict.

```toml
[dns]
rebind_localhost_ok = false      # default true
```

Turning it off protects against a name on the internet that answers `127.0.0.1`: a web page can then point
the browser at a service running on the computer itself, which often trusts everything that comes from
itself. What it breaks: a filtering upstream's "blocked" answer
(`0.0.0.0`) is dropped and the client gets no answer at all, which some programs retry for a long time,
and a DNSBL lookup (a mail server checking a sender) gets no answer instead of "listed". Leave it on unless
you use neither and want the stricter behaviour. It applies to the main resolver and to every
`[[dns.policy]]` instance. Other ranges stay as dnsmasq has them; the list is in
[Hardening](../explanation/hardening.md#dns-answers-what-the-box-filters-and-what-it-does-not).

## Local records

```toml
[[dns_record]]
name = "printer.lan"
ip = "192.0.2.30"
subdomains = false      # optional: also answer x.name, y.x.name, …
```

Answered here, never forwarded, and they win over a blocklist entry for the same name. A static
lease's name (`[[host]]`) already resolves; a record is for anything else. IPv6 addresses work too.

On the DNS page the record's name opens its form, filled in, for the name, the address and the subdomains
box; **Save** changes the record where it stands, staged like any other change. A name another record already
has is refused, and so is a save from a form that is out of date.

## Send the box's questions over HTTPS

With a DNS-over-HTTPS server set, the names the box does not know leave it encrypted, to a provider you choose. Your
devices change nothing: they go on asking the box. [DNS over HTTPS or Unbound](unbound.md#dns-over-https-or-unbound) says
who sees what.

1. Open **Network → Names → DNS**, **DNS over HTTPS**.
2. Pick a provider in the list, or give a name, a URL and the server's IPv4 address, and press **Add**. The address is there
   so that reaching the server needs no DNS first. Add a second server if you want a spare.
3. Choose what happens **when DoH cannot reach any server**: *None* (the default: no name resolves) or *Plain* (the box asks
   the upstream servers, unencrypted; it needs at least one under **Upstream servers**), and press
   **Save** under it.
4. **Changes → Apply**, then **Confirm**.

```toml
[dns]
doh_fallback = "none"             # or "plain", with upstream set

[[dns.doh]]
name = "example"
url = "https://dns.example.org/dns-query"
ip = "198.51.100.9"
```

**Check it:** the same page says *DoH is answering in … ms*, and `sudo swirlgate doctor` has the line
[`dns-servers`](../reference/doctor.md#dns-servers). When nothing answers:
[DNS over HTTPS that reaches no server](#dns-over-https-that-reaches-no-server). To keep a device from using a DoH server of
its own, past the box: [Blocking encrypted DNS](firewall.md#blocking-encrypted-dns-doh).

## Block ads and trackers

A feed is a list of names the box answers "no such name" for, each with everything below it. A feed that is on holds for
every network that is in no [policy](#block-ai-services-on-one-network).

![Network → Names → Adblock: the feeds and the per-network policies](../images/console/adblock.png#gh-light-mode-only)
![Network → Names → Adblock: the feeds and the per-network policies](../images/console/adblock-dark.png#gh-dark-mode-only)

1. Open **Network → Names → Adblock**. Under **Feeds**, pick a list in the preset list, or give a name and an `https://`
   URL (hosts, plain domain or `||domain^` format), and press **Add**. Two or three are usually enough: they overlap.
2. Names that must never be blocked go under **Never block**, each with everything below it; press **Save** under it.
3. **Changes → Apply**, then **Confirm**.
4. Press **Update now**. An apply does not go online, so a new feed blocks nothing until it is fetched: now, or at the next
   daily run.

```toml
[dns]
allow = ["cdn.example.com"]       # never blocked

[[dns.feed]]
name = "ads"
url = "https://lists.example.org/hosts.txt"
```

**Check it:** **Build status** on the page shows each feed's last update, its number of names and its last error. Then ask for
a name of the list from a device (`nslookup ads.example.net`): the answer is NXDOMAIN. A feed that cannot be fetched keeps
its last good copy. A device that uses an encrypted DNS of its own goes around the lists
([Blocking encrypted DNS](firewall.md#blocking-encrypted-dns-doh)).

## Names answered NXDOMAIN

```toml
[dns]
nxdomain = ["resolver.arpa"]      # the name and everything below it
```

Swirlgate answers "no such name" and never asks upstream. Up to 64 names, lower-case, no duplicates.

The one worth having is `resolver.arpa` (RFC 9462): a device that can look anything up under it
discovers an encrypted resolver (DoH/DoT) and starts asking that directly — past swirlgate's DNS, its
blocklists and its query log, without anyone deciding that. Answering it NXDOMAIN keeps every query
on the box. Any other name you want dead works the same way.

This is not a blocklist. The [blocklists](#block-ads-and-trackers) (`[[dns.feed]]`, the Adblock page) are downloaded feeds with a
last-good cache and an allow list, and they can hold tens of thousands of names. `nxdomain` is the
short list you write yourself, and it is part of the config's history like the rest of it.

The answer comes from the config every dnsmasq instance shares, so a `[[dns.policy]]` instance
answers these names the same way its networks would expect. A name in `nxdomain` cannot also be a
local record (it would say two things at once; the config is refused). A record *below* it is allowed
and answers: a way to keep one name alive under a domain that is otherwise cut off.

The same mechanism is already at work for three names when DoH is on: `use-application-dns.net`,
`mask.icloud.com` and `mask-h2.icloud.com`, so a browser or iCloud Private Relay steps aside and uses
swirlgate's DNS instead. Those are built in; `nxdomain` is yours.

## Block AI services on one network

The `ai-services` preset is a list of the names of the chat services of the large AI providers (ChatGPT and
OpenAI, Claude, Gemini, Microsoft Copilot, Perplexity, DeepSeek, Grok, Mistral, Character.AI, the Chinese assistants (Kimi, Qwen, Doubao, Ernie and others) and a few more). It
comes with swirlgate and is read from the package: nothing is downloaded, apply needs no network, and the list
changes when swirlgate is updated. A name blocks itself and everything below it, and the list never holds a name
that other things share (no `google.com`, `microsoft.com` or `x.com`).

```toml
[[dns.feed]]
name = "ai-services"
url = "builtin:ai-services"

[[dns.policy]]
name = "kids"
networks = ["kids"]
feeds = ["ai-services"]
```

On the console: Network → Names → Adblock → **Feeds**, pick *Block AI services (best effort)* in the preset list and **Add**;
then under **Policies** add a policy with the networks to cover and tick `ai-services`. The policy blocks
that list and nothing else for those networks. A feed that is on blocks its names on every network that is in no
policy. The Build status table shows the names it holds and says the list comes with the package; its
date is the day the package put the file there.

On the Adblock page a feed's name in the table opens its form, filled in, for the name and the URL; **Save**
changes the feed where it stands, staged like any other change. A feed that a policy uses cannot be renamed until
it is unticked there, and a save from a form that is out of date is refused. After the URL changed, the names of
the old list stay blocked until the new one has been fetched: at the next daily run, or at once with **Update now**.

**Build status** shows each feed's last update, its number of names and its last error. A feed that is on, or that a
policy uses, and has not updated for more than two days is marked *late*, and `swirlgate doctor` names it in its
`sources` line. Its last good copy stays in use.

This is best effort. A device with its own DNS-over-HTTPS, or a VPN, never asks swirlgate and goes around it;
`block_doh` on the zone ([DNS over HTTPS](#dns-over-https-that-reaches-no-server)) narrows the first. An assistant
that lives under a name shared with other things is not blocked either, because a name cannot be split: Copilot for
an account with a Microsoft 365 Copilot licence opens under `m365.cloud.microsoft`, the Microsoft 365 app's own
name, and HuggingChat under `huggingface.co`. A service that is not in the list is not blocked: to propose a name, open an issue or a pull request for
`swirlgate/data/ai-services.txt`.

### Add a name the list does not have

A policy can carry names of its own, blocked for its networks next to its feeds, with everything below each name:

```toml
[[dns.policy]]
name = "kids"
networks = ["kids"]
feeds = ["ai-services"]
block = ["chat.example.org", "assistant.example.net"]
```

On the console: Network → Names → Adblock → **Policies**, the policy's name in the table, **Own names**, one name per line, then
Save and apply; the policies table shows how many a policy has. `feeds = []` with only `block` blocks just those
names. A name is a lower-case name with a top-level domain, like the names in a list; `localhost` and the like are
refused. A name that `[dns] allow` covers (the name itself or one above it) is refused: the two settings say opposite
things, and the error names both. For networks that are in no policy,
`[dns] nxdomain` is the way to answer a name "does not exist"; it holds for every network, policy networks included.

![Network → Names → Adblock: the Policies table and the form under it](../images/console/adblock-policy-edit.png#gh-light-mode-only)
![Network → Names → Adblock: the Policies table and the form under it](../images/console/adblock-policy-edit-dark.png#gh-dark-mode-only)

## DNS over HTTPS that reaches no server

On the DNS page a DoH server's name opens its form, filled in, for the name, the URL and the address;
**Save** changes the server where it stands, staged like any other change, and a save from a form that is out
of date is refused.

With `[[dns.doh]]` set, the proxy (`swirlgate-doh.service`) can be running and still reach none of its servers, for
example behind another router that blocks DoH. Then no name resolves for any device (with `doh_fallback = "none"`),
or the plain `[dns] upstream` servers answer instead (with `"plain"`). `sudo swirlgate doctor` shows it as a warning on
`dns-servers` ("the proxy reaches none of its servers"), read from the proxy's own log, and the DNS page says the proxy
is running but nothing gets answered. Check whether the network upstream of the box lets port 443 through to the
server's address, try another server, or set `doh_fallback = "plain"` with `[dns] upstream`. When only some servers
answer, doctor stays green and names how many do.

The proxy listens on the box itself (`127.0.0.1`, port 5053). A WireGuard or OpenVPN server on port 5053 would keep it
from starting, so a change that puts the two together is refused with both named. A box whose running configuration
already has the two keeps starting and takes unrelated changes: give the VPN server another port there.

# Features

The features of swirlgate on one page, each line with the guide that covers it. **Built in** is part of the
`swirlgate` package; where a row needs something more, a Debian package or a box installed from the ISO, it says so. **Add-on** is installed from the console when you want it
([Add-ons](guides/addons.md)); the firewall is complete without any of them.

What it does not do is on one page too: [what swirlgate lacks](explanation/compared.md#what-swirlgate-lacks).

## Uplink and routing

| Feature | What it does | |
|---|---|---|
| [Uplink by DHCP, PPPoE or a fixed address](guides/uplink.md) | The three ways a line hands out an address, also on a tagged VLAN, with a cloned MAC where the provider asks for one | Built in |
| [Low latency on a full line (SQM)](guides/uplink.md#keeping-latency-low-sqm) | The cake shaper on the uplink, with the line's own rates | Built in |
| [Several uplinks (Multi-WAN)](guides/multiwan.md) | Two or more lines together: share new connections by weight, or keep one line as a spare; rules send chosen traffic out by a chosen line | Built in |
| [Ports, bridges and VLANs](guides/networks.md) | A port is known by its card's MAC address; several ports form one switch; 802.1Q VLANs on any port | Built in |
| [DHCP server and fixed addresses](guides/networks.md#dhcp) | A range for each network, and devices that always get the same address and a name | Built in |
| [Static routes](guides/networks.md#static-routes) | IPv4 routes to networks behind another router | Built in |
| [IPv6](guides/ipv6.md) | A delegated prefix from the provider, shared out to the inside networks | Built in |
| [Dynamic DNS](guides/ddns.md) | Keeps one public name pointed at the uplink's address, at a DNS provider | Built in |
| [UPnP, NAT-PMP and PCP](guides/upnp.md) | Devices on the networks you name may open their own ports on the uplink | Built in |
| mDNS between networks | A device on one network finds a printer or a cast target on another ([`[mdns]`](reference/configuration.md)); needs Debian's `avahi-daemon` | Built in |
| Time server | The box keeps time and serves it to the inside networks ([`[ntp]`](reference/configuration.md)) | Built in |

## Firewall

| Feature | What it does | |
|---|---|---|
| [Zones and forwardings](guides/firewall.md#zones) | Networks grouped under one policy; nothing crosses between zones unless a forwarding allows it | Built in |
| [Rules, with time windows](guides/firewall.md#rules) | Exceptions to a zone's policy, checked in the order written, also for set hours of the day | Built in |
| [Port forwarding](guides/firewall.md#port-forwarding) | A port of the box leads to a machine inside | Built in |
| [DNS forcing](guides/firewall.md#dns-forcing) | A device that asks another resolver is answered by the box's | Built in |
| [Blocking encrypted DNS (DoH)](guides/firewall.md#blocking-encrypted-dns-doh) | A zone is refused the big public DoH resolvers, so its devices cannot go around the block lists | Built in |
| [Quarantine](guides/firewall.md#quarantine) | One device cut off by its MAC address | Built in |
| [Timed actions](guides/firewall.md#timed-actions) | A block or an isolation that lasts minutes to hours and ends by itself | Built in |
| [Block feeds](guides/firewall.md#block-feeds-and-countries) | Lists of addresses or MACs fetched from a URL and enforced without an apply | Built in |
| [Country blocking](guides/geoip.md) | Whole countries refused, from the DB-IP Lite country database | Built in |
| [Anti-spoofing](guides/firewall.md#anti-spoofing) | A packet whose source does not belong to the network it came from is dropped | Built in |
| [Canary](guides/canary.md) | A decoy address and decoy ports nothing has a reason to touch; a touch is recorded and told | Built in |

## DNS

| Feature | What it does | |
|---|---|---|
| [A resolver for every network with DHCP](guides/dns.md) | Device names answered on each of them, rebind protection, an optional log of queries per device | Built in |
| [Local records](guides/dns.md#local-records) | Names the box answers itself, and names it answers "does not exist" | Built in |
| [Block lists](guides/dns.md#block-ads-and-trackers) | Ad and tracker lists in hosts, domain or adblock format, kept when a fetch fails ([`[[dns.feed]]`](reference/configuration.md#dns-feed)) | Built in |
| DNS policies per network | Other block lists for chosen networks, such as a children's or a guest network ([`[[dns.policy]]`](reference/configuration.md#dns-policy)) | Built in |
| [Block AI services on one network](guides/dns.md#block-ai-services-on-one-network) | A curated list of AI service names, refused where you choose | Built in |
| [DNS over HTTPS upstream](guides/dns.md#send-the-boxs-questions-over-https) | The box's own questions leave encrypted ([`[[dns.doh]]`](reference/configuration.md#dns-doh)) | Built in |
| [Unbound](guides/unbound.md) | The box resolves names itself, from the root servers down, and checks DNSSEC; no DNS provider in between | Add-on |

## VPN

| Feature | What it does | |
|---|---|---|
| [WireGuard](guides/wireguard.md) | Remote devices and other sites, as peers of an interface that sits in a zone like any network | Built in |
| [OpenVPN](guides/openvpn.md) | A server for clients that cannot use WireGuard | Add-on |
| [IPsec site-to-site](guides/ipsec.md) | IKEv2 tunnels (strongSwan) as routed interfaces in a zone | Add-on |

## Inspection

| Feature | What it does | |
|---|---|---|
| [Suricata](guides/suricata.md) | Intrusion detection on the networks you name, or prevention inline; rule sources, tuning and a view of the noisiest rules | Add-on |
| [Zeek](guides/zeek.md) | A log of every connection, DNS query and TLS handshake, and notices for what your threat-intel feeds list | Add-on |
| [CrowdSec](guides/crowdsec.md) | Bans addresses that attack the box, and takes the community blocklist | Add-on |
| [Prometheus metrics](guides/metrics.md) | Two exporters a Prometheus server reads: the machine, and the firewall's own state | Add-on |
| NetFlow and IPFIX export | Flow records sent to a collector ([`[netflow]`](reference/configuration.md)) | Built in |
| Log export | Every log line pushed to a log collector ([`[journal_export]`](reference/configuration.md#journal-export)) | Built in |

## Models and agents

| Feature | What it does | |
|---|---|---|
| [MCP server](guides/mcp.md) | Read-only access for any model or agent, with a token per client and a choice of what each token may read | Add-on |
| [The brain](guides/brain-overview.md) | An agent on the box, with a model you choose, which watches the firewall and, in the mode and within the limits you set, acts | Add-on |

## Console and changes

| Feature | What it does | |
|---|---|---|
| [One config file](explanation/how-it-works.md) | `/etc/swirlgate/swirlgate.toml` describes how the box routes and filters; the console's pages edit a staged copy of that file. Secrets and accounts are kept outside it | Built in |
| [Apply with a confirm window](explanation/how-it-works.md#why-a-bad-change-cannot-lock-you-out) | A change is staged, applied, and kept only when you confirm; if it cut you off, the box puts the previous config back by itself | Built in |
| [History](explanation/how-it-works.md#history) | The last 50 confirmed configs and the first of each earlier month are kept, with the difference to the one before; any of them can be staged again | Built in |
| [Devices](guides/devices.md) | A list of the devices on your networks, and one page per device: who it is, its last 15 minutes, what is set for it | Built in |
| [Setup wizard](first-setup.md) | The first sign-in walks through the box's basics, one thing a page, and stages the answers until the last page | Built in |
| [Accounts, languages and appearance](first-setup.md#5-your-own-view-of-the-console) | Administrators and viewers; English and Turkish; three themes (swirlgate, terminal, graphite), each light and dark, every user's own choice | Built in |
| [Search](first-setup.md#6-finding-a-page) | A field in the header finds a page by its name, by what it is for or by a setting on it, in the language of the account; no script | Built in |
| [A trusted certificate](guides/certificate.md) | Let's Encrypt through a DNS challenge, or a certificate of your own, in place of the self-signed one; Let's Encrypt needs Debian's `certbot` | Built in |
| [Command line](reference/cli.md) | `swirlgate` works on the config from a shell: check it, apply it, roll it back, look at the box | Built in |

## Keeping it running

| Feature | What it does | |
|---|---|---|
| [Snapshots](guides/snapshots.md) | A btrfs snapshot around every package change; the whole system can go back to an earlier one; on a box installed from the ISO (btrfs root) | Built in |
| [OS updates](guides/updates.md) | Debian's security updates every night; swirlgate's own releases from a signed repository, on a console page | Built in |
| [A config the box cannot read](guides/updates-config.md) | The next boot runs an earlier confirmed config, or a management network alone, and the box says so | Built in |
| [Backup](guides/backup.md) | A nightly archive of the config, its history and the secrets, to a directory, a USB disk or an NFS share (the share needs the NFS client add-on) | Built in |
| [Notifications](guides/notifications.md) | What the box has to tell you, sent to Telegram or a webhook | Built in |
| [Health checks](reference/doctor.md) | `swirlgate doctor` and its console page: what is wrong and how to fix it | Built in |
| [Logs and disk writes](guides/logs.md) | Logs on disk or in RAM, with caps that follow the box's memory, for a box on flash storage | Built in |
| [UPS](guides/ups.md) | Tells you about the power and shuts the box down in time, from a UPS on USB or another machine's NUT server | Add-on |

## Install and the system under it

| Feature | What it does | |
|---|---|---|
| [Installer ISO](install-quick.md) | Three questions, then it runs by itself; boots with Secure Boot on, and on a legacy-BIOS machine | Built in |
| [On an existing Debian 13](install.md#on-an-existing-debian-13) | The package from the project's apt repository on a system you already run | Built in |
| [In a virtual machine](guides/proxmox.md) | A guide and measurements for Proxmox | Built in |
| [Hardening](explanation/hardening.md) | Each service with only the rights it needs, a console that refuses what it does not expect, kernel features nothing on a router uses switched off | Built in |
| [Signed packages and releases](install-quick.md#what-you-need) | The apt repository and the release files are signed, each with its own key | Built in |
| [Hardware](explanation/hardware.md) | x86-64 only; what was measured, and on which boxes | Built in |

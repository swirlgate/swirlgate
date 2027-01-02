# Third-party software and licences

Swirlgate's own code is free software under the **GPL-3.0-or-later** ([`LICENSE`](https://github.com/swirlgate/swirlgate/blob/main/LICENSE)).
It is built on other people's free software. This page names it and its licence, so you know what runs on
your box and under which terms.

Swirlgate does not copy any of it into its own package: everything below is installed by apt as its own
package, or downloaded by the box from its publisher. Each package's full copyright and licence text is on
the box in `/usr/share/doc/<package>/copyright`.

## Debian

Swirlgate runs on **Debian** stable, and the ISO is Debian's own netinst with an answer file and the
swirlgate package added. Every package from Debian (the kernel, systemd, Python and the rest) keeps the
licence its authors gave it; Debian's [Social Contract](https://www.debian.org/social_contract) and the
[Debian Free Software Guidelines](https://www.debian.org/social_contract#guidelines) describe what that
means.
Debian's sources are at [sources.debian.org](https://sources.debian.org/) and
[snapshot.debian.org](https://snapshot.debian.org/).

**The ISO's source.** Next to every ISO on the release page is
`swirlgate-installer-<version>-sources.tar`, with its own `.sha256`. It holds the Debian source package, at the
exact version, of every package on the medium (the `.deb` and `.udeb` files in its pool and firmware
directories, the udebs the installer's initrd is made of, and the sources a package says it was built with),
and a `MANIFEST.tsv` that names, for each binary on the medium, its source package, version and files. For the
non-free firmware on the medium, `NONFREE.tsv` gives each package's licences and whether Debian's source is
source or the vendor's binary, and the packages' copyright files are in the archive.

It is built from the
finished ISO by `installer/source-archive.sh`, so the versions are the ISO's. It covers the medium only: the
packages the installer downloads from Debian's mirrors during the install are not on it, and come from the
mirrors straight to your box.

Debian is a registered trademark of Software in the Public Interest, Inc. Swirlgate is not affiliated with
or endorsed by the Debian project.

## What swirlgate depends on (from Debian)

| Package | What it does here | Licence |
|---|---|---|
| nftables | the firewall itself | GPL-2.0 |
| systemd (networkd, journald, journal-remote) | interfaces, logs, log export | LGPL-2.1-or-later (most of it) |
| dnsmasq | DHCP and DNS | GPL-2.0 or GPL-3.0 |
| dnscrypt-proxy | DNS over HTTPS upstream | ISC |
| chrony | NTP | GPL-2.0 |
| wireguard-tools | WireGuard | GPL-2.0 |
| ppp | PPPoE uplink | BSD-style and GPL (per file) |
| iproute2 | network tools | GPL-2.0 |
| conntrack | ends the connections of an uplink that went down | GPL-2.0-or-later |
| adduser | creates the system users the services run as | GPL-2.0-or-later |
| util-linux | system tools, such as running a program as another user | GPL-2.0-or-later and others (per file) |
| console-setup | the keyboard layout of the box's own screen | MIT, GPL-2.0-or-later and others (per file) |
| pmacct | NetFlow export | GPL-2.0-or-later |
| miniupnpd (nftables build) | UPnP, NAT-PMP and PCP port mapping, started only by `[upnp]` | BSD-3-Clause |
| unattended-upgrades | security updates | GPL-2.0-or-later |
| OpenSSL, GnuPG | certificates, apt keys | Apache-2.0, GPL-3.0-or-later |
| Python 3 | Swirlgate itself runs on it | PSF License |
| FastAPI, Pydantic | the console's web framework | MIT |
| Starlette | under FastAPI | BSD-3-Clause |
| Uvicorn | the console's web server | BSD-3-Clause |
| Jinja2 | the console's templates | BSD-3-Clause |
| python-multipart | console forms | Apache-2.0 |
| tomli-w | writing the config file | MIT |

Suggested, installed only if you want them: avahi-daemon (mDNS reflector, LGPL-2.1-or-later), certbot
(Let's Encrypt certificate, Apache-2.0).

## Add-ons

Installed only when you install the add-on, from the source named here.

| Add-on | Packages | From | Licence |
|---|---|---|---|
| Suricata | suricata, suricata-update | Debian | GPL-2.0 |
| Zeek | zeek-lts-core, zeekctl-lts | the Zeek project's Debian builds (openSUSE Build Service) | BSD-style ([COPYING](https://github.com/zeek/zeek/blob/master/COPYING)) |
| CrowdSec | crowdsec, crowdsec-firewall-bouncer-nftables | CrowdSec's apt repository (packagecloud) | MIT |
| IPsec | charon-systemd, strongswan-swanctl (strongSwan) | Debian | GPL-2.0-or-later |
| OpenVPN | openvpn | Debian | GPL-2.0 |
| NFS client | nfs-common, rpcbind | Debian | GPL-2.0, BSD-3-Clause |
| UPS | nut-server, nut-client (Network UPS Tools) | Debian | GPL-2.0-or-later |
| Unbound | unbound, dns-root-data | Debian | BSD-3-Clause; the root's keys and server list are free to redistribute (ICANN) |
| Prometheus metrics | prometheus-node-exporter | Debian | Apache-2.0 |

Suricata, Zeek and CrowdSec are trademarks of their owners (the Open Information Security Foundation, the
Zeek project, CrowdSec SAS); swirlgate is not affiliated with or endorsed by them.

## Data the box downloads

Swirlgate never ships these: the box downloads them from their publishers, and each comes under its own
terms.

| Data | Used for | Licence |
|---|---|---|
| [ET Open](https://rules.emergingthreats.net/open/) rules (by `suricata-update`) | Suricata's default ruleset | BSD (sids 2000000–2799999) and GPL-2.0 (older sids), per the ruleset's own `LICENSE` file |
| CrowdSec hub and shared ban lists | CrowdSec's scenarios and community blocklist | CrowdSec's own terms for the Central API and hub |
| [DB-IP Lite](https://db-ip.com/db/lite.php) country database | country blocking | CC BY 4.0 — "IP geolocation by DB-IP" is shown on the Block countries page |
| DNS block lists, if you pick a preset | ad and tracker blocking | each list's own: [HaGeZi](https://github.com/hagezi/dns-blocklists) GPL-3.0, [StevenBlack hosts](https://github.com/StevenBlack/hosts) MIT, [OISD](https://github.com/sjhgvr/oisd) GPL-3.0, [1Hosts](https://github.com/badmojr/1Hosts) MPL-2.0 |

A feed or list you add yourself comes under its publisher's terms.

## The brain

The brain's agent (`swirlagent`) is part of swirlgate and under the same GPL-3.0-or-later; it needs only
Python 3. Swirlgate ships no model. The model you run, and the server that runs it, come under their own
licences, which you choose.

## Documentation, site and logo

- These docs are built with [Zensical](https://github.com/zensical/zensical) (MIT); its theme's styles and
  scripts are part of the built pages.
- The docs and the console use no web fonts: text is drawn in your own system's fonts. swirlgate.org's landing
  page serves one font file from swirlgate.org itself, Montserrat for the headings (SIL Open Font License 1.1,
  a subset: weights 600 to 800, Latin), with the licence text next to it. Nothing is loaded from another host.
- The logo's lettering is [Montserrat](https://github.com/JulietaUla/Montserrat) (SIL Open Font License
  1.1), turned into outlines, so the logo files hold no font.

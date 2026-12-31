# swirlgate — backlog

What is planned and not built yet, grouped by area. Everything here uses what swirlgate already runs
(nftables, dnsmasq, systemd-networkd) unless it says otherwise. Principles: build a shared frame only
when its second user arrives, and build every feature in its narrowest form first.

## Shipped

Shipped in 0.0.60:

- Btrfs root with snapshots and OS rollback; OS updates from the console; reboot and shut down from the
  console.
- Onboarding: `[system] timezone`, `keymap` and `hostname`, a first-login wizard, the installer's keyboard
  question.
- Console languages (the gettext frame and Turkish for the main pages) and a light / dark theme.
- Networking: PPPoE with cake (SQM), MAC clone on any port, DNS from the uplink, VLANs, NTP, local DNS
  records, mDNS reflector, IPsec, OpenVPN and WireGuard (with preshared keys).
- Firewall: DNS forcing, device quarantine, port forwarding, time rules, per-network DNS policies, IP and
  MAC block feeds, GeoIP country blocking, DoH blocking per zone.
- DNS: named ad-block feeds with a per-feed cache and curated presets, NXDOMAIN for a chosen name.
- Add-ons: Suricata in IDS and IPS mode with rule sources, tuning and a noise view; Zeek; CrowdSec with
  Console enrollment, blocklists and optional Console management (default off).
- Logging and storage: `[system] logs = auto|disk|ram`, mount options and capped add-on logs that cut disk
  writes; syslog/journal export; NetFlow export; traffic counters; nightly config backup.
- A trusted console certificate through ACME (DNS-01), or an admin-supplied certificate.
- Read-only MCP server with per-client tokens and a data scope.
- Documentation in the repository, generated reference pages, served on the box and published.
- Sizing: the measurement tooling (`tools/sizing/`) and the coefficients file `dev/sizing/coefficients.json`.

## Next releases

What each coming release is meant to carry. "Built in" is part of the swirlgate package: a config section and
a console page. "Add-on" is an optional Debian package installed from the console, off until installed, like
Suricata or Zeek. "Testing" is work on how the project is checked and changes nothing on a box. Every item
comes in its narrowest form first.

0.0.65 and 0.0.66 are for hardening and optimisation of what is there. 0.0.65 carried one change of shape, for the same
reason: the brain's agent runs on the firewall box as an add-on, and the second machine it needed is gone
([release note](../docs/releases/0.0.65.md)). 0.0.66 closed what was known to be wrong or unfinished, moved the PPPoE
program off root and started fuzzing ([release note](../docs/releases/0.0.66.md)). 0.0.67 shortens the brain's time from the
first evidence to an action, and measures it ([release note](../docs/releases/0.0.67.md)). 0.0.68 rewrites what the brain
asks of its model: it answers in half the time and decides three kinds of incident better
([release note](../docs/releases/0.0.68.md)). 0.0.69 takes up the feature list again: an uplink per tunnel, the module
lock, one frame for everything the box downloads, Zeek's intel feeds, expected traffic, and a simpler console
([release note](../docs/releases/0.0.69.md)). 0.0.70 goes on with it; the rows marked "later" wait, and have no release
yet.

| Release | Item | Kind | Narrowest form |
|---|---|---|---|
| 0.0.69 | **An uplink per tunnel** | built in | A tunnel the box dials out (WireGuard, OpenVPN, IPsec) names the uplink it leaves by; without the key it follows the box's own traffic as today |
| 0.0.69 | **Module lock** | built in | Off unless switched on: once the box is up, the kernel loads no further module until the next boot (under [Hardening](#hardening)) |
| 0.0.69 | **A shared frame for sources** | built in | One status row and one doctor warning for everything the box downloads on a schedule, and a credential for a block feed (under [Add-ons](#add-ons)) |
| 0.0.69 | **Zeek Intel Framework** | add-on | Threat-intel feeds raise Zeek notices; built on the frame above (under [Add-ons](#add-ons)) |
| 0.0.69 | **Expected traffic** | built in | `[[actions.expected]]`: a flow its owner expects (a source, and a destination if it can be written) no longer counts policy and informational alerts toward an incident; alerts of malware, exploit and scan classes are never silenced |
| 0.0.70 | **ACME bench suite** | testing | The `acme` suite run against a real zone at the staging CA (under [Testing](#testing)) |
| 0.0.70 | **Sizing** | built in, testing | More measurements, the calculator on the site, the check on the box (under [Sizing](#sizing)) |
| 0.0.70 | **Console** | built in | More languages, an accent colour and a logo (under [Console](#console)) |
| 0.0.70 | **AI, in this order** | built in | Packet trace, the page assistant, proposals with a semantic diff, the Ask page; an on-box model last, after it is measured against forwarding (under [AI](#ai)) |
| later | **Line quality** | built in | Continuous latency and loss to a few targets through each uplink, a 24-hour graph on Status, a doctor warning and a notification past a threshold. Evidence for SQM tuning and for the ISP; it tells the brain "the line is bad" apart from "an attack" |
| later | **Adaptive SQM** | built in | The shaper's rate follows the line instead of one fixed number: on a line whose real rate moves (a provider whose upload limit comes and goes, LTE, a satellite link) a fixed rate either wastes capacity or stops shaping. The box already measures latency through each uplink (line quality above, and the probes of several uplinks); when latency rises under load the rate of that direction's cake steps down, and it climbs back slowly while the line is calm, between a floor and a ceiling the admin sets (`[sqm]` `download`/`upload` stay the ceiling; a new minimum and a target latency). One loop per uplink and direction, runtime state outside Apply and rollback, the current rate shown on the SQM page and in `swirlgate uplinks`. Works on a single uplink too. To settle by measurement before building: the step sizes and the damping, so the rate does not saw up and down |
| later | **Tailscale** | add-on | For an uplink behind CGNAT, where nothing reaches WireGuard from outside. Subnet router and exit node, from the vendor's apt repository as Zeek is; the tailnet interface is a firewall zone like any VPN |
| later | **AI use per device** | built in | The per-device summary and the Status card of "AI services: visibility" |
| later | **Backup: an encrypted archive** | built in | The nightly archive is encrypted with a passphrase before it leaves the box, for a target that is somebody else's disk or share (an NFS share is neither encrypted nor authenticated). The passphrase is a secret of the box, shown once; restoring asks for it |
| later | **UPS: network cards, and serving the inside** | add-on | A UPS reached over the network (SNMP or the vendor's XML card) next to the USB one, and the box as a NUT server for other machines on chosen inside networks |

Parked, for small and medium business, on demand: a captive portal with vouchers for a guest network;
FreeRADIUS (WPA-Enterprise and a VLAN per user or device); an IGMP proxy for an ISP's IPTV; a 4G/5G modem as an uplink
(under [Networking](#networking)).

## Console

- **More languages.** The console is translated into Turkish; keep the pseudo-locale
  test and `msgfmt --check` green so an unwrapped string fails the build. The community adds further
  languages the way LuCI's does.
- **Theme packages and white-label.** An accent colour and logo setting. Theme packages, if ever, are CSS
  variables only, with no templates or JavaScript.

## Networking

- **A 4G/5G modem as an uplink, what is left.** A modem that shows up as an Ethernet device (cdc_ether, RNDIS, cdc_ncm) is
  an ordinary DHCP uplink and can be `restricted`. Left: a modem that has to be dialled (ModemManager, QMI or MBIM: the
  modem's own session, its APN and PIN), its signal and data-cap figures on the Status page, and a data cap that makes the line
  restricted by itself.
- **Multi-WAN rules, what is left.** IPv6 rules; named services as a table of ports. Application recognition is not
  planned, and neither are lists of a service's names or address ranges kept by the project (under
  [Not planned](#not-planned)).
- **Multi-WAN, what is left.** Several uplinks are built (balance or failover, per-network pins, a probe per uplink,
  IPv4). To build: IPv6 across uplinks (a delegated prefix per uplink and routing by source prefix, no NAT66); a 4G/5G modem as an uplink (the modem's own management network, a data cap, a metered line that is
  used only when the others are down); stickiness for a time window instead of by hash. An uplink key per tunnel the
  box dials out is in the table above. The limit of eight uplinks stays, and the wizard sets up one uplink: a second
  one is added on the Networks page.
  Not yet run on hardware: two PPPoE uplinks in failover mode, and a mobile modem as the restricted
  uplink.
- **FRR and HA.** OSPF/BGP through FRR (`vtysh --dryrun`, `frr-reload.py`, networkd
  `ManageForeignRoutes=no`) and VRRP with conntrackd. Neither is needed for a home or small office, so both
  come last, if at all.

## Add-ons

- **A shared frame for sources.** Give every add-on and `[[block_feed]]` the same notion of a source:
  whether it is on, where its secret lives (`/etc/swirlgate/sources/<addon>/<name>.secret`, root:swirlgate
  0640, carried by the backup), last successful update, entry count and last error. One status row shape
  per source through a `swirlgate-priv` verb, one console component for it, and a doctor warning when a
  source has failed for longer than its interval. `[[block_feed]]` gains an optional credential (Basic auth
  or a bearer header).
- **Zeek Intel Framework.** Load `policy/frameworks/intel/seen` and a feed directory so a threat-intel feed
  (abuse.ch, MISP, CrowdSec CTI, a paid vendor) can raise Zeek notices. Feeds are fetched like
  `[[block_feed]]` and converted to Zeek's intel format (address, subnet, domain, URL, file hash), so one
  list can both drop traffic in nft and raise a notice. Status shows intel matches per feed and feed
  health. `zkg` packages stay unsupported because they run outside code; at most a short list that
  swirlgate tests and pins (JA3/JA4 and the like).
- **A CrowdSec bouncer as an add-on for an external log collector.** The query and DHCP stream already
  leaves through `[dns] log_queries` and `[journal_export]`, and a collector's block list can be pulled with
  `[[block_feed]] kind = "mac"`; the bouncer side is not built.

## Hardening

It gets a `swirlgate doctor` check and a line in `docs/explanation/hardening.md`.

- **Module lock after boot.** `kernel.modules_disabled=1` once the modules the box needs are loaded; it is
  one-way until reboot. A setting, off by default: an admin switches it on when the hardware has its final shape,
  and off again (and reboots) before adding a card. With it on, the box preloads every module swirlgate can ask
  for, whatever the config uses today (nftables and conntrack families, bridge, 8021q, ppp/pppoe, ifb and sch_cake,
  wireguard, nfnetlink_queue, tun, xfrm/esp), so no Apply and no add-on needs a reboot; NIC drivers are loaded by
  the hardware that is present at boot. The lock closes in a unit after network-online and the add-on units. A
  device of a new kind plugged in later does not work until the lock is off and the box has rebooted.

## AI

An operator already gets read-only advice over MCP and applies it by hand. The brain track (watching,
bounded autonomy, a hardened channel) has its own plan in `brain/`.

- **Page assistant.** Explains only, on two or three pages, with a deterministic diagnosis behind it.
- **Proposals with a semantic diff.** The model sends a TOML diff, `config.load` checks it, and it waits as
  a pending proposal in the console; the admin applies it with the usual confirm and rollback. No token
  can apply.
- **Onboarding assistant.** The deterministic wizard first, a model on top later.
- **Packet trace.** "Would A reach B:443, and which rule decides?" computed from swirlgate's own rules; the
  model only explains the result.
- **Ask page.** An OpenAI-compatible `[assistant] endpoint` (private addresses only), no JavaScript, CSP
  unchanged.
- **AI services: visibility.** The `ai-services` list is built in. Still to build, from parts that exist:
  with `[dns] log_queries` on, a per-device summary of service and count (not the queries) on the DNS page and
  as an MCP tool, using the names in that list; an optional Status card. A device with its own DoH bypasses it,
  so this is best effort.
- **An on-box model.** With a larger box (i5-class, 32 GB, NVMe, 2.5G ports) a CPU-capped model slice
  becomes possible, to be measured against forwarding first.
- **Later:** device recognition, a config `lint`, an update advisor, a digest.

## Sizing

Measure first, then calculate: a calculator is only as good as the measurements behind it.

- **More measurements.** A 1G-clean download sink, WireGuard, Zeek on 3 and 6 networks, a larger Suricata
  ruleset, memory per ruleset and per Zeek worker, and log volume per Gbit/day. Inputs the model has to
  capture: line speed, PPPoE (one core, not spread over NIC queues), cake (one core per direction),
  WireGuard crypto, Suricata cores and RAM, one Zeek worker per watched network, CrowdSec, conntrack RAM,
  log retention disk, one pmacctd per watched network, port count. Re-measure on every release so the
  coefficients file has a commit behind it.
- **A calculator on the site.** A static page that reads the coefficients JSON. Inputs: line speed and
  type, users and devices, segments and VLANs, add-ons and the networks they watch, ruleset, VPN share,
  log retention, multi-WAN. Output: a tier with example hardware, bottleneck warnings ("1 Gbit PPPoE plus
  cake takes one core of this box to 90 %") and 30 to 50 % headroom.
- **A sizing check on the box.** `swirlgate doctor` and the status page compare the real per-core load
  with the plan ("the PPPoE core peaks at 85 %; one more Suricata segment crosses the limit").

## Testing

- **ACME bench suite.** The `acme` suite is written and has not run against a real zone yet: it needs a test zone and
  a DNS token. The flow has been checked by hand against Let's Encrypt staging (issue, name change, back to self-signed).

## Not planned

- **Service lists for Multi-WAN rules.** Which names and address ranges make up a conferencing or streaming service
  changes with the provider. A rule takes the addresses and names its admin writes; the project keeps no such list.

- **A full log collector as an add-on.** A collector is valuable because it sits outside what it watches;
  detection, the log archive, alerting and a decoy on the firewall itself would let a compromised box erase
  its own traces. It could be a separate project; the firewall's side is the `[[block_feed]]` and
  `[journal_export]` hooks above.
- **A self-built kernel.** Debian's kernel keeps Secure Boot through shim, its security updates and the
  hardware coverage; the hardening items above narrow the reachable kernel surface inside Debian instead.
- **Switching language.** Python stays; Rust would only ever be for `swirlgate-priv`, and Go would move
  security updates from apt to rebuilds.
- **A reverse proxy on the firewall.** It would put an HTTP parser that faces the internet on the box that
  guards everything else.
- **AdGuard Home or Pi-hole.** A second source of truth beside dnsmasq's feeds and policies.
- **ntopng.** Heavy and under a mixed licence; Zeek and the traffic counters cover most of it.

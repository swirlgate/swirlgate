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
Suricata or Zeek. Every item comes in its narrowest form first.

| Release | Item | Kind | Narrowest form |
|---|---|---|---|
| 0.0.63 | **Edit in place, the rest** | built in | A record's name is a link that opens its filled form, as firewall rules, port forwardings, VPN peers and static hosts already do: DNS records, DoH servers, block feeds, ad-blocking feeds, VLANs, and a quarantined device's name and note |
| 0.0.63 | **Backup targets** | built in, NFS client as an add-on | System → Backup gets a target next to the box's own disk: an external USB disk or an NFS share. The box mounts the target itself, one way, for the backup only. The page warns that the archive holds secrets (WireGuard keys, the PPPoE password); doctor looks at "target mounted" and the last backup's age. Encrypting the archive with a passphrase follows; SMB later in the same shape |
| 0.0.63 | **Nightly backup time** | built in | The hour of the nightly backup is a setting on the Backup page (`[backup]` has only the directory and how many to keep; the timer is fixed) |
| 0.0.63 | **The brain proposes rules to silence** | built in, needs a paired brain | A button on the Suricata page: the brain's model reads "Alerts by rule, last 24 hours" and proposes rule ids for `[suricata] disable` as a staged change, a reason and a checkbox per rule. A person applies it; a rule of a severe class is never proposed; every proposal is in the audit log |
| 0.0.63 | **Unbound** | add-on | A recursive, DNSSEC-validating resolver as dnsmasq's upstream: the alternative to DoH for a user who wants no upstream at all. dnsmasq stays in front (leases, records, feeds, policies) |
| 0.0.63 | **UPS (NUT)** | add-on | A clean shutdown when the battery runs low, battery state on Status, a notification when power is lost and when it returns. A USB UPS on the box first; a NUT server on the LAN, with the box as its client, second |
| 0.0.63 | **Prometheus metrics** | add-on | `prometheus-node-exporter` and a small swirlgate exporter (uplink state, cake, conntrack, DHCP leases, add-on health, doctor results): the "send it to your collector" pattern of NetFlow and journal export. It listens on chosen inside networks only, never on the WAN |
| 0.0.63 | **Canary: CrowdSec scenario** | built in | A CrowdSec scenario that bans a WAN-side source that touches the decoy address or a decoy port. The inside decoys themselves (address, ports, hits, notification) are built in |
| 0.0.64 | **Line quality** | built in | Continuous latency and loss to a few targets through each uplink, a 24-hour graph on Status, a doctor warning and a notification past a threshold. Evidence for SQM tuning and for the ISP; it tells the brain "the line is bad" apart from "an attack" |
| 0.0.64 | **Adaptive SQM** | built in | The shaper's rate follows the line instead of one fixed number: on a line whose real rate moves (a provider whose upload limit comes and goes, LTE, a satellite link) a fixed rate either wastes capacity or stops shaping. The box already measures latency through each uplink (line quality above, and the probes of several uplinks); when latency rises under load the rate of that direction's cake steps down, and it climbs back slowly while the line is calm, between a floor and a ceiling the admin sets (`[sqm]` `download`/`upload` stay the ceiling; a new minimum and a target latency). One loop per uplink and direction, runtime state outside Apply and rollback, the current rate shown on the SQM page and in `swirlgate uplinks`. Works on a single uplink too. To settle by measurement before building: the step sizes and the damping, so the rate does not saw up and down |
| 0.0.64 | **Tailscale** | add-on | For an uplink behind CGNAT, where nothing reaches WireGuard from outside. Subnet router and exit node, from the vendor's apt repository as Zeek is; the tailnet interface is a firewall zone like any VPN |
| 0.0.64 | **AI use per device** | built in | The per-device summary and the Status card of "AI services: visibility" |

Parked, for small and medium business, on demand: a captive portal with vouchers for a guest network;
FreeRADIUS (WPA-Enterprise and a VLAN per user or device); an IGMP proxy for an ISP's IPTV; a 4G/5G modem as an uplink
(under [Networking](#networking)).

## Console

- **More languages.** Translate the remaining console pages into Turkish in batches; keep the pseudo-locale
  test and `msgfmt --check` green so an unwrapped string fails the build. The community adds further
  languages the way LuCI's does.
- **Theme packages and white-label.** An accent colour and logo setting. Theme packages, if ever, are CSS
  variables only, with no templates or JavaScript.

## Networking

- **A 4G/5G modem as an uplink, what is left.** A modem that shows up as an Ethernet device (cdc_ether, RNDIS, cdc_ncm) is
  an ordinary DHCP uplink and can be `restricted`. Left: a modem that has to be dialled (ModemManager, QMI or MBIM: the
  modem's own session, its APN and PIN), its signal and data-cap figures on the Status page, and a data cap that makes the line
  restricted by itself.
- **Multi-WAN rules, what is left.** Curated service presets by name (a file of names per service, in the style of the AI
  list) and by address range (a provider's published ranges, for the media of conferencing services); IPv6 rules; named services
  as a table of ports. Application recognition is not planned.
- **Multi-WAN, what is left.** Several uplinks are built (balance or failover, per-network pins, a probe per uplink,
  IPv4). To build: IPv6 across uplinks (a delegated prefix per uplink and routing by source prefix, no NAT66); more than
  eight uplinks; a 4G/5G modem as an uplink (the modem's own management network, a data cap, a metered line that is
  used only when the others are down); stickiness for a time window instead of by hash; an uplink key per tunnel the
  box dials out; the wizard asking for a second uplink.
  Not yet run on hardware: two PPPoE uplinks together, and a mobile modem as the restricted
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

Both items get a `swirlgate doctor` check and a line in `docs/explanation/hardening.md`.

- **Blocklist rarely needed, CVE-heavy kernel modules.** Candidates: bluetooth, firewire, thunderbolt,
  dccp, sctp, rds, tipc, n_hdlc, cramfs, udf (the list is to be finalised). Ship `install <mod> /bin/false`
  in a `/usr/lib/modprobe.d/` file, because a plain `blacklist` line still allows an explicit modprobe.
  First check that nothing swirlgate or an add-on loads them (Suricata and Zeek protocol parsers are
  userspace). An owner who needs a module can override it in `/etc/modprobe.d/`.
- **Module lock after boot.** `kernel.modules_disabled=1` once the modules the box needs are loaded; it is
  one-way until reboot. The full module set has to be preloaded first, derived from the config and the
  installed add-ons: NIC drivers, nftables and conntrack families, bridge, 8021q, ppp/pppoe, ifb and
  sch_cake, wireguard, nfnetlink_queue, tun, xfrm/esp, btrfs. Open questions: what an Apply that needs a
  new module does (refuse with "reboot to enable", or lock only after the first confirmed Apply); USB NICs
  plugged in later stop working until reboot, so the lock needs an opt-out; and when exactly to lock (a
  unit after network-online and the add-on units).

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
  cake takes one core of this box to 90 %"), 30 to 50 % headroom, and the optional brain box.
- **A sizing check on the box.** `swirlgate doctor` and the status page compare the real per-core load
  with the plan ("the PPPoE core peaks at 85 %; one more Suricata segment crosses the limit").

## Testing

- **ACME bench suite.** The `acme` suite is a stub; the flow has been checked by hand against Let's
  Encrypt staging (issue, name change, back to self-signed). Automate it against a test zone.

## Not planned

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

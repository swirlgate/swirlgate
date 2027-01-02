
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/swirlgate-horizontal-dark-transparent.svg">
    <img alt="Swirlgate" src="docs/brand/swirlgate-horizontal-light-transparent.svg" width="420">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/headline-dark.svg">
    <img alt="A firewall your own local model can watch — and, if you allow it, defend." src="docs/images/readme/headline-light.svg" width="760">
  </picture>
</p>

<div align="center">

Debian-based | x86 | console for you | optional read-only MCP for agents$`\color{#EF4F5F}{\textsf{*}}`$ | optional brain that runs on the box$`\color{#EF4F5F}{\textsf{*}}`$ | single config file | built-in add-ons | signed kernel | secure boot | a btrfs root you can roll back

<small>$\color{#EF4F5F}{\textsf{*}}$ Any model & agent harness can connect. Inference on the same LAN recommended, the defence should not depend on the internet being up.</small>

</div>

<br>

<div align="center">

[Install](docs/install-quick.md) | [First setup](docs/first-setup.md) | [Replace a router](docs/replace-a-router.md) | [Guides](#documentation) | [Configuration](docs/reference/configuration.md) | [Hardening](docs/explanation/hardening.md) | [Hardware](docs/explanation/hardware.md)

</div>

<br>

<p align="center">
  <a href="https://github.com/swirlgate/swirlgate/actions/workflows/test.yml"><img alt="test" src="https://github.com/swirlgate/swirlgate/actions/workflows/test.yml/badge.svg"></a>
  <a href="https://www.bestpractices.dev/projects/18716"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18716/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/swirlgate/swirlgate"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/swirlgate/swirlgate/badge"></a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="website/console/shots/status-dark.webp">
  <img alt="The Status page" src="website/console/shots/status.webp">
</picture>

<br>

## Why Swirlgate

<br>

- Linux network management the way you know it: config-based, plain text, one file. Yours.
  → [Configuration](docs/reference/configuration.md)

- Debian's signed kernel, Secure Boot, Debian's security updates, and a btrfs root that takes a snapshot around
  every upgrade and can boot back. → [Snapshots](docs/guides/snapshots.md)

- Who knows, one day you may hand its management to the inference server on your own LAN as well.
  → [The brain](docs/guides/brain-overview.md)

<br>

## What is in the box

<br>

| | |
|---|---|
| **Routing** | Ports pinned by MAC, bridges, VLANs; DHCP, PPPoE or static uplinks, several of them together ([Multi-WAN](docs/guides/multiwan.md): shared by weight, or one as a spare); IPv6 with prefix delegation; SQM (cake); Dynamic DNS; UPnP, NAT-PMP and PCP for the networks you name |
| **Firewall** | Zones and rules with time windows, port forwarding, device quarantine, anti-spoofing, country blocking, block feeds (lists of addresses or MACs fetched from a URL), a [canary](docs/guides/canary.md) (a decoy address and ports nothing has a reason to touch) |
| **DNS and DHCP** | Leases and static hosts, local records, block lists, DNS-over-HTTPS upstream or a validating resolver of its own (Unbound, [add-on](docs/guides/addons.md)), an NTP server |
| **VPN** | WireGuard; OpenVPN and IPsec site-to-site as [add-ons](docs/guides/addons.md) |
| **Inspection** ([add-ons](docs/guides/addons.md)) | Suricata (IDS/IPS), Zeek (connection logs), CrowdSec (shared ban lists), Prometheus metrics |
| **Seeing what happens** | A page for [each device](docs/guides/devices.md) on your networks, traffic counters, NetFlow/IPFIX export, [notifications](docs/guides/notifications.md) to Telegram or a webhook |
| **Models and agents** | A read-only MCP server with a token per client, for any model or agent ([for agents](docs/guides/agents.md)); the [brain](docs/guides/brain-overview.md) for a local model that may act |
| **Keeping it running** | A clean shutdown on a [UPS](docs/guides/ups.md) (add-on), nightly backups, unattended security updates, `swirlgate doctor` health checks, a [hardened](docs/explanation/hardening.md) console |

Every feature, each with its guide: [Features](docs/features.md).

<br>

## Hardware

<br>

- Any x86-64 (amd64) box, UEFI or legacy BIOS.

- Two or more wired network ports to be a router and firewall; with one port the box only offers the console
  until you add a second.

- How much CPU and memory a box needs depends on your line's speed and on the add-ons you switch on, so there
  is no single recommended size. → [Hardware](docs/explanation/hardware.md)

- Optional: a model for the [brain](docs/guides/brain-overview.md), on another machine of your network or hosted. The
  brain's agent runs on the firewall itself and is small; the model never does.
  → [Choosing a model](docs/guides/brain-model.md#choosing-a-model)

- Runs as a VM too: on Proxmox, put inference, storage and management on separate bridges and let one
  swirlgate VM route and filter between them. → [Guide and measurements](docs/guides/proxmox.md)

<br>

## Install

<br>

1. **Get the installer ISO** from the
   [latest release](https://github.com/swirlgate/swirlgate/releases/latest) and check it
   ([how](docs/install-quick.md#what-you-need)),
   or build it yourself with `installer/build-iso.sh`. Write it to a USB stick.

2. **Boot the box from the stick.** The install asks three things: the keyboard, the password of
   `swirlgateadmin` (the box's Linux account) and whether it may erase the disk. It needs internet on
   the port that becomes the uplink (`nic0`, the lowest PCI address).

3. **Open the console.** Plug a computer into `nic1`, open `https://192.168.2.1:8443`, compare the
   certificate fingerprint with the one on the box's screen, enter the setup code shown there and
   make the first console account. The **setup wizard** then asks for the host name and time zone,
   an SSH key, the uplink (DHCP, PPPoE or static) and your LAN ports, and applies it all with a confirm
   countdown.

Later changes go the same way: edit, review the diff on **Changes**, apply, confirm within the window
(or `sudo swirlgate confirm`). The full walk-through is [Install](docs/install.md) and
[First setup](docs/first-setup.md).

On an existing Debian 13: add the project's apt repository, `apt.swirlgate.org`, as
[OS updates](docs/guides/updates.md#where-swirlgate-itself-comes-from) shows, and
`sudo DEBIAN_FRONTEND=noninteractive apt install swirlgate`. The console then listens on every address until a config is applied
(`sudo systemctl stop swirlgate-web.service` holds it back). `swirlgate ports` lists the machine's wired NICs with
their MACs, before any config exists; `swirlgate factory-config --mgmt <NIC>` prints a starting config for them
(`<NIC>` is a current name, a MAC or `nic0`); check it with `sudo swirlgate validate`, apply it, confirm, and reboot
once so the NICs take their names: [the steps](docs/install.md#on-an-existing-debian-13), one by one. To write the
config by hand, start from [`examples/example.toml`](examples/example.toml) (on the box:
`/usr/share/doc/swirlgate/example.toml`).

<br>

## Documentation

<br>

Read it at https://swirlgate.org, or on any box at `https://<box>:8443/docs/` once you are signed in to its console. The source is
in [`docs/`](docs/index.md) (`make docs` builds it).

| | |
|---|---|
| **Get started** | [Install](docs/install-quick.md) · [Install, the full guide](docs/install.md) · [First setup](docs/first-setup.md) · [Replace a router](docs/replace-a-router.md) · [Videos](docs/videos.md) |
| **Network** | [Uplink](docs/guides/uplink.md) · [Several uplinks](docs/guides/multiwan.md) · [Networks and VLANs](docs/guides/networks.md) · [Devices](docs/guides/devices.md) · [Dynamic DNS](docs/guides/ddns.md) · [UPnP](docs/guides/upnp.md) · [DNS](docs/guides/dns.md) · [Unbound](docs/guides/unbound.md) · [IPv6](docs/guides/ipv6.md) |
| **Firewall** | [Firewall](docs/guides/firewall.md) · [Block countries](docs/guides/geoip.md) · [Canary](docs/guides/canary.md) |
| **VPN** | [WireGuard](docs/guides/wireguard.md) · [OpenVPN](docs/guides/openvpn.md) · [IPsec](docs/guides/ipsec.md) |
| **Inspection** | [Add-ons](docs/guides/addons.md) · [Suricata](docs/guides/suricata.md) · [Zeek](docs/guides/zeek.md) · [CrowdSec](docs/guides/crowdsec.md) · [Prometheus metrics](docs/guides/metrics.md) |
| **Models and agents** | [MCP](docs/guides/mcp.md) · [For AI agents](docs/guides/agents.md) · [The brain](docs/guides/brain-overview.md) · [Notifications](docs/guides/notifications.md) |
| **Keeping it running** | [Backup](docs/guides/backup.md) · [Snapshots](docs/guides/snapshots.md) · [OS updates](docs/guides/updates.md) · [Going back to an older version](docs/guides/updates-downgrade.md) · [Logs and disk writes](docs/guides/logs.md) · [UPS](docs/guides/ups.md) · [Certificate](docs/guides/certificate.md) · [On Proxmox](docs/guides/proxmox.md) |
| **Reference** | [Configuration](docs/reference/configuration.md) · [Command line](docs/reference/cli.md) · [Health checks](docs/reference/doctor.md) · [Release notes](docs/releases/0.0.69.md) |
| **How it works** | [Apply and rollback](docs/explanation/how-it-works.md) · [Hardening](docs/explanation/hardening.md) · [Hardware](docs/explanation/hardware.md) |
| **Before you trust it** | [How it is built and tested](docs/explanation/how-it-is-built.md) · [Threat model: prompt injection](docs/explanation/threat-model.md) · [Compared with OPNsense, VyOS and OpenWrt](docs/explanation/compared.md) |

<br>

## Contributing

<br>

Bug reports, hardware reports and documentation fixes are as welcome as code. For a code change, open an
issue first and wait for a go: [`CONTRIBUTING.md`](CONTRIBUTING.md) says why, what fits the project, and what
a change needs to be merged (tests, documentation, a signed-off commit). Security problems go the private way,
see [below](#reporting-a-security-problem).

Want an add-on that is not there yet? A new one is contributed by pull request:
[`dev/ADDONS.md`](dev/ADDONS.md) says what is accepted and which pieces an add-on has.

Swirlgate is meant to become a community project, and it starts with one maintainer. How somebody becomes a
maintainer, who decides what until then, and the project's relation to money are in
[`GOVERNANCE.md`](GOVERNANCE.md): all of swirlgate is free software, and what is free today stays free. How we treat
each other is in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

<br>

## Development

<br>

`WEB=1 make test` runs the tests; `packaging/build-deb.sh` builds the .deb. [`AGENTS.md`](AGENTS.md)
has the working rules, [`dev/`](dev/) the plans, roadmap and test notes, and
[`dev/THEME.md`](dev/THEME.md) the console's look.

<br>

## License

<br>

GPL-3.0-or-later — see [`LICENSE`](LICENSE). Swirlgate runs on Debian and other people's free software
(Suricata, Zeek, CrowdSec and the rest): [third-party licences](docs/explanation/third-party.md).

<br>

## Reporting a security problem

<br>

Please do not open a public issue. Use GitHub's private vulnerability reporting (the repository's
*Security* tab → *Report a vulnerability*), or the e-mail address in [`SECURITY.md`](SECURITY.md),
which also says what to include and what to expect.

The maintainer has builds of swirlgate attacked from inside their LAN by language models, for hours at a time and
with nothing blocking the attacker. This is the project's own testing, not an independent audit.
[The hardening page](docs/explanation/hardening.md#testing) lists every round, with its findings and what was done
about each.

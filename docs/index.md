# swirlgate

swirlgate is a firewall for an x86 box with several network ports, built on Debian stable. One
file describes the whole box, `/etc/swirlgate/swirlgate.toml`. A web console edits that file. Every
change is applied with a confirm window: if a change cuts you off, the box puts the old config back
by itself.

![The Status page: the box, its networks' traffic and every port at a glance](images/console/status.png#gh-light-mode-only)
![The Status page: the box, its networks' traffic and every port at a glance](images/console/status-dark.png#gh-dark-mode-only)

A fresh install does what a router and firewall does: ports, bridges and VLANs; DHCP, PPPoE or
static uplinks; zones and rules; DNS with block lists; IPv6; WireGuard; country blocking; and backups.
It is plain Debian stable plus one package, `swirlgate` (what that package needs comes from Debian): a signed
kernel, Secure Boot, Debian's security updates and a btrfs root you can roll back.

What most routers leave out comes as [add-ons](guides/addons.md), installed from the console when you
want them and not before: intrusion detection and prevention (Suricata), connection logs (Zeek), shared
ban lists (CrowdSec), OpenVPN, IPsec, and the AI add-on (MCP access and the brain). The firewall is
complete without any of them.

## Where to start

<div class="grid" markdown>

**New box** — [Install](install-quick.md) from the ISO, then walk through the [first setup](first-setup.md).

**Replacing a router** — [Replace a router](replace-a-router.md): what to copy from the old one
before you swap the cables.

**A host with several segments** — [Swirlgate in a VM on Proxmox](guides/proxmox.md): inference, storage and
management kept apart on one Proxmox node, with measurements.

**Looking something up** — [Configuration](reference/configuration.md) lists every key of
`swirlgate.toml`; [Command line](reference/cli.md) every `swirlgate` command.

**How it works** — [Apply and rollback](explanation/how-it-works.md): what happens between Apply and
a running box, and why a bad change cannot lock you out.

</div>

## How these pages are organised

- **Get started** takes a new box from the USB stick to a working network.
- **Guides** each cover one job: the uplink, your networks, the firewall, a VPN, an add-on.
- **Reference** is made from the code itself, so it always matches the version you run.
- **How it works** explains the parts you do not see.

The same pages ship on every box: the console serves them at `/docs`, so they are there when the
internet is not.

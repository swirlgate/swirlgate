# swirlgate next to OPNsense, VyOS and OpenWrt

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The three projects below are older, larger and tested by far more people than swirlgate. This page says
where each of them is the better pick, what swirlgate lacks today, and the few things it does differently.

</div>

What is said about the other projects here is a summary by an outsider and can be out of date: their own
documentation is the source. A correction is welcome as a pull request.

## Pick the other one when

| You need | Look at | Why |
|---|---|---|
| A firewall many people have run for years | OPNsense, OpenWrt | OPNsense has released since 2015 and OpenWrt since 2004, both with large communities and many eyes on the code. Swirlgate has one maintainer so far, and its first public release was in December 2026. |
| Two uplinks with IPv6 on both, or a failover many people have run | OPNsense, VyOS, OpenWrt | Gateway groups in OPNsense, WAN load balancing in VyOS, the `mwan3` package in OpenWrt. Swirlgate has [balancing and failover](../guides/multiwan.md) too, but for IPv4 only, and few people have run it. |
| Two boxes that take over from each other | OPNsense, VyOS | CARP in OPNsense, VRRP with connection-state sharing in VyOS. Swirlgate has no high availability. |
| OSPF or BGP | VyOS, OPNsense | Part of VyOS itself; a plugin (FRR) in OPNsense. Swirlgate has static routes only. |
| A router that is also your Wi-Fi access point | OpenWrt | Swirlgate has no Wi-Fi. It expects access points behind it. |
| A small ARM or MIPS router, or a device you already own | OpenWrt | It runs on a very long list of consumer hardware. Swirlgate is x86-64 only. |
| A large catalogue of plugins or packages | OPNsense, OpenWrt | Swirlgate's add-ons are a fixed set in the source tree. There is no plugin system. |
| Everything from one command line, as on a carrier router | VyOS | Its whole configuration is one CLI with commit, compare and rollback to an earlier revision. |
| A vendor and a support contract | OPNsense, VyOS | Both have a company behind them that sells support. Swirlgate has none. |
| A line faster than 2.5 Gbit/s | a project with users on such lines | Swirlgate was measured up to 2.5 Gbit/s and says nothing above it. |

## What swirlgate lacks

Besides the rows above:

- **Years.** No track record, no history of handled vulnerabilities, no independent audit.
- **People.** Swirlgate has one maintainer today. It is meant to become a community project, and that
  starts with the people who join now (`CONTRIBUTING.md` and `GOVERNANCE.md` in the repository).
- **A second line of work for the box.** No captive portal, no web proxy for users, no traffic accounting
  per user, no RADIUS.
- **Console languages.** English and Turkish, for now; what a refused configuration says stays English. A translation
  into any other language is welcome:
  [`CONTRIBUTING.md`](https://github.com/swirlgate/swirlgate/blob/main/CONTRIBUTING.md#translating-the-console)
  says how.
- **A wide hardware list.** Two boxes were measured ([Hardware](hardware.md)); reports from others are how
  that list grows.

## What swirlgate does differently

None of these is unique in every part. Together they are the reason the project exists.

- **Plain Debian underneath.** Debian stable, its signed kernel, Secure Boot and its own security updates,
  with nothing rebuilt. What you know about a Debian server holds on the box: `apt`, `systemctl`,
  `journalctl`, nftables, systemd-networkd. OPNsense is built on FreeBSD; OpenWrt is its own distribution for
  small devices; VyOS is based on Debian with its own configuration system on top.
- **One text file is the whole box.** `/etc/swirlgate/swirlgate.toml`. The console edits a staged copy of
  that same file and shows the difference before anything is applied, so the file and the pages cannot
  disagree. You can keep it in git, write it by hand, or never open it.
- **A change that cuts you off undoes itself.** Every apply is on trial for 90 seconds and is put back unless
  you confirm it ([Apply and rollback](how-it-works.md)). VyOS offers this as `commit-confirm`; here it is
  the only way to apply, from the console and the command line alike.
- **A snapshot around every upgrade.** The root file system is btrfs, an upgrade takes a snapshot first, and
  the box can be rolled back to it ([Snapshots](../guides/snapshots.md)).
- **A read-only door for models.** An MCP server with a token per client, so the agent you already use can
  look at the box and cannot change it ([MCP](../guides/mcp.md)).
- **An optional agent that may act.** The [brain](../guides/brain-overview.md) watches with a model on
  your own hardware and, if you allow it, blocks an address or isolates a device for a limited time. The
  firewall enforces every limit ([threat model](threat-model.md)). Nothing else on the box needs it.

## If you are undecided

Run swirlgate [in a VM](../guides/proxmox.md) next to the router you have. It replaces nothing, and an hour
with the console and the config file tells you more than this page.

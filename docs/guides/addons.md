# Add-ons

The firewall is complete on its own. An **add-on** is an application swirlgate knows how to install,
configure and remove; **Add-ons → Install** lists every one in swirlgate's registry with its state.
The console only ever names an add-on: what gets installed comes from the registry, never from the
page. Installing and removing act on the box at once, are written to **Status → Audit**
(`addon.install`, `addon.remove`) and are not part of the staged configuration.

An installed add-on's pages appear in the **Add-ons** menu beside **Install**. Three have their page elsewhere: OpenVPN and
IPsec are tabs of **Network → VPN**, beside WireGuard, and the Prometheus exporters are **System → Metrics**. The brain has the
menu **Brain**, which is always there. When an add-on is removed, its pages
go away and their addresses lead back to **Add-ons → Install**.

| Add-on | What it is | Guide |
|---|---|---|
| IPsec site-to-site | strongSwan IKEv2 tunnels as routed interfaces in a zone | [IPsec](ipsec.md) |
| Suricata | Signature-based intrusion detection on the networks you choose | [Suricata](suricata.md) |
| Zeek | Network metadata as JSON logs | [Zeek](zeek.md) |
| CrowdSec | Bans attackers from the box's logs and the community blocklist | [CrowdSec](crowdsec.md) |
| OpenVPN | A VPN server for clients that cannot use WireGuard | [OpenVPN](openvpn.md) |
| UPS | Watches a UPS, tells you about the power and shuts the box down in time | [UPS](ups.md) |
| Unbound | A resolver of the box's own that checks DNSSEC, with no DNS provider in between | [Unbound](unbound.md) |
| Prometheus metrics | Two exporters a Prometheus server reads: the machine, and the firewall's own state | [Metrics](metrics.md) |
| NFS client | Lets the nightly backup go to an NFS share | [Backup](backup.md#an-nfs-share) |
| AI | MCP access for AI clients, and what the brain needs from the firewall | [below](#ai) |
| Brain | An agent on this box that watches with the model you choose and, within limits, acts | [below](#brain) |

All but AI are packages: installing one runs apt on the box (from Debian, from the vendor's own
signed repository with its key pinned, or, for the brain, from the source this box takes `swirlgate` from), which can take several minutes. When another apt run holds apt's
lock at that moment (Debian's daily package update, unattended-upgrades), the install waits for it, up to two
minutes each for the package lists, the download and dpkg; if it is still held then, the install is refused with
*another apt run … held apt's lock*: try again when **System → Maintenance → Updates** no longer says apt is busy. Removing
waits the same way.

When an install fails, the message shows the last lines apt and dpkg printed, so the reason is in it (a vendor's
server refusing a download, a package's own set-up step failing). If the package was left half-configured, the
message says so and names the way out, `sudo dpkg --configure -a`, which is also what `swirlgate doctor` (check
`packages`) and **System → Maintenance → Updates** show for that state.

A configuration that needs an add-on this box does not have is told so before it is applied: `swirlgate validate`,
the console's staging and apply list every missing add-on at once, each with the command that installs it. A
section that is switched off (`enabled = false`) does not need its add-on. An add-on whose package is
half-configured (its post-install step failed, so `dpkg` has not finished it) counts as not installed: the message
names the package and says `sudo dpkg --configure -a`, not "install it".

One exception, on purpose: when the configuration **already in force** names Zeek or CrowdSec and the box has lost
them (removed by hand, or a package that did not finish), an unrelated change (a firewall rule, a DHCP lease) is
still accepted, so a missing monitor does not lock you out of every other change. `swirlgate doctor` reports the
missing add-on (checks `zeek` and `packages`). A *new* use of them, and Suricata, OpenVPN, a UPS, Unbound or the metrics exporters in any case, is
refused until the add-on is installed.

## Updating an add-on

Debian's add-on packages (Suricata, OpenVPN, IPsec, UPS, Unbound, the Prometheus node exporter, the NFS client) are in the nightly update run. The ones from the project's own
repository (Zeek, CrowdSec) are upgraded by **Install now** on System → Maintenance → Updates, or `swirlgate upgrade`, not at night
([why](updates.md#zeek-crowdsec-and-the-nightly-run)). After any package run, an add-on service that a failed
step left stopped is started again, and one that still runs a program the package replaced is restarted
([When one package cannot be installed](updates.md#when-one-package-cannot-be-installed)).

## Removing an add-on

**Remove** stops the add-on's units, takes its packages off with `apt remove` and drops the repository, key and
pin that came with it. Units that the install masked so that Debian's own copy would never run (Suricata's,
OpenVPN's, NUT's, Unbound's, the node exporter's and those that come with the NFS client) are unmasked again, and CrowdSec's hub-update timer, which would stay failed without its package, is
cleared. **It does not delete what you may want to keep**: the page says which of the paths in the table exist on
the box after a removal, and they stay until you delete them.

Two removals can be refused:

- **Unbound**, while the running configuration, or one on trial, resolves names with it: no name would resolve without
  it. Switch it off first ([Unbound](unbound.md#turning-it-on)).
- **The NFS client**, while the box mounts an NFS share of your own or `/etc/fstab` names one. Its packages may have been
  here before the add-on, and that mount needs them. Unmount the share and take the line out first.

**Delete its data** is a choice on the same button, off by default. Tick it and the console does not remove
anything yet: it lists the paths that exist on this box and say, per add-on, what is lost, and deletes only when you
press the second button. It purges the packages (so that a later install writes their settings again) and deletes
exactly the paths in the table, which are fixed in swirlgate and never taken from the request. Everything you stored
for the add-on through swirlgate's secret commands (IPsec pre-shared keys, Suricata's rule-source codes, the
CrowdSec Console enrolment, the NUT server's password) lives in those paths and goes with them. It cannot be brought back from here: only a
backup or a snapshot has it. Deleting is refused while any configuration that is, or can become, the running one still names the
add-on (the running one, a change on trial, the staged one, and the history entry a boot fell back to) (`[openvpn]`, `[crowdsec]`, an enabled `[suricata]`, `[zeek]`, `[ups]`, `[unbound]` or `[metrics]`, an `[[ipsec]]` tunnel, a `[backup]` with `target = "nfs"`): take the section
out, apply and confirm first.

| Add-on | Kept by a plain removal | Also deleted with the option | What is lost |
|---|---|---|---|
| IPsec | `/etc/swirlgate/ipsec` (the tunnels' pre-shared keys), `/etc/swanctl` | the same | the keys: each tunnel needs its key set again and given to the peer |
| Suricata | `/etc/suricata`, `/var/lib/suricata` (the rules), `/var/log/suricata`, `/etc/swirlgate/sources/suricata` (the rule sources' secrets) | the same | the downloaded rules, logs, alerts and the sources' codes |
| Zeek | `/opt/zeek`, with its logs | the same | everything Zeek recorded |
| CrowdSec | `/etc/crowdsec`, `/var/lib/crowdsec` (hub, database, the box's credentials), `/etc/swirlgate/sources/crowdsec` (the Console enrolment) | the same | the decisions database and the enrolment, which is done again |
| OpenVPN | `/etc/swirlgate/openvpn` (the CA, the server key, the issued certificates), `/etc/openvpn` | the same | the certificate authority and every client certificate: all client profiles stop working for good |
| UPS | `/etc/swirlgate/ups` (the passwords), `/etc/nut` | the same | the password for another machine's NUT server, which is typed again |
| Unbound | `/etc/unbound` (Debian's settings, which swirlgate does not use) | the same | nothing of yours |
| Prometheus metrics | `/var/lib/prometheus/node-exporter`, which swirlgate does not use | the same | nothing swirlgate stored |
| NFS client | `/etc/nfs.conf`, `/var/lib/nfs` | the same | nothing of the backups: they are on the share |

What the option leaves on purpose: the sections in `swirlgate.toml`, your own `/etc/swirlgate/suricata.local.rules`,
the console's accounts and audit, and the packages that came with the add-on as dependencies. A path that is a
symbolic link, one below a link, or a mount point is named and left alone, and a path that cannot be deleted is
named in the answer while the rest is still deleted: the add-on is removed either way and the answer says what is
left. The audit log has one row for a removal with data (`addon.remove_data`) that lists every path that was there before and is gone after, whether the package's purge or swirlgate
removed it, never their contents. Installing the add-on again afterwards is a first install.

From a shell:

```
sudo swirlgate addon-remove openvpn                          # as the console's plain Remove
sudo swirlgate addon-remove openvpn --delete-data            # lists the paths, asks "delete it? [y/N]"
sudo swirlgate addon-remove openvpn --delete-data --yes      # no question (scripts; there is no terminal to ask on)
```

Packages that were installed only as dependencies stay too, until you run `sudo apt autoremove`: that command removes every package nobody needs any more,
not only this add-on's, so swirlgate leaves it to you. An `[openvpn]` section, or an enabled `[suricata]`, `[unbound]` or `[metrics]`, in a configuration is
refused while its add-on is missing (apply says so); take the section out, or install the add-on again.

## AI

**AI** is MCP access for AI clients, and what the brain needs from the firewall. It is off on a new box: a person who wants only a firewall sees no AI page but the **Brain** menu, which says what is missing.

It is **built in**: its code ships with swirlgate, so installing it fetches nothing. Installed means one
marker file, `/var/lib/swirlgate/addons/ai`, written by the root helper. With it installed:

- **Add-ons → MCP** makes and revokes MCP tokens, and `/mcp` answers: see
  [Models and agents (MCP)](mcp.md).
- The **Brain** menu sets the brain's model and permissions and switches it on, which installs the
  [brain](#brain) add-on.

With it off, MCP and the brain do nothing:

- `/mcp-tokens` leads back to **Add-ons → Install**, and the pages under **Brain** only say what is missing; `POST /mcp` answers
  404 before any token is looked at.
- The brain's watch and wake units exit at once, and `swirlgate brain …` says
  *the AI add-on is not installed*.
- A configuration with `[brain]` is refused (*needs the AI add-on*) when it is staged, validated
  (`swirlgate validate`) or applied. A configuration that was already confirmed is still rendered at boot.

**Removing AI is refused while anything uses it:** an MCP token, the brain add-on, or `[brain]` in the
applied configuration. The message says which, so you revoke the tokens, switch the brain off and remove
the section (then apply) on purpose. Removing never deletes tokens or the brain's reports.

**Upgrading a box from before the add-on existed:** the package turns AI on only where it is in use — an
MCP token, a paired brain, or `[brain]` in the applied configuration. Any other box comes up with AI off.
This is decided once (`swirlgate-priv ai-upgrade`, run by the package); later upgrades leave your choice
alone.

## Brain

**Brain** is the agent of [the brain](brain.md), a small program on this box (package `swirlagent`) that watches the
firewall with the model you choose, reports, and acts within the limits you set. The model itself is not on the
box. The brain sees and cuts only traffic that passes through the firewall, not traffic between devices on the
same switch or access point ([what isolation can and cannot cut](firewall.md#what-isolation-can-and-cannot-cut)).

Installing it and switching it on are one step, here or with **Switch the brain on** on Brain → Status (from a shell:
`sudo swirlgate priv addon-install brain`, and `sudo swirlgate addon-remove brain` to switch it off):

1. The package is installed from the source this box takes `swirlgate` from, at the version that source has. A box
   installed from a `.deb` file has no such source: [add it](updates.md) first. When another source offers a package of
   that name too, the brain is not switched on and the message names that source.
2. The console and the agent are paired. There is no code to type: both are on this box.
3. The service `swirlagent.service` is started, and with every boot from then on.

When a step fails, the ones before it are undone and the message names the step. It needs the AI add-on, and
a `[brain]` section in the applied configuration: without one the firewall refuses the agent.

Removing it is switching the brain off: the service stops, the pairing ends (the agent's token no longer works) and
the package is removed. What the agent wrote down, its incident book, stays in `/var/lib/swirlagent.img` unless
you tick *Delete its data*. The brain's reports on Brain → Reports are the console's and stay in any case.

From then on System → Maintenance → Updates shows and upgrades `swirlagent` like any package of the box. It and `swirlgate` are
updated separately: they need not have the same version, and neither waits for the other. `swirlgate doctor` (check
[`brain-agent`](../reference/doctor.md#brain-agent)) names both versions and says whether the service runs, the pairing is
whole and the agent is heard.

Want an add-on that is not here? Add-ons are part of swirlgate itself, so a new one is contributed by pull request
after an issue that proposes it; the [contributor's guide](https://github.com/swirlgate/swirlgate/blob/main/dev/ADDONS.md)
says what is accepted.

# Add-ons

The firewall is complete on its own. An **add-on** is an application swirlgate knows how to install,
configure and remove; **Add-ons → Install** lists every one in swirlgate's registry with its state.
The console only ever names an add-on: what gets installed comes from the registry, never from the
page. Installing and removing act on the box at once, are written to **System → Audit**
(`addon.install`, `addon.remove`) and are not part of the staged configuration.

An installed add-on's pages appear in the **Add-ons** menu beside **Install**; when it is removed, they
go away and their addresses lead back to **Add-ons → Install**.

| Add-on | What it is | Guide |
|---|---|---|
| IPsec site-to-site | strongSwan IKEv2 tunnels as routed interfaces in a zone | [IPsec](ipsec.md) |
| Suricata | Signature-based intrusion detection on the networks you choose | [Suricata](suricata.md) |
| Zeek | Network metadata as JSON logs | [Zeek](zeek.md) |
| CrowdSec | Bans attackers from the box's logs and the community blocklist | [CrowdSec](crowdsec.md) |
| OpenVPN | A VPN server for clients that cannot use WireGuard | [OpenVPN](openvpn.md) |
| AI | MCP access for AI clients and the brain | [below](#ai) |

The first five are packages: installing one runs apt on the box (from Debian, or from the project's own
signed repository with its key pinned), which can take several minutes. When another apt run holds apt's
lock at that moment (Debian's daily package update, unattended-upgrades), the install waits for it, up to two
minutes each for the package lists, the download and dpkg; if it is still held then, the install is refused with
*another apt run … held apt's lock*: try again when **System → Updates** no longer says apt is busy. Removing
waits the same way.

## AI

**AI** is MCP access for AI clients and the brain (a second box with a local model that watches and,
within limits, acts). The brain sees and cuts only traffic that passes through the firewall, not traffic
between devices on the same switch or access point ([what isolation can and cannot
cut](firewall.md#what-isolation-can-and-cannot-cut)). It is off on a new box: a person who wants only a firewall sees no AI page.

It is **built in**: its code ships with swirlgate, so installing it fetches nothing. Installed means one
marker file, `/var/lib/swirlgate/addons/ai`, written by the root helper. With it installed:

- **Add-ons → MCP** makes and revokes MCP tokens, and `/mcp` answers: see
  [Models and agents (MCP)](mcp.md).
- **Add-ons → Brain** sets up the link, pairs a brain and sets its permissions: see [The brain](brain.md).
  The Overview shows a Brain card while a brain is paired.

With it off, MCP and the brain are absent, not just hidden:

- `/mcp-tokens` and `/brain` lead back to **Add-ons → Install**; `POST /mcp` and `POST /brain/pair` answer
  404 before any token is looked at.
- The brain's watch and wake units exit at once, and `swirlgate brain …` says
  *the AI add-on is not installed*.
- A configuration with `[brain]` is refused (*needs the AI add-on*) when it is staged, validated
  (`swirlgate validate`) or applied. A configuration that was already confirmed is still rendered at boot.

**Removing AI is refused while anything uses it:** an MCP token, a paired brain, or `[brain]` in the
applied configuration. The message lists which, so you revoke the tokens, unpair the brain and remove
the section (then apply) on purpose. Removing never deletes tokens, the pairing or the brain's reports.

**Upgrading a box from before the add-on existed:** the package turns AI on only where it is in use — an
MCP token, a paired brain, or `[brain]` in the applied configuration. Any other box comes up with AI off.
This is decided once (`swirlgate-priv ai-upgrade`, run by the package); later upgrades leave your choice
alone.

Want an add-on that is not here? Add-ons are part of swirlgate itself, so a new one is contributed by pull request
after an issue that proposes it; the [contributor's guide](https://github.com/swirlgate/swirlgate/blob/main/dev/ADDONS.md)
says what is accepted.

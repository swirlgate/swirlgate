# CrowdSec: quick start

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The CrowdSec add-on reads the box's own logs and CrowdSec's community blocklist, and drops the
addresses it bans at the edge, on the box and behind its port forwards. Bans are kept across every
Apply, rollback and reboot. **Your inside networks are never banned:** a device inside that attacks the
box is not stopped here.

</div>

This page is the short version. The [full guide](crowdsec.md) has every detail: enrolling in the CrowdSec
Console, letting other machines reach the local API, and the files swirlgate writes.

![Add-ons → CrowdSec](../images/console/crowdsec.png#gh-light-mode-only)
![Add-ons → CrowdSec](../images/console/crowdsec-dark.png#gh-dark-mode-only)

## What you need

- Internet on the box: the packages come from CrowdSec's own signed apt repository, not from Debian.
- For the `suricata` source: the [Suricata](suricata.md) add-on, turned on.

## Turn it on

1. **Install it:** **Add-ons → Install → CrowdSec**, or `sudo swirlgate priv addon-install crowdsec`.
   Installing changes nothing on the running box.
2. **Open Add-ons → CrowdSec** and tick *Ban attackers*.
3. **Check the settings** (the defaults below are a good start) and add your own addresses to `allow`.
4. **Save**, then **Changes → Apply.** With `share` or `receive`, the box registers with CrowdSec's Central
   API by itself on this Apply.
5. **Look at Status:** the *Inspection* card shows how many addresses are banned.

## The settings and their defaults

| Setting | Default | What it means |
|---|---|---|
| `community` | `share` | what the box sends to CrowdSec and gets back (table below) |
| `ban` | `4h` | how long a ban this box decides on lasts; at least `1m` |
| `sources` | `sshd`, `console` | failed SSH and console logins; `suricata` joins when Suricata runs |
| `portscan` | `[]` | zones whose dropped input is read for port scans; empty reads nothing |
| `allow` | `[]` | addresses or networks never banned and never dropped |
| `outbound` | `false` | `true` also stops inside machines connecting **to** a banned address; not together with `[canary] wan_tcp_ports` |
| `remote` | `[]` | networks whose machines may reach CrowdSec's local API ([remote](crowdsec.md#remote)) |
| `blocklists` | `true` | pull the lists you subscribed to in the CrowdSec Console |
| `console_management` | `false` | apply bans the CrowdSec Console sends (paid plans only) |

## Community: what you send, what you get

| `community` | Sends | Gets |
|---|---|---|
| `share` | this box's attack signals: address, scenario, time | the full community blocklist |
| `receive` | nothing | a smaller community blocklist |
| `off` | nothing | nothing: only this box's own logs decide |

Console blocklists and `console_management` need the Central API: with `community = "off"` they are refused.

## Never banned

- Every inside network (its IPv4 and IPv6 prefixes) and every WireGuard network.
- Your `allow` list, and `127.0.0.0/8` and `::1`.

## Where to see it

| Where | What |
|---|---|
| **Status**, *Inspection* card | bans, the bans this box decided, alerts of the last 24 hours. **Red:** the engine is not running. **Yellow:** the bouncer is not dropping. |
| **Add-ons → CrowdSec** | Central API state, the community list's size, this box's bans with **Unban**, alerts per scenario, lines read per source, bouncers |
| `sudo swirlgate priv crowdsec-status` | the same, as JSON |

## When something is not as described

| You see | Read |
|---|---|
| You banned yourself | [Troubleshooting](crowdsec.md#troubleshooting): **Unban** on the page, or `sudo swirlgate priv crowdsec-unban <address>` |
| *Central API: … Forbidden (403)* | [Central API errors](crowdsec.md#central-api-errors): **do not re-register or re-enroll while it lasts** |
| The install stops with *dpkg returned an error code (1)*, `doctor` says *half-configured* | [Troubleshooting](crowdsec.md#troubleshooting): wait, then `sudo dpkg --configure -a`; Apply `[crowdsec]` again registers the bouncer |
| A source reads nothing | [Troubleshooting](crowdsec.md#troubleshooting) |
| Port scans are never banned | [portscan](crowdsec.md#portscan) and [allow](crowdsec.md#allow) |
| `doctor` says the bouncer is not registered or has no key | [Troubleshooting](crowdsec.md#troubleshooting): Apply `[crowdsec]` again |
| The bouncer stopped dropping after its table was deleted | [Troubleshooting](crowdsec.md#troubleshooting) |
| You want the Console's blocklists | [Console and blocklists](crowdsec.md#console-and-blocklists) |
| You want CrowdSec off the box | [Apply, rollback, reboot, removal](crowdsec.md#apply-rollback-reboot-removal) |

# Suricata: quick start

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The Suricata add-on watches the networks you list and raises alerts on what it sees. In its default
`ids` mode it reads a copy of the traffic, so a crash costs you alerts, not the internet. **Switching to
`ips` blocks nothing by itself:** only the rules you mark **Drop** block, and while Suricata is down in
`ips`, traffic passes uninspected.

</div>

This page is the short version. The [full guide](suricata.md) has every detail: paid rule sources and their
codes, the tuning lists in the configuration, and what `ips` costs.

![Add-ons → Suricata](../images/console/suricata.png#gh-light-mode-only)
![Add-ons → Suricata](../images/console/suricata-dark.png#gh-dark-mode-only)

## What you need

- The Suricata add-on, installed on **Add-ons**.
- For `ips`: at least **4 GB of memory**. On a smaller box the IPS choice is greyed out.

## Turn it on

1. **Install the add-on** on **Add-ons**.
2. **Tick *Watch traffic (enabled)*** on **Add-ons → Suricata**: installing the add-on does not switch the
   watching on, and nothing is inspected until this box is ticked and applied.
3. **Pick the networks** on the same page: usually every inside network and not the uplink, so each
   internet-bound flow is seen once, with the client's real address.
4. **Leave the mode at IDS**, save, then **Changes → Apply** and confirm.
5. **Check that it runs:** `systemctl is-active swirlgate-suricata.service` says `active`. Debian's own
   `suricata.service` stays inactive on purpose: swirlgate masks it and runs its own unit instead, so look at
   `swirlgate-suricata.service`.
6. **Watch for a week or two.** The *Alerts by rule* table fills with what your network really does.

```toml
[suricata]
enabled = true
networks = ["iot", "home", "srv"]
mode = "ids"          # "ids" (the default) or "ips"
```

## The two modes

| | `ids` (default) | `ips` |
|---|---|---|
| Where | beside the path, on a copy | in the path: the firewall waits for its verdict |
| Blocks | nothing | only rules marked **Drop** |
| Traffic between two ports of one bridge | seen | not seen, not held |
| Traffic inside an external switch | not seen | not seen |
| Traffic to and from the box itself | — | never queued |
| When Suricata is down | no alerts | traffic passes uninspected (fail-open) |
| Cost | far less than a verdict | every forwarded packet of the listed networks waits for a verdict |

## From IDS to IPS, on the console

1. **Run IDS for a week or two.** The page counts the days.
2. **Turn off the noise:** **Turn off** on a rule moves it to *Turned-off rules*. Suricata's own protocol
   checks and ET's INFO and HUNTING rules say what a device does, not that it is attacked.
3. **Mark the few rules you want blocked with Drop.** In IDS they still only alert, so this costs nothing.
4. **Switch to IPS** once that list is short and you are sure of every line, and Apply. A stopped packet's
   alert then says **blocked** in *Recent alerts*. Watch *Packets in the path* for the first days: packets
   dropped without a rule are not your rules' doing ([What ips mode drops](suricata.md#what-ips-mode-drops)).

Going back is the same choice: IDS keeps your lists.

## Where to see it

| Where | What |
|---|---|
| **Status**, *Inspection* card | alerts of the last 24 hours by severity, the newest, rules loaded, the share of packets the capture missed |
| **Add-ons → Suricata**, in IPS | *Packets in the path*: packets passed and dropped since Suricata started and in the last minute |
| **Add-ons → Suricata** | *Alerts by rule*, *Turned-off rules*, *Rules marked Drop*, *Recent alerts* (a rule's SID opens its alerts) |
| an alert's **Block 30 min** | a [timed action](firewall.md#timed-actions) on its outside address |

A share of missed packets of a tenth or two of a percent is normal. Above 0.5% Suricata does not keep up with the traffic, and
`swirlgate doctor` warns ([See the numbers](suricata.md#see-the-numbers)).

## When something is not as described

| You see | Read |
|---|---|
| `WARN suricata-ips … traffic passes uninspected (fail-open)` | [Fail-open](suricata.md#fail-open-a-down-suricata-must-not-cut-the-house-off) |
| An application breaks after switching to IPS | [What ips mode drops](suricata.md#what-ips-mode-drops) |
| IPS is on and nothing is blocked | [What ips actually blocks](suricata.md#what-ips-actually-blocks-nothing-until-you-add-drop-rules) |
| The IPS choice is greyed out, or a rule cannot be marked Drop | [From ids to ips, on the console](suricata.md#from-ids-to-ips-on-the-console) |
| *ET INFO Observed … DNS over HTTPS Domain* | [Block DoH](firewall.md#blocking-encrypted-dns-doh) on the zone |
| `WARN suricata-sources … needs a secret code` | [A paid source](suricata.md#a-paid-source-the-code-is-a-secret-file-not-a-config-line) |
| A `drop` entry does nothing | [Tuning](suricata.md#tuning-which-rules-drop-which-are-off-which-are-on) |
| Two devices behind one switch attack each other unseen | [What isolation can and cannot cut](firewall.md#what-isolation-can-and-cannot-cut) |
| Other traffic slows down in IPS | [What it costs](suricata.md#what-it-costs) |

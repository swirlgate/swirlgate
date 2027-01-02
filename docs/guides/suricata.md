# Suricata

Suricata is an add-on: `swirlgate` installs it through the root helper (the Add-ons page, or
`swirlgate-priv addon-install suricata`), masks Debian's own `suricata.service` (it would sniff the
uplink with stock settings), and runs `swirlgate-suricata.service` on the one config swirlgate
renders under `/run/swirlgate/`. Rules: a nightly timer runs `suricata-update`, which pulls ET Open into
`/var/lib/suricata/rules/suricata.rules`, and `/etc/swirlgate/suricata.local.rules` is yours — it is
never rewritten, and it is where the rules below go.

```toml
[suricata]
enabled = true
networks = ["iot", "home", "srv"]
mode = "ids"          # "ids" (the default) or "ips"
```

`networks` means the same in both modes: the networks Suricata watches. It lists networks, not ports
— the device of each one (a bridge for a bridged segment). The usual choice is every internal
network and not the upstream one, so each internet-bound flow is seen once, with the client's real
address.

![Add-ons → Suricata](../images/console/suricata.png#gh-light-mode-only)
![Add-ons → Suricata](../images/console/suricata-dark.png#gh-dark-mode-only)

## ids: a copy of the traffic

`mode = "ids"` is AF_PACKET: the kernel hands Suricata a *copy* of what crosses those devices and
Suricata only writes what it sees to `/var/log/suricata/eve.json`. Nothing changes the path a packet
takes — an IDS that crashes costs you alerts, not the internet. A flow between two listed networks
is seen on both. Traffic between two of the box's own ports on one bridged network **is** seen: Suricata
listens on the bridge device in promiscuous mode, and the bridge hands it a copy of every frame it
forwards between its ports (measured: an alert for one bridged port's device attacking
another's).

What it cannot see is traffic that never reaches the box: two devices behind the same
external switch or access point on one port talk to each other inside that switch.

`eve.json` holds **alerts and Suricata's statistics only** (once a minute: packets seen, packets
the capture dropped, and in ips mode the verdict counters of [What ips mode drops](#what-ips-mode-drops)). Suricata can also log every DNS query, TLS handshake and HTTP request it
sees, but that was nearly all of the file and written to disk all day; each alert already carries
the details of its own connection, and [Zeek](zeek.md) keeps that metadata for every connection.

## On the Status page

With Suricata on, **Status** has an *Inspection* card for it: the alerts of the last 24 hours by
severity, when the newest came, the rules loaded and the share of packets the capture missed
(anything above 0 means Suricata did not keep up with the traffic). A timer reads only what was
added to `eve.json` since its last run, once a minute, so the card costs nothing per page load. The
card shows counts only; the alerts themselves are on the Suricata page.

When the capture missed more than half a percent of the packets of the last hour, the card says the alert count
may be incomplete and turns amber ([below](#when-suricata-misses-packets)).

## ips: in the path, through a queue

`mode = "ips"` puts Suricata in the path instead of beside it. There is no second port to bridge a
box into, and no need for one: the firewall already sees every packet that is forwarded, so it hands
those packets to Suricata and waits for its verdict. nftables calls this NFQUEUE, and swirlgate adds
one base chain to its own table when the mode is ips:

```
chain ips {
    type filter hook forward priority filter + 10; policy accept;
    iifname { "lan2", "lan3" } queue flags bypass,fanout to 0-3
    oifname { "lan2", "lan3" } queue flags bypass,fanout to 0-3
}
```

Four things that chain deliberately does not do:

- **It does not see what the firewall dropped.** The chain's priority is the forward chain's plus
  ten, so it runs after it: only packets the zone policy already accepted reach the queue. A packet
  the firewall dropped never costs a Suricata verdict, and Suricata can never undo a firewall rule.
- **It does not touch traffic to or from the box itself.** Both rules sit on the *forward* hook, so
  the input and output paths are never queued. SSH into swirlgate, DNS, the console: none of it
  waits for a verdict.
- **It does not queue the same packet twice.** The two rules cover the two directions of a flow that
  enters or leaves one of the listed networks' devices; a `queue` statement ends the chain, so the
  second rule never fires for a packet the first one already queued.
- **It does not see traffic between two ports of one bridge.** The forward hook is the routed path: a
  frame the bridge forwards from one of the box's ports to another never passes it, so in ips mode such
  traffic is neither inspected nor held (ids mode, above, does see it). Nor, in either mode, traffic
  that stays inside an external switch behind one port.

The queue numbers are one per CPU core, at most four (`0-3` on a four-core box): Suricata runs one
worker per queue and `fanout` spreads the flows between them. The chain and the unit are rendered
from the same count, so they cannot disagree.

## Fail-open: a down Suricata must not cut the house off

Both queue rules carry `flags bypass`, and the rendered config says `fail-open: yes`. Together they
mean: if nothing is listening on the queue — the unit is stopped, it crashed, it is restarting after
a bad rule — the kernel passes the packets through without waiting. An inline inspector that takes
the house down with it is worse than no inspector, so the box chooses availability, and says so:
`swirlgate doctor` prints

```
WARN  suricata-ips  IPS is configured but swirlgate-suricata.service is inactive: traffic passes uninspected (fail-open)
```

That line is the price of the choice: everything still works, inspected by nothing. Read it as
"the IPS is off right now", not as "the network is down". (A queue that Suricata holds open but is
too slow to drain is not covered by `bypass` — that is what the four queues and `fanout` are for.)

## What ips actually blocks: nothing, until you add drop rules

ET Open's rules are all `alert`. A rule that only alerts marks the packet in `eve.json` and lets it
continue — in ips mode exactly as in ids mode. So switching `mode` to `"ips"` with nothing but ET
Open loaded blocks *no packet by a rule*; it only puts the packets where a `drop` rule could reach them.
Suricata's own stream engine can still drop packets that no rule asked for
([What ips mode drops](#what-ips-mode-drops) below).
That is on purpose: turning ten thousand community rules into blocks on a live network is a good way to
break it on the first afternoon. What turns them into drops is the **Drop** button on the
Suricata page ([From ids to ips](#from-ids-to-ips-on-the-console) below), the Tuning section's `drop`
list it writes, or the rules you write yourself, in `/etc/swirlgate/suricata.local.rules`:

```
drop tcp $HOME_NET any -> any 25 (msg:"no SMTP from inside"; sid:9900010; rev:1;)
```

Start with an `alert` version of the same rule, watch `eve.json` for a while, then change the word.

## What ips mode drops

Two things drop a packet in ips mode, and only the first is your doing.

1. **A rule whose action is `drop`**: the rules in `[suricata] drop`, and the `drop` rules you write in
   `/etc/swirlgate/suricata.local.rules`. Each one leaves an alert whose `alert.action` is `blocked` (the
   Suricata page marks it *blocked*). A rule drops the packet that matched, and Suricata usually drops the rest of that
   flow too, without an alert for each packet, so the packets a rule dropped can outnumber its
   alerts.
2. **The stream engine, by itself.** Inline, Suricata is the one that decides whether a packet belongs to a
   connection it can follow. A packet it judges invalid is dropped with no rule and no alert: a TCP segment past
   the receive window or outside the TCP rules, a packet that cannot be decoded, a fragment it cannot hold, a
   packet that an application parser rejects, or a packet that the engine cannot hold because a memory limit is
   reached. Without a setting of its own, Suricata also drops every packet of a TCP connection whose start it
   did not see, and that is what a restart does to the connections that are open (below).

Both are counted in `stats.ips` of Suricata's statistics record in `eve.json` (`accepted`, `blocked`, `rejected`,
`replaced`), cumulatively since Suricata started. `blocked` is the sum of the two, which is why a box with an empty
`drop` list can still have a `blocked` count above zero. `rejected` and `replaced` count packets that were
answered with a reset or rewritten, and are normally zero.

### What a restart of Suricata does to open connections

Suricata's inline default for a packet it cannot handle normally is to drop the whole flow (its
`exception-policy: auto`). A TCP connection that was open when Suricata started has no start in Suricata's
tables, so its packets are "midstream", and with that default every one of them is dropped: calls, VPN tunnels,
downloads and SSH sessions of the watched networks stop, and the applications must reconnect. While Suricata is
down or loading its rules, the queue's `bypass` lets everything through; the damage comes when it is back.

In ips mode swirlgate therefore starts Suricata with these settings (`--set`, one key at a time, because the
`stream:` section of Debian's `/etc/suricata/suricata.yaml` holds the memory sizes and the checksum setting, which
stay as they are). Nothing is set in ids mode.

| setting | value | what it does | what it gives up |
|---|---|---|---|
| `stream.midstream-policy` | `pass-flow` | A TCP flow whose start Suricata did not see is passed as it is, for the rest of its life | The flow is not inspected: no rule matches in it, even a `drop` rule. Only a flow that has no start in Suricata's tables is affected: connections open at a restart, and a connection idle for longer than Suricata keeps the state of an idle flow (`flow-timeouts` in its configuration) |
| `stream.memcap-policy` | `pass-flow` | When the stream engine's memory is full, the flows it cannot track are passed instead of dropped | Those flows are not inspected while the limit is reached |
| `stream.reassembly.memcap-policy` | `pass-flow` | The same, for the memory that reassembles the data of a stream | The same |

Everything else keeps what Suricata chooses inline: invalid packets, packets that cannot be decoded,
fragmentation and flow-table limits, application-layer parser errors and the drops of your own rules. In
those the packet is the problem, and passing it would let it past the engine that was put there to judge it.

What an attacker gains from the first row is nothing that a restart does not already give: while Suricata is
down, the queue lets every packet through uninspected. The firewall's own rules still decide first, because
only packets they accepted reach the queue, so a flow that arrives from outside without having been opened from
inside is refused before Suricata sees it.

What triggers a restart of Suricata on a box:

| what | how often | restarts Suricata? |
|---|---|---|
| The nightly rule update, a change of `sources`, `drop`, `disable` or `enable` | daily (only when the rules changed), on an apply | **No**: the new rules are handed over with a reload (`systemctl reload swirlgate-suricata.service`), and the open flows stay |
| An apply that changes `mode`, `networks`, the number of queues or the subnets of the internal networks (`HOME_NET`) | when you change those | Yes |
| A new `suricata` package | when Debian ships one | Yes (after the package run, so the new program runs) |
| An upgrade of swirlgate | when you install one | Yes, so that it runs with the new version's limits |
| A crash | rare | Yes, after 10 seconds |
| A reboot | | Yes; every connection ends with it anyway |

The upgrade to a swirlgate that sets these policies restarts Suricata once (the upgrade renders the config
again, and the settings only take effect when Suricata starts), so connections that are open during the
upgrade need one reconnect.

**An older version, until you upgrade.** A box that runs an older swirlgate in ips mode can be given the same
settings by hand. Put a drop-in under `/etc/systemd/system/swirlgate-suricata.service.d/` that appends the
`--set` options to the command line:

```
[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --include /run/swirlgate/suricata.yaml --set vars.address-groups.HOME_NET=${HOME_NET} $CAPTURE --set stream.midstream-policy=pass-flow --set stream.memcap-policy=pass-flow --set stream.reassembly.memcap-policy=pass-flow
```

Then `sudo systemctl daemon-reload && sudo systemctl restart swirlgate-suricata.service`. That restart is itself
the last one that cuts the open connections. Remove the drop-in after you upgrade. Whether your Suricata version
accepts these keys: `suricata -T -c /etc/suricata/suricata.yaml --set stream.midstream-policy=pass-flow` ends
with "configuration provided was successfully loaded".

To see which options the running Suricata was started with: `sudo tr '\0' ' ' < /proc/$(systemctl show -p MainPID --value swirlgate-suricata.service)/cmdline; echo`
(the unit's own `ExecStart` only reads `$CAPTURE $EXCEPTIONS`; the values are in
`cat /run/swirlgate/suricata.env`, which is also what the next start will use).

### What `HOME_NET` is on a box, and that a rule reload keeps it

A rule such as `$HOME_NET any -> $EXTERNAL_NET any` is written against two variables. On a swirlgate box
`HOME_NET` is the subnets of the box's own inside networks (every network with a static address and no gateway,
listed under `networks` or not), and `EXTERNAL_NET` is everything else (`!$HOME_NET`). A private address that is
none of your networks, such as another site behind a VPN or the subnet of a router in front of the box, is
therefore *external* to Suricata, as it is to the firewall.

Swirlgate writes these variables, with every other address and port variable Suricata's own rules use
(`$HTTP_SERVERS`, `$DNS_SERVERS`, `$HTTP_PORTS`, …), into the `vars:` section of
`/run/swirlgate/suricata.yaml`. Suricata reads that file when it starts and again when it reloads the rules
(`systemctl reload swirlgate-suricata.service`, which the nightly update, a change of `drop`, `disable`, `enable`
or `sources` and `sudo systemctl start swirlgate-suricata-update.service` do), so the rules judge the same traffic after a reload as after a
restart. To read what Suricata will load, without asking the running process:
`suricata --dump-config -c /etc/suricata/suricata.yaml --include /run/swirlgate/suricata.yaml | grep -E 'HOME_NET|EXTERNAL_NET'`.
The unit also still passes `HOME_NET` on its command line, with the same value.

**The version before this one** gave `HOME_NET` on the command line only. Measured on a box, the first reload of
the rules after a start replaced it with the three private ranges (`192.168.0.0/16`, `10.0.0.0/8`,
`172.16.0.0/12`) of Debian's own file, until the next restart: a rule that needs the destination to be
`$EXTERNAL_NET` then no longer matched a flow to a private address that is not one of your networks, and a rule
that needs the source to be outside `$HOME_NET` no longer matched one from there. Traffic to and from public
addresses was judged as before, and so was every rule that does not name the variables. A box whose traffic
stays between its own networks and the internet is not affected in practice. Until you upgrade, restart after
a reload that matters to you (`sudo systemctl restart swirlgate-suricata.service`; in ips mode that lets the
connections open at that moment pass uninspected, see above).

### See the numbers

- **Suricata page**, in ips mode: *Packets in the path* gives the packets passed and dropped since Suricata
  started, the dropped packets and the alerts a rule blocked in the last minute, and a note after a restart (the
  counters then start from zero). Nothing is shown in ids mode, or when Suricata's statistics carry no `ips`
  block.
- **The Suricata page** also shows why packets were dropped, in plain words: *dropped by a rule*, *the rest of
  a flow a rule dropped*, *flows picked up midstream*, *invalid packets*, *memory limits* and *other*. A rule
  drops the packet it matched, and Suricata then drops the rest of that flow without an alert for each packet;
  those later packets are counted with the rule, not as a problem. The *midstream* row counts flows whose start
  Suricata did not see; with the settings this version starts Suricata with
  ([What a restart of Suricata does to open connections](#what-a-restart-of-suricata-does-to-open-connections))
  it stays at zero, and a number there means Suricata still runs without them (it has not been restarted since
  the upgrade) or something else sets its own. The rest of a dropped flow is shared among the reasons that
  started dropped flows, in proportion, so the rows add up to the dropped packets.
- **`swirlgate doctor`**: the `suricata-ips` line carries the same numbers. It is a **warning** when more than
  1% of the packets of the last minute (at least 1000 of them) were dropped inline for a reason that is not
  your own rules (everything but the first two rows above), and it names the groups. One packet in a hundred
  lost is what a voice call or a VPN tunnel starts to notice, and below a thousand packets a minute a single
  odd connection would decide the share. It is never a failure. A Suricata that does not report the reasons
  (before 7.0) gives only the alerts a rule blocked to subtract: the rest of a flow a rule dropped is then
  counted against you, and the line says the share is an estimate.
- **MCP**: the `alerts` tool's `suricata.inline` object has the same numbers for an agent, and
  `dropped_by_reason` (and the same inside `interval`) when Suricata reports the reasons.
- **On the box**, to check them against the source: `sudo swirlgate suricata-stats` prints the newest three
  statistics records (time, uptime, packets passed and dropped), the reasons of the newest one that are not zero
  (Suricata's own names: `rules`, `flow_drop`, `stream_midstream`, ...) and how many alerts a rule blocked. It reads
  the end of `/var/log/suricata/eve.json` itself; the box has no `jq`.

The numbers are read from the once-a-minute statistics record, so they lag by up to a minute. The record is
written every 60 seconds (`stats: interval: 60` in the rendered include); that is also all the statistics add to
the log in ips mode, a record of a few kilobytes a minute.

### An application breaks after switching to ips

1. **Look at the counter** on the Suricata page, with the application failing. If *dropped* climbs while it
   fails, the stream engine is dropping its packets; if it does not move, look elsewhere (the
   [firewall](firewall.md) and DNS first).
2. **Switch that network back to ids** (the mode radio, then Apply) and try again. If the problem goes, ips was
   the cause. Going back keeps your lists.
3. **Look at which flows.** A tool with the connection's address and a packet capture on the box
   (`tcpdump -ni <device> host <address>`, after `sudo apt install tcpdump`: the box does not ship it) shows the packets that never come out the other side.
4. **Then, and only then, the settings.** The usual causes, each a change to Suricata's own configuration that
   you would make deliberately and read the documentation for first: connections that start before the queue is
   in place (let them end, or restart the application), checksum offload on a NIC making valid packets look
   invalid (swirlgate turns TCP segmentation offload off on its ports; checksum offload is a NIC setting, see
   `ethtool -k <device>`, after `sudo apt install ethtool`), a stream or flow memory limit that is too small for the number of connections (the
   `memcap` values and `swirlgate-suricata` in the journal say so). Do not loosen the checks as a first
   step: an engine that stops judging packets invalid is an ips that no longer inspects what it was put there
   to inspect.

## Sources: which rulesets are pulled in

With no `sources` key, `suricata-update` runs with nothing enabled of its own, which means ET Open
alone. `sources` picks them, by the exact names `suricata-update list-sources` prints:

```toml
[suricata]
enabled = true
networks = ["iot", "home", "srv"]
sources = ["et/open", "oisf/trafficid", "stamus/lateral"]
```

The names are lower case, `vendor/name`. `et/pro` and `et/open` are never listed together — ET Pro is
ET Open plus the commercial rules, so `et/pro` replaces it.

What the config names becomes the enabled set: on apply, `/usr/lib/swirlgate/suricata-sources` enables
what is missing, disables what the list no longer wants, and starts the update unit, so the rules come
from the new sources in the same step. A box whose config never mentions `sources` is never touched by
it — an `enable-source` you ran by hand stays as you left it.

### A paid source: the code is a secret file, not a config line

`et/pro` and any `scwx/*` (Secureworks X-Force) are only fetchable with the code the vendor sold. It
never goes in `swirlgate.toml` — the config is kept in the apply history and shown on the Changes page — so it is
stored on its own, root-readable only, by a command that reads it from stdin (or asks with no echo):

```
sudo swirlgate suricata-source-secret et/pro
```

One file per source under `/etc/swirlgate/sources/suricata/` (`et_pro.secret`), 0600. Where the code goes
after that, plainly:
- the helper above pipes it to `suricata-update enable-source <name>`, which asks for the code and reads
  it from stdin — never on a command line, so it is not in `ps` while the command runs;
- `suricata-update` keeps it in its own state, `/var/lib/suricata/update/sources/<name>.yaml`, in a
  directory only root and the user `suricata` can enter;
- `swirlgate backup` carries `/etc/swirlgate`, so the code is in the backup archive too ([Backup](backup.md)).
It is never in `swirlgate.toml`, the apply history, the audit log or the console.

A paid source with no code stored is left out of what gets enabled, and `swirlgate doctor` says so:

```
WARN  suricata-sources  et/pro needs a secret code that is not stored: those rules are not in the ruleset
                        → swirlgate suricata-source-secret et/pro (root), then swirlgate apply
```

### A source that stopped updating

`suricata-update` goes on with the last copy when a download fails, and the job ends as a success. `swirlgate doctor`
looks at each source by itself: one that has not arrived, or been found unchanged, for more than two days is named in
the `sources` line with the reason from the job's log. `sudo swirlgate priv sources-status` prints the same for every
source the box downloads.

## Turning off noisy rules

Most alerts on a typical network come from a few rules that are not about attacks: Suricata's own
protocol checks (`SURICATA …`, e.g. *TCP option invalid length*) and ET's INFO and HUNTING rules,
which say what a device does — it uses Telegram, it looks up its own address. The Suricata page lists
the last 24 hours **by rule**, smallest rule number (SID) first: the number, the rule, what kind it
is, its severity, how many alerts and the latest. The table is read from the add-on summary that a timer writes once
a minute, like the Status card, so it can lag the live counters by up to a minute.

**Turn off** puts the rule's number in `disable`
(below) as a staged change and the rule moves to **Turned-off rules** — the same table, closed until
you open it, with **Turn on** — so each rule is in one table at a time. After Apply the rules are
rebuilt without it, with no restart.

A rule that is off raises no alerts, so the console keeps the
name it saw when the rule was turned off (`/var/lib/swirlgate/console/suricata-rule-names.json`, for
display only) and the table still names it a day later; a rule turned off in the TOML and never seen
alerting shows its number only.

The config itself, and anything that reads it — a model over MCP, the
brain — names a rule by its SID alone. A `group:` or `re:` matcher from the TOML is listed last, by its
text. The Status card stops counting a rule once it is off.

**Recent alerts** below them, the newest
200 one by one, is folded too: open it for 20 a page, newest first, with page numbers under the table.
A rule's SID in either table is a link: it opens Recent alerts with that rule's alerts only (paged the
same way), and *Show all alerts* goes back to all of them.

One alert is worth acting on rather than silencing: *ET INFO Observed … DNS over HTTPS Domain* means
a device does its own encrypted DNS and skips the box's block lists. The Status card says so; the
fix is [Block DoH](firewall.md#blocking-encrypted-dns-doh) on the zone.

### Ask the brain for rules to silence

With a paired [brain](brain.md) that is online, the page has a button under the table: **Ask the brain for rules to
silence**. The brain's model reads the table and names the rules it takes for noise, each with a reason. You tick the
ones you agree with, press **Stage the picked rules**, look at the difference on **Changes** and apply it like any other
edit. The brain changes nothing on this path, in any mode.

It needs the permission group `propose` for the brain's current mode, which is off until you tick it on
**Brain → Permissions**, and a model.

**How long it takes.** The brain picks the request up with its next heartbeat (every 15 seconds) and asks its model once:
usually a minute or two. The page says what it waits for and reloads itself. After 8 minutes the request ends, and the
page says that the brain did not answer. An attack goes first: in defense the button is replaced by that reason, and a
request that meets an incident waits for the model behind it, or is declined.

**What the model is sent.** Per rule: the SID, its name and class, the kind (*What it is* in the table), severity, the
number of alerts, the number of inside devices, and whether a severe alert came from one of the same devices. No
address, no device name and nothing from the traffic. At most the 50 loudest rules that may be proposed, and 20 severe
ones marked as not to be proposed. Rules you turned off, marked Drop or turned on by name are not sent.

**What you see.** Beside each proposal the firewall's own facts: the count and its share of the day's alerts, the devices
by address (and by name when they have a static lease), and whether a severe alert came from the same device. *At least*
and *not known* mean that the alert log could not be read back the whole 24 hours. The reason is the model's own words,
shown as text: check it against the facts.

**What is never proposed.** A rule written for an attack, for an attempt on a device or for malware. The firewall checks the answer itself against the
table it sent, so this does not depend on the model: without it an attacker could get its own alert silenced by being
loud. A rule counts as severe when

- its class is not one of information, policy or protocol noise. These are the ones that may be proposed: *Not Suspicious
  Traffic*, *Unknown Traffic*, *Potentially Bad Traffic*, *Misc activity*, *Generic ICMP event*, *Generic Protocol Command
  Decode*, *Detection of a non-standard protocol or event*, *A TCP connection was detected*, *A client was using an unusual
  port*, *Potential Corporate Privacy Violation* and *Device Retrieving External IP Address Detected*. Every other class is
  never proposed whatever the severity, *Attempted Information Leak* (a device being looked over) for one, and neither is a
  rule without a class or with one the firewall does not know;
- its class or name has a word such as *trojan*, *malware*, *command and control*, *exploit*, *attack* or *scan*;
- its severity is 1, unless its class is informational or about policy;
- its alerts carry no severity, unless its class is informational or about policy;
- its name is none of the kinds the table knows as information, policy or a protocol check. A rule of your own is one of
  these, and so is every *Hunting* rule: those look for the traces of attack tools, so whether one is noise is for you
  to say.

The severe rules that alerted are listed under **For a person to judge**, without a checkbox. A SID that was not in the
table is dropped too, and the page says how many items of the answer were dropped.

**The list gets old.** It can be used for one hour after the button was pressed. When you stage, each picked rule is
checked again: one that is off by now, is marked Drop, is no longer in the table or counts as severe now is left out,
with a line that says why. One request runs at a time, and at most 6 an hour.

**In the audit trail:** who asked (`suricata.proposal.ask`), what the brain proposed and what was dropped
(`brain.propose`), what was picked and what was left out (`suricata.proposal.pick`), and who confirmed the change that
turned the rules off (`suricata.proposal.applied`; a change confirmed from a shell has only its `changes.confirm` row).
A pick that is discarded, or whose rule is later turned off by hand, gets no such row.

**Switching the brain off** removes its list. Rules already picked from it stay staged.

### Off by default: Suricata's stream-engine event rules

The rules of Suricata's own `stream-events.rules` (`SURICATA STREAM …`, SIDs 2210000 to 2210999: *packet out of
window*, *invalid ack*, *3way handshake wrong seq* …) are notes of the stream tracker about the packets it was
handed, not attack signatures. On a busy link that loses packets in the capture, every later packet of a stream
with a hole looks out of window, and these rules then raise alerts by the hundred thousand and bury the real
ones. So swirlgate leaves them out of the ruleset it builds, unless you turn them on.

The default is the product's, not a line of your `disable`: your `swirlgate.toml` does not carry it, and the
Suricata page shows it as a row of **Turned-off rules** marked *off by default*. To get them back press **Turn on**
on that row (it stages `enable = ["group:stream-events.rules"]`), or write that line yourself. While they are on as a
group, the page says so under the rules table, with **Turn them off again**, which takes that entry out. Naming one of the
SIDs in `enable`, or in `drop`, turns just that rule on: a rule you drop is on, and drops. A rule is never both in
`enable` and in `disable`: swirlgate refuses that config and names both.

Turning the alert rules off changes nothing about what ips mode drops by itself: the stream engine's own inline
handling ([What ips mode drops](#what-ips-mode-drops)) is engine settings, not these rules. Alerts of these rules
that were raised before the change stay counted on the page and the Status card for their 24 hours.

`disable.conf` is now always written, with the default in front of your own list. A `/etc/suricata/disable.conf`
you wrote by hand is replaced at the first apply; swirlgate keeps a copy as `disable.conf.before-swirlgate` once.
Move its lines into `disable` in `[suricata]`.

### When Suricata misses packets

In ids mode Suricata reads a copy of the traffic. If the box is too busy for it (too much traffic, too many
rules, too few cores), the capture misses packets, and the numbers say so: the Suricata page shows *Suricata
missed N% of packets in the last M minutes* above the alert table, the Status card adds *alerts may be missing*
to its alert count, and `swirlgate doctor` has the check `suricata-drops`.

The share is Suricata's own count of packets the capture did not get (`kernel_drops` against `kernel_packets` in
the `stats` records of `eve.json`), over the last hour, so a burst stays visible for an hour after it. A restart of
Suricata starts the counters again; the share does not go wrong over it. The check warns above 0.5%, once at least
10,000 packets were seen in the hour; a tenth or two of a percent is the normal noise of a busy capture. In ips mode
(a queue, no capture) there are no such counters: the check is skipped, and `suricata-ips` reports what the queue
dropped.

What a warning means: alerts may be missing, and the stream rules, if you turned them on, misfire. What to do: watch
fewer networks (only the internal ones, not the uplink), use fewer rule sources, or run ids on a faster box
([Hardware](../explanation/hardware.md) says what a box carries).

## From ids to ips, on the console

The Suricata page has the mode next to the networks: **IDS: watch a copy, alert only** and **IPS: in
the path, can block**. A box that never chose is in ids, and saving the page with IDS ticked does not
write `mode` into the config. The way to get to ips without breaking the house:

1. **Run ids for a week or two.** Let the *Alerts by rule* table fill up with what this house really
   does. The page counts the days: *In IDS for 12 days, since 2025-03-04*, read from the apply
   history — the oldest confirmed config of the unbroken run with Suricata on in ids mode (a config
   with Suricata off, or in ips, starts the count again). Under a week it adds *Give it a week or two
   before switching to IPS*; when the run reaches the oldest config the history still has, it says
   *At least*, because the real start may be earlier.
2. **Turn off the noise** (above): the protocol checks and INFO/HUNTING rules you have looked at.
3. **Mark the few rules you want blocked with Drop.** Each one goes into `drop` as a staged change. In
   ids mode they still only alert — the page says so — so marking them costs nothing; their alerts
   tell you what they *would* have blocked. **Rules marked Drop** lists them, with **Back to alert
   only**.
4. **Switch to IPS** once that list is short and you are sure of every line on it, and Apply. The
   firewall's queue chain is added and Suricata restarts on the queues. From then on an alert whose
   packet was stopped says **blocked** in *Recent alerts*.

**Memory.** IPS is refused on a box with less than 4 GB of memory: the IPS radio is greyed out with
the reason, and a save that asks for it is refused. Inline Suricata and the nightly
`suricata-update` (which loads the whole ruleset a second time to test it) do not both fit in 2 GB —
the update was OOM-killed on a 2 GB box. The check reads `MemTotal`, which a "4 GB" machine
reports as about 3.8 GB, so the bar is 3.5 GB. It only stops the switch: a box that is already in ips
can still save its page, and a box whose memory cannot be read is not refused.

Two refusals keep the lists consistent: a rule that is turned off cannot be marked Drop (turn it back
on first), and a rule marked Drop cannot be turned off (set it back to alert only first) — the config
would name the same rule in `drop` and `disable`, which it refuses anyway. While the mode is IPS and
nothing is marked Drop, the page says *nothing is blocked yet* and, behind the **?** beside it, *No rule drops
anything yet*: that is not a
fault, only a reminder that the Drop list is empty. In ips mode the page also has *Packets in the path*
([What ips mode drops](#what-ips-mode-drops)).
Going back is the same radio: IDS takes the queue chain away on the next apply and keeps the lists.

Viewers see the mode as one line (*Mode: IDS, alert only* / *Mode: IPS, in the path*) and the lists
without buttons.

## Tuning: which rules drop, which are off, which are on

The three lists in `[suricata]` are suricata-update's own tuning files, written for you:

```toml
[suricata]
enabled = true
networks = ["iot", "home", "srv"]
mode = "ips"
drop    = [2024279, "group:emerging-scan.rules", "re:ET SCAN"]
disable = [2024554, "re:ET INFO"]
enable  = [2024279]
```

Each is a list of matchers, the same three shapes everywhere: a rule SID (`2024279`), a rule file
(`"group:emerging-scan.rules"` — the name under the `rules/` directory the sources land in), or a
match on the rule's text (`"re:ET SCAN"`). They go to `/etc/suricata/drop.conf`, `disable.conf` and
`enable.conf`, and `swirlgate-suricata-update.service` — the unit behind the nightly timer — rebuilds
`/var/lib/suricata/rules/suricata.rules` with them: `disable` leaves rules out, `enable` pulls in the
ones a source ships off by default, and `drop` rewrites the rules it names from `alert` to `drop`.

When one of the three changes, an apply starts that update unit and the engine reloads its rules
(USR2) when it finishes — no restart, the queue is not dropped. With ET Open (~53 000 rules) that
apply takes about a minute: suricata-update tests the new ruleset before it installs it, then the
engine loads it, and each is a full load of every rule.

The ruleset that rebuild made is not
tested again at the next apply; one the nightly timer brings is. The engine reloads only when the rebuild
changed the ruleset: a night on which the sources brought nothing new reloads nothing.

Three things to know:

- **`drop` only bites in ips mode.** In ids mode Suricata is beside the path, so a `drop` rule marks
  the packet in `eve.json` and lets it continue. The lists are accepted in ids mode anyway — tune
  the ruleset first, flip the mode when you are sure.
- **A matcher has to hit a rule that exists.** `drop = [2024279]` does nothing if no loaded source
  carries that SID; `suricata-update` reports the ones it could not match, and
  `journalctl -u swirlgate-suricata-update` is where that shows.
- **`drop` and `disable` may not name the same rule, nor `enable` and `disable`** (swirlgate refuses the
  config and names both). `enable` beside `drop` is the same wish twice.

An empty list writes a header-only file, so removing an entry really removes it; a key the config
never names leaves the file alone — a `drop.conf` you wrote yourself is yours (swirlgate only
removes a file that carries its own header). `disable.conf` is the exception: it always carries the product's
default ([Off by default](#off-by-default-suricatas-stream-engine-event-rules)).

## What it costs

In ips mode every forwarded packet of the listed networks leaves the kernel and crosses into user
space, where a Suricata thread reads it, matches it against the ruleset and sends a verdict back.
That is the whole cost of inline: a few microseconds and a copy of the packet per packet, on every
packet, for as long as the connection lives — not just the first packet of a flow, the way the
firewall's own rules work. On a lightly loaded line that is normally invisible; on a box that also routes a
busy backup it is not. The unit runs `Nice=5`, `CPUWeight=50` for that reason, and the queues cap at
four workers however many cores the box has. If you only want to know what is happening, use `ids`:
a copy of the traffic costs far less than a verdict on it. When the lines together carry more than the box can inspect,
packets wait for the CPU, where SQM does not see them: [a measurement with two loaded
uplinks](../explanation/hardware.md#suricata-inline-with-two-loaded-uplinks) shows how much, and which rates to set.

## It does not run as root

Suricata and `suricata-update` run as the user `suricata` ([Hardening](../explanation/hardening.md#in-place-suricata-runs-without-root)
has what that user may do). What you can notice:

- The files under `/var/log/suricata` and `/var/lib/suricata` belong to `suricata`; new log files are readable by
  root and that user only, so reading `eve.json` in a shell takes `sudo`.
- The command socket is `/run/suricata/command.socket`: `sudo suricatasc /run/suricata/command.socket -c uptime`.
- A rules file of your own that Suricata has to read must be readable by that user.
  `/etc/swirlgate/suricata.local.rules` is made readable for you. `apply` tests the rules as that user too.
- If you run `suricata-update` by hand, the next start of Suricata or of the update gives the files back to its user.
- A drop-in of your own that replaces `ExecStart=` has to carry
  `--set unix-command.filename=/run/suricata/command.socket`, or Suricata runs without its command socket.

## Files

| path | what |
|---|---|
| `/run/swirlgate/suricata.yaml` | Swirlgate's include: the capture (af-packet in ids, nfq in ips), the rule files, the eve-log, the address and port variables (`HOME_NET` among them) |
| `/run/swirlgate/suricata.env` | `HOME_NET` (the inside networks' subnets, through `--set`; the include holds the same value) and `$CAPTURE` (`--af-packet`, or one `-q` per queue) and, in ips mode, `$EXCEPTIONS` (the `--set` options above) |
| `/etc/swirlgate/suricata.local.rules` | your rules; swirlgate creates the empty file and never writes it |
| `/etc/suricata/drop.conf`, `disable.conf`, `enable.conf` | the tuning lists, read by `suricata-update` when it builds `suricata.rules`; swirlgate writes them only when `[suricata]` names the list |
| `/run/swirlgate/suricata-sources.list` | the sources to enable, one name per line; written only when `[suricata]` names `sources`, read by `/usr/lib/swirlgate/suricata-sources` |
| `/etc/swirlgate/sources/suricata/<vendor>_<name>.secret` | a paid source's code, root 0600, written by `swirlgate suricata-source-secret`; never in the config |
| `/var/log/suricata/eve.json` | what it saw; the Suricata page and CrowdSec's `suricata` source read it |

Changing `mode` restarts the unit (both rendered files change). An `--include` replaces whole
top-level keys, so the lists swirlgate writes are complete on their own.

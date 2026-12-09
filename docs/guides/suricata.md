# Suricata

Suricata is an add-on: `swirlgate` installs it through the root helper (the Add-ons page, or
`swirlgate-priv addon-install suricata`), masks Debian's own `suricata.service` (it would sniff the
uplink with stock settings), and runs `swirlgate-suricata.service` on the one config swirlgate
renders under `/run/swirlgate/`. Rules: Debian's `suricata-update` timer pulls ET Open into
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
the capture dropped). Suricata can also log every DNS query, TLS handshake and HTTP request it
sees, but that was nearly all of the file and written to disk all day; each alert already carries
the details of its own connection, and [Zeek](zeek.md) keeps that metadata for every connection.

## On the Status page

With Suricata on, **Status** has an *Inspection* card for it: the alerts of the last 24 hours by
severity, when the newest came, the rules loaded and the share of packets the capture missed
(anything above 0 means Suricata did not keep up with the traffic). A timer reads only what was
added to `eve.json` since its last run, once a minute, so the card costs nothing per page load. The
card shows counts only; the alerts themselves are on the Suricata page.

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
Open loaded blocks *nothing at all*; it only puts the packets where a `drop` rule could reach them.
That is on purpose: turning ten thousand community rules into blocks on a home box is a good way to
break the house on the first afternoon. What turns them into drops is the **Drop** button on the
Suricata page ([From ids to ips](#from-ids-to-ips-on-the-console) below), the Tuning section's `drop`
list it writes, or the rules you write yourself, in `/etc/swirlgate/suricata.local.rules`:

```
drop tcp $HOME_NET any -> any 25 (msg:"no SMTP from inside"; sid:9900010; rev:1;)
```

Start with an `alert` version of the same rule, watch `eve.json` for a while, then change the word.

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
- `suricata-update` keeps it in its own state, `/var/lib/suricata/update/sources/<name>.yaml`;
- `swirlgate backup` carries `/etc/swirlgate`, so the code is in the backup archive too ([Backup](backup.md)).
It is never in `swirlgate.toml`, the apply history, the audit log or the console.

A paid source with no code stored is left out of what gets enabled, and `swirlgate doctor` says so:

```
WARN  suricata-sources  et/pro needs a secret code that is not stored: those rules are not in the ruleset
                        → swirlgate suricata-source-secret et/pro (root), then swirlgate apply
```

## Turning off noisy rules

Most alerts on a home network come from a few rules that are not about attacks: Suricata's own
protocol checks (`SURICATA …`, e.g. *TCP option invalid length*) and ET's INFO and HUNTING rules,
which say what a device does — it uses Telegram, it looks up its own address. The Suricata page lists
the last 24 hours **by rule**, smallest rule number (SID) first: the number, the rule, what kind it
is, its severity, how many alerts and the latest.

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
nothing is marked Drop, the page says *nothing is blocked yet*: that is not a fault, only a reminder.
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
- **`drop` and `disable` may not name the same rule** (swirlgate refuses the config); `enable` beside
  either is allowed and wins, the way suricata-update reads the files.

An empty list writes a header-only file, so removing an entry really removes it; a key the config
never names leaves the file alone — a `drop.conf` you wrote yourself is yours (swirlgate only
removes a file that carries its own header).

## What it costs

In ips mode every forwarded packet of the listed networks leaves the kernel and crosses into user
space, where a Suricata thread reads it, matches it against the ruleset and sends a verdict back.
That is the whole cost of inline: a few microseconds and a copy of the packet per packet, on every
packet, for as long as the connection lives — not just the first packet of a flow, the way the
firewall's own rules work. On a lightly loaded line that is normally invisible; on a box that also routes a
busy backup it is not. The unit runs `Nice=5`, `CPUWeight=50` for that reason, and the queues cap at
four workers however many cores the box has. If you only want to know what is happening, use `ids`:
a copy of the traffic costs far less than a verdict on it.

## Files

| path | what |
|---|---|
| `/run/swirlgate/suricata.yaml` | swirlgate's include: the capture (af-packet in ids, nfq in ips), the rule files, the eve-log |
| `/run/swirlgate/suricata.env` | `HOME_NET` (the listed networks' subnets, through `--set`) and `$CAPTURE` (`--af-packet`, or one `-q` per queue) |
| `/etc/swirlgate/suricata.local.rules` | your rules; swirlgate creates the empty file and never writes it |
| `/etc/suricata/drop.conf`, `disable.conf`, `enable.conf` | the tuning lists, read by `suricata-update` when it builds `suricata.rules`; swirlgate writes them only when `[suricata]` names the list |
| `/run/swirlgate/suricata-sources.list` | the sources to enable, one name per line; written only when `[suricata]` names `sources`, read by `/usr/lib/swirlgate/suricata-sources` |
| `/etc/swirlgate/sources/suricata/<vendor>_<name>.secret` | a paid source's code, root 0600, written by `swirlgate suricata-source-secret`; never in the config |
| `/var/log/suricata/eve.json` | what it saw; the Suricata page and CrowdSec's `suricata` source read it |

Changing `mode` restarts the unit (both rendered files change). An `--include` replaces whole
top-level keys, so the lists swirlgate writes are complete on their own.

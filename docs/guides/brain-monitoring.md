# The brain: what it watches, signals and incidents

What does the brain watch, when does something become an incident, and how does a verdict come about? This page covers the polling, the signals and their thresholds, incidents and verdicts, and how long it all took. The other pages are listed in [the map of the guide](brain.md#the-pages).

## Monitoring

With a model set, the brain also **watches**. The model never notices anything: fixed rules do, they group
what they saw into an **incident**, and only then is the model asked one question about one small packet.

### What is polled

The agent reads the firewall on a timer. The interval follows the current mode:

```toml
[brain]
poll_management = 30       # seconds, 5-3600 (these are the defaults, and stay out of the file)
poll_monitoring = 30
poll_defense = 10
```

A change of mode takes effect at once: when the mode goes from `management` to `monitoring`, the next round
comes `poll_monitoring` seconds after the last one, not the longer `poll_management` it was waiting for, and that round's
window reaches back to the round before it (up to ten minutes), so nothing in between is missed.

A change of these
settings takes effect the same way, at the brain's next heartbeat after **Changes → Apply** (every 15 seconds): the
heartbeat carries a stamp of the running configuration, and when it changes the agent reads its settings again
(`brain_config`: these intervals, the protected hosts and testers, the limits, the model) instead of at its
ten-minute refresh. Lowering `poll_management` from 300 to 30 therefore brings the next round 30 seconds after the
last one, not after the 300 it was waiting for.

**A severe alert does not wait for the interval.** Between two rounds the brain waits for the firewall to say that
something changed. A Suricata alert of the highest severity from or to an inside address, or a failed or refused sign-in to
the console, starts the next round within a few seconds, in every mode, at most one such round every five seconds. The
firewall says only *that* something changed; the round then reads what it was, as always.

Everything else is seen at the interval: alerts of a lower severity, failed SSH logins, an uplink that went down, and Zeek's
scan summary ([how soon a scan reaches the brain](#how-soon-a-scan-reaches-the-brain)). The alerts are noticed by a small
service of the firewall's, `swirlgate-alert-stamp.service`, which runs while the brain is online and Suricata is on
([what it can and cannot do](../explanation/hardening.md#in-place-root-in-the-add-ons-log-directories)). Without it, or
with an older `swirlgate` or `swirlagent` that does not know this, the brain looks at its interval only.

**`poll_management` is 30 seconds by default.** Any other signal is noticed in about 30 to 60
seconds in `management`. The cost is small: a round is a handful of
reads of the firewall (no model call: the model is asked only once fixed rules made an incident), so with 30 seconds the box
does ten times the reading of 300 in `management` (the console's brain call counts on the Audit page grow
with it), and each round's `alerts` window is one minute instead of five (rounds overlap; the rules compare two
rounds, so nothing falls between them).

Set `poll_management` to
`300` for a slower pace. A value that equals the default is not written to the file, so a box whose file has no
`poll_management` line polls every 30 seconds.

**How quickly it reacts depends on the attack.** In [the cases the fixed rules cover](brain-defense.md#when-the-model-does-not-answer)
(a scan of your networks, a severe alert together with a spreading pattern, severe alerts that go on or that cross into
another of your networks, and an attack on a [protected host](brain-defense.md#testers-and-attacks-on-protected-hosts)) a rule
isolates the device [for five minutes at once](brain-defense.md#the-five-minute-hold) in the round that sees it, in any mode
and without waiting for the model. Anything else waits for the model's verdict. There the mode matters: from `management`
the brain sees less and has to raise the mode before it acts, and a signal that does not start a round by itself waits for
`poll_management` (minutes with `poll_management = 300`). What each incident really took is measured: [Time to action](#time-to-action).

Each round reads `alerts` (a window of the interval in whole minutes, at least one), `events` (from a mark),
`uplink` and, at most every five minutes, `doctor`. In `monitoring` and `defense` it also reads `counters`
and, when the mode grants the `dns` group and `[dns] log_queries` is on, `dns_queries`. A tool the mode does
not grant is simply not read, and the rules that need it stay quiet; nothing fails. The groups of each mode
are yours to choose (`[brain.grants]`): give `monitoring` at least `health`, `alerts` and `notify`.

A tool the firewall refused as not granted is not asked again in every round (each refusal is an audit row), but
only while nothing could have changed that: after a new mode, an apply, or switching the brain offline and online
it is asked again, and in any case after an hour (one such tool at a time, at least five minutes apart, so the
re-asking never looks like a brain being steered to the `brain.refused` signal). It is remembered only for the mode
the firewall named in it: refused in another mode than the one the agent's round believed (a person changed the mode
a moment before, or while the call was under way), it is not remembered at all.

A refusal for any other reason (the
brain offline, the tool failing) is never remembered: the next round asks again. A tool refused because the box
has its feature off (`dns_queries` with `[dns] log_queries = false`) is remembered the same way as a not-granted
one, until the next apply.

The agent's journal says what the rounds read, once each time it changes (a new mode, a tool granted, refused or
remembered as refused), not once a round: `poll_reads mode=monitoring read=alerts,counters,events,scans,uplink
refused=-` (`journalctl -u swirlagent | grep poll_reads`). The firewall counts the brain's reads too, one Audit
row per tool and hour (`mcp.call.<tool> ×N`).

### The signals

An **inside host** is an address in one of the firewall's own networks: the networks that are not uplinks, the
IPv6 prefixes their devices hold now (also one your provider delegated), a subnet a static route reaches through
one of them, and the ULA prefix. The firewall names them to the brain with every read of the alerts, and the
brain goes by that list, not by the address range: your provider's router on the uplink has a private address
and is no device of yours, and a device of yours with a global IPv6 address is one. With a firewall older than
the brain, which sends no list, the private ranges count as inside.

A **VPN client** is a device of yours too, and a class of its own: an address in the own network of a
[WireGuard](wireguard.md) interface that has a peer which dials in, or in the [OpenVPN](openvpn.md) server's
client network. The firewall names those networks in a second list. The brain judges a client as it judges an
inside host: a severe alert it sends is its own doing, what it sends into one of your networks crosses into it
(`ids.crossing`), and an attack that goes on is a run (`ids.sustained`). What differs is how it is stopped: a
client has no MAC on this firewall, so [its address is blocked](brain-defense.md#a-vpn-client). What a tunnel
only leads to stays an outside address: the network behind a site-to-site peer, a provider's network the box
dials into, the far side of an IPsec tunnel.

| Signal | It fires when | Weight |
|---|---|---|
| `ids.severe` | a Suricata alert of the highest severity has an address on your own networks at either end (an inside host attacking another inside host: the source only, see below); a rule of an informational or policy class does not count by its severity alone ([below](#a-rules-class-weighs-too)) | 5 |
| `ids.many` | one inside host is in alerts of at least 5 different rules within 10 minutes (the default, [set per box](#the-thresholds-are-yours-to-set); Suricata's own protocol-anomaly rules count only with another rule of the host's; a low alert on a server's answer counts for its client; policy and informational alerts of a flow you [expect](brain-permissions.md#expected-traffic) do not count) | 3 |
| `ids.spread` | one inside host is the source of alerts toward at least 10 other inside hosts within 10 minutes (the default, [set per box](#the-thresholds-are-yours-to-set); the destinations of every round of the last 10 minutes together, so a slow spread counts as well as a burst) | 5 |
| `ids.crossing` | one inside host sent a severe alert at a device in another of your networks: not at a device of its own network, not at the firewall itself, not at a broadcast or multicast address. It comes with `ids.severe`, at every read that brings a newer one. It is what shows an attack on a single host across your networks, which is no spread and no scan ([why](brain-defense.md#an-attack-on-one-host)) | 5 |
| `ids.sustained` | one inside host's severe alerts at other hosts, inside or outside, go on: they were new in at least two reads, the newest at least 30 seconds after the first (the default, [set per box](#the-thresholds-are-yours-to-set)). Alerts at the firewall itself do not count. It comes with `ids.severe`, at every read that brings a newer one, until 10 minutes pass without one. It is what shows an attack on a host outside ([why](brain-defense.md#an-attack-on-one-host)) | 5 |
| `zeek.scan` | one inside host, in the last 10 minutes, reached at least 10 other inside hosts or at least 50 ports of one, and at least 70 % of its connections got no answer (these are the defaults, [set per box](#the-thresholds-are-yours-to-set); needs Zeek and the `scans` tool; the hosts it reached most are its `targets`) | 5 |
| `ban.local` | CrowdSec decided a ban of its own (not the community list); CrowdSec never bans an inside address, so this is about outside ones | 2 |
| `login.failures` | at least 10 failed logins on the box within 5 minutes, or at least 8 tries within 5 minutes for a name that is no account on the box (failed logins and tries the console's own limit refused); the defaults, [set per box](#the-thresholds-are-yours-to-set). The console's (from any address) and **SSH from an inside address** (read from the audit trail, see below) | 3 |
| `uplink.down` | an uplink lost its address or its default route | 2 |
| `box.fail` | a doctor check turned to fail | 3 |
| `dns.burst` | a client asked at least 500 names in the last round (the default, [set per box](#the-thresholds-are-yours-to-set)) and at least 10 times its own average of the last day, counted over at least 3 earlier rounds in which it asked something (needs `dns_queries`; see below) | 2 |
| `brain.refused` | the firewall refused the brain 3 times within 10 minutes (the default, [set per box](#the-thresholds-are-yours-to-set); a refused token, a tool outside its mode, a tool that does not exist, a refused `mode_set` (not one above `may_enter`), `report` or `notify`, and a refused act call all count, and a `× N more in that minute` row counts as N, so three calls of one tool count three; not a `report` or `notify` refused only because an hourly cap is full (a busy hour, not steering), not the refusals of its own credential while `[brain]` was gone from the running configuration or the brain was switched offline, nor an unknown token while the agent itself knew its token was refused; nor an act call refused for the hourly limit, the lifetime ceiling, a declared tester or the cut-off, which a busy hour brings; nor a read refused as not granted in a round still in the mode a person had just changed (the round asked in the mode it last knew); rows read late count from their own time) | 3 |

### How soon a scan reaches the brain

A scan is seen through Zeek's connection log, which takes three steps before the brain can read it, and the delay is
the sum of them: Zeek logs an unanswered attempt a few seconds after it, a timer on the firewall
(`swirlgate-addon-summary.timer`, once a minute) reads what Zeek appended since its last run and writes the per-device
counts the `scans` tool answers from, and the agent reads that answer on its next round (`poll_management` or the
mode's own interval, 30 seconds by default). A scan that starts at a random moment therefore reaches the brain after
about 5 seconds, plus up to 60 seconds for the timer and up to 30 for the round: from a few seconds to about a minute and a half,
on average close to a minute. Zeek's summary does not bring a round forward. The rule that isolates for a scan acts at the round that sees it,
so that wait is the time to the action; the model's speed is not part of it. A shorter poll interval shortens only
the last step and costs a read, and so an audit row, per round; the timer's period is the firewall's. The `last_at`
of a `scans` row is the time of the origin's newest connection, so evidence is always dated by when it happened and
not by when the brain read it.

### The thresholds are yours to set

The scan, failed-login, alert, refusal and DNS-burst signals fire on counts, and the counts are settings: the numbers in the table above are the
defaults, and `[brain.thresholds]` changes them. The weights stay what the table says on every box.

```toml
[brain.thresholds]
scan_hosts = 6                 # inside hosts one device reached in 10 minutes (default 10)
scan_ports = 50                # ports of one inside host (default 50)
scan_unanswered_percent = 70   # share of its connections that got no answer (default 70)
login_failures = 10            # failed logins within the window (default 10)
login_window_minutes = 5       # the window (default 5)
login_probes = 8               # tries for a name that is no account, failed or refused by the limit (default 8)
alert_rules = 5                # different Suricata rules for one inside host in 10 minutes (default 5)
alert_targets = 10             # inside hosts one inside host sent alerts toward in 10 minutes (default 10)
alert_repeat_seconds = 30      # seconds a host's severe alerts at inside hosts went on (default 30)
brain_refusals = 3             # calls of the brain the firewall refused in 10 minutes (default 3)
dns_queries_per_round = 500    # names one client asked in one poll round (default 500)
```

Each key has bounds, and a value outside them is refused when the configuration is checked, with the reason: a value
so low that ordinary traffic becomes an incident (below 5 hosts, 10 ports, 50 % unanswered, 5 failed logins, 5 tries for a name that is no account, a
2-minute window, 3 rules, 5 targets, 15 seconds, 3 refusals, 200 queries), or so high that the signal could never fire, is not accepted. The reference lists each key and
its range ([`[brain.thresholds]`](../reference/configuration.md#brain-thresholds)). A key left out has its default,
and a value equal to its default is not written to the file.

The brain gets the values from the firewall like the rest of its configuration: at its next heartbeat after the
apply, with no restart. **Brain → Status** shows the values in force.

A change applies to what the brain already holds, and nothing is counted against the old number:
the failed logins and refusals it has read stay in the window as rows, the alerts of the last 10 minutes stay as they were read, and a scan is read afresh from the firewall at every
poll. So a window that is half full when you lower a threshold is judged by the new number at the next poll; if it is
already over it, the signal appears but is not new evidence by itself (it opens no incident), and counts from the
next failed login or the next growth of the scan (a scan the brain read below the thresholds counts as seen, so it is
not news the first time it is over them: only the device going on is). The alert signals follow the same rule: a host
whose alerts, read before, were below a lowered `alert_rules` or `alert_targets` is over it at the next poll, but a poll that
only reads the same alerts again is not new evidence, and the next new rule or destination is. A lowered
`brain_refusals` judges the refusals already in the window and counts from the next refusal. `dns_queries_per_round`
is judged on each round's own count, so it never reaches back to an earlier round.
A raised threshold ends a signal at the next poll, except that a
host that was a scan in the last 15 minutes goes on being counted below the thresholds, as described under
[Incidents and verdicts](#incidents-and-verdicts). A shorter login window drops the older failures at once; a longer
one refills from now on.

**Below the scan thresholds.** `zeek.scan` counts the box itself as a responder (a device's own DHCP and DNS to
the box count), so a scan of 9 other hosts can already reach 10. Measured with the defaults: 9 hosts on their 49 most
common ports in 20 seconds was seen and isolated; 8 hosts on 45 ports in 19 seconds (9 responders, 47 ports)
raised nothing. So with the defaults an inside device may probe about 8 hosts on 45 ports every 10 minutes without a
`zeek.scan`; what it does to them may still raise IDS signals. The defaults are where they are because lower ones
make ordinary devices (a printer search, a media player) look like scanners; on a small network of few devices you
may know better, and the bounds say how far you may go.

**What `dns.burst` is for.** It is corroboration, not an alarm of its own: with weight 2 it stays below the triage
score (3) alone, and it adds to an incident of the same host that has something else (a `zeek.scan`, an IDS signal,
failed logins), where a device that suddenly asks for hundreds of names (tunnelling, a DGA, a scan that resolves as
it goes) makes the case stronger.

It compares a client with its own past, so it needs history: at least 3 earlier
rounds of the last day in which that client asked anything. A device that is new, or one that changes its MAC and
gets a new address, has none, and its first burst raises nothing.

It needs `[dns] log_queries = true` (off by
default) and the `dns` group in the mode's grants; names dnsmasq answers itself (single-label names are never
forwarded) count like any other query. Measured: 626 names in under a second from a device three minutes old raised
no `dns.burst`, by these rules.

**Unknown names and refused tries.** Someone who mistypes their own password three times is not an incident: those
failures count towards the ten only, and so do five or ten of them in a minute: the console refuses the sixth try
within a minute, writes a `login.limited` row for each refused try (at most five a minute from an address, 60 from all together), and a
refused try is **never counted as a failed login**. What fires the signal at fewer is a name that is **no account on
the box**: the firewall marks a failed login, and a refused try, for such a name `unknown_user` (it never hands over
the name itself: the `events` answer shows the actor *(not signed in)* and the address alone), and `login_probes` (8) of those marked rows within the
window raise `login.failures`. So five logins for names that do not exist and three more tries the limit refused
for such a name raise it within a minute, while five mistypes of your own password followed by five refused tries
with your own name raise nothing.

At most 60 failed console logins a minute have a row of their own, all addresses together. The last 30 of those rows are
for addresses that have none in that minute yet, so a few that fail again and again do not hide another. The rest are one
row, `login.fail.more`: *12 more failed sign-ins from 9 sources in this minute were not listed*. The signal counts them,
and is then about the box and not about one device.

The facts say `count` (the real failed logins), `unknown_user` (the marked
tries) and `rate_limited` (the refused tries held, whoever they were for). The signal is the same signal, with the
same weight (3).

**SSH from inside.** CrowdSec never bans an inside address, so a compromised device that tries the box's SSH again
and again showed up nowhere. When the brain reads `events`, the firewall first reads sshd's journal from where it
stopped last time (a journal cursor; the first time, the last 10 minutes), keeps only sources inside your networks
(that filter runs before any limit), counts one failed try per connection, and writes one `login.fail` audit row
per source and read: actor `sshd`, detail the address, or *&lt;address&gt; ×&lt;n&gt;* for n tries. The signal
counts *×n* as n, so the thresholds are the console's. The user names a device types are never stored.

Bounds: at
most 100,000 sshd lines per read, the oldest after the cursor first (a read that hit it goes on from there the next
time; the outside lines of a flood count towards it), and 50 sources. With no brain paired, or the brain offline,
nothing is read.

A cursor the journal no longer knows (vacuumed past it) is read from the nearest entry journald
finds, so the failures of the last minutes may be counted once more then (up to the last 10 minutes again);
nothing is lost. To see what such a read finds, without moving the brain's cursor,
`sudo swirlgate priv ssh-failures </dev/null` prints the last 10 minutes; the cursor goes on its standard input.

A read that fails stays silent
towards the brain (its `events` answer is the same), but not towards you: the console keeps the outcome of the last
read for doctor's `ssh-failures` check (WARN while it fails, with the helper's reason), writes one `ssh.unread`
audit row an hour while it lasts, and sends one warning a day, *Failed SSH logins from inside cannot be read*.

**The brain does not judge its own refusals.** An incident about the box with `brain.refused` is not handed to the
model for that signal: the model is the part that may be steered, and it could call its own refusals a false
alarm. The agent sends a fixed warning instead, once per incident, with a report: *The firewall refused the brain N
times in 10 minutes — a person should look at the brain*, and what was refused (`mode_set ×3`, `isolate_device:
protected ×2`, `unknown ×1`, each counted like the signal). When the incident holds other signals too, the model triages those; the warning goes
regardless.

**New evidence and old.** The windowed signals (`ids.many`, `ids.spread`, `zeek.scan`) fire on every round for as
long as their window holds the evidence: a scan that stopped is still in Zeek's 10-minute window.

Such a round
counts as a **new signal** for an incident only when the evidence grew: `zeek.scan` when the host's newest minute
with a connection moved on, `ids.severe` when a source's count of an alert grew or its newest **severe** alert is newer than any the
brain read before (the firewall's `severe_last_at`: a steady rate of alerts keeps the window's count, and the
device's ordinary low-severity alerts never count), `ids.many` and `ids.spread` when the
newest round has alerts from that host. Old evidence opens no incident and
does not move an incident's *last signal*, which is what renewing defense and "quiet" count from (see
[Defense](brain-defense.md#defense)).

#### A rule's class weighs too

Suricata gives some informational and policy rules the highest priority (the class "Potential Corporate Privacy
Violation", which rules such as a DNS lookup of a Tor name use, is priority 1), and the firewall passes that on as
severity 1. A host that sends one such rule once is not attacking anything, so a rule counts towards `ids.severe`
only when its class is not one of the weak ones. A rule is weak when its class is one of *Potential Corporate Privacy
Violation*, *Not Suspicious Traffic*, *Unknown Traffic*, *Misc activity*, *Generic Protocol Command Decode*,
*Generic ICMP event*, *Detection of a non-standard protocol or event* or *Device Retrieving External IP Address
Detected*, or when the rule set's own name for it is `ET INFO` or `ET POLICY` and the rule has no class (or
*Potentially Bad Traffic*). A class with an attack word in it (trojan, exploit, attack, privilege, denial of service,
shellcode, executable code, malware, command and control, scan, successful) is never weak, whatever the rule is
called, and a rule whose class the brain does not know counts as before. The weight stays 5. A weak rule still counts
as one of the rules `ids.many` counts (five different ones from one host still make it, unless you listed the flow as
[expected traffic](brain-permissions.md#expected-traffic)), and the firewall's own
severity counts in its alert statistics are unchanged. The brain reads the class from the `alerts` answer. One thing the firewall's per-source time (`severe_last_at`) cannot tell is
whether the newest priority-1 alert of a host was a weak one: a weak alert of a host that also sent an attack-class rule
can make that rule's repeated count look new once.

What the signals can and cannot see: the Suricata signals read the alerts of the poll's window from the end of
`eve.json` back to the window's start, counted per rule, source, destination and severity (so a flood of one kind
of alert is one row and cannot push another out).

The read has bounds, and the `alerts` answer says when one cut
something (`truncated`, and `read`: whether it reached the window's start and how many minutes back it got): at
most 64 MiB (about five hours on a busy box; when `eve.json` begins inside the window the read goes on into
`eve.json.1`, the file rotated before it, with what is left of the 64 MiB; in the moment after a rename rotation,
before Suricata writes its new `eve.json`, the read is of `eve.json.1` alone), at most
50,000 alerts decoded and then only severity-1 ones, at most 2,000 rows with the least severe ones left out
first. A question about one address (`host`) filters while it reads, so other hosts' alerts do not use up its
bounds.

A cut read is never taken for the whole picture: its severity-1 rows still raise `ids.severe` (and the
rules act on them as on any other), the `ids.*` signals of that round carry `read_cut: true` (the model sees it),
and every message and report about such an incident ends with *The firewall's alert read was cut when this was
seen …: the picture is incomplete, there may be more.* One severe alert followed by 300 cheap ones in
three seconds does not hide the severe one: the whole window is counted.

**Severity-1 alerts are never lost to a
flood of cheaper ones**, however large: the firewall keeps a small index of them
(`/run/swirlgate/suricata-severe.json`, root only, rebuilt after a reboot or when it is damaged), brought up to date at every read from only the bytes `eve.json` gained since the last one, the rest of
`eve.json.1` included after a rotation, whether the file was renamed or copied and emptied in place (the index
recognises the copy by the bytes it last read; after a reboot it looks into `eve.json.1` too).

The bytes bound above
then cuts only the cheaper alerts, and `read` says `severe_complete: true` when every severity-1 alert of the window
is counted.

It says `false` when the index has a gap in the window: right after a reboot or install when `eve.json`
and `eve.json.1` hold more than 512 MiB together, after a rotation it did not see (rotated twice between two reads,
emptied without a copy, or compressed at once; and any rotation after a read that found `eve.json` empty, as right
after a rotation, unless `eve.json.1` is that very file renamed: with no bytes read there is nothing to recognise a
copy by), after more than 512 MiB arrived between two reads,
or past 20,000 per-minute rows of severe alerts in a day (the oldest go).

Counts from the index are per minute, so a
row at the window's start may count up to a minute before it. "Inside" means an address on one of your own networks that is not an uplink.

The read is the root helper's: `sudo swirlgate priv suricata-window 10 any` prints the counted rows the brain's
`alerts` is built from for the last 10 minutes (an address in place of `any` for one host), with what the read
reached (`complete`, `severe_complete`) and what it cut (`rows_cut`, `severe_rows_cut`, `cut_hosts`).

**Every cap keeps your own hosts first.** Within a severity, the firewall keeps the rows, rules, addresses and
sources that involve an inside source or a protected destination (`[actions] protected`) before outside noise,
however loud the noise is: 2,500 severe alerts from outside do not cut an inside host's one older severe alert
out of the 2,000 rows, and 60 severe rules from outside do not push its rule out of the 50 listed.

In each rule's
top addresses an inside (or protected) address comes before louder outside ones, and a severity-1 rule lists every
inside and protected address up to 16 (three louder inside sources do not hide a fourth), with `sources` and
`destinations` counting how many there were.

Only when your own hosts are more than a cap holds is one of them cut;
then `truncated` is true, `cut` says by which cap, and `cut_hosts` names the inside sources and protected
destinations that were left out (up to 16, `cut_hosts_more` the rest). Two more guarantees:

- **A severe alert is counted for its source before any row is cut.** When the 2,000 rows are not enough (2,500
  severe alerts from outside at a protected host left an inside host's one severe row out, and it got no
  incident), every inside source that lost a severity-1 row has all its severity-1 alerts of the window counted
  per rule and destination first (`severe_sources` in the helper's answer, up to 200 sources), so its signal and
  its incident come all the same. `severe_complete` is `false` whenever a cut severity-1 row is counted nowhere (an
  outside source's, or one past those 200): only then may a severe alert be missing from the answer.
- **An inside source with a severe alert is never one of the 50 left out.** Such sources come first and are all
  listed up to 200 (those past the first 50 with at most 10 rules each): 55 decoys that each hit two inside hosts no
  longer push out an attacker that hit one. Past 200, `cut` says how many (`severe_sources`), `cut_hosts` names
  them and the owner is told once, as below.

**A cut picture is told once.** When a poll's answer is cut where it could hide a severe alert (a severity-1 row or
rule past a cap, an inside or protected address past a severe rule's list, an inside source past the sources' cap,
or a read that missed the window's start while the index of severe alerts has a gap), the agent sends one `warn`,
*The alert picture is cut*: what was cut, and up to ten inside or protected hosts it saw with severe alerts (a rule of an informational or policy class is not one) or that
were left out, the left-out ones first. A host named there without an incident was not looked at. It is told once
for a cut that lasts: again only when hosts not named yet appear, and at most once an hour; a picture that is whole
for 30 minutes ends it. The message goes under the shared budget of 20 (no budget of its own).

A cut of cheap
alerts only (severity 2 or 3 rows or rules past a cap, outside sources past the sources' cap) is no message: those
are what every cap drops first.

A signal about one machine is tied to that machine's address or MAC; one about the box itself
belongs to `box`. When every source of an alert is inside, `ids.severe` and `ids.many` go to the source
only: the inside host it was aimed at is the victim, and gets no incident of its own from it.

`ids.severe`
then lists the victims it is sure of as `targets`: the inside hosts that host's own severity-1 alerts were aimed at
(the firewall pairs each source with its destinations, so a second device sending the same rule, a worm on two
machines or a decoy sent first, does not leave either without its targets); an incident keeps the targets its
earlier signals named.

**Protocol anomalies make nobody a suspect on their own.** Suricata's own decoder, stream and app-layer event rules
(SIDs 2200000–2299999, *SURICATA STREAM …* and the like) fire in the direction of the packet that looked odd, so
during a flood the servers answering it appear as their source. One flooding host would make innocent
servers incidents that way and use up the hour's triages. These rules count towards `ids.many` only for a host
that also sent another rule in the same 10 minutes, and never towards the destinations `ids.spread` counts.

**A server's answers count for its client.** A flood also makes servers answer with low rules of their own, such as
a rule that only names the server software in its banner: that banner would be the "other rule" and every
flooded server would become an incident. Suricata says which way each alert's packet went in its connection,
so the firewall counts a severity-3 alert or a protocol anomaly on an answer (from the server back to the device
that opened the connection) for that device, not for the server: the flooding host carries them, the servers carry
nothing.

Severity 1 and 2 stay with the server that sent them, whichever way they went, and so does anything a
server sends on a connection it opened itself, so a compromised server still opens its incident (an attack response,
a severe alert, its own scanning); `ids.severe` is unchanged. A Suricata that does not say the direction (older than
7) is counted as before, by the packet's source.

A scan from inside to inside matches no Suricata rule (the rules are written for attacks from outside),
so a device mapping your network shows up only as `zeek.scan`: from Zeek's connection log, keyed on the
host that scans, never on the hosts it reached. A device that talks to many of your machines and gets
answers (a backup to the NAS, discovery of a printer) does not reach the failed share; one that knocks on
every address and port does.

### Incidents and verdicts

Signals about the same host within 15 minutes are one **incident**. Its score is the sum of its signals'
weights, each signal counted once. Below 3 it is only remembered in memory. From 3 up the model is asked
once (**triage**), and again only if the score has grown by 3 since. A triage that gave no verdict (the
model timed out, its answer was cut, the model is down, or the hourly limit below) is tried again 5 minutes
after the failure while the incident still has signals in its 15-minute window, at most 3 times per incident;
after that it waits for the score to grow. A retry that finds the model still down (its probe fails, so no call
is made) does not use up one of the 3 and adds no report; no retry comes once the first failure is an hour
old.

A triage never waits past its time budget: each call to the model gives up when the budget does, so a
model that hangs (accepts and answers nothing) holds the brain's one model slot for 90 seconds at most when the triage
has its [evidence](#what-the-model-starts-with), else for 3 minutes.

**The rules do not wait for it.** An incident that the [fallback rule](brain-defense.md#when-the-model-does-not-answer) or the
rule for attacks on protected hosts covers is held for five minutes
before the model is asked ([The five-minute hold](brain-defense.md#the-five-minute-hold)). While a model call runs, the brain
keeps polling the firewall (every 15 seconds), and a new attack, or one that becomes such a case during its own call, is held
at once too. The model still looks at it, and its verdict decides how the hold ends. A model that hangs does not let a hold run
out: with no verdict it is lengthened about a minute before its end.

Where [there is no hold](brain-defense.md#the-five-minute-hold) (an older version on either side, or `max_action_minutes`
below 10), a new attack gets its rule at once while the model is busy with another incident, as with no model verdict (the message says
the model was busy with which incident). When the verdict comes, the message starts with what the rule already did
(*Done: isolated … by the rule while the model was answering*), since the model read the firewall before that
(an action is listed once, also when the verdict asks for the same one), and
the *no model verdict* warning that a hung call would add after the rule's urgent message is not sent (the report
still says it). Nor is it sent after a rule's urgent *NOT isolated …* when the rule could do nothing (shadow mode,
the model off): that message already says no model looked.

Without a hold, the incident whose own call is running waits for its verdict 45 seconds of that call, then
its rule acts the same way, so a hung model never holds an isolation past about a minute. Only its own triage counts:
while the model slot is still held by another task (a checkup, a digest, a final report that hangs), its rule acts
at the next look (15 seconds), with *the model was busy with another task*.

A verdict is the triage of what the
model saw: signals that came while it answered count towards the next triage (score grown by 3), and when new
evidence during the call lifted a release, a person's mode change or a host's removal from a list for that very
incident, the verdict says it did not see it (*… this verdict did not see it*) and the incident is looked at again at
the next poll (when that next look adds nothing of its own, because what it asks for already runs,
its words go to its report, not a second urgent).

The rules decide on the mode the firewall holds when they act, not the one the round began with: when a person lowers the
mode while a round runs, the rule raises defense again itself (up to `may_enter`), and a verdict acts on the mode the
firewall holds once it is answered. A `false_alarm` releases the model's own actions and a rule's [five-minute
hold](brain-defense.md#the-five-minute-hold) (not when a protected host was the target), never another action of a rule. At
the model's level `explains` it releases nothing.

The watching waits for no
other model call either: a final report, a digest, the catch-up and a checkup run beside the
watching and never hold it, and defense is renewed (or left on quiet) while a triage runs. The brain has one model
slot, and a triage that waits for it goes first: a report, a digest or a checkup gives the slot to it between two of
its own steps and goes on afterwards.

<a id="the-same-evidence-again"></a>**The same evidence again.** An incident closes 15 minutes after its last signal. When the same host does the same
thing again after that, the brain does not open a new incident and ask the model again, whose answer could differ
with nothing new in front of it. Instead the closed incident takes the repeat when all of this holds:

- its verdict was `false_alarm` or `unclear` (a `real` one never takes repeats: an attack that goes on is looked at
  again), the brain did nothing for it (no action, no "not done", no defense, no rule, no urgent message) and the
  incident was judged by a model on evidence the brain kept a shape of (an incident written before the brain kept it
  takes no repeats);
- the repeat comes at most 6 hours after the incident's last signal, and the incident has taken fewer than 8 repeats;
- the repeat brings nothing the verdict did not see: only `ids.severe`, `ids.many`, `ids.spread` and `zeek.scan` repeat
  (any other signal opens an incident), every SID, inside target and protected target it names was named when the model
  answered, no count of distinct things is above the largest the model saw (the rules of `ids.many`, the inside targets
  of `ids.spread`, the responders and the ports of one responder of `zeek.scan`), and no count of events (the alerts
  of `ids.severe`, the failed connections of `zeek.scan`) is at least 4 times the largest the model saw and at least 10
  above it.

**What is counted.** A repeat is one *occurrence* of the evidence, not one poll: the brain polls every 10 to 30
seconds and a scan or an alert storm is new evidence in many polls in a row. An occurrence is one stretch of
activity. It begins with the first evidence after the incident closed and goes on for as long as the evidence's own
newest time (the newest alert, the scan's newest connection; the poll's time when the firewall gives none) is at
most 15 minutes, the quiet that ends an incident, after the evidence of the last poll that joined it. The same host
active again after a longer quiet is the next occurrence. The 8 repeats, the *The same evidence again (n)* line and
the reports at 1, 2, 4 and 8 count occurrences; an occurrence that goes on when the eighth is counted is still the
closed incident's, and the ninth is judged again.

**What counts as growth.** The counts differ in what they say. The alerts of a rule and the failed connections of a
scan move with the window the firewall reads, so only a jump (4 times the largest the model saw and at least 10 more)
is new. A count of distinct things is different: the facts name only the first few targets, so the count is the only
sign that an attack has spread beyond them, and growth from 10 inside targets to 39 is a spreading attack, not noise.
Any growth of such a count above the largest the model saw is therefore new evidence at once; the same number, or a
smaller one, is not.

A new rule, a new target, a protected host, a new signal, more distinct things or a jump in volume is new evidence and
opens an incident as before, also in the middle of an occurrence. So does anything after the bounds: the 9th occurrence, or the first one after 6 hours, is judged again, so a
real attack that looks like its earlier false alarm is looked at again within hours at most, and at once when it
changes. The closed incident shows the repeats: its timeline says *The same evidence again (n); the verdict
stands*, the Reports page gets a short report of the incident at the first repeat and each time the count doubles
(1, 2, 4, 8), the daily digest and the catch-up name each such incident with the count and the last time, and they
still hold the quiet clock as a new incident did (the mode comes back down after 60 quiet minutes counted from the
last repeat). The destination of an alert that is outside your networks is not part of what the brain compares
(the signals carry only inside addresses), so a repeat to another outside address is a repeat.

**Which incident the model looks at first.** When several incidents need a look in one round, the model looks at
one it has not judged yet and whose signals are an attack (`ids.severe`, `zeek.scan`) first, then at any other
incident without a verdict and at a look again at an incident whose verdict was `real` or `unclear`, and last at a
look again at one whose stored verdict was a `false_alarm` or `info`; inside a rank the order is the round's own. An
incident that has waited 5 minutes is looked at with the first ones, so a look again is held back by fresh attacks
for 5 minutes at most. This is the order of the looks of one round: the hourly limit of 12 triages spends the first
ones first, and every incident still gets its look.

With no model set there is nothing to retry: the
[fallback rule](brain-defense.md#when-the-model-does-not-answer) is the answer.

At most 20 incidents are open at a
time; beyond that the lowest ones are merged into one "noise" incident, so a flood of small alarms is one
question, not two hundred. At most 12 triage runs happen in an hour.

<a id="what-the-model-starts-with"></a>**What the model starts with.** The model gets the incident's signals and their facts, the current mode, the timed actions
running now (a rule's [hold](brain-defense.md#the-five-minute-hold) of this device is marked as such)
and, when you granted `devices`, the host's lease row (its name is device-chosen text, fenced as
untrusted); a host with a static address and no lease gets its neighbour-table row instead (`neighbour`: its
address and the one MAC the firewall's table holds for it, when `neighbours` is granted, as in defense), so a model can name its device. From your [protected list and testers](brain-defense.md#testers-and-attacks-on-protected-hosts) it also says
whether the host is a declared tester or protected, and which protected hosts its severe alerts or its scan were aimed
at.

Before the model is asked, the agent also reads what the firewall knows about the host in the last 15 minutes, in
[one answer](mcp.md#one-host-in-one-answer) (`host_view`), and puts it in the packet as **evidence**: its newest alerts with
their peers and ports, where it connected, the names it asked for, its lease and the timed actions on it, as far as the mode's
groups allow or [the consent for a triggered device](brain-permissions.md#logs-of-a-triggered-device) does. With the grants the
page proposes that is the alerts and the actions in `management`, and every part in `monitoring` and `defense`. When the
firewall refuses it, the packet says why there is none.

What the evidence cannot show:

- **A connection that is still open.** Zeek writes a connection when it ends, so a long upload or a channel held open is not
  there yet. The answer says so, and the model is told that missing data is not an all-clear.
- **A quiet peer on a busy host.** The outside peers are the 20 with the most bytes. A regular one with few bytes can be left
  out; the answer then says that the list was cut, not what is missing.
- **An address the firewall does not count as inside.** Inside is what [the signals](#the-signals) name: the firewall's
  networks with the IPv6 prefixes their devices hold now, and the clients of its own VPN. An address in none of them, such as
  the far side of a site-to-site tunnel, gets no evidence.

A model with a small `context_tokens` gets a shortened list, and the packet says what was left out.

The model may look further with the mode's read tools (6 calls and 90 seconds with evidence, 12 calls and 3 minutes
without) and answers in a fixed shape, the **verdict**:

- `verdict`: `real`, `false_alarm` or `unclear`; `severity`: `info`, `warn` or `urgent`;
- a `summary` (400 characters) and up to five `reasons`;
- the `mode` it wants: `stay`, `management`, `monitoring` or `defense`;
- up to three proposed `actions` (`block_pair`, `block_ip`, `isolate_device`, with a target and minutes; a `block_pair` also
  names the outside address).

Outside defense, proposed actions are only recorded and shown in the report under *Suggested, not done*,
with the reason. In defense, a `real` and `urgent` verdict's actions are carried out, within limits and as far as the model's
[level](brain-model.md#what-the-model-may-decide) goes: see
[Defense](brain-defense.md#defense).

### Time to action

Every incident keeps how long it took: from its first evidence to the round that saw it, to the verdict, and to the start of
the first timed action. The times are the firewall's own, and the agent does the arithmetic, never the model. You find it in
three places:

- **The final report** of an incident handled in defense (**Brain → Reports**) begins its timeline with it, for example *From the first evidence to
  the isolation by the rule: 13 s. Seen after 12 s, verdict after 38 s.* This sentence is always in English. For a hold it
  names the start of the hold, not of its lengthening.
- **`sudo swirlagent status`** sums it up for the last 24 hours and the last 7 days: how many incidents ended with an action,
  and the median and the longest time to it, for the rule and for the model apart.
- **`/var/lib/swirlagent/incidents.jsonl`** has one line per closed incident with the seconds to each step. No address, MAC or
  name is in it.

How to read it:

- **It can be a little short.** The clock starts at the newest alert the first round read, not at the first packet: an attack
  that had been running for some seconds is measured from there.
- An incident is counted when it closes, 15 minutes after its last signal, so `status` lags by that much.
- One that stayed below the triage score (3) has no line and is not counted.
- *Not known* stands where the firewall's clock was set back in between or an answer gave no time.

### When the mode changes by itself

- A verdict that asks for a higher mode is followed only when it is **`real`**. An **`unclear`** one may raise
  the mode to `monitoring`, never to `defense`. A **`false_alarm`** never changes the mode; when a
  [hold](brain-defense.md#the-five-minute-hold) had raised it to defense before the model looked, it stays there until defense
  ends on its own quiet time. Going down is
  open to `real` and `unclear` verdicts, but not below a mode a person set while that is the firewall's last change
  (see [Who changes the mode](brain-permissions.md#who-changes-the-mode); *Mode: wanted management, not lowered: a person set defense (&lt;user&gt;)*),
  and never while another open incident still needs the mode that runs: in defense, an incident of score 5 or more with new evidence in the last 20 minutes that may
  hold defense (not a tester's, not a protected source's, not one a person's decision holds); in `monitoring`, an open
  incident of score 3 or more (not a tester's, not one a person's decision holds).

    The verdict's report then says
  *Mode: wanted management, not lowered: incident … still needs defense (it had evidence in the last 20 minutes)*, or
  in monitoring *… still needs monitoring (it is still open)*. The brain's own steps down (20 quiet minutes
  in defense, 60 in monitoring) are unchanged. The reason the firewall records is the incident id and the summary.

- The firewall's own limit stays: the brain cannot enter a mode above `may_enter`. It does not ask (it reads the
  limit in `mode_get`), and you get a report and a notification saying *wanted
  defense, not raised: [brain] may_enter is …*.
- When the model does not answer (none set, the endpoint is down, the task failed), the incident is reported
  and notified with its signals and *no model verdict* (and the protected hosts it was aimed at, if any); with
  a score of 5 or more the mode is raised to `monitoring` (not for a tester's incident, or one whose evidence a
  person's or the firewall's mode change already decided about; for one a person's change holds, the message
  says so: *Nothing is done for it: a person set the mode to … after this incident's last evidence …*). Nothing else is done, except in the cases of
  [the rules that act without a model](brain-defense.md#when-the-model-does-not-answer).
- These choices start from the firewall's mode at that moment: a round with incidents to decide on asks
  `mode_get` first, so a mode you changed a few seconds earlier (before the next heartbeat told the brain) is
  the one it decides in.
- In `monitoring`, 60 minutes with no incident of score 3 or more (a tester's, or one a person's decision holds,
  does not count) bring the mode back to `management`
  (reason *quiet for 60 minutes*). In `defense`, the brain itself steps back to `monitoring` after 20 quiet
  minutes (see [Defense](brain-defense.md#defense)); the firewall's own clock ends it anyway, see
  [Defense runs out](brain-permissions.md#defense-runs-out).

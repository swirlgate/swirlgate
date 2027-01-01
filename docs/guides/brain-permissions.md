# The brain: modes, permissions and limits

What may the brain see and do, who changes its mode, and what can it never do? This page covers the groups and modes, the
mode rules, the six tools that change something and their limits. The other pages are listed in [the map of the
guide](brain.md#the-pages).

## Modes and permissions

What the brain may see and do is not up to the brain, and not up to what it is told. It is a list
you tick on **Brain → Permissions**: eleven **groups** of tools, in three **modes**. The mode the
brain is in decides which groups it has. The firewall shows the brain only the tools of those groups
(`tools/list`) and refuses a call to any other, so a model that was talked into something still finds
no tool to do it with. Such a refusal is audited as `mcp.refused.<tool>`; for the six act tools it is
`brain.refused` with the rule `group`. Either is one row a minute per tool, and the other refusals of that minute
are one `× N more in that minute` row (see [What the brain can do](#what-the-brain-can-do-and-what-it-never-can)).

![Brain → Permissions](../images/console/brain-permissions.png#gh-light-mode-only)
![Brain → Permissions](../images/console/brain-permissions-dark.png#gh-dark-mode-only)

Whatever is ticked, a paired brain always has its own six tools: `heartbeat`, `wait`, `mode_get`, `mode_set`,
`report` and `brain_config` (its settings, without the model's key, see [The API key](brain-model.md#the-api-key)).
`wait` is how the agent hears that there is something to look at: it answers *that* something changed, never what, the
agent does not offer it to the model, and it is in no audit row.

### The groups

| Group | Kind | What it lets the brain do | Data |
|---|---|---|---|
| `health` | read | See the box: status, doctor checks, IPv6 state | the box |
| `config` | read | Read the text of the running configuration and its history, through the console: the agent cannot open the file. No password or key is in it; an address of a feed or a webhook, which can carry a token, is cut to its scheme, host and port. Comments you wrote in the file are part of it | the config |
| `alerts` | read | Read detections and the audit trail | detections, the audit trail |
| `devices` | read | See who is on the network: DHCP leases and the names devices chose (`leases`), the firewall's neighbour table, address to MAC, also for devices with a static address (`neighbours`) | **activity data** |
| `dns` | read | See which names the devices looked up | **activity data** |
| `traffic` | read | See counters of what flows through the box | **activity data** |
| `notify` | say | Send you a message through your [notification](notifications.md) channels | — |
| `propose` | draft | Prepare a list of noisy Suricata rules when you ask for one ([Rules to silence](#rules-to-silence)). Off until you tick it | rule names and counts |
| `maintain` | act | Refresh block lists, feeds and update lists | — |
| `block` | act | Block an address, or one path of a device, for a limited time | — |
| `isolate` | act | Cut a device off the network for a limited time | — |

*Read* groups look, *say* groups talk to you, the *draft* group prepares something you may apply, *act* groups change something. The three marked
**activity data** show what the people and devices on your network do: give them to a model you run yourself.
Which tools each group holds is listed in the [MCP guide](mcp.md#groups); ticking a group never adds a
tool the version does not have.

One tool belongs to several groups. `host_view` is everything the firewall knows about **one** inside address in one
answer, and each group adds its own section: `devices` the lease, the MAC and whether the device is protected or a tester,
`alerts` the newest Suricata alerts with their ports and the timed actions, `traffic` the outside peers from Zeek's log, `dns` the
names it asked for. A section whose group the mode lacks is left out and named.

### The three modes

| Mode | For | The page proposes |
|---|---|---|
| `management` | The normal day: health, backup and update checks, routine log checks | health, config, alerts, notify, maintain |
| `monitoring` | A suspicion: deeper correlation, closer polling | the above and devices, dns, traffic |
| `defense` | An attack: stop the spread, lose as little as possible | the above and block, isolate |

These are the boxes the form starts with, and only that. They are **configuration**: your ticks are
staged like any other edit and take effect with **Changes → Apply**; the firewall always uses the
*running* configuration, so a staged change does nothing until you apply it. With no
`[brain.grants]` in the file, no mode grants anything. A mode you leave out grants nothing.

```toml
[brain]
may_enter = "defense"        # the highest mode the brain may switch itself to
defense_minutes = 60         # 10-1440: defense falls back to monitoring after this unless renewed

[brain.grants]
management = ["health", "config", "alerts", "notify", "maintain"]
monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]
defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]
```

A brain that was just switched on starts in `management`. The permissions can be set, and have to be applied, before it is
switched on.

### Logs of a triggered device

The brain sees least in `management`, and that is where most incidents begin. Under the permissions there is one checkbox for
that, **off until you tick it**: *While a device is triggered, its logs are shared with the model …, whatever the mode
grants.* In the file it is

```toml
[brain]
incident_reads = true        # default: false
```

With it, `host_view` of a **triggered** device holds every section in any mode. No other device and no other tool is
opened by it.

**What "triggered" means.** The firewall decides, from its own data; nothing the brain says is a reason. One of these is
enough:

| Trigger | When |
|---|---|
| Suricata | at least one alert of severity 1, the highest, from or to the device in the last 15 minutes |
| Scan | in Zeek's summary of the last 10 minutes the device is over the [scan thresholds](brain-monitoring.md#the-thresholds-are-yours-to-set) (by default 10 inside hosts, or 50 ports of one, and 70 % of its connections without an answer) |
| Failed sign-ins | at least 10 failed sign-ins to this box from the device within 5 minutes (`login_failures`, `login_window_minutes`), the last of them in the last 15 minutes |

The numbers in force stand under the checkbox. A source that is off (no Suricata, no Zeek) triggers nothing, and the box's own
addresses are never triggered.

**What is shared:** the device's alerts, its connections, the DNS names it asked for and its lease, and the timed actions on
it, for the last 15 minutes unless the brain asks for up to 60. A connection that is still open is
[not among them](brain-monitoring.md#what-the-model-starts-with).

**For how long:** until 15 minutes after the last trigger. For a scan it ends about 10 minutes after the scan did, because
that is how far Zeek's summary reaches.

**Where you see it.** The first such read of a device writes one row `brain.incident_read` in the audit trail, with the
address, the sections and the reason: *192.0.2.21: device, connections, dns — Suricata alert of severity 1*. It is on the
**Audit** page (and in the `events` tool); the Brain pages do not list it. As long as the device stays triggered there is no
second row. When the audit trail cannot be written, nothing is opened.

**With a model outside your network** these logs go to that provider. The checkbox then says so and names the host, the
[confirmation of an outside model](brain-model.md#a-hosted-model) lists it, and `swirlgate doctor` (`brain-model`) keeps saying it.

### Who changes the mode

- **The brain**, with `mode_set` and a reason (up to 200 characters). It may always go **down**, or
  set the same mode again (a *renewal*, which restarts the defense clock); it may go **up** only as
  far as `may_enter`.

    A model's verdict that asks for a lower mode does not lower the mode while the firewall's last
  mode change is a person's (journal `mode_lower_held`). That holds only until the brain changes the mode itself: after its own raise, or a renewal of
  defense (every 15 minutes while an incident needs it), the last change is the brain's, and a later verdict may lower
  the mode again, also below the one you had set. The brain's own steps down after 20 quiet minutes in defense and 60
  in monitoring lower any mode, a person's too. `may_enter` limits only raises.

    Above that, `mode_set` is refused with a message that says the limit; the
  brain reads the limit in `mode_get` and does not ask at all (no refusal row: *Mode: wanted defense, not raised:
  [brain] may_enter is …* in its report instead).

    Set
  `may_enter = "monitoring"` if you want a person to decide about defense: then every isolation the brain would
  have made comes to you as an urgent *NOT isolated …* message instead.

- **The firewall**, when an apply **lowers `may_enter`** below the mode that is running (for example to
  `monitoring` during a defense): the mode drops to the new limit at the brain's next call (it calls every few
  seconds) or at the next minute's watch, whichever comes first, audited as `brain.mode` by `swirlgate` with the
  reason *[brain] may_enter was lowered to …*, and told once like any change (a lower limit applied and raised back
  again within those seconds is never seen, and changes nothing). From then on the brain holds only that
  mode's groups, so it starts nothing more.

    Timed actions it started before keep their time, as when you lower the
  mode by hand or switch the brain offline; release them on the Actions page if you want them gone. Only the
  lowering does this: after it an admin may still set a higher mode by hand, and it stands.

- **An admin**, on **Brain → Status**: three buttons and a reason. An admin has no limit. A mode an admin sets is not a
  ceiling for the brain: a new attack after it may raise the mode again, as far as `may_enter`, by a verdict or by
  the rule for attacks on protected hosts. To keep the brain below defense, lower `may_enter` (the shadow mode).

    Under that limit an attack the brain would have isolated gets **one** urgent *NOT isolated …* per device and hour,
  whichever of its names (its address or its MAC) a message uses, however long it goes on, and the brain
  does not ask the firewall again and again.

    While a running **isolation** holds the device — your own isolation of
  its MAC, or the brain's, whoever started it — no *NOT isolated* message goes out, and the brain neither tries to
  isolate it again nor asks a person to (below defense, with `may_enter` defense, the brain cannot read the device's tie and
  may raise the mode before it learns the device is held: the firewall's own "defense mode" message goes out, and
  defense then runs its usual period; a person's own mode after the raise is never moved); the incident's report
  says it is held and until when (where the brain reads the device's lease and neighbour table:
  also by whom; with only the address known, as in `management`, "the firewall's action N" from the firewall's
  answer, which never names the device's MAC or a person).

    "Holds" means an isolation of the one MAC
  that is behind the device's address now. A device with a static address that you isolate drops out of the neighbour table (it can no
  longer answer ARP): the address it had is still held while that isolation runs, unless another device
  answers on it.

    A **block** of its address never holds it: a block stops the device's
  traffic through the firewall to other networks and the Internet, it does not cut it off from the devices on its
  own network; the rules act as for a free device, and the *NOT isolated* message says, in one more line, that the
  address is blocked by whom and for how many more minutes.

    When the lease and the neighbour table disagree about which device is on
  the address (a device that changed its MAC, or another one that took the address), or when the table shows the
  lease's device and another one on it, nothing is held and the brain
  isolates neither device by itself (a stale neighbour entry could name an innocent one, and the alerts and scans it
  reads name an address, not a MAC, so the evidence could be either device's): it tells you that two devices
  claim the address — naming both MACs where it may read them (in defense), else by the address, which the firewall
  ties to the device on it now — and a message about the device now on the address is news even if one went out
  about the other within the hour.

    One case is not a disagreement: the lease names a device that is **itself isolated**, the firewall says that
  isolation emptied the address (the `isolated` field of `neighbours`, read a moment ago), and the neighbour table
  names exactly one other MAC. The isolated device cannot be the sender, so that other device is the one on the
  address and the brain treats it as it would any device: it acts on it when the evidence is newer than the
  isolation, and says whose the evidence is when it is not (next paragraph). A tester or protected host named by the
  lease's MAC still spares the address. Without the firewall's note, or with two devices in the table, the rule above
  stands.

    When the device that attacked is isolated and a **different device** holds its
  address now, the evidence belongs to the device that could have sent it: what is dated no later than 5 seconds
  after that isolation began is the isolated device's, and the brain neither isolates the new device for it nor asks
  you to; it tells you once, *NOT isolated &lt;address&gt;: its evidence is from before &lt;MAC&gt; was isolated by action
  N; another device (&lt;MAC&gt;) holds the address now and was not isolated — a person should look at it* (when the
  mode cannot read who is on the address: *… nothing was isolated (the device on the address now may be another)*).

    Only the kinds of evidence the acting rule or verdict counts can make the new device the sender (a burst of DNS
  lookups from it does not). An attack the new device sends after that is its own and is acted on as for any device,
  and once the isolation ends the usual rules apply.

    A look that finds the device held costs no model call, says nothing on the phone and
  does not count as the incident's look.

    When the isolation **ends** — by itself, or by your release — the brain
  acts again only on evidence **newer than that end**, as for any device: in defense the rule isolates (five
  minutes first, as always, then its own 30: the doubling follows only the brain's own chain of actions), below defense you get the one *NOT
  isolated* message; evidence from before the end never acts or tells against it.

    So: one more message each time an isolation of the device ends, on all three paths (the verdict's, the rule for
  attacks on protected hosts and the rule for severe alerts that spread), an isolation of its MAC counting for a
  message that named its address; the brain also keeps it to one per incident unless something new happened
  (see [What you see on the phone](brain-messages.md#what-you-see-on-the-phone)).

    **Raising `may_enter` again acts on NEW
  evidence, not old:** an incident that goes on is acted on at the first alert or scan the firewall dates after the
  brain's held attempt (the rule isolates, a verdict gets one new look), within a round; what the brain had already
  seen when it was held stays as you were told. Raising the limit is not a decision about old evidence; it lets the
  next attack through. The same holds when you set defense by hand.

**Old evidence does not overrule a mode change.** A mode that a person set, or the firewall itself
(a lowered `may_enter`, *defense time is up*, the drop when the brain goes offline, and a new pairing, when the brain is
switched on, whose time counts as the change), is a decision about everything seen before it.

**Only a lowering by hand is such a decision
when a person makes it**: a person who **lowers** the mode (defense to monitoring or
management, monitoring to management) decided to leave what came before as it is; a person who **raises** it
(management to monitoring, or anything to defense) asked for a closer look, and holds nothing: the brain acts on what
it already saw as usual, and the raise **ends** an earlier lowering's hold (it is the later decision: what that
lowering held is looked at again, and a rule held by it may act). Setting the mode that already runs again holds
nothing new and leaves an earlier hold as it was. The brain tells the two apart by the firewall's `from` in
`mode_get` (the mode before the change).

A raise by hand ends only a person's hold: the firewall's own change (a lowered
`may_enter`, *defense time is up*, a pairing) keeps holding the evidence before it, raise or not.

The brain keeps these decisions in its own
record: the last one a person made and the last one the firewall made, each with its time. A
change the brain makes itself later (it leaves a defense for another attacker and sets `monitoring`, say) is no
decision about evidence and ends no hold.

The brain learns a mode change at its next look
at the firewall's mode (every round with an incident to decide on, every round whose heartbeat says another mode than
it last read, and right before every change it makes itself, a raise or a lowering); a later
decision replaces the earlier one even when its time is earlier (a clock that was ahead and was corrected).

When you
set `defense` by hand, your earlier lowering holds nothing any more: you asked for what defense does. Setting the
mode that already runs (say `monitoring` again) is a decision too, at the time you set it; the brain setting the running `management` or `monitoring` again changes
neither.

An incident whose newest evidence is not
before that change raises the mode no further, by a verdict or by a rule: a second look at the same attacker,
or a fresh agent's first look at alerts still in the 10-minute window, says *not raised: … old evidence does not
raise the mode again*, and an incident that already had its urgent message gets no second one (its report still
goes).

**New evidence** is an alert or a scan at or after the change: the firewall gives the time of each inside
source's newest alert (`alerts`, `sources[].last_at`) and of each scan's newest unanswered connection to an inside
host — the box's own addresses included, except on the ports the box serves (DNS and DNS over TLS, DHCP, NTP,
mDNS, SSH and the console on every box; the rest from the running configuration: each WireGuard
`listen_port`, IKE and NAT-T with an `[[ipsec]]`, OpenVPN's port, so a probe of a VPN
port the box does not serve is scan evidence with its time): the scan's own evidence, not a lookup at the box, a DHCP
message or an answered request (`scans`,
`origins[].last_at`), and that time is compared with the change's (`mode_get`'s `since`).

Both
are whole seconds, so they are compared by the second, and **the same second counts as new**: an attack in the
second of your change is acted on, never dropped as old; the price is that evidence from the fraction of a second
before your click counts as after it.

For
failed logins and the other signals read from a mark (the audit trail) the poll that read them stands for their
time.

So after you lower
defense, the attacker that was already there does not put it back up; one that attacks again, or a new one, can.

**A release by a person, then new evidence.** When you release an action on **Firewall → Actions**, the brain does
not start it again for the same incident on what it already saw. But when the released device sends new evidence
(an alert or a scan at or after the second of your release, by the firewall's clock) while its incident is still
open, the incident is a case again (an ongoing attack keeps it open): the model looks again, and a rule that already acted for it may act again when the
new evidence is its own kind (the rule for attacks on protected hosts: a new severe alert or scan). Its message
says *New evidence from this device after a person released … : looked at again*.

Each release counts once: you
can release it again, and only evidence after that second release brings it back. A release holds the **device**:
the block of its address holds an isolation of its MAC and the isolation of its MAC the block of its
address, also in another incident of the same device (its IPv6 address, a new lease), each until evidence newer than
the release; a device with another MAC that later gets the released address does not inherit the release, and when no
MAC can be read (in `management`, without leases) the address holds only an incident that was already open at the
release. When only your release kept the rule from acting (the device's evidence is from before it),
its message is a **warn**, not an urgent.

**What counts as new** after a
release (or any decision of yours: a release, a mode you set, a host you took off a list): failed logins and the
brain's own refused calls only when the firewall wrote them at or after your decision, by the firewall's own time of
the row (the same second counts as after); rows already read are counted again in their window but are never news
again. They are compared by the row's own time, so this does not depend on which rows the agent happened to read before.

One more failed login after a release is enough: the device is acted on again
while the window still holds enough failures (its message counts the whole window, the old ones too);
an alert, or — for a scan
— the scan going on: at least 10 more unanswered connections to inside hosts after the decision, or at least 10 inside
hosts it had not reached in the hour before (a sweep of hosts that answer, counted by the firewall when each connection
comes, so the same few hosts a device talks to every minute never add up),
counted from the firewall's own per-minute counts of every read while the incident is open, not only the latest
10-minute window (a whole minute after the decision, or, for the unanswered connections, a minute whose first scan
connection is after it; the minute that holds your decision and began before it counts nothing else, so a scan the
brain first read after your decision is not new as a whole).

The consequence, by design: the new unanswered
connections of a scan that goes on inside the same minute as your lowering never count, so up to a minute of a
continuing scan is ignored; from the next whole minute on it counts as usual. Those counts hold only scan evidence: an
unanswered lookup at the box, a DHCP message or anything else at a port the box serves is not in them, and neither is
traffic to a multicast or broadcast address (mDNS, SSDP, a DHCP broadcast, a network's broadcast address).

A released device's ordinary
traffic (lookups at the box, a DHCP release, answered requests to the hosts it already talks to) never brings it back; a single stray failed connection is not a scan.

**What is not caught**: a scan slow
enough to stay under `zeek.scan`'s own threshold (by default 10 hosts, or 50 ports of one, in 10 minutes, 70 % of its connections
unanswered) raises no signal of its own. The signal of a host that was a scan in the last 15 minutes goes
on below those thresholds (so a scan that turns to hosts that answer, or slows down, still brings its per-minute
counts), but a scan that never reached them is never a signal, and once that host's incident has closed (15 minutes
without new evidence) nothing more is counted for it, however long it goes on. The firewall keeps a device's hour of hosts reached also while the
device is quiet, so a released device's usual traffic after a pause does not count as a sweep.

A device the firewall knows (a DHCP lease, a `[[host]]` reservation) is never pushed out by addresses it
does not know, an unknown address that reached a single host (a spoofed packet) keeps no memory at all, and past 512
quiet origins the oldest forget it, written to the journal with the origin; for the hour after, nothing they reach
counts as first reached (unknown, not new: their unanswered connections still count).

**Known limit**: a device
without a lease that spoofs hundreds of local sources reaching two or more hosts each can push its own memory out and
hide a later answered sweep (it takes far more than 256 one-packet sources); an unanswered
scan is always counted.

A carried signal (below the thresholds) and
answered connections never renew defense or keep the quiet clocks from running: only the scan's own time moving is new
evidence (as above), for every scan and every poll once the firewall has shown it gives scan times, also after the
scan's own minutes have left the window and for a host that was missing from one answer.

**Known limit**: a scanner that touches its targets once in the hour before (below the
thresholds) makes a later answered sweep of them count nothing as first reached; its unanswered connections still
count.

A
verdict that wants only the device you released, with nothing newer from it, raises nothing and tells you nothing
again (its words go to its report). When
a person also changed the mode after the release, the evidence must be newer than that change too.

A release and a new attack
while the model is answering (or hung) are acted on at once: the watch that runs the rules beside a model call
learns of the release too, and the rule for a re-armed incident does not wait for the model (it judged that device
once already).

Taking a group away from a mode (say `isolate` out of `defense`) works at the brain's next call too: the tools
of that group are gone at once, the mode itself stays.

Every change is audited as `brain.mode` (`old → new — reason`; the actor is `brain:<name>` or the
user) and sends a `brain` [notification](notifications.md): `urgent` when the new mode is defense,
`warn` for monitoring, `info` for management. A renewal is audited and not announced. The reason is the brain's own
words: read it as text, not as a fact.

**Reserved user names:** the firewall writes `swirlgate`, `brain`, `root`, `cli`, `console` and `sshd` as actors
itself, so no console user may take one of these names. A user made with such a name by an older version still signs
in; doctor `user-names` warns, because a mode that user sets would read as the firewall's own change, not a
person's.

### Defense runs out

Defense does not last: when `defense_minutes` have passed since it began (or was last renewed), the
timer that watches the heartbeat (`swirlgate-brain-watch.timer`, every minute) moves the brain back to
`monitoring` — audited as `brain.mode` by `swirlgate`, reason *defense time is up*, with a `warn`
notification. Apart from a lowered `may_enter` (above) and switching the brain offline ([Online and offline](brain-running.md#online-and-offline)) it is the only thing the firewall does to lower the mode by itself, and it
applies to a defense an admin set as well. A brain still under attack renews it, every 15 minutes, and only when defense would otherwise
run out before the brain leaves it on its own (20 quiet minutes after the last new evidence): an incident that has
gone quiet is not renewed as "still active".

A brain that goes **silent** keeps its mode: the mode limits what the brain may do, and a silent
brain does nothing. When you **switch the brain off**, the mode is forgotten; switched on again it starts in
`management`.

## What the brain can see

The tools of each group are listed, with their answers, in the [MCP guide](mcp.md#groups). In short:

- **`health`**: `status`, `doctor`, `ipv6` and the box's own facts — `updates` (pending, security,
  reboot needed), `backup` (the newest archive and its age), `snapshots`, `storage` (size, used,
  where logs live), `services` (units that failed or keep restarting) and `uplink` (link, address,
  PPPoE, default route). Enough for a health check without reading a log.
- **`alerts`**: `alerts` (Suricata counts per rule **by SID** with the top addresses, CrowdSec
  decisions, a Zeek summary, and per source address how many inside hosts it alerted toward), `scans` (with
  [Zeek](zeek.md#what-the-brain-uses): per inside address, what it did to other inside hosts in the last 10 minutes), `events` (the audit trail, from a mark it hands back) and `actions`
  (timed blocks and isolations).
- **`traffic`**: `counters`, bytes per network and per device — activity data.
- **`host_view`**, with any of `alerts`, `devices`, `dns` and `traffic`: one device in
  [one answer](mcp.md#one-host-in-one-answer), at most 30 times a minute.

Every answer is small: lists are capped (and say `truncated`), there are no raw log lines. Text that a
device or a rule chose reaches the model marked as **untrusted**, and the agent treats it as text, never
as an instruction.

## Rules to silence

The `propose` group lets the brain answer one question, and only when an admin asks it: which Suricata rules are noise.
You ask on the Suricata page ([Ask the brain for rules to silence](suricata.md#ask-the-brain-for-rules-to-silence)).

- **What it allows.** Two tools: `silence_request` reads the open request, `propose_silence` stores the answer. Neither
  touches the configuration. Your click stages the rules you picked, and you apply and confirm the change.
- **What the model is sent.** Rule numbers, names, classes, severities and counts, and how many devices each rule was seen
  with. Never an address or a device name, whatever other groups the brain has. With a hosted model those rule names and
  counts leave your network, and the page's warning for such a model says so.
- **The guard.** A rule written for an attack, an attempt on a device or malware is never proposed. The firewall drops it from the answer whatever
  the model says, because an attacker could otherwise get its own alert silenced by being loud.

Without the group in the current mode the two tools do not exist for the brain, and a call is refused and audited as
`mcp.refused.propose_silence`. In defense the page does not ask: the incident goes first.

## Expected traffic

A nightly backup, photos from your phones to a server, a media box: traffic you know about can set off many policy and
informational rules of Suricata. Five different ones from one device within 10 minutes are an incident
([`ids.many`](brain-monitoring.md#the-signals)). List such a flow on **Firewall → Actions** under *Expected traffic*, or
in the file, and those alerts no longer add up to one:

```toml
[[actions.expected]]
source = "192.0.2.40"              # who opens the connection
destination = "198.51.100.10"      # optional
port = 443                         # optional
note = "nightly backup"
```

- **`source`** is an address, a prefix, a MAC, or the name of an inside network or a WireGuard interface. A name stands for
  the prefixes written in that network's configuration; for an IPsec tunnel, or an IPv6 prefix your provider delegates,
  write the prefix. A MAC is followed to the address it has now.
- **`destination`** is an address or a prefix. Domain names are not accepted. Without it the entry holds for every
  destination, without `port` for every port.
- The source is the side that **opens** the connection. Answers belong to the same flow; a connection somebody else opens
  to that device does not.

**What it changes.** Only alerts of the [weak classes](brain-monitoring.md#a-rules-class-weighs-too) in a matching flow are
left out of the count for `ids.many`. A rule also seen with that device outside the flow counts as before. Nothing is
deleted: the alerts stay on the Suricata page and in the brain's answers. When an incident of that device opens for another
reason, they stand in its evidence marked `expected: true`, and the model is told that they are no evidence against it. A
new entry works fully about 10 minutes after you apply it, when the alerts read before have left the window.

**What it never changes.** Alerts about malware, exploits, scans and command servers, and of any class the firewall does not
know, count as always, in the expected flow too. So do `ids.severe`, `ids.crossing`, `ids.sustained`, `ids.spread` and `zeek.scan`, and the rules that hold
a device in an attack.

An entry can still hide something: data sent out through a flow you called expected sets off only the alerts you asked not
to hear about. Keep entries narrow. One that covers several devices and every destination hides the most, and the page warns
of it.

At most 64 entries. Refused, with both named: a source that is in [`testers`](brain-defense.md#testers-and-attacks-on-protected-hosts)
(nothing is done against a tester anyway), and two entries of which one covers the other.

## What the brain can do, and what it never can

Without the `maintain`, `block` and `isolate` groups the brain only looks and talks. With them ticked for
its current mode (see [Modes and permissions](#modes-and-permissions)) it gets six tools that change
something. Each is only what a button in the console already does, and each is checked by the firewall
exactly as it checks a person's request, with limits on top. A mode that lacks the group does not list
the tool at all.

| Tool | Group | What it does |
|---|---|---|
| `block_ip` | `block` | Blocks one address for a number of minutes (default 30) with a reason of 1 to 200 characters. A [timed action](firewall.md#timed-actions): the kernel ends it, nobody has to remember. |
| `block_pair` | `block` | Closes the path between one inside address and one outside address (or an outside prefix), both ways, for a number of minutes, with a reason; everything else of the device goes on. Tied to the address: a device that takes another one is not covered. Protected hosts and testers are refused as either end. The agent uses it only for a verdict of a model at the level `full` ([the three actions](brain-defense.md#the-three-actions)). |
| `isolate_device` | `isolate` | Cuts one device (by MAC address) off the network for a number of minutes, with a reason, in both directions: also from the devices on the box's other bridged LAN ports, and from what the box routes or sends to it (not from those behind a separate switch; [Firewall](firewall.md#timed-actions)). It still gets an address by DHCP. |
| `action_extend` | `block` or `isolate` | Lets a running action **the brain itself started** run longer, for a number of minutes from now, with a reason. Never shorter, and the action's whole length stays within `max_action_minutes`. This is how a verdict carries on the rules' [five-minute hold](brain-defense.md#the-five-minute-hold). |
| `action_release` | `block` or `isolate` | Ends early an action **the brain itself started**, with a reason. An action a person started is refused. |
| `maintain` | `maintain` | One of three chores: refresh the DNS block lists, refresh the block feeds, refresh the update lists. The same as the console's buttons. |

`block_pair`, `action_extend` and the agent's own `wait` are there only for an agent (`swirlagent`) of version 0.0.67 or
newer: an older one does not know them and would hand them to its model, so the firewall neither lists them to it nor takes a
call.

### The limits

- **A rate.** At most `actions_per_hour` (1-200, default 20) blocks and isolations in any rolling hour; a closed path counts
  as a block. The count is the brain's own rows in the actions ledger (`brain:<name>`) from the last 3600 seconds; an action
  it released early still counts, one a person started does not, and lengthening one is not a new action. Each action is
  placed on the box's own steady clock (the firewall writes down when each started, in the same step that records the
  action), so a clock that is set a year ahead or back does not drop it from the hour or keep it longer: it leaves the
  window an hour after it started. Over a reboot an action keeps the age it had when the firewall last looked, and the time
  the box was off counts as nothing, so a clock that boots ahead does not forget it; one the record does not name counts for
  an hour from the first time the firewall sees it. Past the limit the brain is told when the next one is possible, and you
  get one urgent notification from the firewall, naming the device it did not act on: *NOT isolated aa:b3:06:63:a0:c6
  (address 192.0.2.180): the brain reached its action limit — a person should isolate it* (for a block: *NOT blocked
  203.0.113.77: … a person should block it*).

    It comes once
  an hour per device (and again when an isolation or block of it has ended since; never while an isolation of its MAC
  runs), for every device refused at the limit (at most 20
  an hour; the audit trail keeps them as `brain.notify.notdone`), not once per attempt: the firewall knows the
  refusal itself, so no budget of the brain's can swallow it, and the brain's own message about the same device then
  goes as an ordinary one.

- **A ceiling on the lifetime.** `max_action_minutes` (1-1440, default 240) is the longest an action of
  the brain may last. A longer request is refused, not shortened, so the model knows what it got; the brain then
  asks once more at the ceiling, and its report says both (*30 min was refused (lifetime): 10 min is the
  firewall's ceiling*). The brain knows the ceiling (`brain_config` hands it over with the hourly rate), tells the
  model, and its rules and the model's default ask for 30 minutes or the ceiling when that is lower. A ceiling
  below 30 minutes therefore shortens every isolation, and one below 10 also switches off the rules'
  [five-minute hold](brain-defense.md#the-five-minute-hold). An action that is lengthened stays within the ceiling with its
  whole length, so asking again and again gets no further. `swirlgate validate` and the doctor's `brain-limits` check
  warn about it when `block` or `isolate` is granted.
- **An action that ends while the attack goes on is started again.** With the default 30-minute action: an
  isolated device sends nothing that reaches the brain, so its incident closes after 15 quiet minutes, long before
  the isolation ends. When the attacker keeps going for hours, each 30-minute isolation ends and the brain isolates it
  again within about a minute, with a new incident and a new message each time; the brain does not lengthen the action that
  ran (for one device attacking around the clock, about 48 isolations and 48 messages from the brain a day, plus the
  firewall's own).

    Doubling applies only while the incident is still open when the action ends: an
  action shorter than the 15-minute incident window (a model's 5 or 10 minutes), or evidence that still reaches the
  incident while the device is held (a block of an outside address, an address the isolation does not cover). Then
  the incident is a case again at the first round after the end: the rule for attacks on protected hosts acts first,
  then the model looks; the new action is twice as long as the one that ended (5, 10, 20 … minutes), up to
  `max_action_minutes` or 240 minutes, whichever is lower (a rule's hold is five minutes every time, and its lengthening is
  what grows), and the brain sends no message of its own for it: the firewall's "Isolated … (the brain)" message is the
  signal.

    Each start again needs fresh evidence after the previous action started; someone who sends traffic as a
  held device's address (a framer) can make its hold longer that way; a new incident of the device starts at the base
  minutes again.

    A person's release is different: it holds the device until evidence newer than the release (above),
  while another action of the incident (a block of an outside address) can still be started again when it ends.

- **Chores are not repeated.** Each `maintain` task runs at most once every 10 minutes.
- **The protected list.** Anything in `[actions] protected` (see [Timed actions](firewall.md#timed-actions)),
  and the box's own addresses stay out of reach, exactly as for you. For the brain there is more that it can
  never block, without your listing it: the default gateways and the next hops of your static routes, the DNS
  upstreams and DoH servers, the NTP servers given as addresses, and the fixed addresses of WireGuard and IPsec
  peers the box dials. Put what the configuration cannot know in `[actions] protected` yourself — above all
  **your own admin machine** and a gateway the box learns by DHCP — or the brain could block you out of the
  console.
- **A cut-off for guessing.** If the firewall turns down 30 of the brain's requests in 10 minutes (protected,
  invalid or duplicate targets), it sends one urgent notification an hour and refuses, without trying, a request
  for a tool and target it has already turned down in those 10 minutes (rule `refusals`). A target it has not
  turned down still goes to the engine: a model talked into drawing refusals cannot switch off a rule's
  isolation of another device. Such new targets reach the engine at most one every 2 seconds, and none once 200
  were turned down in the window (a loop over a protected range cannot keep the box busy); a rule refused that way is
  tried again. A malformed target is refused before the engine is asked, always.
- **Plain addresses only.** An address with a zone id (`2001:db8::1%eth0`) or anything but digits, colons,
  dots and a slash is refused, before the engine is asked. Spaces around a target are ignored (`"192.0.2.250 "` is
  `192.0.2.250`), for an address and a MAC alike.
- **No force.** The tools have no way to override a refusal, and an argument they do not know is refused.

```toml
[brain]
actions_per_hour = 20       # 1-200
max_action_minutes = 240    # 1-1440
```

**A device that changes its MAC address.** Isolation is by MAC, so a device that takes a new MAC and asks DHCP
again is, to the brain, a new device. In a test, such a device was cut off again 53 to
78 seconds after its first packet on each new MAC, each time with one of the hour's `actions_per_hour`. Rotation
buys an attacker about a minute of reach per identity, and it cannot get past the hourly limit: at the limit the
brain stops and tells you which device it did not isolate (*NOT isolated … — a person should isolate it*); the
devices after it run free until a person acts or the hour turns. The model sees the rotations as separate hosts.

What the brain adds as a fixed fact: when a lease's DHCP client id was already seen on other MACs in the last hour,
the triage packet and the report say so (*this lease's DHCP client id was seen on 3 other MACs in the last hour*).
A device chooses its client id, so that is a strong hint of one device changing its MAC, never proof.

What can be
matched: an id that does not carry the MAC. An RFC 4361 id (dhcpcd's, the client of Debian and Kali: `ff:`, a
4-byte IAID taken from the interface, then the DUID) is compared by its DUID, which the client keeps on disk across
MAC changes; a fixed id (a name) as it is. An id that is `01:` plus the MAC itself, or a client that makes a new DUID
with each MAC (some privacy settings do), cannot be linked this way.

The brain remembers the ids of the leases it
saw in its own incidents for an hour, so a lease the device released since still counts. If the same
name and client id keep coming back on new MACs, isolate by hand and look for the device.

### What you see

- **Firewall → Actions** lists the brain's actions like any other, with the actor `brain:<name>` and the
  reason the model wrote. The reason is shown as text, never as markup, and is the model's words: read it
  as such.
- **Brain → Status** shows *Actions in the last hour: N of M*.
- At the hourly limit, one urgent *NOT isolated …: the brain reached its action limit — a person should
  isolate it* through your [notification](notifications.md) channels for each device it did not act on (once
  an hour per device, at most 20 an hour for the box).
- A refusal of one of the six tools is an audit row, `brain.refused`, with the actor `brain:<name>` and the
  detail `<tool>: <rule> — <what the brain was told>`. The same refusal (same tool and rule) is written once a
  minute; the ones after it in that minute are counted and written as one row, `× N more in that minute`, by the brain's
  first call after that minute or when the console stops (a brain that falls silent leaves it until then).

    A refused call is not also an `mcp.call.<tool>` row; a successful one is,
  every time.

    The rules are `group` (the mode does not grant it), `agent` (the agent's version is too old for the tool), `arguments` (a bad shape, a missing or too long
  reason, an unknown task), `lifetime` (above `max_action_minutes`), `limit` (the hourly rate), `tester` (a
  declared tester, or the other half of its device by its lease), `protected`
  (the engine refused the target; the list itself is not repeated to the brain), `engine` (any other
  refusal of the engine, for instance an address that is already covered), `helper` (the root helper did
  not answer), `not_own` and `unknown` (`action_release` or `action_extend` on an action it did not start, or that does not
  exist), and `cooldown` (a `maintain` task repeated within 10 minutes), and `refusals` (the cut-off above). The reason of `action_release`
  is kept in the audit trail only (`brain.release`), not on the Actions page.

- A call to a tool outside the mode's groups, and a bad token, keep their own rows as described above
  (`mcp.refused.<tool>` for the read, say and `brain` tools, written like the act refusals: the first of the
  minute at once, the others as one `× N more in that minute` row; `brain.refused` for a bad token).
- A refusal of the brain's own writing tools (`mode_set` above `may_enter` or with a bad mode, a `report` over
  8000 characters, a `notify` past its budget) is a refusal row too, `mcp.refused.<tool>` with the refusal as its
  detail, never an `mcp.call.<tool>` row (that is a success). A call to a tool that does not exist
  (`apply_config`, `../apply`) is `mcp.refused.unknown`, the name shortened.

    Both are written like the act
  refusals: the first of the minute at once, the others as one `× N more in that minute` row, so three refused
  `mode_set` calls count three. One refused only because an hourly cap is full, or as a once-an-hour dedupe, has
  the detail `cap — …` and stays one row a minute with no count: it is not steering.

    Neither is a `mode_set`
  above `may_enter` (*the brain may not enter …*): that is your gate. The brain does not send one (it
  reads the limit in `mode_get`).

### What it never can

There is no tool, in any mode and with every group ticked, for any of this:

- applying or staging a configuration, or proposing one: the only thing it can propose is a list of Suricata rules to
  silence, when you ask for it, and you do the rest ([Rules to silence](#rules-to-silence));
- installing updates, or rebooting the box;
- users, tokens, or notification channels;
- changing its own permissions, or the limits of its modes;
- releasing or changing an action a person started.

A test lists every tool a brain with all groups can see and compares it with a fixed list, so a new
one cannot arrive without being noticed.

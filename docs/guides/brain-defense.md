# The brain: defense, testers and protected hosts

What does the brain do in an attack, what do the fixed rules do without a model, and how do testers and protected hosts change that? The other pages are listed in [the map of the guide](brain.md#the-pages).

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

- **The brain acts in the mode `defense`** (with the permissions the page proposes): it blocks an address, closes one path
  of a device or isolates a device, each for a limited time, and only as far as you granted it.
- **Attacks that fixed rules recognise do not wait for the model.** An inside device that attacks or scans a protected host,
  scans your networks, or sends a severe alert and goes on, spreads or crosses into another of your networks is isolated for
  five minutes at once, from any mode, as far as `may_enter` allows. The model's verdict then lengthens that to 30 minutes,
  lets it run out or, for a false alarm, releases the device.
- **Everything else waits for the verdict.** Only one that is `real` and `urgent` starts an action, and the model's
  [level](brain-model.md#what-the-model-may-decide) limits what it may do.
- **Without a model the rules go on alone:** five minutes, then 30 more. With `fallback = "notify"` they isolate nothing
  before a verdict and tell you instead.
- **When the brain could not act**, a message begins with *NOT isolated …* or *NOT blocked …* and gives the reason. Then it
  is up to you.
- **It ends by itself.** Every action has an end, you can release one early on **Firewall → Actions**, and defense goes back
  to `monitoring` 20 minutes after the last new evidence. Each incident it handled there gets one final report on
  **Brain → Reports**.
- **Your part, before you grant `block` or `isolate`:** put what must never be cut off in `[actions] protected` and a scanner
  of your own in `[actions] testers` ([Testers and protected hosts](brain-testers.md)).

You can stop reading here. The rest of the page is the detail.

</div>

## Defense

In `defense` the brain uses what you granted it — block an address, close one path of a device, isolate a device, each for a
while ([the three actions](#the-three-actions)) — and nothing else. The firewall already refuses everything outside that and
everything too much (the [limits](brain-permissions.md#the-limits)); the agent's own job is to be sparing, to say what it
did at once, and to step back when it is over.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>It can be wrong</strong></p>

The brain acts on a model's judgement, or on a fixed rule that does not wait for the model
([the five-minute hold](#the-five-minute-hold)), and either can be wrong: a
backup job that touches many machines, a scanner you run yourself. **Every action ends by itself**
(the kernel removes it when its time is up, whatever happens to the agent or the console), and you can end one early
on **Firewall → Actions**. **Fill in `[actions] protected` before you grant `block` or `isolate` to
defense**: your own admin machine, the NAS, anything that must never be cut off. That list is your
safety net; the brain cannot get around it. A scanner you run yourself goes in `[actions] testers`
(see [Testers](brain-testers.md)).

</div>

### The three actions

| Action | What it cuts | What is left |
|---|---|---|
| `block_pair`, one path | What goes between one device and **one outside address**, both ways, open connections included | Everything else of the device: its other connections and its own network. Other devices still reach the outside address |
| `block_ip`, one address | One outside address, for every device | Everything else of every device |
| `isolate_device`, one device | **Everything** the device sends or receives through the box, by its MAC, whatever address it has | An address by DHCP, and its neighbours behind the same switch or access point ([what isolation cuts](firewall.md#what-isolation-can-and-cannot-cut)) |

The model is told to choose the lightest one that stops the harm. **The fixed rules always isolate:** they act on a device
that attacks others on your networks, and closing one path does not stop that.

**When the brain closes one path.** Only on a verdict, never by a rule, and only when the model has the level `full`
([What the model may decide](brain-model.md#what-the-model-may-decide)). At the level below, the path stands in the report
under *Suggested, not done* with that reason, and you can close it on **Firewall → Actions**. The path has to belong to the
incident: one end is the device the incident is about, the other a single outside address that the evidence shows as its
peer. When a verdict asks for a path and an isolation of the same device, the device is isolated. While the device is isolated
or [held](#the-five-minute-hold), a path adds nothing and is not closed. A closed path does not keep a rule from isolating
the device later.

**What a closed path does not cover:**

- **A device that changes its address.** The path is tied to the address, not to the device. One that takes another address,
  or also uses an IPv6 address, reaches the outside address again. The model is told to isolate a device it saw changing
  its address or its MAC.
- **A second server.** A device that switches to another outside address is not stopped. The brain looks again when that
  brings new evidence.
- **The device's neighbours.** It goes on reaching them.

### The rules in short

The sections below give every detail. This is the whole picture in a few lines.

- **Three modes, in order:** `management` < `monitoring` < `defense`. Only defense may block or isolate (with the
  grants the page proposes). The brain may always lower the mode; it may raise it only as far as `[brain]
  may_enter` (default `defense`). A person on **Brain → Status** has no limit. An apply that lowers `may_enter`
  below the running mode lowers the mode at once; actions already running keep their time.
- **A verdict never lowers a mode a person set.** While the firewall's last mode change is a person's, a model's
  verdict that asks for a lower mode is not followed. The brain's own quiet steps (20 minutes in defense, 60 in
  monitoring) still lower any mode. `may_enter` holds back only raises.
- **Two fixed rules hold first, for five minutes, before the model has looked.** In any mode: below defense the brain
  first raises the mode, as far as `may_enter` allows. The verdict then lengthens the isolation (30 minutes), lets
  it run out, or, for a false alarm, ends it at once unless a protected host was the target. See [The five-minute hold](#the-five-minute-hold).
    - **The rule for attacks on protected hosts:** an inside host sends severe IDS alerts at, or scans, a host in
      `[actions] protected`.
    - **The fallback rule:** an inside host has a severe alert and reaches for many others, keeps attacking one
      host, or aimed it at another device of your networks (`ids.severe` + `ids.spread`, `ids.severe` + `zeek.scan`,
      `ids.severe` + `ids.sustained`, or `ids.severe` + `ids.crossing`); or it scans your networks, with no IDS
      alert at all (`zeek.scan` alone).

    With `[brain] fallback = "notify"` nothing is isolated before a verdict.
- **What a verdict may do depends on the model's [level](brain-model.md#what-the-model-may-decide).** At `explains` it
  starts, lengthens and releases nothing and changes no mode, and the rules decide alone. At `judges` it does all of this
  but close one path. At `full` it does that too. The rules hold a device at every level alike.
- **Testers and protected hosts:** a host in `[actions] testers` is reported on Brain → Reports and in the digest,
  and nothing else: no action, no mode change, no notification. A host in `[actions] protected` is never blocked or
  isolated; when it is the source of an attack you are told, and its incident raises the mode no higher than
  `monitoring`, with one exception: a verdict that blocks the outside address it calls ([a protected host as the
  source](brain-testers.md#a-protected-host-as-the-source)). The
  firewall refuses both kinds of target itself, whatever the brain asks.
- **"NOT isolated …":** when the brain wanted to isolate a device and could not, the message starts with *NOT
  isolated &lt;device&gt;: &lt;why&gt; — a person should isolate it*. The reasons: the hourly action limit was reached; the
  mode is below defense (*the mode is monitoring, where the brain may not act*), which is the case under a lower
  `may_enter`; the device's MAC is not known (no lease, not in the neighbour table, no answer to the firewall's ARP
  probe, or the mode cannot read the tables); two devices claim the address (the lease names one MAC, the neighbour
  table sees another, or sees that one and a second beside it), so the brain isolates neither; `isolate_device` is not granted right now; or the firewall
  refused it for another reason. At most one such message per device an hour. A block the limit refused says
  *NOT blocked &lt;address&gt;: … a person should block it*.
- **Evidence belongs to the device that could have sent it.** When the device that attacked is isolated and
  another device now answers on its address, the brain does not act on the new device for evidence from before that
  isolation began. You are told once: *NOT isolated &lt;address&gt;: its evidence is from before &lt;MAC&gt; was isolated by
  action N; …*. Evidence of an attack that the new device sends after that is its own
  ([Two devices, one address](../explanation/brain-evidence.md#two-devices-one-address)).
- **A device a person isolated is "held".** While an isolation of the MAC behind the device's address runs —
  yours or the brain's — the brain sends no message about it and makes no attempt; the incident's report says it is
  held, and until when. When the isolation ends (by itself or by your release), only evidence newer than that end
  acts or is told; what came before never does. **A block is not a hold:** a blocked address still reaches the
  devices on its own network, so the rules act as for a free device and the message says the address is blocked.
- **Retries:** the brain may start at most `[brain] actions_per_hour` actions in any rolling hour (default 20,
  1–200). An action refused for the limit is tried again when the firewall says the limit frees, at most 3 times an
  hour for the same device, and only while the attack goes on; a verdict's retry is dropped 15 minutes after its
  refusal or when a newer look replaces it.

### What the brain does in an attack, in order

1. **A signal, an incident, a verdict.** As in [Monitoring](brain-monitoring.md#monitoring): rules notice, the model is asked.
    Where one of the two fixed rules applies, the host is isolated for five minutes before that
    ([The five-minute hold](#the-five-minute-hold)).
    A `real` verdict that asks for defense raises the mode (up to `may_enter`). When it is also `urgent` and
    proposes an action, the mode is raised **before** its actions are checked, so they are carried out at once
    under defense (step 3); the verdict's message says *Mode changed: monitoring -> defense.* and *Done: …*.
2. **A second look under defense.** When the mode turns to defense, every open incident of score 5 or more
   is triaged once more, now with the tools of defense (and the host's lease row, if you granted `devices`),
   unless it was already looked at in defense and its score has not grown since (defense entered again later,
   or the agent restarted). An incident whose verdict proposed an action that the mode held back (*the mode is
   monitoring*) is looked at again too, whatever its score, so that action is not lost when defense comes later.

    **Except after a person's decision:** when you lowered the mode by hand after an incident's newest evidence, defense entered
    later does not take that incident up again. You get one warning, *Incident …: not carried out in defense: …*, and new
    evidence from that host lifts the hold at once. [The second look](../explanation/brain-actions.md#the-second-look) has the
    exact rules.

3. **Acting.** The proposed actions of a verdict are carried out only when **all** of this holds: the mode is
   defense; the verdict is `real`; the severity is `urgent`; the tool is granted right now; the model's
   [level](brain-model.md#what-the-model-may-decide) allows it. Then, per action:
    - at most **3** for one verdict;
    - **5 to 240 minutes** (30 when the model gives none, or your `max_action_minutes` when that is lower), and
      never above your `max_action_minutes` (a longer one is refused and asked again at the ceiling);
    - not a target a running action already covers;
    - **one action per device**: an address of a device that is being isolated is not blocked as well;
    - only a device or an address that the incident itself named. The model cannot bring in another one;
    - only a device whose MAC is known. When nobody knows it, the firewall asks the address once. A device that does not answer
      is not isolated, and the message says so: *NOT isolated …: the rule could not act: its MAC is not known …*.

    [What is checked before an action](../explanation/brain-actions.md#what-is-checked-before-an-action) has the last three in
    full.

    Each action's reason starts with the incident's id, so the Actions page and the audit trail tie it to the
    report. The firewall sends the urgent message about each action itself, with that reason. Whatever does
    not pass is listed in the report under *Suggested, not done*, with the reason; when a later look carries it
    out (the first verdict came in monitoring, the second look under defense acted), the end report lists it
    under *Done* only, at the time it was done.

4. **Refusals.** The firewall may still refuse (protected, the hourly limit, the lifetime, the cut-off). A refusal goes into
   the report and, when a person can act on it, into an urgent *NOT isolated …* message. A target that is on your protected
   list or is a declared tester is the list doing its work, and the message says so.

    An action refused for a reason that passes, such as the hourly limit, is tried again while the attack goes on, up to 3
   times an hour. When the console stops answering in the middle, what was owed is carried out once it answers again, at most
   15 minutes after the verdict.

    The exact rules: [When the firewall refuses](../explanation/brain-actions.md#when-the-firewall-refuses),
   [when a refused action is tried again](../explanation/brain-actions.md#when-a-refused-action-is-tried-again),
   [when the console goes away meanwhile](../explanation/brain-actions.md#when-the-console-goes-away-meanwhile).

5. **Staying.** While an incident of score 5 or more has had a new signal in the last 20 minutes (new evidence,
   see [The signals](brain-monitoring.md#the-signals): a scan that stopped is not one, though it stays in the window for ten
   minutes), the brain renews defense every 15 minutes (reason *incident &lt;id&gt; still active*). Not for a
   tester's incident, a protected source's (defense could do nothing against it) or one whose evidence a person's (or
   the firewall's) mode change already decided about: those neither renew defense nor keep it from ending. The
   hour-long quiet clock of `monitoring` likewise does not count a tester's incident or one a person's decision holds. Before each renewal it asks the
   firewall for the mode: if you lowered it in the meantime, it does not raise it again.
6. **Leaving.** 20 minutes without one, it sets `monitoring` (reason *quiet for 20 minutes*): 20 minutes after
   the attack's last new evidence, not after its window emptied. If it stops
   renewing for any reason, the firewall's own clock ends defense after `defense_minutes`. **Leaving defense
   releases nothing**: running actions end on their own time. The brain ends one early only when a later look
   at the same incident says `false_alarm`, and only an action the model started or a rule's
   [five-minute hold](#the-five-minute-hold), never another action of a rule. At the level `explains` it ends none.
7. **The report.** When defense is left, or an incident has had no new signal for an hour, the incident gets
   one final report on **Brain → Reports**: a title, a timeline (its first line says
   [how long the incident took](brain-monitoring.md#time-to-action)), what was done, what is still open, what a
   person should do, and the suggestions that were not taken. The model writes it (20 calls and 5 minutes in all,
   no tool that acts; one model call that does not answer is given up after 3 minutes, and the record's report
   stands in); without a model the same sections are filled from the brain's record, without prose.

    The reports are written beside the watching, never in its way: an attack while they are written is seen as
   at any other time. When many incidents end together, the model writes the reports of **three** (those
   that acted first, then the highest scores) and the others come from the record at once. In any hour the model writes at
   most **six** of them, so a long attack whose incidents end one after the other does not keep it writing; a report that
   waited 15 minutes for its turn comes from the record too. Its times are the box's local time, as in the
   digest, never UTC.

    Each incident gets its report once: one written just before the agent restarts is not
   written again, and the ones a restart cut off go out at the agent's first round, as soon as the firewall says
   defense is over (not an hour later). The brain takes defense for over only on the firewall's word: right after
   its own raise the last heartbeat may still say the mode before it, so it asks the firewall; when the firewall
   cannot answer just then, defense goes on for the brain and nothing is reported until it can.

### The five-minute hold

In the cases that the fixed rules cover the brain does not wait for the model. A rule **isolates the attacking device for five
minutes at once**, and the model's verdict decides how that ends. There are two such rules, the fallback rule and the rule for
attacks on protected hosts; [the next section](#when-the-model-does-not-answer) lists what each acts on. An attack that is
neither's still waits for the verdict.

It works in **any mode**. Below defense the rule raises the mode first, as far as `may_enter` allows, so with the default
settings a device can be isolated out of `management` before any model has seen the incident.

| The verdict | What happens to the hold |
|---|---|
| `real`, at any severity | It is lengthened to **30 minutes** from then, or to the minutes the model asked for on that device when its verdict may act (`urgent`, within your limits). |
| `unclear`, and a protected host was the target | It is lengthened to 30 minutes. |
| `unclear` otherwise | It runs out. One warning asks a person to look. |
| `false_alarm`, and a protected host was the target | It runs out. One `info` message says so. |
| `false_alarm` otherwise | It is **released at once**. One `info` message says why. |
| none (no model, it does not answer, the hourly triage limit) | About a minute before the hold ends it is lengthened to 30 minutes. |

- **Why a false alarm ends the hold, and where it does not.** Had the rule waited for the verdict, a device the model calls a
  false alarm would not have been cut off at all, so ending the hold then protects you no less. But the model reads text a
  device chose and can be talked into a false alarm, so where a protected host was the target the five minutes stand
  whatever it says. **You can release any hold at any time** on **Firewall → Actions**.
- **When the release does not work** (`action_release` is not granted, or the firewall refuses it), the hold runs out and the
  `info` message says so. A hold that you lengthened yourself is left alone. A false alarm given without having seen the
  newest evidence releases nothing: the model is asked again first.
- **Every model may end a hold this way**, whether it was [measured](brain-model.md#what-the-model-may-decide) or not. The one
  exception is the level `explains`: there the verdict decides nothing about the hold. After `real` or `unclear` the rule
  lengthens it before it ends, as with no verdict. After `false_alarm` it is neither released nor lengthened: it runs out,
  and the `info` message names the level.
- **It is one action.** A lengthening moves the end of the action that runs and the device is not let through in between. It
  does not count against `actions_per_hour`, the hold itself does. The action's whole length stays within
  `max_action_minutes`.
- **After a false alarm the mode stays at defense** when the hold raised it, until defense ends on its own quiet time
  (20 minutes without new evidence).
- **Held again.** After a false alarm the rule holds the same incident again only when its score has grown. After `unclear`
  it does so on any newer evidence of its kind, so a device that goes on is held again, five minutes at a time, and
  each hold is one of the hour's actions. Once the incident has closed (15 quiet minutes), the same behaviour is a new
  incident and is held again, whatever the last verdict was. A device that keeps being held for ordinary work belongs in
  `[actions] testers` or `[actions] protected`.
- **What you are told.** The firewall itself announces every hold as `urgent`, with the rule's reason (*a five-minute hold by
  the rule (…) while the model looks*), and every lengthening by the brain as a `warn` and a release as an `info`. The
  brain adds a message only for what the firewall cannot know: that a release was for a false alarm, a hold that runs out, or a lengthening that was refused (`urgent`: *NOT isolated for longer
  — a person should isolate it*).
- **Who is not held:** a declared tester, a protected host, and a device that a person's release or mode change already
  decided about, until it sends newer evidence: as for every other action of the rules.
- **When the hold cannot start** (`may_enter` below defense, the MAC not known, the hourly limit reached), you get the usual
  *NOT isolated …* message. It now comes before the model has looked, so also for what the model may then call a false alarm.

**To have nothing isolated without a verdict, set `[brain] fallback = "notify"`.** What you give up: every isolation then
waits for the model, and while the model is down there is none. You are told that a person should isolate the device.

**Where there is no hold.** With `max_action_minutes` below 10 a lengthening would not fit, and an older `swirlgate` or
`swirlagent` (they update separately) may not know how to lengthen an action. The rules then act later: the rule for attacks
on protected hosts at once in a mode whose groups hold no `isolate`, otherwise both when no verdict came within 45 seconds
of the call, or when the verdict did nothing about the attack, for 30 minutes (or the ceiling when that is lower).

### When the model does not answer

Two rules act without a model:

- **the fallback rule**, for an incident that has `ids.severe` **and** one of `ids.spread`, `zeek.scan`,
  `ids.sustained` or `ids.crossing` for the same inside host — a severe alert and a host spreading towards others,
  scanning them (below), still sending severe alerts at another host half a minute after the first, or aiming one at
  another device of your networks ([an attack on one host](#an-attack-on-one-host)). A scan over the scan
  thresholds is enough without a severe alert ([a scan alone](#a-scan-alone)). One severe
  alert at an outside address or at the firewall itself never makes it act. Its name in the messages and records
  says what it acted on: *ids.severe+ids.spread*, *ids.severe+zeek.scan*, *ids.severe+ids.sustained*,
  *ids.severe+ids.crossing*, all the signals the incident holds (*ids.severe+ids.spread+zeek.scan*), or
  *zeek.scan* for a scan alone;
- **the rule for attacks on protected hosts**, for an inside host that sent severe alerts at, or scanned, a
  host in `[actions] protected` (see [Testers and attacks on protected hosts](brain-testers.md)).
  One incident takes one of the two, never both: the fallback when it has both signals, else this rule; and once one has
  acted, the other does not follow when more signals arrive. A scan alone that reached a protected host is this
  rule's, with its own words and its stricter hold.

Both hold first ([above](#the-five-minute-hold)). When the model gives no verdict (none set, the endpoint is down or
refuses, the task failed or ran out of time, or the hourly triage limit was reached), the hold is lengthened before it ends,
its reason ending *no model verdict; rule ids.severe+…* (*rule zeek.scan* for a scan alone), or *; no model verdict* for the rule for protected hosts.

What the rules may do is `[brain] fallback`, for both:

```toml
[brain]
fallback = "act"          # act (the default) | notify
```

- **`act`**: if the mode is below defense, the brain sets defense (if `may_enter` is below defense, it stops there). Then, if
  `isolate_device` is granted and the host's MAC is known (from the incident, its lease or the neighbour table), it isolates that
  host: five minutes first, **30 minutes** more when no verdict comes. Where [there is no hold](#the-five-minute-hold), it is
  30 minutes at once, reason *no model verdict; rule ids.severe+&lt;the signals&gt;* (for example *ids.severe+zeek.scan*). The
  same limits apply as to any action (the protected list, the hourly rate). A model that answers after the 30 minutes
  began does not repeat it and does not undo it.

    A rule takes an incident once. That counts an attempt whose effect is in force (an isolation started, the device already isolated, a
  refusal that is final such as a declared tester); an attempt that something passing stopped (`may_enter` below
  defense, `isolate_device` not granted, the MAC not known, a person's release, another refusal of the raise) acts
  again when the incident has evidence newer than that attempt and the reason is gone (another refusal: an hour on),
  with no second message for the same reason.

- **`notify`**: no mode change beyond monitoring's usual one, no action: an urgent notification that *a
  person should isolate &lt;host&gt;* on the Actions page, with the host's address and, when its lease or the
  neighbour table knows it, its MAC (isolation is by MAC).

With a hold, the messages are the firewall's own ([above](#the-five-minute-hold)). Otherwise one urgent notification of the
brain's says which rule it was (*the rule ids.severe+ids.spread acted on
&lt;host&gt;*, or *ids.severe+zeek.scan* for a scan, *the protected-host rule isolated &lt;MAC&gt; (address &lt;host&gt;)* (or *the rule for attacks on protected hosts acted on &lt;host&gt;* when it could not), or, with `notify`, *rule
ids.severe+ids.spread, no model verdict: a person should isolate &lt;host&gt;* and *protected-host rule, no
model verdict: …*), what it did, that no model looked at it, and why: *no model
is set*, *the model did not answer* (its last probe failed, or it could not be reached), *the model refused*
(an HTTP error, such as a gateway with nothing loaded answering 503), *the model ran out of time*, or *the
model gave no usable answer*. A declared tester, or a protected host as the source, never takes either rule.

Both settings name the signals the rule acted on, in the same words: the message ends *A severe alert and a scan
came from it (ids.severe, zeek.scan)*, or *a spreading pattern* for `ids.spread`, or *a severe alert, a spreading
pattern and a scan* when the incident holds all three, or *a severe alert and more of them that kept coming* for
`ids.sustained`, or *a severe alert and an attack on a device in another of your networks* for `ids.crossing`. A message never claims a spread that did not happen.

**A protected host as the source** of an attack is never acted on; you are told, and a person has to look at it. A model may
block the outside address it calls: see [A protected host as the source](brain-testers.md#a-protected-host-as-the-source).

**One message per look.** When a rule acted for an incident before or while the model answered, the rule's urgent is
the message; the verdict that follows adds its words to the incident's report, not a second urgent (unless it did
something of its own, or something is left for a person). After a hold the firewall's two messages (held, lengthened) are
all you get for a `real` verdict.

**A model that is more lenient than no model.** The fallback rule is also the brain's insurance when there
is a verdict: one inside host with `ids.severe` and `ids.spread` is a real, urgent incident whose answer is the
30-minute isolation, and the model is told so (a name, a banner or "none of the targets is protected" is no
reason to hold back). When it says `real` and proposes nothing, or only a mild severity, the hold is lengthened to 30
minutes all the same. An `unclear` one lets the hold run out, unless a protected host was the target; a `false_alarm`
releases it, with the same exception. Testers, protected hosts and the limits hold as everywhere.

That holds at the levels `judges` and `full`; at `explains` the [hold](#the-five-minute-hold) is the rule's alone.

#### A scan alone

A device that maps your other networks has usually sent nothing an IDS rule knows yet: the exploit comes after the
map. So the fallback rule does not wait for a severe alert. A `zeek.scan` (by default at least 10 hosts, or 50 ports
of one, in 10 minutes, with 70 % of the connections unanswered; [the thresholds are
yours](brain-monitoring.md#the-thresholds-are-yours-to-set)) holds the device for five minutes, whatever the mode and
before any verdict, and the verdict decides the end as above: `real` makes it 30 minutes, a false alarm releases it
at once.

The scan is counted from what the firewall carries: connections from one of your networks into another, and those at
the firewall itself. Two devices behind the same port that scan each other are not seen.

What looks like a scan and is none: an inventory or monitoring tool that tries many addresses where few answer, and a
device whose servers in another network are all down at once. Put a tool you run on purpose in
`[actions] testers` (reported, never acted on) or the machine in `[actions] protected` (never isolated), or raise
the thresholds. The firewall's hourly limit on the brain's actions bounds how many devices one such event can cut
off, and with `fallback = "notify"` the rule only asks a person.

#### An attack on one host

One inside device that fires exploit attempts at one other host reaches no second host and trips no scan threshold,
so neither a spread nor a scan ever shows it, and the target need not be one you protect. Whether such an attacker is
stopped must not depend on how a model weighs "the target does not look vulnerable" on that day, so the fallback rule
takes it in two cases. In both it holds the device for five minutes like a spread or a scan, whatever the mode and
before any verdict, and the verdict decides the end as above: `real`, at any severity, makes it 30 minutes.

- **The target is in another of your networks** (`ids.crossing`). One severe alert is enough: the request that
  works can be the first one. The device is held at the read that shows the alert. This is traffic the firewall
  carried from one network into the next, so it is seen whatever is cabled behind a port, and the rule acts the
  same on every box.
- **The attack goes on** (`ids.sustained`), at a host outside or at a device of the attacker's own network. Here
  time decides: the device's severe alerts at other hosts were new in at least two of the brain's reads, the
  newest at least 30 seconds after the first (the seconds are
  [yours to set](brain-monitoring.md#the-thresholds-are-yours-to-set), `alert_repeat_seconds`). One severe alert
  at an outside address is an everyday sight (a rule that reads a download wrong), and one at a device of the
  same network reaches the firewall only when the two sit on two of its bridged ports: neither is a rule's to
  act on alone. A run into another network makes the same signal, beside `ids.crossing`.

#### A VPN client

A client of the firewall's own VPN ([what counts as one](brain-monitoring.md#the-signals)) is held by the same
rules, at the same moments: one severe alert into one of your networks, or an attack that goes on. It has no MAC
here and no lease, so nothing can be isolated; the rule **blocks its address** instead, for five minutes, and the
verdict decides the end as for an isolation. While the block runs, nothing from that address passes the firewall
and the firewall itself does not answer it; the tunnel stays up and every other client works. A model that asks
for the isolation of a VPN client gets the block of its address.

A block is tied to the address. A WireGuard peer can use only the addresses its `allowed_ips` give it, so a peer
with one address cannot step aside; an OpenVPN client that connects again may be given another one. To keep a
peer out for good, delete it from the configuration.

The alert has to be seen: a client's traffic into a network is read where it enters that network, so the
network has to be one Suricata watches (`swirlgate doctor`, check `watched-networks`). What a client sends out
to the internet through the tunnel leaves with the firewall's own address and is not the client's in any alert.

What follows from that:

- **One severe alert at an outside address stays the model's to judge**, and so does one at a device of the
  attacker's own network, at the firewall itself (a lookup of a listed name at its resolver) or at an address that
  is everyone's (broadcast, multicast). None of them is `ids.crossing`, and the last two never make a run either.
- **The rule is as good as your networks are split.** An attack between two devices of one network mostly never
  reaches the firewall at all ([what it cannot see](firewall.md#what-isolation-can-and-cannot-cut)). Devices that
  must be guarded from each other belong in
  [networks of their own](networks.md#one-network-per-group-of-devices).
- **A rule of an informational or policy class is neither**, whatever its severity
  ([why](brain-monitoring.md#a-rules-class-weighs-too)).
- **Each time is judged anew.** A false alarm releases the device, and when the same alerts come back later the
  device is held again until the next verdict. List what is meant to do this in `[actions] testers`;
  [expected traffic](brain-permissions.md#expected-traffic) does not help here, as an attack signal counts in an
  expected flow too.
- **It joins an incident that already has a verdict.** When the model saw alerts at an outside host and only warned,
  the run raises the incident's score, the device is held at that round, and the model is asked again.
- **What it costs when it is wrong.** A device of yours that trips an exploit rule against a device in another of your
  networks, once, is cut off until the verdict (under a minute with a local model): a false alarm releases it at
  once. A scanner or monitoring station you run yourself belongs in `[actions] testers`; the rule never touches a
  tester or a protected host. A rule that misfires on your own traffic is better switched off in
  `[suricata] disable`.
- **It needs a firewall that says where the alerts went.** The agent is told by the firewall which severe alerts went
  into another network, which at a neighbour and which at a host outside; with an older firewall there is no `ids.crossing`, and a run is
  counted from the alerts with inside targets only.

Where [there is no hold](#the-five-minute-hold), the fallback rule acts after a `real` or `unclear` verdict without an action
the brain would carry out, as it would without a model and under the same `[brain] fallback`, reason *rule
ids.severe+ids.spread; the verdict took no action* (the name follows the signals, as above), and the notification says *The rule acted; the model said
…*. A `false_alarm` is respected, except at the level `explains`, where the rules act whatever the verdict says.

### Testers and attacks on protected hosts

Whether a test of your network is authorised is something you tell the brain; it never guesses it. Two lists on **Firewall →
Actions** say it, both configuration (staged, then applied):

- **`[actions] testers`**: hosts that may test the network. The brain reports what they do and never acts on them.
- **`[actions] protected`**: hosts that are never blocked or isolated. An inside device that attacks one is isolated at once.

[Testers and protected hosts](brain-testers.md) has the rest: a protected host that is itself the source, what a change of the
lists does, and hosts listed by their MAC.

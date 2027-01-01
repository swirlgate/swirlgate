# The brain: reports, messages and how to undo an action

My phone just buzzed or a report appeared: what does it mean, and what do I do? This page covers the reports and the messages the brain sends, how many it may send, and how to undo what it did. The other pages are listed in [the map of the guide](brain.md#the-pages).

## What you see on the phone

All through your [notification](notifications.md) channels, with `[brain]` in front of the title:

- the mode change to defense (urgent, from the firewall);
- **one urgent message per action**, from the firewall itself (`actions` class, and to a channel that wants only `brain`
  too; without `[brain]`): what was blocked or isolated, named as you find the device (*Isolated aa:b3:06:63:a0:c6 (address
  192.0.2.180) for 30 min*: a MAC with its address from the leases and static hosts, or an address with its MAC; for a
  closed path *Blocked traffic between 192.0.2.10 (MAC …) and 203.0.113.9 for 30 min*), that it ends by itself after that
  time (no clock time: a box that has not set its clock yet would print a wrong one), the brain's reason (it starts with the
  incident's id and says whether the model or which rule decided), and *Release it on the Actions page*. It does not count
  against the brain's notifications, and a channel never suppresses an urgent message, so a noisy hour cannot hold it back;
- **when a fixed rule holds a device before the model has looked**, that same urgent message, *Isolated &lt;MAC&gt; (address
  &lt;address&gt;) for 5 min (the brain)*, with the reason *a five-minute hold by the rule (…) while the model looks; its
  verdict decides how the hold ends*
  ([The five-minute hold](brain-defense.md#the-five-minute-hold)). Then one of these:
    - the hold is lengthened: a **warn** from the firewall, *Isolated … for 30 min from now (the brain)*, with the reason (the
      model's verdict, or that none came);
    - the model called it a false alarm: the hold is released. Two **info** messages: *Released &lt;MAC&gt; (address
      &lt;address&gt;)* from the firewall, and why from the brain, *Incident …: the model called it a false alarm*;
    - the same, but a protected host was the target, the firewall did not release it or the model's
      [level](brain-model.md#what-the-model-may-decide) is `explains`: one **info** from the brain,
      *Incident …: the model called it a false alarm, the hold of &lt;MAC&gt; ends in 5 min*;
    - the model could not tell and no protected host was the target: a **warn**, *… the model could not tell, the hold of
      &lt;MAC&gt; ends in 5 min*: look at the device, it is back on the network then;
    - the firewall refused to lengthen it: an **urgent**, *Incident …: &lt;MAC&gt; NOT isolated for longer — a person should
      isolate it*;
- **when an action the brain wanted was not taken**, an urgent message whose title and first line say so,
  before anything the model wrote: *NOT isolated aa:b3:06:63:a0:c6 (address 192.0.2.180): the firewall refused it
  (limit) — a person should isolate it*. It comes for a refusal you can act on (the hourly limit, the lifetime,
  the cut-off, the engine, the tool not granted in defense), not for a first verdict in monitoring that the second
  look under defense carries out. The firewall refuses a protected host or a declared tester itself, and the message
  then says the list worked as set: *NOT isolated aa:b3:06:63:a0:c6 (address 192.0.2.180): it is on your protected list
  (`[actions] protected`), so the firewall refused it — the list is working as set, not a fault; nothing is done
  against it and nothing is asked of you*. When the evidence points at the protected device itself (a real verdict or
  a rule about the incident's own host), it says *… refused it on purpose (the list is working as set) — but the
  evidence points at this protected device itself, and looking at it is up to you: the brain will not touch it*, and
  the same for a protection that is only on trial, with a note that it ends if that change is rolled back. A declared
  tester keeps the calm words.
  When the brain already knows the list, its own check spares the device before the firewall is asked, and the message
  says the same with *so the brain left it alone on purpose* in place of *the firewall refused it*.

    A `real`, `urgent` verdict of which nothing was done (no action of its own, no rule's) always
  leads with what it wanted and why it was not done, for whatever reason (a target the incident never saw, for
  example), never with the model's "isolate it". When every device the verdict named is one the incident never saw,
  the line about the person's job is about the incident's own host (*NOT isolated &lt;host&gt;: the verdict named only
  devices this incident never saw — a person should isolate it*, unless it is a tester or protected, or something
  already holds it); the model's own targets stay in the report as suggestions that were not done.

    When the mode stays below defense after a `real`, `urgent` verdict (with `may_enter =
  "monitoring"`, the shadow mode, or when the firewall refused defense) no second look comes, and you get *NOT
  isolated … : the mode is monitoring, where the brain may not act — a person should isolate it* first; the model's
  own words follow, marked as its assessment (*a suggestion: only a "Done:" line is done*), so its "isolate it"
  never reads as a thing that happened.

    A `real`, `urgent` verdict that proposed no action at all leads the same
  way (*NOT isolated 192.0.2.180: the mode is monitoring, where the brain may not act — …*, or in defense *… the
  brain's verdict proposed no action — …*), so in the shadow mode every urgent incident says what a person should
  do.

    When the action it asks for is **already done** (the rule isolated the device a moment before, or an action
  of the same incident still runs), the message says *Done: isolated … (action N), by the rule, before this
  verdict* instead, never *NOT isolated*.

    It goes in the budget for hosts a person should isolate (see
  [What it says back](#what-it-says-back)), **once an hour per device**, under any of its names, counted since an
  action on the device last ended (a release or its own end; only the end counts: while an
  isolation of its MAC holds the device, nothing is sent, so the start of your own isolation is never "news"; a block
  of its address does not hold it): a second verdict about a device already named since then sends no message (its report still has the verdict).
  When an address went to another device within the hour, a message about the address counts for the device that had
  it then: the one that has it now gets its own.

    The agent keeps the
  same rule per incident itself, whatever form the device was named in (its MAC or its address): one *NOT isolated*
  message per incident unless something new happened since (a newer alert or scan from it, a device the first
  message did not name, or another reason a person can act on, such as the hourly limit). When the first message
  named the incident's address and the verdict names the same device by its MAC, the host's lease row decides
  whether they are one device: read once, and only when that decides it. A row that gives that MAC for that address
  makes the verdict's message a repeat; no row, another MAC, or leases the brain's mode does not grant (`management`
  by default) leave them two devices, and both messages go; in shadow mode with the model slow, the rule's message at once is that one, and the late
  verdict's goes to its report only;

- where [there is no hold](brain-defense.md#the-five-minute-hold), or it could not start: one urgent message when the fallback rule acted, or could not (*the rule ids.severe+ids.spread acted on
  &lt;host&gt;*, with *zeek.scan* in the name for a scan (*the rule zeek.scan acted on &lt;host&gt;* for a scan with no IDS alert), *ids.sustained* for an attack that goes on and *ids.crossing* for one at a device in another of your networks, or, when it could not, *NOT isolated … — a person should isolate it* first);
- likewise the verdict's urgent message, when the rule for attacks on protected hosts acted, or could not (*the rule
  for attacks on protected hosts acted; the model said …*); without a verdict, its own urgent message (*the rule
  for attacks on protected hosts acted on &lt;host&gt;*, *No model looked at this: …*). When it could not act
  because defense was refused (shadow mode), either message leads with *NOT isolated &lt;MAC&gt; (address …): the
  mode is management, where the brain may not act — a person should isolate it*;
- with `fallback = "notify"`, instead of either rule's action: *rule ids.severe+ids.spread, no model verdict: a
  person should isolate &lt;host&gt;* or *protected-host rule, no model verdict: a person should isolate
  &lt;host&gt;*, with its address and MAC;
- a warning *released: it was a false alarm* when the brain ended an action early;
- the mode change back to monitoring (warn);
- *The model's level is now … (it was …)*, when [what the model may decide](brain-model.md#what-the-model-may-decide) changed:
  a warning when the level fell, an info when it rose. The text says what the model may do and what not;
- when the brain's own messages reach their hourly limit, one warning from the firewall: *Brain
  notifications are being held back*. The rules' messages above and every action's message still come.
  A verdict whose own message was held back this way is news in the next digest, which says that you have not heard of it.

The rules' messages (*… acted on*, *… a person should isolate*) are tied to the action they started, or to the
host they name, and have a budget of their own (see [What it says back](#what-it-says-back)).

## How to undo it

- **One action:** **Firewall → Actions**, *Release*. It takes effect at once. The brain learns it at its next
  poll round (it reads the timed actions whenever it believes one of its own still runs): the incident's
  record and its end report say *released by a person*, and the brain does not start that action again for the
  same incident while it would have run (a later verdict that asks for it gets *Suggested, not done: a person
  released it*). The rules respect it the same way.
- **The mode:** **Brain → Status**, set `monitoring` or `management` with a reason. An admin has no limit.
- **For good:** untick `block` and `isolate` in the defense row of the grants (then *Apply*), set
  `may_enter = "monitoring"` so a person decides about defense, or `fallback = "notify"` to keep the rules
  from acting before or without a verdict, the [five-minute hold](brain-defense.md#the-five-minute-hold) included (in defense the
  rule for attacks on protected hosts still acts after a model's `real` or `unclear` verdict; `may_enter` is what stops that).

## What you receive

- **On the box**, the stored reports can be read without the console, as root (read only):

  ```
  sudo swirlgate brain reports                    # the newest 20: id, time, severity, kind, title
  sudo swirlgate brain reports --kind incident --limit 50
  sudo swirlgate brain report 142                 # one in full: its title, kind, severity, incident and body
  ```

  They are the rows of **Brain → Reports**, newest first; the box keeps the newest 200 (`--limit` takes 1
  to 200, `--kind` one of checkup, incident, digest, note). The text is the model's own, shown with control
  characters removed.
- A **report** of kind *incident* for every triaged incident, always, with the signals, the verdict, the
  reasons and what was proposed; incident reports share the incident's id. An id is the day and a
  counter, `20251128-007` (the day is the calendar day in the box's local time); an agent whose records are new (its data deleted) continues
  from the highest id the firewall has seen from it that day: its reports, stored or refused by the hourly limit,
  and the reasons of its actions and mode changes, so two incidents never share one.
- A **notification** at the verdict's severity when the verdict is `real` or `unclear` and `warn` or worse.
  A `false_alarm` is reported, not notified, unless a rule holds the device (then one `info` from the brain). An incident without a model verdict is reported and notified
  as a warning, notified once per incident: a retry that gets no verdict either adds a report, not a
  notification. Each [rule that acts without a model](brain-defense.md#when-the-model-does-not-answer) acts at most once per incident.
- When more than 12 incidents need triage in an hour, the rest are reported with their signals only, folded into
  one report an hour, and **one** notification an hour says the brain is being kept busy (its own class, outside the 20 a busy hour
  fills).
- The verdict's notification puts the outcome first: what was **not** done and why (see
  [What you see on the phone](#what-you-see-on-the-phone)), then what was done, then the summary and the reasons;
  at 1000 characters the end is what is cut.

Like a checkup finding's title ([The first checkup](brain-running.md#the-first-checkup)), the title of every incident message
is built by the agent from fixed parts only (the incident id, the verdict and severity, the host's address or MAC, the
signal codes, or a fixed phrase such as "NOT isolated …"), the end report's title is `Incident <id>: <host>, defense
report` and the digest's `Digest <date>`; the model's words, which may quote what a device chose (its DHCP host name,
a DNS name), are only in the body, introduced as the model's words, in quotes, on one line and cut.

The reason the brain
gives with a mode change or an action (shown on the Firewall → Actions and Brain → Status pages and in the firewall's own messages) is a
fixed phrase with the incident id, such as `<id>: the model's verdict (real, urgent)`, never the model's words.

**What the brain keeps.** `/var/lib/swirlagent/incidents.json` holds, for seven days, each incident's id,
host, signal codes, score and the *shape* of its verdict (verdict, severity, mode, proposed actions), and for
defense the actions it started (kind, target, minutes, when, by the model or the rule, released or not), the ones
it did not take with the agent's own reason, and a short timeline in the agent's words. It is written after each
incident a round handles (and after a rule acts while the model answers), not only at the round's end, so a verdict
survives an agent restart that comes right after it: the incident is not triaged and told again. It holds no alert text,
no summary and no reason the model wrote: those are only in the reports you can read on Brain → Reports.

## What it says back

- **`report`** (always available to a paired brain): a checkup, an incident, a digest or a note, with a
  severity, a title and a body of plain text (8000 characters). The newest 20 are on **Brain → Reports**;
  the newest 200 are kept; at most 30 an hour, and 10 more for the report of an incident the brain
  acted for (an action of this brain started, or asked for and refused, whose reason carries the incident's id: the
  firewall checks its own ledger and notes, at most 3 reports per incident in the reserve). A report the limit refuses
  never holds back an action or a notification (they go first; the report is the last call of a look): it is kept
  and sent when the hour allows, at most 30 of each sort. When more would wait, the oldest informational ones give
  way first, and the next report the firewall takes says how many were dropped and names them; a restart of the
  agent forgets what waits. The body is **model output**, and may
  repeat something a device put in front of the model, so the page shows it as plain text: no markup,
  no Markdown, no clickable link. Each report is audited (`brain.report`: kind, severity, title).
- **`notify`** (group `notify`): a message through your [notification channels](notifications.md), with
  `[brain]` in front of the title so you can tell the box's own words from the model's, on top of each
  channel's own limits. Separate budgets, so that routine messages never crowd out the ones about an attack:
  - verdicts, incidents and the like: at most 20 an hour (audited as `brain.notify`); digests and
    checkups (`class = "routine"`) take at most 8 of those 20 (`brain.notify.routine`);
  - a message **about** an action the brain started (the firewall checks that the action is this brain's,
    is running and started in the last 15 minutes; one message per action): 10 an hour of their own, outside
    the 20 (`brain.notify.act`, detail `action <id> | …`); when those 10 are used up, a rule's own message about
    what it did goes as an ordinary one instead of being dropped;
  - a message about a host **a person should isolate** (once an hour per host): 10 more an hour, a budget of
    their own (`brain.notify.act`, detail `isolate <host> | …`), so the rules' messages about what they did
    cannot use up the room for what was *not* done. The brain cannot move a
    message into either budget by saying so: the firewall checks the action, or limits the host to once an hour;
  - *the brain is being kept busy* (`class = "busy"`): once an hour, outside the 20 (`brain.notify.busy`);
  - when the brain reaches one of these budgets, the firewall itself tells you, once an hour per budget, on
    every channel (whatever classes it wants): *Brain notifications are being held back*, naming the budget
    (`brain.notify.held`).

  Together that is at most **41** brain messages an hour (20 + 10 + 10 + 1). Each channel's ceiling for urgent
  messages (80 an hour) lets the brain's take **45** of them ([Notifications](notifications.md)); 41 stays below it, so
  that 45 is a backstop that nothing the brain can send reaches, and the box's own messages keep their 35.

  A refusal because a budget is full is audited as a refusal (`mcp.refused.notify`, detail `cap — …`) and is not
  counted as steering (see [The signals](brain-monitoring.md#the-signals)).

  **The device is named by the firewall.** In `management` and `monitoring` the default grants leave out
  `devices`, so the brain cannot read the leases or the neighbour table and knows an attacker only by its
  address. Every message that asks a person to isolate a device therefore names it (`device`, or the host of an
  `about: {"isolate": …}`), and the firewall adds what its own tables know: in the title the address becomes
  *&lt;MAC&gt; (address &lt;address&gt;)*, and the line after the first reads *Device: MAC …, address …, lease
  name "…" (chosen by the device)* — or says that no lease, static host or neighbour entry ties the address to
  one MAC, so you know to look yourself. The brain's answer is the same `{"queued": true}`, and the audit row
  of the message keeps the brain's own title: the MAC goes to you, never back to the model, and no grant is
  widened.

  In shadow mode (`may_enter = "monitoring"`) that is how
  every *NOT isolated …* and *a person should isolate …* message carries the MAC you need on the Actions page,
  whichever mode the refused defense left behind: in `management` the brain cannot read the lease, the firewall
  still names the device.

  Every path that wanted to isolate and could not leads with it: the model's verdict (also
  a real, urgent one that wanted defense and named no device: the incident's host is the one), the rule for attacks
  on protected hosts and the fallback rule, with or without a verdict; and a refused defense is said once, inside
  that message, not again as a separate *wanted defense, not permitted* warning.

  The message that an action **was taken** is not the brain's at all: the firewall sends it when the
  action starts (`actions` class, `urgent`, with the device's MAC and address, for how long, and the brain's
  reason), so no limit on the brain's messages can swallow it, and a channel never suppresses an urgent
  message ([Notifications](notifications.md#how-delivery-works)). Its number is bounded by `actions_per_hour`.

  The mode changes the brain makes itself are told at most 6 an hour; the seventh brings one warning, *The
  brain keeps changing its mode — a person should look*, and the rest of that hour are in the audit trail only.
  An entry **into defense** is not one of the 6: it has a budget of its own, 4 an hour, so a busy hour of other
  changes never hides that the brain went to defense; a fifth entry in the hour is in the audit trail only.
  A person's changes are always told.

When the brain reaches the 30 reports of an hour, its reports wait and nothing else does. A report is
your reading matter, never a step the brain needs before it acts: it keeps watching, triaging, entering
defense, starting timed actions and applying the fallback rule exactly as before, and its notifications
still arrive, because `notify` has its own limit.
A report or a message dated after the firewall's clock (the clock was set back since) does not count toward these
limits, so a wrong clock does not hold them shut; a flood still does, because its entries are dated now.

While you try the brain out the limit is easy to reach: each time you switch the brain offline and online again it
sends a catch-up checkup and a digest, and a dozen switches in an hour use the 30 up. The firewall then notes that
it refused the brain several times, which reads like a fault and is not one: wait for the hour to pass, and the
waiting reports go out as described below.

Incident reports of severity warn or urgent are tried
again after 5 minutes, then 10, then every 20 (not every poll round: each try is an audit row); checkups, digests
and info reports wait an hour and then go out (a newer checkup replaces a waiting one). The signals-only reports
of a busy hour (past the hourly triage limit) are folded into one report, *Triage limit reached: N incidents with
signals only*, at most one an hour; it counts them all and lists the newest 40. A refusal is in the agent's journal once a minute at most (`report_refused`). Reports
waiting there are kept in memory only: restarting the agent drops them.

The audit trail keeps one row per tool per hour for a brain's reading (`×N` calls); a `report` or `notify` that
was taken is a row each; refusals are a row a minute per tool (`mcp.refused.<tool>`, `brain.refused`).

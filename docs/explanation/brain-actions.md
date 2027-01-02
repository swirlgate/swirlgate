# How the brain carries out an action

What happens between a verdict or a fixed rule and the action it asks for: the second look, the checks, a refusal and the
tries after it, and a console that goes away in the middle. What the brain does in an attack, step by step, is in the guide:
[Defense](../guides/brain-defense.md#what-the-brain-does-in-an-attack-in-order).

## The second look

When the mode turns to defense, the open incidents are looked at once more
([step 2](../guides/brain-defense.md#what-the-brain-does-in-an-attack-in-order)).

**Except after a person's decision:** when a person lowered the mode by hand to `management` or `monitoring` after an
incident's newest evidence, defense entered later — for a new attacker, say — does not take that incident up again and
does not carry out what it held back for it; the owner gets one warn, *Incident …: not carried out in defense:
isolate_device …*, saying why and that a person can still do it on the Actions page (whatever it was told before: *NOT
isolated …* for any reason, or a verdict's action held by the mode; not for a device a running action already holds,
such as your own isolation of it).

New evidence from that host, at or after the person's change (compared by the second, as for [old
evidence](brain-evidence.md#a-mode-change-and-the-evidence-before-it)), is a new case and is acted on
as usual. The hold covers **every** later action on that old evidence, not only the second look: a first verdict that
comes late (the hourly triage limit), a retry, a rule. And new evidence lifts it **at once**, also while the model is
answering another incident: the rules may act again and the model looks again.

Its warn says what is true: *not carried out in defense* only for the second look of entering defense (a late
verdict's says *not carried out*), and when the evidence has no time the brain can compare, it says so instead of
calling it older. With no such change since the evidence (or when the person set `defense` themselves) defense carries
out what it owed, as before.

A verdict that raises defense and proposed nothing to do holds its *NOT isolated …* message to the end of the round:
when the second look of entering defense isolates that device, only its *Done: …* goes.

When the verdict that raised the mode left its own action undone (a target the agent could not tie to the incident's
device before it had the tools of defense), that incident's second look runs at once, and the two looks send **one**
message, the second's, beginning with *Mode changed: …*. When the second look gives no verdict, the first one's
message goes as it was.

A limit: in `management` the model sees no MACs (the leases are not granted), so it can name no device to isolate. An
incident of failed logins alone (score 3, under the second look's 5) is raised to defense by its verdict but not
isolated: the message asks a person to isolate the device. Alerts (score 5 or more) get the second look in defense,
with the lease, and are isolated.

A rule's action that the firewall refused for a passing reason and that is tried again later
([below](#when-a-refused-action-is-tried-again)) is held the same way, and so is the defense clock (the renewals, step
5): every action, every raise of the mode, every message and every renewal asks, at the moment it happens, what may be
done for that incident (a tester's, a protected source's, one a person's decision holds, one whose evidence is older
than a mode change, a device a person released), so no path decides on its own.

A restart of the agent in defense is not a new defense (see [What the agent
does](../guides/brain-running.md#what-the-agent-does)). Defense a person ended counts as ended: when the firewall says the mode
is below defense, the brain closes its own defense there (the end reports go out), so raising it again later is a new
defense with its second look. Polling follows the mode (`poll_defense`, 10 seconds by default).

## What is checked before an action

The proposed actions of a verdict are carried out only under [the conditions of step
3](../guides/brain-defense.md#what-the-brain-does-in-an-attack-in-order). Three of them in full:

- **one action per device**: a `block_ip` of the address of a device that the same verdict, or a running action,
  isolates is dropped (*its device … is isolated*): isolation by MAC already covers every address the device
  has, and a block of its DHCP address would outlive the lease and hit the next device that gets it. The same holds
  for a block of the incident's own host address while an isolation this incident started still runs, whether or
  not a lease or the neighbour table ties the address to the MAC;
- an `isolate_device` target must be a MAC the incident saw (in its signals or in the host's lease), or the MAC the
  firewall's neighbour table gives for the incident's host (with `devices` granted: a device with a static address has
  no lease); a `block_ip` target must be an address the incident named. The model cannot name a device or an address
  that the incident never mentioned. One exception: when the incident's host is one of your protected hosts, the host
  itself is never a target, so the `block_ip` may name an outside address the evidence shows as that host's peer (a
  command server it calls); that needs the level that closes a path. The ends of a `block_pair` must be the incident's host and one outside address the
  evidence shows as its peer ([the three actions](../guides/brain-defense.md#the-three-actions)). A model that could only read the incident's host
  as an address (it was triaged in a mode without `devices`) may name that address as the `isolate_device` target: the
  agent isolates the one MAC the lease or the neighbour table ties to it;
- **when nobody knows the MAC.** A device with a static address that talks only to other inside hosts never
  makes the firewall look it up, and isolating a device deletes its neighbour entries (so a released device
  is unknown again until it talks to the box). The firewall's `neighbours`, asked for one inside
  address it does not hold, sends one probe (an ARP request, or an IPv6 neighbour solicitation, by a datagram
  the kernel must resolve first) on the network of that address and reads its table again for up to 1.5 s
  (`probed: true` in the answer). At most one probe per address a minute and ten a minute in all, never to
  an uplink or a routed address.

  A device that still does not answer (switched off, already isolated: its
  ARP is dropped, or one that ignores ARP) is not isolated, and the message says so first: *NOT isolated
  192.0.2.217: the rule could not act: its MAC is not known (no lease, not in the neighbour table, and it did
  not answer the firewall's ARP probe …)*; the firewall's line under it says the same. Find it by its address.

  Suricata can also write each alert's MACs into eve.json (`ethernet: yes`); swirlgate does not use that:
  the probe asks the device itself, and a frame's source MAC is no more trustworthy than an ARP answer.

## When the firewall refuses

The firewall may still refuse (protected, the hourly limit, the lifetime, the cut-off). A refusal
goes into the report and, when a person can act on it, into an urgent *NOT isolated …* message. A lifetime refusal is
asked once more at the ceiling. Past the hourly limit the brain still asks (the firewall refuses before its root
helper is involved, and that refusal is what names each device to you).

A refusal because the target is on your protected list (or is a declared tester) is the list doing its work, not a
fault, and it is told that way: the message opens *NOT isolated &lt;device&gt;: it is on your protected list
(`[actions] protected`), so the firewall refused it*, says nothing is done against it and asks nothing of you, like
every other action that was not done.

It says that only when the device is not the one the evidence is about. When a real verdict, or a rule's attack
signals, are about the protected device itself (it is the incident's own host), the message says so instead: *… so the
firewall refused it on purpose (the list is working as set) — but the evidence points at this protected device itself,
and looking at it is up to you: the brain will not touch it*.

The brain does not touch a protected device, and a device you protected may be the one that is compromised, so looking
at it is yours. The same message goes out when the brain already knew the list and spared the device itself (*so the
brain left it alone on purpose*). A declared tester keeps the calm words: its traffic is expected.

When only a change that is still on trial protects the target, the message says the protection is in a change that is
applied but not confirmed yet and ends if that change is rolled back.

## When a refused action is tried again

An action of a rule or of a verdict refused for a reason that passes (the hourly limit, the cut-off) is tried again
once it has passed, at the time the firewall names (journal `rule_retry_set due_in=…`), when its incident had new
evidence in the 20 minutes before the refusal (up to 3 times an hour, counted across restarts: the agent keeps its
retries with the incident book, so one that came due while the agent was down runs at its first round); its messages
say *the rule could not act: …*.

A retry that is due when the mode no longer grants the tool (defense was left meanwhile, by quiet or by a person),
when the target is already held by a running action, or when its incident has closed (also while the agent was down),
is dropped; each drop is one journal line `rule_retry_dropped` with the reason (`quiet`, `not_listed`, `closed`,
`running`). One due while a later limit refusal still stops the brain's actions waits for the time that refusal named.

An incident keeps one retry: a rule's retry wins it over a verdict's, an isolate over a block, and a refusal that
replaces another target's retry says so (`replaced`); at most 3 retries an hour per incident and target while the slot
holds it.

A verdict's retry belongs to that verdict: a newer look at the incident supersedes it (no journal line; if the new
verdict asks for the same action and it is refused again, a new retry is made, its tries counted on, at most 3 an hour
for the same device), and one whose refusal is more than 15 minutes old when it comes due is dropped (`stale`): a
verdict is never carried out long after it was given.

The count runs for an hour from its first refusal, the firewall's own window: once its 3 retries are used, the next
attempt is when that hour is over (or at the firewall's time, if later), only if the device sent new evidence after
the last refusal, and the count starts again; so an attack that goes on through hours of a full limit is isolated in
the round the limit frees.

A rule that could not act for a reason that has passed looks again once on newer evidence; when that look ends without
the rule acting (the model calls it a false alarm, the protected host is off the list), it waits for evidence newer
than that look. A retry whose due time lies more than an hour ahead (the brain's own clock jumped back) is dropped
(`clock`). A rule's retry is not the model's to undo. Any other refusal is not retried.

A verdict that wanted a device isolated and did nothing because `isolate_device` was not granted, the device's MAC was
not known, or the firewall refused for another reason, gets one new look when the incident has newer evidence and the
reason is gone (granted, the MAC known, an hour later): journal `verdict_retry`; one that fails again for the same
reason sends no second message (`verdict_still_not_done`).

## When the console goes away meanwhile

The console can stop answering after the model has
answered, or after a rule has started, before everything the brain asked for was done or said (an apply or an update
restarts it).

The brain keeps what was owed in the incident book (it survives a restart) and, once the console answers again,
carries it out from that record: the verdict's actions that did not reach the firewall are started, its message is
sent, and the model is not asked again about the same evidence.

An action that did reach the firewall although its answer was lost is found in the firewall's list of running actions,
by the incident's id in its reason, recorded as done and not started a second time.

A rule that had done nothing yet acts as it would have; one that had acted says so in one message of fixed words.
Every message the firewall took before that is remembered with the record, so the owner gets each message once: a
rule's message that went is not sent again, and the notice that no model looked, which would have followed it, is sent
if it did not go. A look cut short after a rule acted goes on to the model, as it would have.

What is owed is carried out at most 15 minutes after the verdict or the rule's look, counted from the moment the model
gave it: nothing that happens while the console is away moves that time. When it was away longer, or the incident
ended meanwhile, and the verdict asked for something to be done, nothing is done and the owner gets the *NOT isolated
…* message with the reason (*the connection to the firewall dropped …*), once; a verdict that asked for nothing is
sent as it is. The model is not asked again about that evidence, and a look that cannot read the firewall (no tool
list, no lease, no neighbour table) never replaces what is owed.

A read that fails because the console does not answer is never taken for an answer: an empty tool list from a firewall
that answered means *not granted*, but no tool list at all is not that, and neither is a missing list of running
actions "nothing runs", a missing mode "not defense" or a missing neighbour table "no device on the address".

The look, the retry or the check that needed the read stays for the next round (a retry due while the console is away
is kept, a held device is not told as *NOT isolated*, an action that reached the firewall is adopted when the list can
be read).

The second look that a verdict owes when it raised defense and one of its actions was left undone does not start while
the console is away: the verdict stays owed as a whole, and once it answers again it is carried out from the record
(the second look follows only if that leaves an action undone for a reason of its own).

The same holds when another device took the incident's address meanwhile: the evidence is the first device's, so
nothing is done against the new one (for a rule that had not yet isolated, too) and the message names both.

A person's mode change made meanwhile holds it as it holds any verdict (one warn). While its verdict is owed an
incident takes no repeats of the same evidence.

Journal lines: `owed_action_adopted`, `owed_rule_told`, `owed_verdict_lapsed`, `owed_rule_lapsed`,
`notify_already_sent`.

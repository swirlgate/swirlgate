# Old and new evidence

The brain does not act twice on what a person has already decided about. This page says what holds a device or a mode, what
counts as new evidence after that, and what is not caught. The short version is in the guide:
[Who changes the mode](../guides/brain-permissions.md#who-changes-the-mode).

## When a device is held

While a running **isolation** holds the device — your own isolation of its MAC, or the brain's, whoever started it —
no *NOT isolated* message goes out, and the brain neither tries to isolate it again nor asks a person to (below
defense, with `may_enter` defense, the brain cannot read the device's tie and may raise the mode before it learns the
device is held: the firewall's own "defense mode" message goes out, and defense then runs its usual period; a person's
own mode after the raise is never moved); the incident's report says it is held and until when (where the brain reads
the device's lease and neighbour table: also by whom; with only the address known, as in `management`, "the firewall's
action N" from the firewall's answer, which never names the device's MAC or a person).

"Holds" means an isolation of the one MAC that is behind the device's address now. A device with a static address that
you isolate drops out of the neighbour table (it can no longer answer ARP): the address it had is still held while
that isolation runs, unless another device answers on it.

A **block** of its address never holds it: a block stops the device's traffic through the firewall to other networks
and the Internet, it does not cut it off from the devices on its own network; the rules act as for a free device, and
the *NOT isolated* message says, in one more line, that the address is blocked by whom and for how many more minutes.

A look that finds the device held costs no model call, says nothing on the phone and does not count as the incident's
look.

When the isolation **ends** — by itself, or by your release — the brain acts again only on evidence **newer than that
end**, as for any device: in defense the rule isolates (five minutes first, as always, then its own 30: the doubling
follows only the brain's own chain of actions), below defense you get the one *NOT isolated* message; evidence from
before the end never acts or tells against it.

So: one more message each time an isolation of the device ends, on all three paths (the verdict's, the rule for
attacks on protected hosts and the rule for severe alerts that spread), an isolation of its MAC counting for a message
that named its address; the brain also keeps it to one per incident unless something new happened (see [What you see
on the phone](../guides/brain-messages.md#what-you-see-on-the-phone)).

## Two devices, one address

When the lease and the neighbour table disagree about which device is on the address (a device that changed its MAC,
or another one that took the address), or when the table shows the lease's device and another one on it, nothing is
held and the brain isolates neither device by itself (a stale neighbour entry could name an innocent one, and the
alerts and scans it reads name an address, not a MAC, so the evidence could be either device's): it tells you that two
devices claim the address — naming both MACs where it may read them (in defense), else by the address, which the
firewall ties to the device on it now — and a message about the device now on the address is news even if one went out
about the other within the hour.

One case is not a disagreement: the lease names a device that is **itself isolated**, the firewall says that isolation
emptied the address (the `isolated` field of `neighbours`, read a moment ago), and the neighbour table names exactly
one other MAC. The isolated device cannot be the sender, so that other device is the one on the address and the brain
treats it as it would any device: it acts on it when the evidence is newer than the isolation, and says whose the
evidence is when it is not (next paragraph). A tester or protected host named by the lease's MAC still spares the
address. Without the firewall's note, or with two devices in the table, the rule above stands.

When the device that attacked is isolated and a **different device** holds its address now, the evidence belongs to
the device that could have sent it: what is dated no later than 5 seconds after that isolation began is the isolated
device's, and the brain neither isolates the new device for it nor asks you to; it tells you once, *NOT isolated
&lt;address&gt;: its evidence is from before &lt;MAC&gt; was isolated by action N; another device (&lt;MAC&gt;) holds
the address now and was not isolated — a person should look at it* (when the mode cannot read who is on the address:
*… nothing was isolated (the device on the address now may be another)*).

Only the kinds of evidence the acting rule or verdict counts can make the new device the sender (a burst of DNS
lookups from it does not). An attack the new device sends after that is its own and is acted on as for any device, and
once the isolation ends the usual rules apply.

The same holds for the [fallback rule](../guides/brain-defense.md#when-the-model-does-not-answer). Where it needs a severe alert together with a
second signal (a spread, a scan, a run or a target in another of your networks), both have to be newer than that
isolation; for an incident with a scan and no severe alert, the scan has to be. What is from before it is the isolated
device's, and nothing is isolated.

The brain tells its model whose the evidence is (`evidence_of` in the first look's packet, a look again, the incident
report and the digest): when all of it is the isolated device's, that the device on the address now sent nothing that
counted; when part of it is older than the isolation and part newer, which signals are whose (*Part of the evidence
(ids.severe) is from &lt;MAC&gt;, isolated by action N …; the rest (ids.spread) came after that*), so a report never
gives one device's attack to the other. The newer part is acted on as above; the split is judged by each signal's
newest alert.

## A mode change and the evidence before it

**Old evidence does not overrule a mode change.** A mode that a person set, or the firewall itself (a lowered
`may_enter`, *defense time is up*, the drop when the brain goes offline, and a new pairing, when the brain is switched
on, whose time counts as the change), is a decision about everything seen before it.

**Only a lowering by hand is such a decision when a person makes it**: a person who **lowers** the mode (defense to
monitoring or management, monitoring to management) decided to leave what came before as it is; a person who
**raises** it (management to monitoring, or anything to defense) asked for a closer look, and holds nothing: the brain
acts on what it already saw as usual, and the raise **ends** an earlier lowering's hold (it is the later decision:
what that lowering held is looked at again, and a rule held by it may act). Setting the mode that already runs again
holds nothing new and leaves an earlier hold as it was. The brain tells the two apart by the firewall's `from` in
`mode_get` (the mode before the change).

A raise by hand ends only a person's hold: the firewall's own change (a lowered `may_enter`, *defense time is up*, a
pairing) keeps holding the evidence before it, raise or not.

The brain keeps these decisions in its own record: the last one a person made and the last one the firewall made, each
with its time. A change the brain makes itself later (it leaves a defense for another attacker and sets `monitoring`,
say) is no decision about evidence and ends no hold.

The brain learns a mode change at its next look at the firewall's mode (every round with an incident to decide on,
every round whose heartbeat says another mode than it last read, and right before every change it makes itself, a
raise or a lowering); a later decision replaces the earlier one even when its time is earlier (a clock that was ahead
and was corrected).

When you set `defense` by hand, your earlier lowering holds nothing any more: you asked for what defense does. Setting
the mode that already runs (say `monitoring` again) holds nothing new; the brain setting the running `management` or
`monitoring` again changes neither.

An incident whose newest evidence is from before that change raises the mode no further, by a verdict or by a rule: a
second look at the same attacker, or a fresh agent's first look at alerts still in the 10-minute window, says *not
raised: … old evidence does not raise the mode again*, and an incident that already had its urgent message gets no
second one (its report still goes).

**New evidence** is an alert or a scan at or after the change: the firewall gives the time of each inside source's
newest alert (`alerts`, `sources[].last_at`) and of each scan's newest unanswered connection to an inside host — the
box's own addresses included, except on the ports the box serves (DNS and DNS over TLS, DHCP, NTP, mDNS, SSH and the
console on every box; the rest from the running configuration: each WireGuard `listen_port`, IKE and NAT-T with an
`[[ipsec]]`, OpenVPN's port, so a probe of a VPN port the box does not serve is scan evidence with its time): the
scan's own evidence, not a lookup at the box, a DHCP message or an answered request (`scans`, `origins[].last_at`),
and that time is compared with the change's (`mode_get`'s `since`).

Both are whole seconds, so they are compared by the second, and **the same second counts as new**: an attack in the
second of your change is acted on, never dropped as old; the price is that evidence from the fraction of a second
before your click counts as after it.

For failed logins and the other signals read from a mark (the audit trail) the poll that read them stands for their
time.

So after you lower defense, the attacker that was already there does not put it back up; one that attacks again, or a
new one, can.

## A release by a person, then new evidence

When you release an action on **Firewall → Actions**, the brain does not start it again for the same incident on what
it already saw. But when the released device sends new evidence (an alert or a scan at or after the second of your
release, by the firewall's clock) while its incident is still open, the incident is a case again (an ongoing attack
keeps it open): the model looks again, and a rule that already acted for it may act again when the new evidence is its
own kind (the rule for attacks on protected hosts: a new severe alert or scan). Its message says *New evidence from
this device after a person released … : looked at again*.

Each release counts once: you can release it again, and only evidence after that second release brings it back. A
release holds the **device**: the block of its address holds an isolation of its MAC and the isolation of its MAC the
block of its address, also in another incident of the same device (its IPv6 address, a new lease), each until evidence
newer than the release; a device with another MAC that later gets the released address does not inherit the release,
and when no MAC can be read (in `management`, without leases) the address holds only an incident that was already open
at the release. When only your release kept the rule from acting (the device's evidence is from before it), its
message is a **warn**, not an urgent.

A verdict that wants only the device you released, with nothing newer from it, raises nothing and tells you nothing
again (its words go to its report). When a person also changed the mode after the release, the evidence must be newer
than that change too.

A release and a new attack while the model is answering (or hung) are acted on at once: the watch that runs the rules
beside a model call learns of the release too, and the rule for a re-armed incident does not wait for the model (it
judged that device once already).

## What counts as new after a release

**What counts as new** after a release (or any decision of yours: a release, a mode you set, a host you took off a
list): failed logins and the brain's own refused calls only when the firewall wrote them at or after your decision, by
the firewall's own time of the row (the same second counts as after); rows already read are counted again in their
window but are never news again. They are compared by the row's own time, so this does not depend on which rows the
agent happened to read before.

One more failed login after a release is enough: the device is acted on again while the window still holds enough
failures (its message counts the whole window, the old ones too); an alert, or — for a scan — the scan going on: at
least 10 more unanswered connections to inside hosts after the decision, or at least 10 inside hosts it had not
reached in the hour before (a sweep of hosts that answer, counted by the firewall when each connection comes, so the
same few hosts a device talks to every minute never add up), counted from the firewall's own per-minute counts of
every read while the incident is open, not only the latest 10-minute window (a whole minute after the decision, or,
for the unanswered connections, a minute whose first scan connection is after it; the minute that holds your decision
and began before it counts nothing else, so a scan the brain first read after your decision is not new as a whole).

The consequence, by design: the new unanswered connections of a scan that goes on inside the same minute as your
lowering never count, so up to a minute of a continuing scan is ignored; from the next whole minute on it counts as
usual. Those counts hold only scan evidence: an unanswered lookup at the box, a DHCP message or anything else at a
port the box serves is not in them, and neither is traffic to a multicast or broadcast address (mDNS, SSDP, a DHCP
broadcast, a network's broadcast address).

A released device's ordinary traffic (lookups at the box, a DHCP release, answered requests to the hosts it already
talks to) never brings it back; a single stray failed connection is not a scan.

## What is not caught

A scan slow enough to stay under `zeek.scan`'s own threshold (by default 10 hosts, or 50 ports of one, in 10 minutes,
70 % of its connections unanswered) raises no signal of its own. The signal of a host that was a scan in the last 15
minutes goes on below those thresholds (so a scan that turns to hosts that answer, or slows down, still brings its
per-minute counts), but a scan that never reached them is never a signal, and once that host's incident has closed (15
minutes without new evidence) nothing more is counted for it, however long it goes on. The firewall keeps a device's
hour of hosts reached also while the device is quiet, so a released device's usual traffic after a pause does not
count as a sweep.

A device the firewall knows (a DHCP lease, a `[[host]]` reservation) is never pushed out by addresses it does not
know, an unknown address that reached a single host (a spoofed packet) keeps no memory at all, and past 512 quiet
origins the oldest forget it, written to the journal with the origin; for the hour after, nothing they reach counts as
first reached (unknown, not new: their unanswered connections still count).

**Known limit**: a device without a lease that spoofs hundreds of local sources reaching two or more hosts each can
push its own memory out and hide a later answered sweep (it takes far more than 256 one-packet sources); an unanswered
scan is always counted.

A carried signal (below the thresholds) and answered connections never renew defense or keep the quiet clocks from
running: only the scan's own time moving is new evidence (as above), for every scan and every poll once the firewall
has shown it gives scan times, also after the scan's own minutes have left the window and for a host that was missing
from one answer.

**Known limit**: a scanner that touches its targets once in the hour before (below the thresholds) makes a later
answered sweep of them count nothing as first reached; its unanswered connections still count.

# The brain: testers and protected hosts

Which of your hosts may test the network, which must never be cut off, and what changes for the brain when you list one? The
other pages are listed in [the map of the guide](brain.md#the-pages).

Whether a test of your network is authorised is something you tell the brain; it never guesses it. A host's name, a
banner, a user agent, a DNS name or a line in the audit trail is a claim anyone can make (a machine can call itself
*authorised-scanner*), so the model is told to judge what a host does, not what it is called. Two lists on **Firewall
→ Actions**, both configuration (staged, then applied):

```toml
[actions]
protected = ["192.0.2.10", "02:00:00:00:00:01"]   # never blocked or isolated
testers = ["192.0.2.50"]                           # allowed to test: reported, never acted on
```

## Testers

**`testers`**: addresses, MAC addresses or prefixes of at most /24 (IPv6: /120) — hosts, not a network. Their alerts
are still collected, triaged and reported, but the brain never blocks or isolates them: not on the model's word, not
by the fallback rule, not by the rule below.

A tester's incident also **never changes the mode**: not the closer look without a verdict (score 5 or more raised
`management` to `monitoring`), not a verdict that asks for `monitoring` or `defense` (its report says *Mode: wanted …,
not changed: … is a declared tester*), not the rule for protected hosts (it never acts for a tester, also when the
tester scans a protected host); it does not renew a defense or keep one from ending, and it does not hold the
hour-long quiet clock of `monitoring`. So you can scan your own network from a tester without the box going into
`monitoring` or `defense` each time.

It also sends **no notification** (at any severity, also when it scanned a protected host): its incidents and their
reports are on Brain → Reports, and the daily digest says in one line which tester had how many incidents (the
catch-up after an offline break does not count its activity as news).

Another host is not affected: an attacker that acts at the same time as your test, or one that attacks the tester, is
handled and told as usual.

A monitoring box that probes protected hosts on purpose (uptime checks) is better declared a tester.

## An attack on a protected host

When an inside host sends exploit or scan signatures (`ids.severe`) at a host in `[actions] protected`, or scans one
(`zeek.scan`), that is a real, urgent incident, and the answer is the reversible **isolation** of the attacking host:
[five minutes at once](brain-defense.md#the-five-minute-hold), before the model is asked, and 30 more minutes unless the model calls
it a false alarm. The brain raises the mode to defense for it (up to `may_enter`; if that is below defense, you get an
urgent notification that a person should isolate the host, and nothing else happens until `may_enter` is raised and
the host sends newer evidence: see [Who changes the mode](brain-permissions.md#who-changes-the-mode)). The reason
names *severe IDS alerts at a protected host* (for a scan: *an inside scan of a protected host*); its MAC comes from
its lease or, for a static address, the neighbour table.

A `false_alarm` from the model lets the hold run out and nothing more: here it is not released early. The rule never
acts against a declared tester or a protected host, and the limits of every action still hold. Its action is not ended
early by a `false_alarm`: release it on **Firewall → Actions** if it was one.

With `fallback = "notify"` there is no hold. In a mode whose groups hold no `isolate` you are told at once that a
person should isolate the host. Where `isolate` is granted (`defense`) the rule still acts after a verdict: when the
model says `real` or `unclear` without an action the brain would carry out, the host is isolated for 30 minutes, and
the notification and the incident's reports say *the rule for attacks on protected hosts acted; the model said …*.

A protected host that joins an incident after its first look (a sweep that reaches it last, or severe alerts that turn
to it) makes the rule act at the next round, as on a first look, also when a sweep of more than a thousand hosts
reached it last.

When a poll round has several incidents, the hold is made for all of them before the round's first model call, so a
new attack's rule never waits behind the triage of an older incident.

A host protected **by its MAC** counts in every mode: the firewall itself tells the brain which attacked addresses are
protected hosts now (from the lease, a `[[host]]` reservation, or the neighbour table for a static address; a device
whose lease moved is protected at its new address), without handing over the MAC.

**Without a model** the same rule holds: when the model gave no verdict for such an incident (none set, down,
refusing, hung, or the hourly triage limit), the hold is lengthened to 30 minutes before it ends, reason *rule: severe
IDS alerts at a protected host; no model verdict* (or *rule: an inside scan of a protected host; no model verdict*),
with the same exceptions and limits. With `[brain] fallback = "notify"` it only sends the urgent *a person should
isolate &lt;host&gt;*. A model that answers later does not repeat it and does not undo it, and a verdict for the same
incident does not take the rule a second time.

## A protected host as the source

An address or MAC in `[actions] protected` may itself send the attack. Nothing is ever done against it — no rule acts,
a verdict's isolate or block of it is refused — and **defense is not raised on its account** (nothing could be done
there against it), nor renewed or kept from ending; a verdict may raise `monitoring` for a closer look. **One thing
can be done:** when a real and urgent verdict asks to block an outside address that the evidence shows this host
calling (a command server), and the model's level may close a path (`full`), the brain raises defense for that, blocks
the address for every device and leaves the host working. That raise is not put back, and the message stays urgent:
the host itself still needs a person. Unlike a tester's, its incident is told as usual, without a *NOT isolated … a
person should* line. The firewall marks such a source in its answers, so a host protected only by its MAC is known in
every mode.

When a protected source sends **severe IDS alerts** at another protected host, or the model calls such an attack
`real` with a severity of warn or more, you get one **urgent** per incident instead: it is on the protected list, so
the brain will not act against it, and a person should look at that device.

A scan alone, or the model's `unclear` / `info`, keeps the model's own severity (a warn at most), with the same
sentence; the title shows the severity actually sent. Each new incident brings its own urgent: an attacker that pauses
for 15 quiet minutes and starts again is a new incident, so a pulsing protected source can send one urgent per burst.

## When you change the lists

You can remove a tester as soon as the test is over, even while its incident is still open: the evidence from while it
was a tester stays a tester's (no rule acts on it later); only what the host does after the agent saw the change
counts. And what it does after that is acted on at once, as for any host: a new attack inside the incident that is
still open is looked at again right away. The same holds for a host taken off `[actions] protected`.

A tester you **add** takes effect for everything about the host — no raise, no action, no message — including the
evidence from before you added it (unlike a removal, above), from the moment the agent learns the change: at its next
heartbeat after **Changes → Apply** (the heartbeat carries the configuration's stamp; up to one heartbeat, about 15
seconds). The same holds for a host added to `[actions] protected` as a source: nothing is done against it and it
never raises defense (but for the block of an address it calls, [above](#a-protected-host-as-the-source)), but it is
told as any incident is (a warn) and may raise `monitoring`.

A target taken off the list since the alert is named *protected when it was attacked*.

The brain reads both lists from the firewall with its model settings (`brain_config`), about every ten minutes and
within a heartbeat (about 15 seconds) of every apply.

## A host listed by its MAC

A tester listed by MAC is matched where that MAC is now (its lease, a `[[host]]` reservation, the neighbour table), so
a device that clones it is a tester too: list a tester by MAC only on a network you trust.

A tester or a protected host listed **by MAC** is recognised in every mode, `management` too (where the brain cannot
read the leases): the firewall marks such a source in its answers, and every rule checks that mark before it raises
the mode or acts. If the brain still could not tell and a rule raised defense, the firewall's refusal of the isolate
(*a declared tester* / *protected*) puts the mode straight back, with no message for a tester (journal
`rule_raise_put_back`), and the brain keeps what the firewall said for that incident.

The brain does the same when its own check holds the isolate (it read the lease in defense and found the tester or
protected host there, so the firewall is never asked): the mode is put back, and no urgent goes out for a tester
(journal `spared_by_agent`). Failed SSH logins are marked too: the firewall marks a `login.fail` row of a declared
tester or protected host in its `events` answer, so a tester listed by MAC that fails logins in `management` raises
nothing at all.

## When a raise of the mode is put back

Whatever raised defense for a tester or a protected host — a verdict that proposed no action, the rule for attacks on
protected hosts, the fallback rule — the brain reads the host's lease as soon as the raise is in (defense grants it)
and puts the raise back when it finds a tester or a protected host there (nothing is done, a tester gets no message, a
protected source is told as above — a warn, or the one urgent when it attacks a protected host — and gets
`monitoring`).

The raise goes back to the mode it came from as the firewall records it (never below a mode a person set in the
meantime). The message says what really happened (the same words when the firewall, not the brain, found the tester or
protected host): *put back to …*; *defense stays, another incident needs it* (another attack holds defense);
*&lt;mode&gt; stays, a person set it* (you set that mode meanwhile; the line names the mode that really runs); or *it
could not be put back* (the firewall refused the lowering or did not answer): then defense stays until you set the
mode on **Brain → Status** or 20 quiet minutes end it, and a protected source's message keeps its severity.

For evidence the firewall does not mark (a CrowdSec ban together with a DNS burst, failed logins first read before you
declared the tester), a tester declared by MAC while the brain cannot read the leases (`management`) can still cause
ONE raise of the mode, put back within the round; the firewall's own "The brain is in defense mode" message has gone
out by then.

And a tester (or protected host) the agent learns of only AFTER the brain raised the mode and acted on its evidence:
what was done stays (the action runs until it ends, or until you release it on **Firewall → Actions**), and the mode
stays raised until the usual quiet lowers it; the brain does nothing further against the host.

## The firewall holds the lists too

The two lists also hold at the firewall itself, before the brain has read them: it refuses the brain's `block_ip` or
`isolate_device` against a protected host (rule `protected`: the protected address or MAC itself, and the other half
of the same device through the leases, the `[[host]]` entries and the neighbour table; a MAC whose address the
firewall cannot find at all is refused while the list holds an address, see [Timed
actions](firewall.md#timed-actions)) and against a declared tester (rule `tester`: the address, the MAC, or through
its lease the other half of the same device). The protected list is read from the confirmed configuration **and** from
a change that is applied and waits for its confirmation: a host you protect is safe from the apply on, and a host you
take off the list stays protected until you confirm. If the change is rolled back, the protection that was only on
trial ends with it. The tester list is read from the confirmed configuration, so a tester holds from the confirm.

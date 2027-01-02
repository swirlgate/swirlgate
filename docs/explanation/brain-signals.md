# How the brain reads alerts and counts repeats

How far back the firewall reads the alerts for the brain, what a cut read may leave out, and when the same evidence is a
repeat and not a new incident. What the signals are and when they fire is in the guide:
[The signals](../guides/brain-monitoring.md#the-signals).

## What one read covers

The Suricata signals read the alerts of the poll's window from the end of `eve.json` back to the window's start,
counted per rule, source, destination and severity (so a flood of one kind of alert is one row and cannot push another
out).

The read has bounds, and the `alerts` answer says when one cut something (`truncated`, and `read`: whether it reached
the window's start and how many minutes back it got): at most 64 MiB (about five hours on a busy box; when `eve.json`
begins inside the window the read goes on into `eve.json.1`, the file rotated before it, with what is left of the 64
MiB; in the moment after a rename rotation, before Suricata writes its new `eve.json`, the read is of `eve.json.1`
alone), at most 50,000 alerts decoded and then only severity-1 ones, at most 2,000 rows with the least severe ones
left out first. A question about one address (`host`) filters while it reads, so other hosts' alerts do not use up its
bounds.

A cut read is never taken for the whole picture: its severity-1 rows still raise `ids.severe` (and the rules act on
them as on any other), the `ids.*` signals of that round carry `read_cut: true` (the model sees it), and every message
and report about such an incident ends with *The firewall's alert read was cut when this was seen …: the picture is
incomplete, there may be more.* One severe alert followed by 300 cheap ones in three seconds does not hide the severe
one: the whole window is counted.

**Severity-1 alerts are never lost to a flood of cheaper ones**, however large: the firewall keeps a small index of
them (`/run/swirlgate/suricata-severe.json`, root only, rebuilt after a reboot or when it is damaged), brought up to
date at every read from only the bytes `eve.json` gained since the last one, the rest of `eve.json.1` included after a
rotation, whether the file was renamed or copied and emptied in place (the index recognises the copy by the bytes it
last read; after a reboot it looks into `eve.json.1` too).

The bytes bound above then cuts only the cheaper alerts, and `read` says `severe_complete: true` when every severity-1
alert of the window is counted.

It says `false` when the index has a gap in the window: right after a reboot or install when `eve.json` and
`eve.json.1` hold more than 512 MiB together, after a rotation it did not see (rotated twice between two reads,
emptied without a copy, or compressed at once; and any rotation after a read that found `eve.json` empty, as right
after a rotation, unless `eve.json.1` is that very file renamed: with no bytes read there is nothing to recognise a
copy by), after more than 512 MiB arrived between two reads, or past 20,000 per-minute rows of severe alerts in a day
(the oldest go).

Counts from the index are per minute, so a row at the window's start may count up to a minute before it. "Inside"
means an address on one of your own networks that is not an uplink.

The read is the root helper's: `sudo swirlgate priv suricata-window 10 any` prints the counted rows the brain's
`alerts` is built from for the last 10 minutes (an address in place of `any` for one host), with what the read reached
(`complete`, `severe_complete`) and what it cut (`rows_cut`, `severe_rows_cut`, `cut_hosts`).

## What the caps keep

**Every cap keeps your own hosts first.** Within a severity, the firewall keeps the rows, rules, addresses and sources
that involve an inside source or a protected destination (`[actions] protected`) before outside noise, however loud
the noise is: 2,500 severe alerts from outside do not cut an inside host's one older severe alert out of the 2,000
rows, and 60 severe rules from outside do not push its rule out of the 50 listed.

In each rule's top addresses an inside (or protected) address comes before louder outside ones, and a severity-1 rule
lists every inside and protected address up to 16 (three louder inside sources do not hide a fourth), with `sources`
and `destinations` counting how many there were.

Only when your own hosts are more than a cap holds is one of them cut; then `truncated` is true, `cut` says by which
cap, and `cut_hosts` names the inside sources and protected destinations that were left out (up to 16,
`cut_hosts_more` the rest). Two more guarantees:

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

## A cut picture is told once

When a poll's answer is cut where it could hide a severe alert (a severity-1 row or rule past a cap, an inside or
protected address past a severe rule's list, an inside source past the sources' cap, or a read that missed the
window's start while the index of severe alerts has a gap), the agent sends one `warn`, *The alert picture is cut*:
what was cut, and up to ten inside or protected hosts it saw with severe alerts (a rule of an informational or policy
class is not one) or that were left out, the left-out ones first. A host named there without an incident was not
looked at. It is told once for a cut that lasts: again only when hosts not named yet appear, and at most once an hour;
a picture that is whole for 30 minutes ends it. The message goes under the shared budget of 20 (no budget of its own).

A cut of cheap alerts only (severity 2 or 3 rows or rules past a cap, outside sources past the sources' cap) is no
message: those are what every cap drops first.

## The same evidence again

An incident closes 15 minutes after its last signal. When the same host does the same thing again after that, the
brain does not open a new incident and ask the model again, whose answer could differ with nothing new in front of it.
Instead the closed incident takes the repeat when all of this holds:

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
seconds and a scan or an alert storm is new evidence in many polls in a row. An occurrence is one stretch of activity.
It begins with the first evidence after the incident closed and goes on for as long as the evidence's own newest time
(the newest alert, the scan's newest connection; the poll's time when the firewall gives none) is at most 15 minutes,
the quiet that ends an incident, after the evidence of the last poll that joined it. The same host active again after
a longer quiet is the next occurrence. The 8 repeats, the *The same evidence again (n)* line and the reports at 1, 2,
4 and 8 count occurrences; an occurrence that goes on when the eighth is counted is still the closed incident's, and
the ninth is judged again.

**What counts as growth.** The counts differ in what they say. The alerts of a rule and the failed connections of a
scan move with the window the firewall reads, so only a jump (4 times the largest the model saw and at least 10 more)
is new. A count of distinct things is different: the facts name only the first few targets, so the count is the only
sign that an attack has spread beyond them, and growth from 10 inside targets to 39 is a spreading attack, not noise.
Any growth of such a count above the largest the model saw is therefore new evidence at once; the same number, or a
smaller one, is not.

A new rule, a new target, a protected host, a new signal, more distinct things or a jump in volume is new evidence and
opens an incident as before, also in the middle of an occurrence. So does anything after the bounds: the 9th
occurrence, or the first one after 6 hours, is judged again, so a real attack that looks like its earlier false alarm
is looked at again within hours at most, and at once when it changes. The closed incident shows the repeats: its
timeline says *The same evidence again (n); the verdict stands*, the Reports page gets a short report of the incident
at the first repeat and each time the count doubles (1, 2, 4, 8), the daily digest and the catch-up name each such
incident with the count and the last time, and they still hold the quiet clock as a new incident did (the mode comes
back down after 60 quiet minutes counted from the last repeat). The destination of an alert that is outside your
networks is not part of what the brain compares (the signals carry only inside addresses), so a repeat to another
outside address is a repeat.

## Which incident the model looks at first

When several incidents need a look in one round, the model looks at one it has not judged yet and whose signals are an
attack (`ids.severe`, `zeek.scan`) first, then at any other incident without a verdict and at a look again at an
incident whose verdict was `real` or `unclear`, and last at a look again at one whose stored verdict was a
`false_alarm` or `info`; inside a rank the order is the round's own. An incident that has waited 5 minutes is looked
at with the first ones, so a look again is held back by fresh attacks for 5 minutes at most. This is the order of the
looks of one round: the hourly limit of 12 triages spends the first ones first, and every incident still gets its
look.

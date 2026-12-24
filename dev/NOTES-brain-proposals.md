# The brain proposes, a person applies

The Suricata page can ask the paired brain which noisy rules it would silence. The answer is a list of proposals; a
person ticks some, and those become a staged change to `[suricata] disable` like any other edit. This note holds the
design. Code: `swirlgate/brain_proposals.py` (the request, the guard, the record), `swirlgate/addons/suricata_rules.py`
(what counts as a severe rule), the *proposals* part of `swirlgate/web/pages_suricata.py`, the tools
`silence_request` and `propose_silence` in `swirlgate/mcp.py`, `swirlagent/silence.py` on the brain.

## Who calls whom

The firewall never opens a connection to the brain, and the agent has no listener (`brain/PLAN.md`, D14). The console
therefore files the request and the brain picks it up:

1. An admin presses the button. The console builds the table, stores it with a random id (one row in the console
   database's `settings`) and shows that it waits.
2. The answer of the next `heartbeat` (every 15 seconds) carries `silence_request: <id>`, only while a request is open
   and only for a brain whose current mode holds the group `propose`. No new polling, no audit row per look.
3. The agent reads the table once with `silence_request`, asks its model, and answers with `propose_silence`.
4. The page, which reloads itself every 10 seconds while it waits, shows the list.

The person usually waits 15 seconds plus one model call. A request has a deadline of 8 minutes (a beat, a wait for the
model slot, one task budget). After it the page says that the brain did not answer, and whether it had picked the
request up at all; an answer that comes later is refused.

## The grant

`propose` is a permission group of its own, in no default and not among the ones the Permissions form proposes. It
holds the two tools and nothing else. Neither touches the configuration: `propose_silence` writes the console's record
of the request. The staged change is made by the admin's own POST, with the function behind the *Turn off* button. No
MCP token can hold the group.

## What the model is shown

Per rule: SID, name, class, what kind of rule the name says it is, severity, count, share of all alerts, the number of
distinct inside devices, and whether a severe alert came from one of the same devices. Never an address, a device name,
a payload, a URL or a DNS name: whichever groups the brain has, the count is enough to judge noise, and the page puts
the devices beside the reason for the person. Name and class are listed as `untrusted`, as in every other tool. The
model gets no tool in this task, only `finish`: one packet, one answer.

At most 50 rules that may be proposed (the loudest) and 20 severe ones, marked `may_propose: false`, are sent.

## The guard

`propose_silence` is judged by the firewall against the table it stored when the button was pressed:

- a SID that was not in the table is dropped;
- a SID of a severe rule is dropped, whatever the reason says;
- an item that is not a SID and a reason of 1 to 200 printable characters is dropped, and so is a repeated SID.

What was dropped is counted on the page and in the audit row. When the person stages, every ticked SID is checked once
more against the table as it is then, so a rule that turned severe in between is left out.

A rule is **severe** when its class or its name has a word of an attack class (trojan, malware, command and control,
exploit, scan, ...), when its severity is 1 or unknown and it is not of an informational or policy class (the distinction
the brain's `ids.severe` signal makes), or when its name has none of the prefixes the page's *What it is* column knows as
information, policy or a protocol check. The last one makes the unknown severe: a local rule or a new category goes to the
person. So does every hunting rule: they are named after attack tools, which no word list covers, at severity 2 or 3. An attacker who makes its own signature loud enough to look like noise gains nothing by it.

Severe rules of the table are listed under "For a person to judge", by the firewall, with no checkbox and no model text.

Rules named in `disable`, `drop` or `enable` (staged or running) are not sent: the first are off, and the other two are
the owner's own decision.

## What noise may mean

The model words the reason; the firewall computes the facts and shows them beside it, so a reason can be checked:
count and share of the day's alerts, kind, devices (named, for the person), and "a severe alert from the same device".
The counts come from the summary behind the page's table. The devices come from one bounded read of the alert log; when
it did not reach 24 hours back the number is shown as "at least", and a missing severe alert as "not known", never as "no".

## Bounds

- One request at a time; at most 6 an hour (counted in the audit trail, so a restart forgets nothing).
- A list lives one hour from the moment its table was read. Then the page says it is too old and shows no checkboxes.
- In defense the console refuses to ask, with that reason, and an agent that reads the request in defense declines it.
- Outside defense the brain's one model slot decides: a triage goes ahead of any waiting task, and this task gives the
  slot up between its steps. A slot that does not come free in time is answered as "busy".
- The agent can decline with one of four words (`incident`, `busy`, `no_model`, `model_failed`). The page has the
  sentence for each; the agent sends no text of its own.

## The audit trail

| Row | Actor | Says |
|---|---|---|
| `suricata.proposal.ask` | the admin | the request's id, how many rules were sent |
| `brain.propose` | `brain:<name>` | the id, the SIDs proposed, the SIDs and counts dropped and why; or the word it declined with |
| `suricata.proposal.pick` | the admin | the id, the SIDs staged, the SIDs left out |
| `staged.suricata.proposal` | the admin | the staged edit itself |
| `suricata.proposal.applied` | the admin who confirmed | the id, the SIDs now off, who picked them |

Reasons are the model's text and stay out of the trail. A change confirmed from the command line has no row of the
last kind: the console did not see it.

## Relation to the plan

`brain/PLAN.md`, trust boundary 2: no tool of the brain applies or stages config, and `propose` is the one group that
files proposals. `propose_silence` takes SIDs (D21), never config text. A proposal of any other kind needs its own
decision there; this group does not cover it.

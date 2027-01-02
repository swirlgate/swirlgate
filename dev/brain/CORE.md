# The agent's decision core: which module answers which question

`swirlagent/defense.py` decides what the agent may do about a verdict and says why not when it may not. Three
questions come up in every one of those decisions, and each has one module:

| module | question | holds |
|---|---|---|
| `device.py` | which device is on this address? | `address_mac` (the one ruling that ties an address to a MAC: the lease's, or the neighbour table's when there is no lease; two different MACs, or the lease's with another beside it, are a conflict, so none), `host_tie` (the lease-like row built from it), `neighbour_macs` (the one read of the firewall's neighbour table), `sees_now`, `listed_to_act` (the one read of the tool list: a console that does not answer raises `ChannelDown`, an empty list is an answer), the `norm_*` helpers, and the per-process dicts the readers write (`_CONFLICT`, `_NOTED`, `_READ_AT`, `_UNANSWERED`) |
| `hold.py` | is the device held by a running isolation? | `held_isolate` (the running `isolate_device` of the one MAC behind the incident's address, whoever started it), `running_targets`, `lease_mac_usable`, what this incident itself started (`still_running`, `isolating`, `released_by_person`), the held line and the once-per-hold note, `REFUSED_HELD` |
| `evidence.py` | whose evidence is this? | `claim_of` and `other_device` (the address belongs, by the firewall's record, to another isolated device), the not-done entry and record built from the claim, `evidence_of` (the one line the reports' model reads) |

Four more modules stand beside them, for what happens around a decision:

| module | question | holds |
|---|---|---|
| `ruleshold.py` | how does a rule's five-minute hold begin and end? | `possible` (may the rule hold first: the tool list in defense, `brain_config`'s `limits.extend_actions` below it, and a ceiling of ten minutes or more), `start` (the rules' own functions, called with `hold`: the same conditions, exceptions, raise and refusal words), `settle` (what a verdict does to it: a false alarm releases it unless a protected host was the target or the model's level is `explains`), `without_verdict` (about to end and no verdict: lengthened), `reopen` (after a false alarm: again only once the score has grown) |
| `timing.py` | how long did the incident take? | the moments of `Incident.times`, each written once, the sentence at the head of the incident report, `incidents.jsonl`, the summary of `swirlagent status` |
| `powers.py` | what may a verdict of this model do? | the three levels, `level_of` (the owner's setting, else the measured level, else `judges`), `why_not(level, what)`: the one question every place that acts on a verdict asks |
| `score.py` | which level has the model shown? | the set (`cases/`), what a right answer holds, the bars, `score.json`, when to measure, the message about a new level |

`powers.why_not` is asked for four things: `START` an action, `LENGTHEN` a hold, `RELEASE` early, close a `PAIR`. `decide`
asks for `START` before the gate and for `PAIR` after everything else, so the level is the reason a path was not closed only
when nothing else speaks against it. `release_false_alarm`, a verdict's due retry (`retry_rules`) and `ruleshold` ask before
they act. At `explains` the pipeline also keeps the verdict from changing the mode and runs the rules as without a verdict;
the hold stays `open` after `real` or `unclear`, so the rule lengthens it, and runs out after `false_alarm`. The rules' own
actions never ask.

A rule's hold is not the hold of `hold.py`. `hold.py` asks whether *any* running isolation holds the device, whoever
started it; `ruleshold.py` is about the one the incident's own rule started before the model looked. That one is an entry
of `Incident.acted` like every action, with `by` "rule", `hold` (`open`, `lengthened`, `unclear`, `false_alarm`,
`refused`) `score`, the score its verdict was given at, and `untold` while the message about its release is still owed. The pipeline starts it (`Pipeline._hold_first`: before the
round's first model call, and from the watch while a call runs), hands every verdict to `settle` before
`defense.act_on_verdict` sees it, and lengthens what is about to end (`Pipeline._holds_end`).

`Incident.evidence_at` is the **newest** evidence, which a person's decision is compared with. `Incident.times["evidence_at"]`
is the **first**, which the time to action is measured from. One does not stand in for the other.

`defense.py` keeps the rest: the gate, the proposals, `decide`, `act_on_verdict`, the fallback, the reason texts and
the entering/staying/leaving of defense. It imports the names above, so `defense.address_mac`, `defense.REFUSED_HELD`
and `from .defense import evidence_of` keep working and name the same objects.

## Why the split is this one

The three questions are asked from several places (the checks in `defense`, the pipeline's rules, the digest and the
incident report), so each has one home. A reader following "why was this device not isolated" finds the tie, the hold and
the evidence reads by name, and each module starts with the question it answers. The first three import each other in one direction only
(`evidence` and `hold` import `device`; none imports `defense`), so any of them can be the first imported. `ruleshold`
sits above: it imports `defense` and `backstop`, and only the pipeline uses it.

The per-process dicts live in `device` and nowhere else: code or a test that wants a fresh one sets it on `device`.
`defense` imports functions, not those dicts, so a dict set on `defense` would be a name nobody reads. `REFUSED_HELD`
is one dict shared by `hold` (writer) and the pipeline (reader); `defense` re-exports the same object.

## The checks of one proposal

`defense._check` is `CHECK_RULES`, an ordered list of named rules; the first to give a reason wins:

    not_granted, limit, minutes, held, conflict, not_seen, not_an_address, not_a_path, covered

The order is the rule. `held` answers before `not_seen`: a running isolation of the incident's own device is covered
although no MAC ties its flushed address. `not_seen` answers before `covered`: another device's covered MAC is not the
incident's, so a verdict naming it is undone and the second look runs, instead of being swallowed as "already covered".
`not_a_path` is a path's own check (`block_pair`): the inside end is the incident's host, the outside end one address the
evidence showed as its peer (`Incident.peers`, and what the host's own signals name). A path skips `conflict` and
`not_seen`, because it goes by the address, whoever's MAC is behind it. `covers` says what covers a path: the same one, an
action on either end, or a running path of that address whose outside prefix holds the outside end. `_one_device_one_action`
then drops a path of a device the same verdict isolates. A rule answers only for the kind it is about.
`tests/agent/test_core_check_rules.py` pins the names and the order; `tests/agent/test_core_check_order.py` pins every
adjacent pair with an input that trips both.

## What is pinned and how

- `test_core_check_order.py`: the order of the checks in `decide`, and the same input under a passing and a failing
  gate (where the two branches answer differently, the difference is pinned).
- `test_core_reason_texts.py`: every reason text word for word, what each predicate (`person_should`,
  `covered_or_spared`, `mode_gated`, `undone_cause`, `refusal_kind`) says about each text, the lines for the person.
- `test_core_ties.py`: `address_mac`, `host_tie`, `held_isolate` and `lease_mac_usable` for every pair of tables, and
  the number of firewall reads each makes (every read is an audit row on the firewall).
- `test_rule_hold.py`: when a rule holds first, every way the hold ends, and where nothing changes (an older firewall,
  `fallback = "notify"`, a ceiling with no room). `tests/test_rule_hold_end_to_end.py` runs it against the firewall's
  real tools.
- `test_powers.py`: what each level lets a verdict do, and that at `explains` the rules act as without a verdict.
  `test_score.py`: the bars, when a level changes, when a measurement is due. `test_score_set.py`: the set itself, held to
  its version by a hash. `test_pair_verdicts.py`, `tests/test_pair_verdict_end_to_end.py`: a path from the answer to the
  firewall's real tool.
- `test_incident_times.py`, `test_incident_lines.py`, `test_incident_time_sentence.py`: the moments, the line in
  `incidents.jsonl` and the report's sentence.
- `test_core_device.py`, `test_core_hold.py`, `test_core_evidence.py`: the moved names are the same objects, the
  dicts are the ones the readers write, and each module can be imported first.

These tests are a reference, not a statement of what is right: a pinned answer that looks wrong is kept as it is, and no
comment marks it. Where the two branches of `decide` answer differently, the `PAIRED` table in `test_core_check_order.py`
shows both answers side by side. Changing one is a decision about behaviour, not part of keeping the modules apart.

## Reads that stay separate

With the gate passing and an isolate proposed, the firewall's `actions` ledger is read by `running_targets`,
`held_isolate` and `claim_of`, each for its own reason. `held_isolate` and `claim_of` accept a `ledger=` argument, so one
shared read is possible, but it would turn three audit rows into one and the three answers can differ when an
isolation ends between them. The call-order tests in `test_core_ties.py` pin these reads; sharing one is a behaviour
change with its own tests.

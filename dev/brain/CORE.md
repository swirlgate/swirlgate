# The agent's decision core: which module answers which question

`swirlagent/defense.py` decides what the agent may do about a verdict and says why not when it may not. Three
questions come up in every one of those decisions, and each has one module:

| module | question | holds |
|---|---|---|
| `device.py` | which device is on this address? | `address_mac` (the one ruling that ties an address to a MAC: the lease's, or the neighbour table's when there is no lease; two different MACs, or the lease's with another beside it, are a conflict, so none), `host_tie` (the lease-like row built from it), `neighbour_macs` (the one read of the firewall's neighbour table), `framer_mac`, `sees_now`, `listed_to_act` (the one read of the tool list: a console that does not answer raises `ChannelDown`, an empty list is an answer), the `norm_*` helpers, and the per-process dicts the readers write (`_CONFLICT`, `_NOTED`, `_READ_AT`, `_UNANSWERED`) |
| `hold.py` | is the device held by a running isolation? | `held_isolate` (the running `isolate_device` of the one MAC behind the incident's address, whoever started it), `running_targets`, `lease_mac_usable`, what this incident itself started (`still_running`, `isolating`, `released_by_person`), the held line and the once-per-hold note, `REFUSED_HELD` |
| `evidence.py` | whose evidence is this? | `claim_of` and `other_device` (the address belongs, by the firewall's record, to another isolated device), the not-done entry and record built from the claim, `evidence_of` (the one line the reports' model reads) |

`defense.py` keeps the rest: the gate, the proposals, `decide`, `act_on_verdict`, the fallback, the reason texts and
the entering/staying/leaving of defense. It imports the names above, so `defense.address_mac`, `defense.REFUSED_HELD`
and `from .defense import evidence_of` keep working and name the same objects.

## Why the split is this one

The three questions are asked from several places (the checks in `defense`, the pipeline's rules, the digest and the
incident report) and each used to be answered by code that sat between unrelated functions of a 2,000-line module. A
reader following "why was this device not isolated" had to find the tie, the hold and the evidence reads by searching.
Each module now starts with the question it answers. They import each other in one direction only
(`evidence` and `hold` import `device`; none imports `defense`), so any of them can be the first imported.

The per-process dicts live in `device` and nowhere else: code or a test that wants a fresh one sets it on `device`.
`defense` imports functions, not those dicts, so a dict set on `defense` would be a name nobody reads. `REFUSED_HELD`
is one dict shared by `hold` (writer) and the pipeline (reader); `defense` re-exports the same object.

## The checks of one proposal

`defense._check` is `CHECK_RULES`, an ordered list of named rules; the first to give a reason wins:

    not_granted, limit, minutes, held, conflict, not_seen, not_an_address, covered

The order is the rule. `held` answers before `not_seen`: a running isolation of the incident's own device is covered
although no MAC ties its flushed address. `not_seen` answers before `covered`: another device's covered MAC is not the
incident's, so a verdict naming it is undone and the second look runs, instead of being swallowed as "already
covered". A rule answers only for the kind it is about. `tests/agent/test_core_check_rules.py` pins the names and the
order; `tests/agent/test_core_check_order.py` pins every adjacent pair with an input that trips both.

## What is pinned and how

- `test_core_check_order.py`: the order of the checks in `decide`, and the same input under a passing and a failing
  gate (where the two branches answer differently, the difference is pinned).
- `test_core_reason_texts.py`: every reason text word for word, what each predicate (`person_should`,
  `covered_or_spared`, `mode_gated`, `undone_cause`, `refusal_kind`) says about each text, the lines for the person.
- `test_core_ties.py`: `address_mac`, `host_tie`, `held_isolate` and `lease_mac_usable` for every pair of tables, and
  the number of firewall reads each makes (every read is an audit row on the firewall).
- `test_core_device.py`, `test_core_hold.py`, `test_core_evidence.py`: the moved names are the same objects, the
  dicts are the ones the readers write, and each module can be imported first.

Some pinned answers look wrong and are kept as they are; each says so in a comment starting "pinned as is; looks wrong
because". Changing one is a decision about behaviour, not part of keeping the modules apart.

## Reads that stay separate

With the gate passing and an isolate proposed, the firewall's `actions` ledger is read by `running_targets`,
`held_isolate` and `claim_of`, each for its own reason. `held_isolate` and `claim_of` accept a `ledger=` argument, so one
shared read is possible, but it would turn three audit rows into one and the three answers can differ when an
isolation ends between them. The call-order tests in `test_core_ties.py` pin today's reads; sharing one is a behaviour
change with its own tests.

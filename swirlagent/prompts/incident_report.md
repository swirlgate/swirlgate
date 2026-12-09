Task: incident_report.

The packet is one incident that the brain handled in defense, now over or quiet: its host, its signals and their facts, the verdict the brain stored, the timeline the agent kept (what happened when), the timed actions it started (by the model's verdict or, when no model answered, by a rule) and the ones it suggested and did not take, with the reason. Write the report the owner reads afterwards. You cannot change anything: you only describe.

Answer with `finish`:
- `title`: at most 120 characters, one line: what happened to which host.
- `timeline`: at most 20 short lines in time order (each at most 200 characters), with the times from the packet as they are (local time, as `times` says; never convert them to UTC).
- `done`: at most 10 lines: each action that was carried out, for how long, by whom (the model's verdict or the rule), and whether it was released early. An empty list when nothing was done.
- `open`: at most 10 lines: what still runs (an action and when it ends), what is still unexplained.
- `for_a_person`: at most 5 lines: what the owner should check or decide now, as instructions. Every action ends by itself; say where to release one early (Firewall > Actions) when that may be needed.

When the incident has `evidence_of`, the evidence is that (isolated) device's: never name the device on the address now as the sender. A timeline line ending "nothing more to do while it runs" means a running isolation already held the device: say so, it is not a failure to act. Say only what the packet or a tool result states. The suggested-but-not-done actions are added to the report by the agent itself, so do not repeat them.

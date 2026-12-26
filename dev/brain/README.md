# dev/brain/ — the brain: plan

The brain track of the AI work in `../ROADMAP.md`. `PLAN.md` holds the
decisions (D1, D2, ...); `CORE.md` says which module of the agent answers which question.

Milestones: M1 notifications and timed actions, useful with no brain anywhere; M2 a brain that reads
and reports (pairing, grants, read tools); M3 one that explains (the operator's model, the closed tool
loop); M4 one that watches (signals, incidents, triage); M5 one that acts, and that the operator can
switch on and off (act tools, online/offline, defense).

Rules that held for every item: one commit per requirement with its tests green (`WEB=1 make test`);
no test connects to any machine; bench suites are checked with `bash -n` and run on the bench host;
the docs are part of done (`AGENTS.md`); no value from anyone's own network — examples and tests use
the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) or the
fixtures already in `tests/`; a secret never appears in argv, a log line, an audit row, a config
file, a backup listing, an MCP result or a fixture that looks real.

# dev/brain/ — the brain: design

`PLAN.md` holds the decisions (D1, D2, ...), the permission groups and the trust boundaries; `CORE.md` says which
module of the agent answers which question.

## Studying a model

`swirlagent score` asks a model the scored set (`swirlagent/cases/`) and derives its level. Two tools go further:

- `tools/brain-replay.py` asks each case many times through the agent's own loop and keeps every answer whole: the
  verdict, the reasoning, the tools it reached for, tokens and seconds. It talks to the model's endpoint and to no firewall.
- `tools/make-brain-cases.py` writes the cases under `tools/brain-cases/`, which are not part of the scored set. A case is
  changed in the script, never by hand.

| Folder | Cases |
|---|---|
| `hard` | the hard ones |
| `unseen` | outside the set the prompt was tuned on |
| `held-out` | the same kind, asked once with the prompt that won; no prompt is changed after looking at them |
| `protected-host` | a protected host that itself calls a command server, and volume alone, which is no reason to act |
| `expected` | a flow the owner listed as expected, with and without the marks |

```sh
python3 tools/brain-replay.py --url http://192.0.2.20:8081/v1 --model NAME --cases tools/brain-cases/hard --out /tmp/replay
```

## Rules for a change

One commit per requirement with its tests green (`WEB=1 make test`);
no test connects to any machine; bench suites are checked with `bash -n` and run on the bench host;
the docs are part of done (`AGENTS.md`); no value from anyone's own network — examples and tests use
the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) or the
fixtures already in `tests/`; a secret never appears in argv, a log line, an audit row, a config
file, a backup listing, an MCP result or a fixture that looks real.

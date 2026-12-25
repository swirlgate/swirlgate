# The brain — project plan

The plan for the brain: an agent on the firewall box that reads the firewall and, within limits, acts.

## What is being built

Two things, and the first is useful alone:

1. **In the firewall** (`swirlgate`): notifications, timed actions (block an address, isolate a
   device — a person can use them from the console today), and a narrow, typed door for one paired
   agent: the MCP endpoint that exists, with tools chosen by **permission groups** per **mode**.
2. **The agent** (`swirlagent`, its own .deb, on the box only while the brain is switched on): a small
   program that talks to nothing but the console and the model its owner chose. It checks the box's
   health, watches, and — inside what the owner granted — acts.

```
   ┌──────────────────────────────── the firewall box ─────────────────────────────────┐
   │ ┌──────────────────────┐    a Unix socket, one token     ┌──────────────────────┐ │
   │ │ swirlagent           │ ──────────────────────────────► │ swirlgate            │ │
   │ │ (a user of its own,  │  tools/list · tools/call ·      │ /mcp  → grants by    │ │
   │ │ a sandbox, no        │  heartbeat                      │ mode → engine checks │ │
   │ │ listener, no shell)  │ ◄─ answers only; no push ────── │                      │ │
   │ └──────────┬───────────┘                                 └──────────┬───────────┘ │
   └────────────┼────────────────────────────────────────────────────────┼─────────────┘
                │ one address and port, written by the box               ├──► notifications
                ▼                                                        └──► timed nft sets
   the owner's model, on another machine: on the LAN, or — with a warning — hosted
```

## Decisions

| # | Decision | Why |
|---|---|---|
| D1 | **The firewall is complete without a brain.** Nothing in the packet path, the console, doctor or notifications needs one. With no brain paired the console shows one page (Add-ons → Brain, there once the AI add-on is installed) and nothing else mentions it. | — |
| D2 | **The agent is an untrusted client.** Every limit is enforced by the firewall: which tools exist for it, parameter bounds, protected targets, rate limit, lifetime. Nothing is enforced by a prompt. | prompt injection: logs carry attacker-chosen text |
| D3 | **One surface.** The brain uses `/mcp` like any MCP client; its token is of a different kind and carries grants instead of a fixed scope. No second API. | less to attack, less to build |
| D4 | **Three modes: management, monitoring, defense.** A mode is a set of permission groups the owner ticks. The brain or an admin can change the mode. | — |
| D5 | **The brain may enter defense on its own** ("time is money"), up to `[brain] may_enter` (default `defense`). Going down is always allowed. Defense ends by itself after `defense_minutes` unless renewed. | a second approval by a person costs the time the action is for |
| D6 | **Defense is not free rein.** Even there the brain can only start *timed actions* from a closed list, each with a lifetime the kernel enforces, never against a protected target, at most N an hour. It cannot change the config, the management access, its own grants, or delete anything. | D5 is only safe with this |
| D7 | **Timed actions live outside the config.** Elements with a timeout in nft sets, plus a ledger so a firewall reload puts back what is still running. They expire with every daemon dead. | "the safe side is the action ending" |
| D8 | **Notifications are the firewall's.** The token stays on the firewall; the brain calls a `notify` tool. Works with no brain (box events, actions). | the brain never holds an outside credential |
| D9 | **One box.** The agent runs on the firewall itself, as an add-on of its own (`brain`, package `swirlagent`, which needs the AI add-on). There is no other shape: no agent on another machine, no link, no pairing over a network. Switching the brain on installs the agent and pairs it; switching it off ends the pairing and takes the package away. | fewer machines to run, and one box to defend |
| D10 | **The agent's only ways out are the console's socket and the model's address.** The box writes both from its own configuration; the agent asks for neither and can change neither. | makes D11 enforceable |
| D11 | **The owner picks the model, the product is model-agnostic:** an OpenAI-compatible endpoint (Ollama, llama.cpp, vLLM, Strata…) or the Anthropic API. The model never runs on the firewall: the box's own addresses are refused. An endpoint outside private address space needs `allow_external = true`, set from the console after a warning that says what leaves the network; doctor keeps a WARN. | — |
| D12 | **The model is configured in the firewall's console.** The agent fetches the settings over its channel and keeps none of its own; the model's API key reaches it as a credential of its unit. | one place to look |
| D13 | **`swirlagent` is a package of its own:** pure stdlib Python, built from this repo, installed from the source the box takes `swirlgate` from. The two update separately, neither waits for the other, and each tolerates an older or newer other side. It ships no model and no model server. A reference setup (a local GPU machine for the model) is documentation. | the firewall is complete without it |
| D14 | **The agent has no listener and no conversation.** It opens outbound connections only; the model is called on a packet the agent built (a checkup, an incident), never on text a person or a device typed at it. | smallest surface; chat is the page assistant's job (see `../ROADMAP.md`) |
| D15 | **The first thing a brain does when it is switched on or online is a health check**, and anything urgent is reported first. Deterministic: it works before a model is set. | — |
| D16 | "Read-only management mode" (an earlier idea) is dropped: it is what management mode with read groups already is. | — |

### Choices of the first version

- **Bounded autonomy (D5/D6), not a second key.** The model may decide alone; what it can decide is small.
  The agent-side habit stays: the model only ever sees incident packets that began from a
  deterministic signal.
- **No wire, so no encryption on the channel.** The kernel says which user opened the connection, and the
  pairing's token ties that user to the pairing.
- **No raw logs.** The agent asks the firewall's tools for summaries.
- **Heartbeat lost** → an alarm and a notification, no posture change yet.

## Modes and permission groups

A paired brain always has: `heartbeat`, `mode_get`, `mode_set` (bounded by `may_enter`), `brain_config`,
`report`. Everything else comes from the groups ticked for the current mode.

| Group | Kind | Tools | Data |
|---|---|---|---|
| `health` | read | status, doctor, ipv6, updates, backup, snapshots, storage | the box |
| `config` | read | config, history | the config (no password or key in it; an address may carry a token) |
| `alerts` | read | alerts, events, actions | detections, the audit trail |
| `devices` | read | leases | **activity data** |
| `dns` | read | dns_queries | **activity data** |
| `traffic` | read | counters | **activity data** |
| `notify` | say | notify | — |
| `propose` | draft | silence_request, propose_silence: Suricata rules to silence, for a person to pick from; in no default | rule names and counts |
| `maintain` | act | refresh block lists, feeds, update lists; back up now | — |
| `block` | act | block_ip with a lifetime | — |
| `isolate` | act | isolate_device with a lifetime | — |

Defaults the console proposes (the owner edits them; they are config, staged and applied like the rest):

| Mode | For | Default groups |
|---|---|---|
| management | the normal day: health, backups, updates, routine log checks | health, config, alerts, notify, maintain |
| monitoring | a suspicion: deeper correlation, closer polling | + devices, dns, traffic |
| defense | an attack: stop the spread, lose as little as possible | + block, isolate |

Existing MCP tokens keep their three scopes, now defined as group sets: `status` = health; `config` =
health + config; `traffic` = those + alerts, devices, dns, traffic. A plain token never gets a say,
draft or act group.

## Config (the shape)

```toml
[actions]
protected = ["192.0.2.10", "02:00:00:00:00:01"]   # never blocked or isolated by anyone but an admin

[[notify]]
name = "phone"
kind = "telegram"            # telegram | webhook; the secret is not here
chat = "100200300"

[brain]
may_enter = "defense"        # management | monitoring | defense
defense_minutes = 60
actions_per_hour = 20
fallback = "act"             # the model does not answer in time: act | notify

[brain.grants]
management = ["health", "config", "alerts", "notify", "maintain"]
monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]
defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]

[brain.model]
api = "openai"               # openai | anthropic
url = "http://192.0.2.20:8081/v1"      # another machine, never this box
model = "name-as-the-endpoint-knows-it"
allow_external = false
```

Runtime state (the pairing, last heartbeat, the current mode, reports, the action ledger) is not config:
it lives in the console's database and under `/var/lib/swirlgate/`.

## Trust boundaries (what a reviewer checks in every change)

The agent runs on the firewall as its own user. It reads text an attacker chooses and acts on a model's answer, so
it is treated as taken over: every line below must hold against the agent's own process. The reasons and the unit's
lines are in `docs/explanation/hardening.md`, "In place: the agent on the box".

1. **Who is the brain.** A brain token is accepted only on the console's Unix socket for the agent
   (`/run/swirlgate-console/agent.sock`), only from a connection the kernel says the user `swirlagent` opened
   (`SO_PEERCRED`), only on `/mcp`, and only for the tools the current mode grants. `tools/list` shows nothing else.
   On the console's TCP port a brain token is refused from every address, the loopback included. The console never
   takes a caller's address from a header.
2. **No tool applies or stages config.** One group, `propose`, lets the brain file proposals, and only of Suricata
   rules to silence, by SID (D21), when a person on the console asks. It is off until the owner ticks it, in none of
   the default grants, and no MCP token can hold it. The firewall checks every proposed SID itself against the table
   it sent and drops severe rules; only a person's pick on the console turns proposals into a staged change, which a
   person applies (`../NOTES-brain-proposals.md`). Any other proposal of config is another track.
3. **The engine decides.** An act tool's arguments are validated by the same engine code the console uses, then by
   the brain limits (rate, lifetime ceiling). The brain's actor name is `brain:<name>` in every audit row. Nothing in
   the agent's sandbox replaces a limit of D2 or D6.
4. **Device-chosen text** (host names, DNS names, alert payload fields) is listed under `untrusted` in results, as the
   read-only MCP server does; the agent wraps it before it reaches a model. A model's answer is a claim of the same
   kind (D23): it cannot widen a limit, and the machine it runs on is a device the brain may isolate like any other.
5. **Secrets.** The pairing's token and the model's API key are files only root reads
   (`/etc/swirlgate/brain-agent/token`, `/etc/swirlgate/brain-model.secret`); the console's database holds the
   token's hash. Both reach the agent as systemd credentials of its unit and nowhere else: not through
   `brain_config`, a page, a log line, argv, an audit row or a file of the agent's. Notification tokens stay the
   firewall's: the agent asks the firewall to send, and never holds one.
6. **Where the agent connects.** The console through the socket of 1, and the model's address and port, written by
   the box from the running configuration at every apply in two layers the agent cannot change: the unit
   (`IPAddressDeny=any` and a drop-in) and the first rules of the ruleset's `output` chain on the agent's user. No
   loopback, no address of the box's own, no DNS. A model on the box itself is refused by validation. A model by
   name is resolved by the box, never by the agent; the ruleset holds the agent to the answers.
7. **What the agent sees and uses.** A file view without the firewall's configuration, state, sockets and logs, and
   without `/proc`; no netlink; memory, CPU, tasks, files and a state file system of fixed size, with the
   agent the first to be ended when memory runs out.
8. **Root never reads what the agent writes.** No unit, timer or helper verb opens a file under the agent's state
   directory or takes a request from it. A new need of that kind is a finding, not a helper.
9. **The package.** `swirlagent` is installed by the root helper under a name fixed in the add-on's manifest, from
   the source `swirlgate` comes from and no other, at the version that source offers. It and `swirlgate` are upgraded
   separately and may have different versions, so no limit may count on the agent's. Its maintainer scripts add no
   package source, key or sudo rule and enable nothing.

## Milestones

| | Ships | Proof on the bench | State |
|---|---|---|---|
| M1 | notifications; timed actions and their page | an action blocks, survives an apply, expires alone; a notification arrives at a fake webhook | **done** (`notify`, `actions`) |
| M2 | pairing, grants, read tools; swirlagent beats, checks up | switch the brain on, checkup report on the Brain page, stop the agent → "brain silent" notification | **done** (`brain`, `brain-agent`) |
| M3 | model endpoint; the agent explains its checkup in words | a fake OpenAI endpoint on the spare client; an endpoint on the box refused; external endpoint refused until confirmed | **done** |
| M4 | monitoring: signals, incidents, triage | replayed alerts → one incident, one verdict, mode raised | **done** |
| M5 | act tools; defense; the drill | the drill: an inside host scans, the brain isolates it within the target time, nothing protected is touched, everything expires | **done** (`brain-drill`) |

The suites `brain-addon`, `brain-watchdog` and `agent-sandbox` run the agent on the bench host itself. `brain`,
`brain-caps`, `brain-agent` and `brain-drill` still pair a brain over the network, which the firewall refuses: they cannot
pass until they are rewritten for one box.

## Later (not specified)

- Separate credentials for reading and for acting.
- More actions: pause a port forward, narrow lateral protocols, protect the backup target, siege mode.
- A mild, reversible posture when the brain goes silent.
- Powering the model's machine off when the brain goes offline (D22 only wakes it); a longer look-back for the
  catch-up digest than the `alerts` tool's 24 hours.
- An evaluation set from marked incidents; a per-model score ("on this box, this model is enough").
- A drill with a real model (the reference setup, D19) instead of the scripted one, run by hand per release.
- The other Phase 2 rows (page assistant, proposals beyond the rules to silence, onboarding assistant) are their own track; they will
  reuse the brain's model settings.

## Settled after the first draft

| # | Decision |
|---|---|
| D17 | **When the model does not answer, the brain isolates on its own.** `fallback = "act"` is the default: for the one clearest case (a severe alert and a spreading pattern from the same inside host) the agent raises the mode to defense, if `may_enter` allows it, and isolates that host for 30 minutes — by rule, with no model. `fallback = "notify"` turns it off. Everything in D6 still holds. |
| D18 | **A hosted model is allowed**, with a warning and a confirmation that lists what would leave. The box holds the agent to the endpoint's address and port; it cannot hold it to the owner's account behind that address, and the page and the doctor check say so. |
| D19 | **The reference model machine in the docs:** an NVIDIA GPU with 16 GB of VRAM, 64 GB of RAM, an NVMe disk; Strata serving Qwen3.8-Flash-Next to the firewall over the owner's network. It is the measured example, not a requirement: any endpoint of D11 works. |
| D21 | **A Suricata rule is named by its SID, nowhere else.** When the brain or MCP names a rule or acts on one (turn it off or on, report it), it uses the SID. `[suricata] disable` stays a list of SIDs and matchers, with no rule names. The rule names the console shows live in its own state file (`/var/lib/swirlgate/console/suricata-rule-names.json`, from the Suricata rules table): display data, not an interface — no tool reads it, and a signature's text reaching the model is untrusted like any other alert field. |

## Settled later

| # | Decision |
|---|---|
| D22 | **The brain can be switched online and offline, from the console or on a daily window.** The agent is always on the box; the machine its model runs on often is not on all day: the owner may want to turn it on, get a look and advice, and turn it off. **Offline** the firewall behaves as if there were no brain: the pairing stays, the token answers only `heartbeat` (which says "offline"), no tool, no mode above management, no "silent" alarm. **Online** it starts fresh — the checkup first (D15), then a catch-up digest of the time it was away — and works with its grants until it is switched off. Switching is runtime state like the mode, not staged config: one click, one audit row. Optional: a daily `window` that switches it on and off, and a `wake_mac`, the network card of the model's machine, which the firewall sends a Wake-on-LAN packet to when the brain goes online. A model that has not answered `start_minutes` later is told once; the brain works on without it. The firewall never powers that machine off (that would be power over another machine; "Later"). |
| D23 | **An inside host attacking a protected host is isolated, unless it is a declared tester.** A model can read the attack right and still not act because it "could not rule out an authorised test", and a device-chosen DHCP name ("pen-vm") can talk it into false_alarm. When an inside host sends exploit or scan traffic (severe IDS signatures) at a **protected** host, the default answer is the reversible **30-minute isolate** (D6 limits all hold; Actions page releases it). Authorised testing is told to the brain, never inferred: `[actions] testers = [...]` (addresses/MACs; their traffic is reported, not acted on). Names, banners, audit rows and any device-chosen text are claims, never evidence of identity or intent. |


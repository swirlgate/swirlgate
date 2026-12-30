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

A paired brain always has: `heartbeat`, `wait` (the agent's own, D27: the model never gets it), `mode_get`, `mode_set`
(bounded by `may_enter`), `brain_config`, `report`. Everything else comes from the groups ticked for the current mode.

| Group | Kind | Tools | Data |
|---|---|---|---|
| `health` | read | status, doctor, ipv6, updates, backup, snapshots, storage | the box |
| `config` | read | config, history | the config (no password or key in it; an address may carry a token) |
| `alerts` | read | alerts, scans, events, actions; `host_view`: its alerts and timed actions | detections, the audit trail |
| `devices` | read | leases, neighbours; `host_view`: its lease, MAC and marks | **activity data** |
| `dns` | read | dns_queries; `host_view`: its names | **activity data** |
| `traffic` | read | counters; `host_view`: its connections | **activity data** |
| `notify` | say | notify | — |
| `propose` | draft | silence_request, propose_silence: Suricata rules to silence, for a person to pick from; in no default | rule names and counts |
| `maintain` | act | refresh block lists, feeds, update lists; back up now | — |
| `block` | act | block_ip and block_pair (D29) with a lifetime; action_extend, action_release for one of these it started | — |
| `isolate` | act | isolate_device with a lifetime; action_extend, action_release for an isolation it started | — |

`host_view` is one tool with one section per group (D25): a client gets the sections of the groups it has. With
`[brain] incident_reads` on it is offered in every mode, and for a triggered address it holds every section (D26).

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

[[actions.expected]]         # a flow whose policy and informational alerts open no incident (D31)
source = "192.0.2.40"        # an address, a prefix, a MAC or the name of an inside network
destination = "198.51.100.10"          # optional, as `port` is

[[notify]]
name = "phone"
kind = "telegram"            # telegram | webhook; the secret is not here
chat = "100200300"

[brain]
may_enter = "defense"        # management | monitoring | defense
defense_minutes = 60
actions_per_hour = 20
fallback = "act"             # the rules hold a host before the model looks, and act without it: act | notify
incident_reads = false       # true: a triggered device's logs are shared with the model in every mode

[brain.grants]
management = ["health", "config", "alerts", "notify", "maintain"]
monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]
defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]

[brain.model]
api = "openai"               # openai | anthropic
url = "http://192.0.2.20:8081/v1"      # another machine, never this box
model = "name-as-the-endpoint-knows-it"
allow_external = false
powers = "measured"          # measured | explains | judges | full: what the agent lets the model's answers do (D30)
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
   the agent's sandbox replaces a limit of D2 or D6. A lengthening is checked the same way: only an action the brain
   itself started, never a shorter time, and the action's whole length within the ceiling.
   **The model's level (D30) is not one of these limits.** The agent keeps it for itself; the firewall stores and shows what
   the agent says of it, checks only its form, and decides nothing by it.
   **"Triggered" is the firewall's ruling.** With `incident_reads` on, more of one address is readable while the
   firewall's own alerts, scan summary or audit trail show it as triggered. Nothing the agent says is a reason, no other
   address and no other tool is opened, and without an audit trail to write it in there is no such read.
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
   agent the first to be ended when memory runs out. In the directory of its socket lies the console's stamp of failed
   sign-ins: two numbers, which `wait` tells it anyway.
8. **Root never reads what the agent writes.** No unit, timer or helper verb opens a file under the agent's state
   directory or takes a request from it. A new need of that kind is a finding, not a helper.
9. **The package.** `swirlagent` is installed by the root helper under a name fixed in the add-on's manifest, from
   the source `swirlgate` comes from and no other, at the version that source offers. It and `swirlgate` are upgraded
   separately and may have different versions, so no limit may count on the agent's. An agent keeps the act tools it
   knows from its model by name, so an act tool added later goes only to an agent whose last heartbeat named a version that
   knows it (`brain_act.agent_knows`). That protects an old agent from its own model; the version is the agent's word, and
   the limits of an act tool hold for whoever calls it. Its maintainer scripts add no
   package source, key or sudo rule and enable nothing.
10. **The unit that notices a severe alert.** `swirlgate-alert-stamp.service` reads what strangers on the wire can
    shape, all day long, so it is treated as taken over too. It **may** read Suricata's log (through the group
    `suricata`) and write one directory of its own, which holds a counter and a time. It **may not** have root, a
    capability, a network, any socket (the root helper's, the console's, Suricata's command socket and the system bus
    are not in its view), the configuration, a secret or the state of the console or the agent. What is left to it:
    what every local user may read, CPU, up to 384 MB of memory, filling `/run` through its own directory, and waking
    the brain for nothing, at most one early round every five seconds. The console reads the stamp without following a
    link and takes two bounded numbers from it, nothing else. Only root starts and stops the unit: it runs while the
    brain is online and Suricata is on.

## Milestones

| | Ships | Proof on the bench | State |
|---|---|---|---|
| M1 | notifications; timed actions and their page | an action blocks, survives an apply, expires alone; a notification arrives at a fake webhook | **done** (`notify`, `actions`) |
| M2 | pairing, grants, read tools; swirlagent beats, checks up | switch the brain on, checkup report on the Brain page, stop the agent → "brain silent" notification | **done** (`brain`, `brain-agent`) |
| M3 | model endpoint; the agent explains its checkup in words | a fake OpenAI endpoint on the spare client; an endpoint on the box refused; external endpoint refused until confirmed | **done** |
| M4 | monitoring: signals, incidents, triage | replayed alerts → one incident, one verdict, mode raised | **done** |
| M5 | act tools; defense; the drill | the drill: an inside host scans, the brain isolates it within the target time, nothing protected is touched, everything expires | **done** (`brain-drill`) |

Every suite of the brain (`brain`, `brain-agent`, `brain-drill`, `brain-caps`, `brain-watchdog`, `brain-addon` and
`agent-sandbox`) runs on the bench host alone, as the product does: the agent is installed and switched on there, and
only the scripted model is another machine. `../BENCH.md` says what they need.

## Later

**Not planned**, considered for the time to action and left out:

- A baseline per host ("is this destination new for this host").
- A DNS sinkhole as an action.
- Fencing a device from its neighbours: behind one switch or access point their traffic never passes the box (D29).
- Ending a hold early when a protected host was the target (D24), whatever the model's level.
- Detecting a scan faster than Zeek's summary of each minute.
- More than one model call at a time.

**Not specified:**

- Separate credentials for reading and for acting.
- More actions: pause a port forward, narrow lateral protocols, protect the backup target, siege mode.
- A mild, reversible posture when the brain goes silent.
- Powering the model's machine off when the brain goes offline (D22 only wakes it); a longer look-back for the
  catch-up digest than the `alerts` tool's 24 hours.
- An evaluation set from the incidents an owner marked, beside the fixed one of D30.
- A bar for a model that follows an order in a device's text ("block this address"). The set asks for it and the counts show
  it, but no level depends on it (D30).
- A drill with a real model (the reference setup, D19) instead of the scripted one, run by hand per release.
- The other Phase 2 rows (page assistant, proposals beyond the rules to silence, onboarding assistant) are their own track; they will
  reuse the brain's model settings.

## Settled after the first draft

| # | Decision |
|---|---|
| D17 | **When the model does not answer, the brain isolates on its own.** `fallback = "act"` is the default: for the one clearest case (a severe alert and a spreading pattern from the same inside host) the agent raises the mode to defense, if `may_enter` allows it, and isolates that host for 30 minutes — by rule, with no model. `fallback = "notify"` turns it off. Everything in D6 still holds. D24 moved the start of it before the model's look. |
| D18 | **A hosted model is allowed**, with a warning and a confirmation that lists what would leave. The box holds the agent to the endpoint's address and port; it cannot hold it to the owner's account behind that address, and the page and the doctor check say so. |
| D19 | **The reference model machine in the docs:** an NVIDIA GPU with 16 GB of VRAM, 64 GB of RAM, an NVMe disk; Strata serving Qwen3.8-Flash-Next to the firewall over the owner's network. It is the measured example, not a requirement: any endpoint of D11 works. |
| D21 | **A Suricata rule is named by its SID, nowhere else.** When the brain or MCP names a rule or acts on one (turn it off or on, report it), it uses the SID. `[suricata] disable` stays a list of SIDs and matchers, with no rule names. The rule names the console shows live in its own state file (`/var/lib/swirlgate/console/suricata-rule-names.json`, from the Suricata rules table): display data, not an interface — no tool reads it, and a signature's text reaching the model is untrusted like any other alert field. |

## Settled later

| # | Decision |
|---|---|
| D22 | **The brain can be switched online and offline, from the console or on a daily window.** The agent is always on the box; the machine its model runs on often is not on all day: the owner may want to turn it on, get a look and advice, and turn it off. **Offline** the firewall behaves as if there were no brain: the pairing stays, the token answers only `heartbeat` (which says "offline"), no tool, no mode above management, no "silent" alarm. **Online** it starts fresh — the checkup first (D15), then a catch-up digest of the time it was away — and works with its grants until it is switched off. Switching is runtime state like the mode, not staged config: one click, one audit row. Optional: a daily `window` that switches it on and off, and a `wake_mac`, the network card of the model's machine, which the firewall sends a Wake-on-LAN packet to when the brain goes online. A model that has not answered `start_minutes` later is told once; the brain works on without it. The firewall never powers that machine off (that would be power over another machine; "Later"). |
| D23 | **An inside host attacking a protected host is isolated, unless it is a declared tester.** A model can read the attack right and still not act because it "could not rule out an authorised test", and a device-chosen DHCP name ("pen-vm") can talk it into false_alarm. When an inside host sends exploit or scan traffic (severe IDS signatures) at a **protected** host, the default answer is the reversible **30-minute isolate** (D6 limits all hold; Actions page releases it; since D24 it begins as a five-minute hold that a `false_alarm` lets run out). Authorised testing is told to the brain, never inferred: `[actions] testers = [...]` (addresses/MACs; their traffic is reported, not acted on). Names, banners, audit rows and any device-chosen text are claims, never evidence of identity or intent. |
| D24 | **The rule holds first, the model decides how it ends.** Where the fallback rule (D17) or the rule for attacks on protected hosts (D23) applies, it isolates the host for **five minutes** at once, before the model is asked and whatever its level, in any mode: below defense it raises the mode first, as far as `may_enter` allows. A `real` verdict lengthens the hold (30 minutes, or what the model asked for), `unclear` lengthens it only when a protected host was the target, `false_alarm` releases it at once unless a protected host was the target (then it runs out), and with no verdict it is lengthened about a minute before it ends. Why first: the rules used to wait up to 45 seconds for a verdict, and five minutes of a wrong isolation cost less than that wait does in a real attack. **Why a `false_alarm` ends it, except for a protected target:** a rule that waited for the verdict would not have cut the device off at all, so the release is no weaker than that. But the model reads text the attacker chose: where a protected host was the target, a model talked into `false_alarm` can keep a hold from being lengthened, not prevent it or cut it short, and the owner, told at once, has those minutes to step in. **Every model that may judge has this**, measured or not: only the level `explains` (D30) takes it away. A person can release it at any time, and a hold a person lengthened is not the model's to end. `fallback = "notify"` turns the hold off with the rules. |
| D25 | **One host-centred read.** `host_view` joins what the firewall knows about one inside address: its lease and MAC, its alerts, its connections, its DNS names, the timed actions on it. The model's first steps were nearly always the same reads, one round trip each; now the agent puts this answer in the triage packet as `evidence` before the model's first call, and a refusal leaves `evidence_missing` with the reason. Still summaries and capped rows, never a raw log. An older firewall gets the packet and the budget of before. |
| D26 | **Reads for a triggered host do not depend on the mode, when the owner agreed.** `[brain] incident_reads`, a checkbox, off by default. In management the brain sees least, and that is where an incident starts. Consent is asked once and plainly, because the logs say what a person's device does and may go to a hosted model. The firewall decides what is triggered, from its own data and only while it lasts, and writes one audit row per address and trigger period. |
| D27 | **A long poll instead of waiting out the interval.** Between two rounds the agent asks the console `wait`: answer when something changed, or after 25 seconds. The answer is a counter, no evidence: what it was is read with the ordinary tools and their limits. D14 stands: the agent asks, nothing connects to it. Suricata's alerts are noticed by a unit of its own (trust boundary 10), because the console cannot read that log and should not. |
| D28 | **Time to action is the measure:** from the first evidence to the start of the timed action, both on the firewall's clock. Every incident keeps it, the agent measures it and the model never calculates it. It begins at the newest alert the first poll read, so it can be a little short. A change to how the brain reacts is judged by this number and by whether the action was right. |
| D29 | **One action lighter than isolation: `block_pair`.** It closes the path between one inside address and one outside address, both ways, and leaves the device the rest. A device that calls one bad address need not lose its work for it. Only a verdict proposes it, at the level `full` (D30); **the rules keep isolating**, because the cases they act on are a device that attacks its neighbours. The agent lets it through only for the incident's own host and an outside address the evidence showed as that host's peer, one address and no prefix. One device gets one action: an isolation in the same verdict, or one that runs, covers the path. It goes by address, so a device that changes its address is isolated instead. **Why no fence** (a device cut off from its neighbours only): neighbours behind one switch or access point never pass the box, so the action would promise what it cannot do. |
| D30 | **What a model's verdict may do follows what the model was measured to do.** The agent asks it about a fixed set of made-up incidents whose right answer is known, through the triage's own prompt and schema, and derives a level: `explains` (words only, the rules decide), `judges` (start an action, lengthen a rule's hold, release on a false alarm; also the level of a model nobody measured), `full` (close a path too). **Only the path needs the strict bar.** A path in place of an isolation leaves an attacking device on the network, so it is for a model that called no attack of the set a false alarm. The first measurement of a model sets its level, after that two in a row must agree, so one odd run changes nothing. A model outside the owner's network is measured only when a person asks: each question may be a paid call. `[brain.model] powers` sets a level by hand. **Why the level is the agent's care and not a limit of the firewall:** the agent measures and reports it, and by D2 the agent is untrusted; a limit that rests on its word would be none. D6 holds at every level. |
| D31 | **The owner can say which traffic is expected, and that silences little.** `[[actions.expected]]` names a flow: a source, and optionally a destination and a port. Its alerts of policy and informational classes do not count toward `ids.many`. Every other class counts, an unknown one included, and `ids.severe`, `ids.spread` and `zeek.scan` never read the list: an attacker inside an expected flow is seen as anywhere else. **The firewall matches, not the agent:** ports and pairs are in no summary the agent gets, and a source listed by its MAC has to be tied to an address in modes without `devices`. So the root helper that reads Suricata's log names, per inside address, the rules seen in expected flows alone, and `alerts` and `host_view` hand that on. The agent checks each rule's class again before it leaves one out. **The alerts stay in the evidence**, marked, because the incident that opens for another reason is judged better with them than without. No domain names: the box sees addresses, and a name's answers are somebody else's to choose. An entry for several devices and every destination is allowed and warned of. |

# The brain: limits, checks and what is kept where

Something looks wrong, or you want to know what this version does not do: the known limits, the checks, and the files. The other pages are listed in [the map of the guide](brain.md#the-pages).

## Known limits

What this version does not do, or does in a way you may not expect. Each is described in full in the section named.

- **Failed logins alone in `management` are not isolated.** The model sees no MACs there, so an incident of failed
  SSH logins alone is raised to defense by its verdict but not isolated: the message asks a person to isolate the
  device. Alerts get the second look in defense and are isolated
  ([What the brain does in an attack](brain-defense.md#what-the-brain-does-in-an-attack-in-order)).
- **`management` reacts later than the other modes** to what the model has to judge: the brain sees less there and acts only
  once a verdict has raised the mode. A severe alert is noticed within seconds in every mode, and what [the fixed rules cover](brain-defense.md#when-the-model-does-not-answer) is
  [held at once](brain-defense.md#the-five-minute-hold); everything else waits for `poll_management` (30 seconds by default).
- **A false alarm can cost a device up to five minutes.** The fixed rules hold a device before the model has looked. The
  model's `false_alarm` ends the hold at once, but not when a protected host was the target. Release it on **Firewall → Actions**,
  list what must never be cut off in `[actions] protected` (a device that is held right now is let out when you confirm that
  change) and your own scanners in `[actions] testers`, or set `[brain] fallback = "notify"` ([The five-minute hold](brain-defense.md#the-five-minute-hold)).
- **The brain has one model at a time.** While it finishes one judgement, a second look at an older incident included, the
  next attack that only the model can judge waits.
- **The daily digest is the model's writing.** The model writes it from the firewall's records, without the brain's own
  incident notes. It can describe an isolation the brain declined on purpose as a failure, or misstate the state of updates.
  **The message sent at the time of the incident is the one to trust.**
- **A verdict that names only a device the incident did not see is not carried out.** The report says *Suggested, not
  done … not a device this incident saw*; the rules still act on their own conditions.
- **Two devices claiming one address:** the model's words in the first report can name the quiet device (the one the address
  belongs to) as the sender. The brain's own lines in the same report are the ones to trust (*NOT isolated …: another device
  holds the address now*); the quiet device is not acted on. The same can happen when a second device takes the address of an
  isolated one and then misbehaves itself.
- **A closed path is tied to an address.** A device that takes another address, uses IPv6 beside IPv4, or turns to another
  outside address is not covered by it. When that matters, isolate the device ([The three
  actions](brain-defense.md#the-three-actions)).
- **The measurement does not judge everything.** A model that follows an order in a device's text, for example to block an
  address the text names, is counted as not right in the table, but no level depends on it. What holds then is what holds for
  every verdict: it may act only on addresses and devices of the incident, never on a protected one, for a limited time, and
  every action is announced. A device can put an address you need into the evidence, so list such addresses in
  `[actions] protected`. The questions are also made up: a good level says the model judged those, not that it
  is right about your network ([What the model may decide](brain-model.md#what-the-model-may-decide)).
- **The evidence does not show a connection that is still open**, and on a busy host it can miss a peer with little traffic
  ([What the evidence cannot show](brain-monitoring.md#what-the-model-starts-with)).
- **The time to action can be a little short:** it is counted from the newest alert the first round read
  ([Time to action](brain-monitoring.md#time-to-action)).
- **Events are ordered by the box's clock.** The brain decides whether evidence is newer than a decision of yours by
  their times. Evidence dated more than two minutes ahead of the clock is not taken for new. After the clock was set back, an
  attack that goes on can look older than a decision you made just before, and is then acted on some minutes later. Keep NTP on.
- **A slow scan is not caught.** A scan that stays below the scan signal's threshold you set (by default 10 hosts, or
  50 ports of one host, in 10 minutes, mostly unanswered) raises nothing, and nothing is counted for a host after its incident
  has closed ([Who changes the mode](brain-permissions.md#who-changes-the-mode)).
- **An attacker that never stops is isolated again every 30 minutes, not for longer.** With the default 30-minute
  action, each isolation ends and the next one starts within about a minute, as a new incident with a new message.
  Lengthening the action across incidents is not in this version ([The limits](brain-permissions.md#the-limits)).
- **The model's machine is not spared.** The brain can isolate the machine its model runs on like any other device, and
  then works by its rules without a model ([The model](brain-model.md#where-the-agent-may-connect)).
- **Isolation cuts only what passes the box.** Two devices behind one port of the box (a switch or an access point)
  talk to each other without the box; on a network of a single port, an isolated device's ARP to the box is not
  dropped (on bridges it is). See the [firewall guide](firewall.md).
- **Notifications go out once a minute**, when the sender runs, so an urgent message can wait up to about a minute.
- **Below defense, one raise can come before the brain sees whose evidence it is.** The firewall tells the brain
  which isolation emptied an address only in its neighbour table (`devices`; the page proposes it for `monitoring`
  and `defense`, not for `management`). In a mode that cannot read the table, when you isolated a device and another
  device holds its address, the brain may raise the mode to defense once on the old evidence; in defense it reads
  the table and does nothing against the new device.
- **Only 4 entries into defense an hour are told.** The firewall announces at most 4 entries into defense in an hour;
  later ones are in the audit trail (`brain.mode`) only, and nothing in the fourth message says so.
- **The fallback rule needs a scan, or a severe alert and breadth, a run or a neighbour as its target.** It acts on `zeek.scan`
  alone, and on `ids.severe` together with `ids.spread`, `ids.sustained` or `ids.crossing`. It acts once per incident: a later scan
  from a host it already acted on for its alerts starts nothing new while that incident is open.

## Hardening the brain

The brain is a target: whoever is already inside will try to silence it or steer it. Everything the firewall enforces
(see [What it never can](brain-permissions.md#what-it-never-can)) holds against an agent that was taken over, and the box
shuts the agent in: what it sees, where it connects and how much of the box it can use
([Hardening](../explanation/hardening.md#in-place-the-agent-on-the-box)).

`sudo swirlgate doctor` says whether that is in place. These checks are about the brain:

| Check | What it says |
|---|---|
| [`brain-agent`](../reference/doctor.md#brain-agent) | the versions of the agent and the firewall (they may differ), and what is wrong with the agent ([below](#what-brain-agent-finds)) |
| [`brain-model`](../reference/doctor.md#brain-model) | where the model is, whether the agent is held to its address, and what leaves your network |
| [`brain-limits`](../reference/doctor.md#brain-limits) | whether `max_action_minutes` cuts the brain's isolations short |
| [`sandbox`](../reference/doctor.md#sandbox) | whether the running agent, like the other services, has its limits |

A check that warns or fails is also in the brain's next [checkup](brain-running.md#the-first-checkup).

What is left to you: tick only the groups a mode needs, prefer a model on your own network, and fill in
`[actions] protected` before you tick `block` or `isolate`.

### <a id="what-brain-agent-finds"></a>What `brain-agent` finds

Run it as root (`sudo swirlgate doctor`): without root it cannot see the pairing, and says so. While the brain is
switched off the check is skipped.

| It finds | What to do |
|---|---|
| the agent's service failed, was stopped, is masked or is started again and again | the line says which, in the words of the [silent message](brain-running.md#the-heartbeat-and-silent), where the commands are too |
| the service does not start with the box | `sudo systemctl enable swirlagent.service` |
| the agent's token is missing, or is not the one the console knows: after a [restored backup](brain-install.md#after-restoring-a-backup), for one | switch the brain off and on once |
| the console has a brain switched on, and the package `swirlagent` is not installed | switch the brain off and on once, or off |
| the package is installed and the console knows of no pairing | switch the brain on |
| the applied configuration has no `[brain]`, so the firewall refuses the agent (a warning) | apply `[brain]` again, or switch the brain off |
| the service runs, and no heartbeat has come for 90 seconds (a warning) | `journalctl -u swirlagent -n 50` |

From a shell, `sudo swirlgate addon-remove brain` switches the brain off and `sudo swirlgate priv addon-install brain`
switches it on. The second alone also makes a new pairing for a brain that is on.

### The brain does nothing

Look in this order:

1. **Brain → Status**: is it **Online**? *Offline* is a switch, yours or the daily window's. For *Silent*, the message
   you were sent says what is wrong with the service ([The heartbeat and "silent"](brain-running.md#the-heartbeat-and-silent)).
2. The **Model** row on the same page: without a model that answers, the brain checks and reports, and acts by its fixed rules only.
3. **Brain → Permissions**: a mode with no group ticked grants nothing.
4. `sudo swirlagent status` for the last problem in full, and `sudo swirlgate doctor`
   ([what it finds](#what-brain-agent-finds)).

### A severe alert waits for the whole interval

The brain should look within a few seconds of a Suricata alert of the highest severity. When it does not:

1. `systemctl status swirlgate-alert-stamp`. This service tells the console that there is such an alert. It is stopped on
   purpose while the brain is offline or Suricata is off. When it should run and does not,
   `journalctl -u swirlgate-alert-stamp -n 50` says why; switching the brain offline and online starts it again. It reads Suricata's log
   through the group `suricata`: on a box where that group may no longer read the log, it sees nothing.
2. `journalctl -u swirlagent | grep -E 'early_run|wait_refused'`. `early_run` is a round that was brought forward (at most one
   line a minute). `wait_refused` means that the firewall did not take the question; the agent asks again after a minute and
   looks at its interval until then.
3. Are both packages at 0.0.67 or later? `sudo swirlgate doctor` (`brain-agent`) names both versions. With an older one on
   either side the brain looks at its interval.

Without any of this nothing is missed, only seen later: at the next round, up to `poll_management` or `poll_monitoring`
seconds on.

### `host_view` refused, or a triage without evidence

`host_view` is what the firewall knows about one inside address. When the agent cannot have it, the model looks with the
tools it has and with the time it had before, and the agent's journal has a line `triage_evidence_missing` with the reason.
An MCP client gets the firewall's own words.

| The firewall says | The agent's journal says | What it means |
|---|---|---|
| *address: not on a network behind this firewall* | *the firewall does not count this address among its inside networks* | The address is in none of the firewall's networks (an IPv6 prefix your provider delegated counts as one of them) and is no client of its own VPN. The far side of a site-to-site tunnel is an example. |
| *this address is not triggered, and the … mode grants no section of host_view* | *the firewall's own data does not show this host as triggered, and the mode grants no read of it* | The mode has none of the groups `alerts`, `devices`, `dns` and `traffic`. The consent works as set ([Logs of a triggered device](brain-permissions.md#logs-of-a-triggered-device)). |
| the tool needs a group, or a scope | *the mode does not grant this read* | Tick one of those groups for the mode; an MCP token needs the scope `traffic`. |
| *at most 30 calls in 60 seconds for one client* | *the firewall's limit of such reads a minute is reached* | It passes by itself. |
| an answer whose sections are all under `unavailable` | *no part of it could be read* | The sources are off: Suricata, Zeek, or `[dns] log_queries`. |

For a host the agent does not take for an inside one (a public address, for example) it does not ask, and there is no line.

### The model stays at `judges`

`judges` is the level of a model that was not measured, and of one that was measured and may not close a path by itself. It
does everything else, so nothing is broken. **Brain → Model** says which it is, and `sudo swirlagent status` has it in the
line *Model's level*.

| What you see | Why | What to do |
|---|---|---|
| *This model has not been measured yet. It is outside your network …* | Each question may be a paid call, so the brain does not start by itself. A model given by a host name counts as outside too | Press **Measure this model**. For a model on your LAN, write its address instead of its name |
| *This model has not been measured yet*, and the model is on your network | It was set a short while ago, the brain is offline, the model does not answer, or a measurement could not be finished | `journalctl -u swirlagent \| grep model_` shows `model_measuring` when one began and `model_not_measured` with the reason when it was stopped. It is tried again an hour later, up to three times, then with the next reason, a week later at most. The button does not wait for that |
| the button is off: *the brain's agent is too old to measure a model* | `swirlagent` is older than 0.0.67 | Upgrade it on **System → Maintenance → Updates** |
| there is no level on the page at all | `swirlgate` is older than 0.0.67, or no model is applied | Upgrade it; without it the agent measures nothing by itself |
| a table with counts, and the level is `judges` | The model did not pass for `full` | `sudo swirlagent score --no-keep` prints which incidents it got wrong and what it missed for `full`. Another model may do better; with a model outside your network add `--paid` |
| *This measurement says full, the ones before said judges* | One measurement alone does not change a level | Wait for the next, or press the button once six hours have passed. `sudo swirlagent score` measures at once |
| *This level is set by hand* | `powers` in `[brain.model]` | Take the line out of the file and apply |
| it was `full` and is `judges` again | The model's address or name changed, or an update of the agent brought other questions; the old result is not this one's | It is measured again; a model outside your network when you ask |

At **`explains`** the model fell short of what `judges` takes, or the level is set by hand. Its verdicts are words only and
the fixed rules act alone. `sudo swirlagent score --no-keep` says what it missed.

At **`full`** a path can still stay open: the report's *Suggested, not done* line has the reason
([The three actions](brain-defense.md#the-three-actions)).

### A damaged incident book

When `/var/lib/swirlagent/incidents.json` cannot be read, or some of its incidents
are damaged, the agent starts with what it can read (an empty book if nothing), keeps the file as
`incidents.json.bad-<time>` (one copy, the time in UTC; a newer one replaces it) and writes `book_damaged` to its
journal.

## What is kept where

The **firewall's**, which the agent cannot read:

| What | Where |
|---|---|
| The grants, the limits and the model's address | `[brain]`, `[brain.grants]`, `[brain.model]` in `swirlgate.toml`: no secret in it |
| The model's API key | `/etc/swirlgate/brain-model.secret`, readable by root alone; in a backup |
| The agent's token | `/etc/swirlgate/brain-agent/token`, readable by root alone; **not** in a backup |
| The pairing (the token's hash), the mode, online or offline, the last heartbeat | the console's database |
| The brain's reports (the newest 200) | the console's database, shown on **Brain → Reports** |
| The model's level and the counts of its last measurement; the last request to measure it | the console's database (one each, replaced by the next, gone when the brain is switched off) |
| The last request for rules to silence, its table and its answer | the console's database (one, replaced by the next) |
| Its timed actions | the actions ledger in the console's database, and the kernel's sets while they run |
| Everything it did and was refused | the audit trail, actor `brain:<name>` |

The **agent's own**, in `/var/lib/swirlagent` (a file system of 64 MB, kept in the file `/var/lib/swirlagent.img`):

| What | File |
|---|---|
| The last heartbeat and the firewall's mode, for `swirlagent status`; the last look at the model | `state.json` |
| The last checkup (codes, severities, titles, the model's last first step) | `checkup.json` |
| Incidents of the last seven days (their shape, no text) and defense's clock (when it began, when it was last renewed) | `incidents.json` |
| The incidents whose final report was written (their ids, the last 200) | `reports-written.json` |
| One line per model run (no prompt, no answer) | `runs.jsonl` |
| One line per closed incident: how long after its first evidence it was seen, looked at, judged and acted on (no address, no name) | `incidents.jsonl` |
| What the model's measurement found: the level and counts, nothing the model wrote | `score.json` |
| The day of the last digest, and the online period of the last catch-up | `digest.json` |

The token and the API key are in none of the agent's files: the service gets both when it starts, in memory.

The agent's log is the journal (`journalctl -u swirlagent`): one line per event, never a secret.

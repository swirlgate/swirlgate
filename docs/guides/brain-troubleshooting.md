# The brain: limits, checks and what is kept where

Something looks wrong, or you want to know what this version does not do: the known limits, the checks, and the files. The other pages are listed in [the map of the guide](brain.md#the-pages).

## Known limits

What this version does not do, or does in a way you may not expect. Each is described in full in the section named.

- **Failed logins alone in `management` are not isolated.** The model sees no MACs there, so an incident of failed
  SSH logins alone is raised to defense by its verdict but not isolated: the message asks a person to isolate the
  device. Alerts get the second look in defense and are isolated
  ([What the brain does in an attack](brain-defense.md#what-the-brain-does-in-an-attack-in-order)).
- **`management` reacts later than the other modes.** It polls every `poll_management` seconds (30 by default) and
  acts only once a verdict or a rule has raised the mode.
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
- **The fallback rule without a model needs a severe alert and breadth.** It acts on `ids.severe`
  together with `ids.spread` or `zeek.scan` only: a later scan alone from the same host does not make it act (the rule for attacks
  on protected hosts still covers a scan of a protected host).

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

1. **Add-ons → Brain**: is it **Online**? *Offline* is a switch, yours or the daily window's. For *Silent*, the message
   you were sent says what is wrong with the service ([The heartbeat and "silent"](brain-running.md#the-heartbeat-and-silent)).
2. The **Model** row on the same page: without a model that answers, the brain checks and reports, and acts by its fixed rules only.
3. The **Permissions**: a mode with no group ticked grants nothing.
4. `sudo swirlagent status` for the last problem in full, and `sudo swirlgate doctor`
   ([what it finds](#what-brain-agent-finds)).

**A damaged incident book:** when `/var/lib/swirlagent/incidents.json` cannot be read, or some of its incidents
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
| The brain's reports (the newest 200) | the console's database, shown on **Add-ons → Brain** |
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
| The day of the last digest, and the online period of the last catch-up | `digest.json` |

The token and the API key are in none of the agent's files: the service gets both when it starts, in memory.

The agent's log is the journal (`journalctl -u swirlagent`): one line per event, never a secret.

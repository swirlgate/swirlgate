# The brain

**Install the AI add-on first.** The brain needs the **AI** add-on, which is off on a new box.
Install it on **Add-ons** (see [Add-ons](addons.md#ai)); until then the **Brain** pages only say that it is missing,
the `swirlgate brain` commands refuse and a configuration with `[brain]` is refused.

The **brain** is an agent that runs on this box. It looks the firewall over, watches it
through the box's MCP endpoint, tells you what it sees and — inside limits you set — helps defend the
network. It thinks with a model you choose, which runs on another machine.

This is the entry page of the brain guide: what the brain is and is not, and a map of the pages that follow it.
[The brain: overview](brain-overview.md) is the short version.

## What the brain is, and is not

- **The firewall is complete without it.** Nothing in the packet path, the console, doctor or the
  [notifications](notifications.md) needs a brain. While it is switched off, only **Add-ons** and the
  **Brain** menu speak of one.
- **The agent is an untrusted client.** Every limit is enforced by the firewall: which tools
  exist for it, what arguments they take, which addresses it may never touch. Nothing depends on
  what the agent is told to do.
- **It uses the door that already exists.** The brain talks to `/mcp` like any
  [MCP client](mcp.md), with a credential of its own kind that works only on this box. There is no second API.
- **It is shut in.** The agent's process can open none of the firewall's files: not the configuration, not a secret, not a
  log. It learns what the console answers it, and [your permissions](brain-permissions.md#the-groups) decide what that is.
  It holds none of your notification secrets, and can connect to nothing but the console and your model
  ([Hardening](../explanation/hardening.md#in-place-the-agent-on-the-box)).
- **It sees and cuts only what passes through the firewall.** On a flat network (one switch or access point
  behind one port of the box) an infected device can scan and reach its neighbours without the brain seeing
  it, and an isolation does not stop that: split the network into separate networks or VLANs, or use the box's
  own ports, if you want the box between your devices ([What isolation can and cannot
  cut](firewall.md#what-isolation-can-and-cannot-cut)). It sees network behaviour, not what is on a device's
  disk.

## The pages

The guide follows a brain from the first switch to everyday use. Read the pages in this order the first time; later,
go straight to the one whose question you have.

| Page | The question it answers |
|---|---|
| [Switch it on, update it, switch it off](brain-install.md) | How do I put the brain on the box, what does that install, and how do I take it away again? |
| [The model](brain-model.md) | Which model does it think with, where does it run, what leaves my network, what does the model do, and what may its verdict decide? |
| [Modes, permissions and limits](brain-permissions.md) | What may the brain see and do? The groups and the three modes, who changes the mode, the six tools that change something and their limits, and the logs of a triggered device. |
| [Online, offline and the first checkup](brain-running.md) | Is the brain up? The heartbeat and "silent", the online/offline switch, the daily window, waking the model's machine, the first checkup. |
| [Reports, messages and how to undo an action](brain-messages.md) | My phone just buzzed: what does it mean and what do I do? The reports, the message budgets, *NOT isolated*, releasing an action. |
| [What it watches, signals and incidents](brain-monitoring.md) | What does it notice? The polling, the signals and their thresholds, incidents, verdicts, how long an incident took, and when the mode changes by itself. |
| [Defense, testers and protected hosts](brain-defense.md) | What does it do in an attack, with and without a model, why is a device held before the model looked, what do its three actions cut, and what do testers and protected hosts change? |
| [Testers and protected hosts](brain-testers.md) | Which hosts may test my network, which must never be cut off, and what does the brain do when a protected host attacks or is attacked? |
| [Limits, checks and what is kept where](brain-troubleshooting.md) | Something looks wrong: the known limits, the checks, a model that stays at `judges`, the files. |

Three more pages explain how it works inside, for the reader who wants every rule:
[how an action is carried out](../explanation/brain-actions.md), [old and new evidence](../explanation/brain-evidence.md) and
[how alerts are read and repeats counted](../explanation/brain-signals.md).

- **Setting a brain up for the first time:** switch it on, the model, then online, offline and the first checkup.
- **A message just reached your phone:** reports and messages.
- **Deciding what the brain may do and how it judges:** modes and permissions, the model, what it watches, defense, testers and protected hosts.
- **Something looks wrong:** limits, checks and what is kept where.

The brain's settings are in the
[configuration reference](../reference/configuration.md#brain), its commands in the
[command line reference](../reference/cli.md#the-agents-command-line) and its health checks in the
[doctor reference](../reference/doctor.md#brain-agent).

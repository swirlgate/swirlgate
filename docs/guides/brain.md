# The brain

**Install the AI add-on first.** The brain is part of the **AI** add-on, which is off on a new box.
Install it on **Add-ons** (see [Add-ons](addons.md#ai)); until then there is no Brain page,
`POST /brain/pair` answers 404, the `swirlgate brain` commands refuse and a configuration with `[brain]`
is refused.

A **brain** is a second box that runs swirlgate's agent. It looks this firewall over, watches it
through the box's MCP endpoint, tells you what it sees and — inside limits you set — helps defend the
network.

This is the entry page of the brain guide: what the brain is and is not, and a map of the pages that follow it.
[The brain: overview](brain-overview.md) is the short version.

![Add-ons → Brain: a paired brain, online, in monitoring](../images/console/brain.png#gh-light-mode-only)
![Add-ons → Brain: a paired brain, online, in monitoring](../images/console/brain-dark.png#gh-dark-mode-only)

## What the brain is, and is not

- **The firewall is complete without it.** Nothing in the packet path, the console, doctor or the
  [notifications](notifications.md) needs a brain. With the AI add-on off nothing mentions one; with it on and no brain paired,
  **Add-ons → Brain** is the only page that does.
- **The agent is an untrusted client.** Every limit is enforced here, by the firewall: which tools
  exist for it, what arguments they take, which addresses it may never touch. Nothing depends on
  what the agent is told to do.
- **It uses the door that already exists.** The brain talks to `/mcp` like any
  [MCP client](mcp.md), with a credential of its own kind. There is no second API.
- It does not hold your notification secrets, does not change the configuration, and has no shell
  on this box.
- **It sees and cuts only what passes through the firewall.** On a flat network (one switch or access point
  behind one port of the box) an infected device can scan and reach its neighbours without the brain seeing
  it, and an isolation does not stop that: split the network into separate networks or VLANs, or use the box's
  own ports, if you want the box between your devices ([What isolation can and cannot
  cut](firewall.md#what-isolation-can-and-cannot-cut)). It sees network behaviour, not what is on a device's
  disk.

## The pages

The guide follows a brain from first connection to everyday use. Read the pages in this order the first time; later,
go straight to the one whose question you have.

| Page | The question it answers |
|---|---|
| [The link, the clock and the updates](brain-link.md) | How is the brain connected to the firewall? A `direct` or a `lan` link, setting it up, moving between them, the brain's clock and its updates. |
| [Install, pair and remove the agent](brain-install.md) | How do I put the agent on the brain box, pair it, and take it away again? |
| [Online, offline and the first checkup](brain-running.md) | Is the brain up? The heartbeat and "silent", the online/offline switch, the daily window, Wake-on-LAN, the first checkup. |
| [Reports, messages and how to undo an action](brain-messages.md) | My phone just buzzed: what does it mean and what do I do? The reports, the message budgets, *NOT isolated*, releasing an action. |
| [Modes, permissions and limits](brain-permissions.md) | What may the brain see and do? The groups and the three modes, who changes the mode, the four tools that change something and their limits. |
| [The model](brain-model.md) | Which model does it think with, where does it run, what leaves my network, and what does the model do? |
| [What it watches, signals and incidents](brain-monitoring.md) | What does it notice? The polling, the signals and their thresholds, incidents, verdicts, and when the mode changes by itself. |
| [Defense, testers and protected hosts](brain-defense.md) | What does it do in an attack, with and without a model, and what do testers and protected hosts change? |
| [Limits, checks and what is kept where](brain-troubleshooting.md) | Something looks wrong: the known limits, the brain box's doctor, the files each box keeps. |

- **Setting a brain up for the first time:** the link, then install and pair, then online, offline and the first checkup.
- **A message just reached your phone:** reports and messages.
- **Deciding what the brain may do and how it judges:** modes and permissions, the model, what it watches, defense.
- **Something looks wrong:** limits, checks and what is kept where.

The brain's settings are in the
[configuration reference](../reference/configuration.md#brain), its commands in the
[command line reference](../reference/cli.md#the-agents-command-line) and the checks of the brain box in the
[agent doctor reference](../reference/doctor.md#brain-agent).

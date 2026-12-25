# The brain: switch it on, update it, switch it off

How do I put the brain on the box, what does that install, how is it kept current, and how do I take it away again? The other pages are listed in [the map of the guide](brain.md#the-pages).

## Before you switch it on

Three things have to be in place. The Brain page says which one is missing.

1. **The AI add-on.** Install it on **Add-ons** ([Add-ons: AI](addons.md#ai)). Until then there is no Brain page.
2. **The brain's settings, applied.** On **Add-ons → Brain**, tick the [permissions](brain-permissions.md#modes-and-permissions)
   of each mode, and set a [model](brain-model.md#choosing-a-model) if you have one. Then **Changes → Apply** and **Confirm**. A
   mode with no group ticked grants nothing: a brain switched on without permissions reads nothing at its first checkup.
3. **A package source.** The agent is a package, `swirlagent`, and it comes from the same source this box takes
   `swirlgate` from. A box installed from a `.deb` file has no such source: [add it](updates.md#where-swirlgate-itself-comes-from) first.

Fill in `[actions] protected` before you tick `block` or `isolate` for any mode
([your safety net](brain-overview.md#your-safety-net)).

The agent asks little of the box: its code loaded takes about 40 MB of memory. How big the box has to be is decided by
Suricata and Zeek ([Hardware](../explanation/hardware.md)).

## Switching it on

On **Add-ons → Brain**, an admin presses **Switch the brain on**. That takes a minute or two and does three things:

1. **It installs the agent**, at the version your package source offers.
2. **It pairs the agent with the console.** There is no code to type and no address to enter: the box makes a token,
   keeps it where only root can read it, and hands it to the agent's service. A `brain` [notification](notifications.md) (`warn`)
   and an audit row (`brain.pair`) say that a brain was paired; if that was not you, switch it off and look at who can
   sign in.
3. **It starts the service** `swirlagent.service`, which starts with every boot from then on.

The page then shows **Starting…**, and **Online** after the agent's first heartbeat. The
[first checkup](brain-running.md#the-first-checkup) follows at once, the urgent things first.

From a shell on the box, `sudo swirlgate priv addon-install brain` does the same.

**When a step fails**, the ones before it are undone and the message names the step. It is refused before anything is
installed when the AI add-on is missing, when the applied configuration has no `[brain]`, when no package source of
this box offers `swirlgate`, and when another source also offers a package named `swirlagent`: the agent is taken from the
source swirlgate comes from and from nowhere else.

### What is on the box then

The agent is one process with a user of its own, `swirlagent`. It reads text an attacker chooses, so the box treats it
as if it had already been taken over:

- it accepts no connection, and it can open two: to the console, over a socket on the box, and to
  [your model's address and port](brain-model.md#where-the-agent-may-connect);
- it sees none of the firewall's files: not the configuration, not the secrets, not the logs;
- it has fixed limits: 256 MB of memory, half a processor core, and 64 MB of disk in a file system of its own. When the
  box runs out of memory, the agent is the first process to be ended.

[Hardening](../explanation/hardening.md#in-place-the-agent-on-the-box) has every line of it and what it does not cover.

### Looking at it from a shell

```
sudo swirlagent status
```

prints the service's state, when the last heartbeat was answered, the firewall's mode, whether the brain is online,
whether the model answers, and the last problem in full. A line marked *as of HH:MM, not connected* is the last answer
the agent had, not the state of now. The command never prints the token. Members of the group `swirlagent` can run it
without `sudo` (`sudo adduser <you> swirlagent`, from your next login).

The agent's log is in the journal (`journalctl -u swirlagent`): one line per event, never a secret. Every command is in the
[command line reference](../reference/cli.md#the-agents-command-line).

**When the console refuses the agent**, its log says `refused kind=token` once, and it tries again after 15, 30, then
every 60 seconds. The usual reason is that `[brain]` left the applied configuration: apply it again and the agent goes
on by itself, with the same pairing. While `[brain]` is gone the agent sends no heartbeats the console accepts, so you
are told that the brain is silent.

## Updates

`swirlgate` and `swirlagent` are two packages and they update separately. **System → Updates** lists `swirlagent` when your
source has a newer one and upgrades it like any other package of the box. Neither upgrade waits for the other, and
neither is blocked by it.

The two versions may differ. Each side ignores what it does not know from the other, so a newer firewall works with an older
agent and the other way round; a fix is in effect once the side it was made for has it. `swirlgate doctor`
([`brain-agent`](../reference/doctor.md#brain-agent)) names both versions.

## <a id="removing-it"></a>Switching it off

**Switch the brain off** on **Add-ons → Brain** stops the agent, ends its pairing and removes its package. The token stops
working at once. It is audited (`brain.unpair`) and you are notified. From a shell, `sudo swirlgate addon-remove brain` does
the same.

What stays:

- **Your settings.** `[brain]` stays in the configuration, so you can switch the brain on again as it was. To remove it, take
  the section out and apply.
- **The reports and the audit rows**, as history.
- **Timed actions the brain started.** They end at their own time; release them on **Firewall → Actions** if you want them gone
  now.
- **The agent's own records** in `/var/lib/swirlagent`: its incident book and the day of its last digest. To delete them
  too, remove the brain on the **Add-ons** page and tick *Delete its data*.

Each time the brain is switched on it gets a new token, and the mode starts at `management`.

To give the brain a rest without removing anything, switch it **offline** instead
([Online and offline](brain-running.md#online-and-offline)).

## After restoring a backup

The brain's token is not in a [backup](backup.md), so a restored box has your settings and the reports but no agent that the
console accepts. **Switch the brain off and on once** on **Add-ons → Brain**: that makes a new pairing. The model's API key is
in the backup and needs nothing.

## If you ran the agent on another machine

Version 0.0.64 and earlier ran the agent on a second machine. The upgrade ends that pairing, and nothing is carried over from
that machine: switch the brain on here as described above, then take the agent off the other machine, there:

```
sudo apt purge swirlagent
```

On a machine without swirlgate the package does nothing. The [release note](../releases/0.0.65.md) lists the settings to
look at after the upgrade, the model's address first.

# How timed actions hold

How the box counts the time of a [timed action](../guides/firewall.md#timed-actions) when its clock is wrong or it was switched
off, and which tables of the kernel enforce an isolation.

## How the time is kept

The time left is counted on the box's own steady clock (its uptime), not on the date and time it shows. It is the
clock the kernel's own timeouts run on, which stands still while the box is suspended, so the ledger and the kernel's
set cannot drift apart over a suspend.

At every look at the list (an add, a release, a look every minute while an action runs, one more when the box stops,
which the shutdown itself triggers by stopping the unit that put the actions back at boot, and the hourly check) the
seconds each action has left are written down, and later what has passed since is taken from the uptime of the same
boot. A clock that is set wrong for a while and then corrected, in either direction, therefore ends nothing early and
keeps nothing alive.

At boot an action comes back with the time it had left at the last look, whatever the clock shows: after a clean
shutdown nothing that had ended comes back, and after a power cut an action has the time the box was off, plus up to a
minute since the last look, more than it would have had until the first look at which the clock is set. The count runs
again from the moment the actions are put back (the first look of a boot is made then).

The time the box was switched off counts too, once the clock can be believed: at the first look of the boot at which
the clock has been set by a time source (the look every minute, or the one made as the box stops), the time since the
last look before the shutdown that nothing counted is taken off each action that was running then, once, and an action
whose time is used up ends.

If the clock had not been set by a time source at that last look, or is not set in this boot (no uplink, so no time
source is reachable), nothing is taken off and the action lasts longer, never shorter: by the whole time the box was
down, a plain reboot's ten to twenty seconds included.

The same holds when the clock of the last looks cannot be believed: a look counts only if a time source had set the
clock at it and at the look before it in the same boot, and the clock moved like the box's steady clock between them
(within 5 seconds). So a boot with a single look takes nothing off.

Two looks that both showed a synchronised clock and disagree mean the clock was set by hand, or jumped with its host,
while it still showed as synchronised: it is wrong from then on and agrees with itself, so none of that boot's looks
is carried, whatever comes later, and the action lasts longer. A time source that corrects a wrong clock after boot
(the earlier look was not synchronised) is the ordinary case and spoils nothing. A clock a time source has set to a
wrong time is not defended against.

An action whose end a look saw stays ended whatever the clock says. The look is filed under the action's number *and*
its start time, so a record about an earlier action 1 (a database that was made again, an action taken back after nft
refused it) is never read as another action 1.

`swirlgate action list`, the Actions page, the brain's tools and `swirlgate doctor` read the running actions and the
time they have left the same way the reload does, so a box that boots with its clock in the past does not list an
ended action as running for years.

Until a look has named an action, `swirlgate action list` writes its time as `up to 28m41s left`: the most it can have
(what its own end on the box's clock leaves, at most its whole length), not a count.

When the box boots, the sets are empty and the kernel has nothing to say, so an action no look names is put back with
what its own dates leave (its end on the date and time the box shows now, at most its length), and not at all when
that date says it is over; an action a look names comes back with the time it had left then, as before. The next look
takes the kernel's time from there. The time each look writes down keeps its fraction of a second, so the list does
not run ahead of the kernel's own timeout over the minutes an action lasts.

An action that the look's record does not name (the record was lost, is unreadable or belongs to another action) shows
its whole length, never more: neither the date and time nor another row's date is believed about it, so a row dated in
the future (made while the clock was set ahead, or the clock was set back since) changes nothing about any other row,
and an action you start while the clock is wrong counts down from its own start like any other. No look ends it.

The kernel is asked instead: the look every minute asks it when (and only when) such an action is running, the
package's upgrade makes one look as soon as the new code is in place (an action an older version started has no
record), and the hourly check asks it too. An element its set holds gives the action the time the kernel says it has
left, and an action whose element the set no longer holds (or whose target a newer action owns) is over.

`swirlgate doctor` does not excuse the missing address of such an action as "just started": it reports it.

`swirlgate action release` lifts what the kernel's set still holds, whatever the ledger counts, unless a running
action of the same target owns the element; it answers "already ended by itself" only when the set has let go as well.

## How an isolation is enforced

The routing firewall (`table inet swirlgate`) drops what an isolated or quarantined MAC sends. What goes *to* it is
dropped where the frame is finished and its destination MAC is known: on a network that bridges two or more of the
box's ports, in a second table (`table bridge swirlgate`), which also drops traffic between the bridged ports in both
directions; on a network on one port (or VLAN), in an `egress` chain of that port (`table netdev swirlgate`).

The egress chains are loaded with the ruleset: an apply that changes the ruleset replaces it, puts every chain back
and refills the isolation and block-feed sets in one step, so there is no moment with the new ruleset and without
them; and they are loaded when a network device appears or is renamed (a udev rule), before the network brings the
link up.

A device that goes away while that step is being loaded (a VLAN deleted during an apply) makes the kernel refuse the
whole step, which changes nothing: the box looks again and loads it again without that device, up to four times. Only
a refusal for another reason (or a device that keeps coming and going) loads it in parts, and even then the new
ruleset never comes up with empty sets: the ruleset with every refilled set first, the egress chains a few
milliseconds after. The apply then answers `reload failed: … loaded in steps` and the change stays waiting for
confirmation, so you see it.

If the console's database cannot be read at that moment (another program holds it, or it is damaged), the sets keep
the isolations and blocks the kernel held, with the time each had left, and the apply fails and says so; the hourly
doctor watch loads the ledger into the sets again once it can be read and tells you.

An apply that changes nothing in the ruleset leaves the chains and their record alone.

A chain is tied to the device itself, not to its name: when a device goes away (a VLAN or a USB NIC removed, a virtual
device made again) the kernel keeps its chain without a device and does not tie it to a new device of the same name,
so the udev rule makes that chain again for the new device. A renamed device keeps its chain until a new device takes
its old name; then the chain moves to the new one, and the renamed device (no network of the configuration any more:
no address, no route) has none.

Whatever starts, releases or restores an isolation writes every table in one step; `swirlgate doctor` (`actions-sync`)
fails if they ever disagree, if the sets differ from the ledger of running actions (or the ledger cannot be read), or
if a port of a single-port network has no egress chain or one that is not bound to that very device (it names the
device; `sudo python3 -m swirlgate.egress attach` makes the chain again), and the hourly doctor watch tells you when
that check starts failing. There is no minute-by-minute repair behind it on purpose: a repair that ran silently would
hide why the udev rule did not do its job.

## At boot

At boot the running actions are back in their sets before the network brings up a bridge or a link (the ruleset and
the ledger both load before `network-pre.target`), so an isolated device is never forwarded for a moment after a
reboot. The box may boot with its clock far in the past (no battery, no time sync yet), so the ledger keeps the time
each running action had left at the last look ([above](#how-the-time-is-kept)): an action that had ended is never put back, and one that
was still running comes back for the time it had left then, at most. On a boot that could not use the config in `/etc`
(the [boot fallback](../guides/updates-config.md#what-the-boot-does-with-a-config-it-cannot-read)) the ruleset is locked until the fallback config is
activated, which loads the sets from the ledger in the same step: the running actions are in force there too. The
first look of the boot is made right after that step, so `swirlgate action list` counts down from the start of that
boot and agrees with the kernel's sets. When the box is locked (no config could be activated, nothing is enforced),
`swirlgate action list` says so in its first line: the actions are not in force until the box is repaired, and the
time shown is what will be put back.

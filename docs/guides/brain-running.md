# The brain: online, offline and the first checkup

Is the brain up, how do I switch it online and offline, what does "silent" mean, and what does it tell me first? The other pages are listed in [the map of the guide](brain.md#the-pages).

## The heartbeat and "silent"

The agent calls `heartbeat` every 15 seconds (once a minute while the brain is switched offline), with its version and whether its model answers. The
page shows the last one. `swirlgate-brain-watch.timer` looks every minute; with **no heartbeat for
90 seconds** the brain is **silent**:

- one `brain` notification, severity `urgent`: *The brain is silent since HH:MM*, and an audit row
  `brain.silent`;
- when heartbeats come back, one `info` message: *The brain is back* — never one message per minute
  in between.

**The message says what is wrong with the agent's service**, as the box finds it at that moment, and the command to run
next:

| What the message says of the service | What to do |
|---|---|
| it failed and systemd has given up starting it | read why with `journalctl -u swirlagent -n 50`, then `sudo systemctl restart swirlagent.service` |
| it is started again and again | the same journal says why |
| it was stopped | `sudo systemctl start swirlagent.service` |
| it is masked | `sudo systemctl unmask swirlagent.service`, then start it |
| it is not on this box | install the agent again under **Add-ons** |
| it runs but does not reach the console | `systemctl status swirlgate-web`, and the agent's journal |

The commands in the message are printed without `sudo`. Those that start, restart or unmask need it, as in the table.

**An agent that hangs is started again by itself.** It tells systemd after each pass of its loop that it is alive; after three
minutes without a word systemd ends it and starts it again. An agent that keeps ending is started thirty times in ten
minutes at most, and then stays *failed* until you restart it, switch the brain on again or reboot the box.

The watch does not need the console to be up. It does need the box: when the whole box hangs, its hardware watchdog, if it has
one, restarts it ([When the box hangs](notifications.md#when-the-box-hangs)).

Silent changes nothing about the firewall's rules: running actions keep their time, and nothing new is done until the
brain is back. A brain you switched offline is never silent (see [Online and offline](#online-and-offline)).

**After a restart of the box** (a power cut, say) the agent starts by itself, waits for its model and goes on: the
pairing and the incident book are kept, and nothing old is acted on again.

## Online and offline

The agent is always on this box, but the machine its model runs on may not be: a machine with a GPU is rarely on all
day. So the brain has a switch: **online** or **offline**. It is runtime state, like the mode — one click, one
audit row (`brain.online` / `brain.offline`), nothing staged, nothing to apply.

**Offline** the firewall behaves as if there were no brain:

- the pairing stays, but the brain's token answers only `heartbeat` (which says `offline`): `tools/list`
  shows that one tool, and any other call is refused with *the brain is offline* and audited as
  `brain.refused`, at most once a minute;
- the mode goes down to `management` (its own `brain.mode` row, no message) and stays there: the mode
  buttons are disabled, and neither you nor the brain can raise it;
- no *silent* alarm. The agent stays on the box and sends a slow heartbeat, which the page says;
- timed actions that are running keep their time: offline does not release them, they end by themselves.

The firewall works fully either way.

**Online** is a fresh start: the state is **Starting…** until the first
heartbeat, which comes within a minute or so, then **Online**; the agent does its [first checkup](#the-first-checkup) again and works with the
groups of its mode until it is switched offline. An agent that sends no heartbeat within 90 seconds of the switch is
silent, with the urgent message above.

**The model has its own time to come up.** Its machine may have to start and load it first. The page's **Model** row says
*waiting for it* for `[brain] start_minutes` (1 to 60, default 15) after the switch. If it has not answered by then you get one
`warn` message, *The model did not come up*, which names the address and says whether a Wake-on-LAN packet was sent. The brain
works on without it, as [`fallback`](brain-defense.md#when-the-model-does-not-answer) says. A model that answered and goes
away later brings no message of its own; the page shows *does not answer*.

### The switch

- **Brain → Status**: the state as a badge (Online, Starting…, Silent, Offline) with since when and by
  whom, and one button for an admin, **Switch online** / **Switch offline**. A viewer sees the state.
  An admin may switch at any time, also in defense.
- **The command line**, as root, for a cron job or a home-automation call over SSH:

  ```
  sudo swirlgate brain offline
  sudo swirlgate brain online
  sudo swirlgate brain status
  ```

  `status` prints one line: the state, since when and by whom (a silent brain: since its last heartbeat, and
  no one, since nobody switched it silent), the mode, the last heartbeat and whether the model answers. The CLI's
  switches are audited as `cli`.

Switching by hand sends no notification (you know).

### A daily window

`[brain] window = "07:00-08:30"` switches the brain online at the start and offline at the end, every day,
in this box's local time; a window may cross midnight (`"23:30-00:15"`) and is at least 15 minutes long.
Set it in the form on **Brain → Schedule** (staged and applied like any setting); the page shows
the next edge. Each edge sends one `info` message (*The brain is online* / *offline*) and is audited with
the actor `swirlgate`.

- Each edge is applied once. A switch by hand inside the window holds until the next edge.
- If the firewall was off across an edge, it applies the side it is on when it comes back, once.
- At the end, a running **defense** is not cut short: the brain goes offline on the first minute after
  defense ended (its clock ran out, or the brain or you lowered the mode).

### Wake-on-LAN

The firewall can wake the machine the model runs on. Put the MAC address of that machine's network card in the
form on **Brain → Schedule**, or in the file:

```toml
[brain]
wake_mac = "02:00:00:00:00:01"
start_minutes = 15                 # how long the model may take to answer after the switch (the default)
```

The firewall sends that card a Wake-on-LAN packet each time the brain is switched online: by hand, from the command line or at
the window's start. The packet goes out on the network the model's address is in, so `[brain.model] url` has to hold the
IPv4 address of a machine in one of this box's own networks. With a host name, a hosted model or no model a new
configuration with `wake_mac` is refused, and the message says why. Each packet is audited as `brain.wake`.

For the packet to wake the machine:

- turn on Wake-on-LAN (often *Power On By PCI-E* or *Wake on LAN*) in its BIOS or UEFI, and turn off
  *deep sleep* / *ErP* modes that cut the card's power;
- turn it on in the network card too, and keep it on across reboots: `ethtool -s <nic> wol g` (on Debian a
  `.link` file with `WakeOnLan=magic` in `/etc/systemd/network/` does it for good);
- use a cable: Wake-on-LAN over Wi-Fi rarely works.

The firewall **never powers that machine off**: that would be power over another machine. Shut it down there, or with a
timer of its own, when you switch the brain offline.

### What the agent does

The agent reads the switch from every heartbeat's answer.

- **Offline**, it does nothing but a slow heartbeat, once a minute instead of every 15 seconds. No checkup, no monitoring, no digest and no model call. Work that was
  already running when you switched it offline is left to end; the firewall refuses its next tool. The model
  settings it had stay in memory.
- **Online** is a fresh start, in this order, each step after the one before it has ended (well or not):
  the model settings and the model's check, then the [first checkup](#the-first-checkup), then the
  **catch-up digest** below, then the usual schedule. Monitoring waits only for the model's check (so it
  knows whether there is a model), not for the checkup and the catch-up digest: those are model calls that
  can take minutes, and the firewall is watched meanwhile.

    When the model's check fails (a model server that
  was just woken is often still loading), the agent asks again every 15 seconds for up to **4
  minutes** before it goes on with the digest without the model; monitoring does not wait for that, and neither
  does the first checkup: its findings need no model, so it goes out after the model's first try, as the plain
  checkup. When the model answers within those 4 minutes and the plain checkup had something to explain (a warning
  or more), it is made once more, with the model's summary and first step: two checkup reports for that start.

    Restarting the agent while
  the brain is online counts as a fresh start too, with two differences: the catch-up digest is not sent again
  for the same online period, and what it already judged is not news.
  The incidents it keeps ([What you receive](brain-messages.md#what-you-receive)) are not triaged or notified again unless their evidence grows, and a restart
  during defense goes on with defense's own clock (when it began, when it was last renewed) when the agent was
  down for less than a renewal period (15 minutes); after a longer stop that clock starts again.

- Its log has one line per change, `offline` or `online` with since when, never one per heartbeat.
- `swirlagent status` says it in one line: *Firewall says: online since 07:00*, or *offline since 08:30
  (switched off on the firewall — nothing to fix here)*. With `sudo` or as a member of the group `swirlagent` it also shows the
  [time to action](brain-monitoring.md#time-to-action) of the last 24 hours and 7 days.

**The catch-up digest.** Once per online period (also across restarts of the agent: which period it has
dealt with is kept in `digest.json`), when the brain was offline before, a model is set and
it is not known to be down, the model writes a [digest](brain-model.md#what-the-model-does-and-does-not-do) of the
time the brain was away: what needs you now first, then what happened meanwhile.

The agent hands it the
exact away period (from, until, minutes) and the timed actions with their times (which run until when, which
ended and how), and asks it to describe the present only from evidence newer than the newest action: an alert
or scan window reaches back past an isolation, and what it shows from before is history, not *still attacking*.

It is a `digest`
report like the daily one, and a `warn` or `urgent` one is also sent to you — **only when the break holds something
you have not been told**: before asking, the agent reads the firewall's alerts since the brain went offline and
Zeek's scans, and calls it news only when a severity-1 or 2 rule (not one of an informational or policy class, as for incidents: [A rule's class weighs too](brain-monitoring.md#a-rules-class-weighs-too)), a CrowdSec ban of its own made since then, or a
scan over the `zeek.scan` thresholds involves an inside host that is not the host of an incident already told to
you (a verdict you were sent, a rule's message, an action).

Otherwise the digest is a report only, whatever
severity the model gives, and its packet says `quiet` and lists those incidents (`already_told`): a scan you had
already been sent does not come back as *NEEDS YOU NOW*, and a three-minute break with nothing in it sends nothing.

A quiet catch-up within 10 minutes of the previous catch-up is not made at all (no model call, no report), so
switching the brain offline and online again and again does not use the hour's reports on "nothing new". A catch-up whose
model gave no answer made no digest, so it does not hold the next one back.

When the firewall cannot be read at all, the catch-up is sent as before. A quiet catch-up never counts as the
day's digest. It counts as that day's digest
only when it comes in the `digest_hour` itself and its message reached you: a catch-up after midnight (an agent
start, the brain switched online) leaves the day's digest to come at its hour as usual.

The firewall's alerts can only be read **24 hours
back**: after a longer absence the digest says that the time before is not covered.

## The first checkup

The moment the brain is switched on and its first heartbeat is answered, it looks the firewall over and tells you
what it found, **the urgent things first**. This is a fixed list of rules, not a model: it works before any
model is configured, and the same box always gets the same answer. It needs the groups `health` and
`alerts` (and `notify`, to be told by message); a group that is not ticked is not a failure, the checkup says
*Could not read backups* (or whichever) as a note and goes on with the rest.

| Reported as | When |
|---|---|
| **Urgent** | a doctor check **fails** · an uplink has a link but no address or no default route · a swirlgate unit or an enabled add-on has **failed** · a filesystem is **95 %** full or more · an OS rollback is staged and not yet booted |
| **Warning** | a doctor check warns · security updates are pending (7 days or more, when the firewall says how long; otherwise any) · a reboot is needed · no backup is configured, or the newest is **older than 3 days**, or the last run failed · a filesystem is **85 %** full or more · memory is **90 %** used or more · a temperature is **85 °C** or more · a unit keeps restarting |
| **Note** | other updates are pending · timed actions are running (how many) · the brain is not in management mode (since when, and why) |

It runs once after the first answered heartbeat of every start of the agent (so right after it is switched on), then
every 6 hours, and whenever you run it by hand:

```
sudo swirlagent checkup
```

which prints the findings, urgent first, and exits **0** (nothing, or notes only), **1** (a warning), **2**
(something urgent) or **3** (it could not run: the brain is not switched on, the console does not answer, or the
firewall refused every read, as it does while the brain is switched offline: *The firewall refused the reads:
&lt;why&gt;. Nothing was told, and the last checkup's findings are kept.*). It needs `sudo` because it uses the agent's token, and the agent's service has to be running. `--no-send` only prints. Its last
line says what really reached the firewall: *Told the firewall (report, notification)*, or what was *not taken*.

A doctor warning you have [accepted](../explanation/hardening.md#in-place-accepted-warnings) on the firewall is not a finding: it is
left out of the list, of what the model reads (so it is never "Do this first"), of the notification and of the
"Resolved" line, and the daily digest names it once as accepted, with who accepted it and when. When the acceptance
is withdrawn, or the check finds something else and so warns again, it is a new finding like any other. A failing
check is never accepted.

What you get:

- **A report** on **Brain → Reports**, every time: *Checkup: 1 urgent, 3 warnings*, with one line
  per finding and what to do about it. The report also lists, once, what was found last time and is gone
  (*Resolved since the last checkup*). Something that could not be read this time (*Could not read …*) is not
  resolved: what it showed last time stays open (*Not read this time, so still open from the last checkup*) and
  is not announced as new when it can be read again. A checkup in which every read was refused tells nothing
  and changes nothing. A run of the agent's own schedule (not `swirlagent checkup`, which always reports) that finds
  nothing new and nothing resolved within 10 minutes of the last one reports nothing, so a brain switched offline
  and online again and again does not use the hour's 30 reports on the same checkup.
- **One notification** through your [channels](notifications.md), only for findings that are **new** since the
  last checkup (a known one that got worse counts as new), urgent first, at the worst new severity;
  nothing when nothing is new. The first checkup after the brain is switched on counts everything as new, so you hear at once
  what is wrong with the box. Resolved findings are never announced by message.

The agent remembers the last checkup in `/var/lib/swirlagent/checkup.json` (finding codes, severities and
titles, no details, and the model's last *Do this first* with a hash of the findings it was given for); a missing or damaged file just means "first
checkup". Text that a device or a person chose (the reason for a mode, say) is only ever in a finding's
detail, fenced as untrusted, never in its title.

Acting on a finding is not part of the checkup. With a
[model](brain-model.md#what-the-model-does-and-does-not-do) set, a checkup that has a warning also gets a short summary and a
first step after the list, marked as the model's words.

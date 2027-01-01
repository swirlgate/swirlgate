# The brain: overview

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The brain is an **optional agent on this box** that watches the firewall with a model you choose. It tells you
what it sees and, only if you allow it, blocks an address or isolates a device for a limited time.
**Every limit is enforced by the firewall, not by the brain.** The firewall is complete without it.

</div>

This page is the short version. The [full guide](brain.md) is a set of pages with every detail; it opens with a map.

## What it is

- **An agent on the firewall itself**, `swirlagent`: a small package that is on the box only while the brain is switched on.
  It ships no model; you bring one, on another machine of your network or hosted. The model never runs on the firewall.
- **It reads the firewall's own evidence** through the firewall's MCP endpoint, with a credential of its own:
  health and doctor checks, Suricata, Zeek and CrowdSec alerts, the audit trail and, if you grant them, DHCP
  leases, DNS lookups and traffic counters.
- **It writes to Brain → Reports:** a checkup every 6 hours, a daily digest, and a report for every incident.
- **It is an untrusted client.** The firewall decides which tools it has, what arguments they take and which
  devices it may never touch. Nothing depends on what the model is told or says.
- **It is shut in.** Its process can open none of the firewall's files: not the configuration, not a secret, not a log. It
  learns what the console answers it: alerts, checks and, with the permission `config`, the text of the running
  configuration, which holds no password and no key. It can connect to the console and your model and to nothing else ([Hardening](../explanation/hardening.md#in-place-the-agent-on-the-box)).
- **It sees and cuts only what passes through the firewall.** Two devices behind the same switch or access
  point talk to each other without the box.

## What it can do, and what it never can

| It can, if you allow it | It never can, in any mode |
|---|---|
| Block an address for a limited time | Change, stage or apply the configuration |
| Isolate a device for a limited time, or close only its path to one outside address | Install updates or reboot the box |
| Lengthen or release an action it started itself | Touch users, tokens or notification channels |
| Refresh block lists, feeds and update lists | Change its own permissions or limits |
| Send you a message | Release an action a person started |
| Propose noisy Suricata rules to turn off, when you ask | Turn one off: you pick, stage and apply |

Every action it takes **ends by itself** (the kernel removes it when its time is up) and is limited per hour.
You can end any action early on **Firewall → Actions**.

## Three modes

You tick what each mode may do on **Brain → Permissions**. The firewall shows the brain only the
tools of its current mode.

| Mode | For | What the page proposes |
|---|---|---|
| `management` | A normal day: health, backups, updates | look at the box, send messages |
| `monitoring` | A suspicion: closer look | also see devices, DNS lookups and traffic |
| `defense` | An attack | also block and isolate |

The brain may raise its own mode only up to the ceiling you set (`may_enter`). Defense falls back to
monitoring by itself unless it is renewed. A brain that was just switched on starts in `management`.
[Modes and permissions](brain-permissions.md#modes-and-permissions) has the details.

## What happens in an attack

- **The three clearest cases:** an attack on a device you protect, a device that sends severe alerts and also spreads or
  scans, and a device that sends a severe alert at another inside device, or keeps sending them at a host outside for half a minute. A fixed rule isolates the attacking inside device **for five minutes at once, before the model has looked**, in any
  mode. The model's verdict then lengthens that to 30 minutes, lets it run out, or releases the device when it was a false
  alarm; without a verdict it is lengthened. Where a protected device was the target no verdict ends it
  early, you can ([the five-minute hold](brain-defense.md#the-five-minute-hold)).
- **How soon the brain sees it:** a severe alert brings its next look forward to within a few seconds. A scan takes longer: it
  is counted by a timer that runs once a minute, and the brain reads that count every 30 seconds by default
  ([how soon a scan reaches the brain](brain-monitoring.md#how-soon-a-scan-reaches-the-brain)). How long an
  incident really took is [measured](brain-monitoring.md#time-to-action).
- **An attack only the model can judge** (no protected device involved, no spreading pattern, no other inside device as the target, over within half a minute): the brain waits
  for the model's verdict. The model starts with what the firewall knows about the device. It works on one thing at a time, so
  this **can take minutes** (1.5 to 3.5 in tests before the model was given that evidence; not measured since).
- **How much the model may decide** depends on how it did on made-up incidents whose right answer is known. One that does
  poorly only explains, and the rules act alone; only one that does well closes a single path instead of isolating a device
  ([What the model may decide](brain-model.md#what-the-model-may-decide)).
- **Every action is announced at once:** an urgent message says what was blocked or isolated, until when, why,
  and where to release it.
- **When it could not act**, it says so first: *NOT isolated &lt;device&gt;: &lt;why&gt; — a person should
  isolate it*.

## Your safety net

Set these before you allow `block` or `isolate`:

| Setting | What it does |
|---|---|
| `[actions] protected` | Devices the brain must not block or isolate: your admin machine, the NAS, anything that must stay up. List each by its address and its MAC: an address or prefix stops a block, a MAC stops an isolation. |
| `[actions] testers` | Your own scanners: reported, never acted on. |
| `[brain] may_enter` | The highest mode the brain may switch itself to. `monitoring` means a person decides about defense. |
| `[brain] fallback = "notify"` | Nothing is isolated before a verdict; without one you are only told. |

The firewall refuses a protected or tester target itself, whatever the brain asks, by address or by MAC (it ties the two through its leases, `[[host]]` entries and neighbour table).
[Testers and attacks on protected hosts](brain-defense.md#testers-and-attacks-on-protected-hosts) has the rest.

## Where the model runs

What the brain sees goes to the model, so where the model runs is the choice that matters most for your
privacy. The firewall decides by the model URL's host:

| The model runs | What leaves your network |
|---|---|
| on another machine of your network (a private address) | Nothing; it stays on your network. |
| anywhere else, **every host name included** | What the brain sends goes to that provider. The console first shows you what would be sent. |

The firewall's own addresses, `localhost` included, are refused. We recommend a model on your own network: defending the network should not depend on the internet being up.
The strongest place for it is a machine that only serves the model, on a cable of its own to the firewall and in a zone of its own:
no other device can reach that machine, and what the brain is shown never crosses your LAN
([Choosing a model](brain-model.md#choosing-a-model)).

## Setting it up

1. **Install the AI add-on** on **Add-ons**. Until then the **Brain** pages only say that it is missing.
2. **Tick the permissions** on **Brain → Permissions**, **set the model** on **Brain → Model**, then **Changes → Apply** and **Confirm**. The model can wait: without
   one the brain checks and reports, and does not explain. [Choosing a model](brain-model.md#choosing-a-model).
3. **Switch the brain on** on **Brain → Status**. That installs the agent, pairs it with the console and starts it; there is
   no code to type. [Switching it on](brain-install.md#switching-it-on).
4. **Read the first checkup.** It comes right after the switch, urgent things first.
   [The first checkup](brain-running.md#the-first-checkup).
5. **Give the model's key, if it wants one.** The key is not part of the configuration; the model's form takes it
   and stores it on the box as soon as you press the button, the model itself waits for the Apply. A model server
   that asks for a key answers nothing until then, and the brain says *the model did not answer* (it still checks and reports, without words).
   Storing a key restarts the agent, which then has it. [The API key](brain-model.md#the-api-key).
6. **Add a notification channel** on **System → Notifications**, or the brain's messages stay in the console.
   The channel's secret goes in the same form: [Add a channel](notifications.md#add-a-channel).

## Known limits

- **The daily digest is the model's writing.** The model writes it from the firewall's records, without the
  brain's own incident notes. It can describe an isolation the brain declined on purpose as a failure, or
  misstate the state of updates. **The message sent at the time of the incident is the one to trust.**
- **Attacks only the model can judge wait for the model**, which can take minutes. The two clearest cases do not wait.
- **A false alarm can cut a device off until the model has answered**, when a fixed rule held it first; for the full five
  minutes when a protected device was the target. You can release it at once.
- **A connection that is still open is not in the evidence** the model starts with: Zeek logs a connection when it ends.
- **Isolation cuts only what passes the box.** Split devices into separate networks or VLANs, or use the box's
  own ports, if you want the box between them.
- **Notifications go out once a minute**, so an urgent message can wait up to about a minute.
- **`management` reacts later** than the other modes to what the model has to judge.
- **Failed logins alone in `management` are not isolated:** the message asks a person to isolate the device.
- **The brain has one model at a time.** While it finishes one judgement, including a second look at an older
  incident, the next attack that only the model can judge waits (see above).
- **Two devices claiming one address:** the model's quoted words in the first report can name the quiet device
  (the one the address belongs to) as the sender. The brain's own lines in the same report are the ones to
  trust ("NOT isolated …: another device holds the address now"); the quiet device is not acted on. The same
  can happen when a second device takes the address of an isolated one and then misbehaves itself.
- **A verdict that names only a device the incident did not see is not carried out.** The report says
  "Suggested, not done … not a device this incident saw"; the rules still act on their own conditions.
- **A scan below the scan signal's threshold you set is not caught** (by default 10 hosts, or 50 ports of one host, in 10 minutes).
- **An attacker that never stops is isolated again every 30 minutes**, not for longer.
- **Below defense, one step up can come before the brain sees** that the evidence belongs to an isolated
  device. Only 4 entries into defense an hour are told; later ones are in the audit trail only.
- **Without a model, the fallback rule acts on a scan, or on a severe alert together with a spreading pattern, a run or
  a target in another of your networks,** not on one severe alert alone.
- **The brain orders events by the box's clock:** keep NTP on.
- **The model's machine is a device like any other.** The brain can isolate it, and then goes on by its rules without a model.

The [full guide](brain-troubleshooting.md#known-limits) lists every limit of this version.

## Read on

- [The full brain guide](brain.md): the map of its pages.
- [What you see on the phone](brain-messages.md#what-you-see-on-the-phone) · [How to undo it](brain-messages.md#how-to-undo-it)
  · [The limits](brain-permissions.md#the-limits) · [What the model does and does not do](brain-model.md#what-the-model-does-and-does-not-do)

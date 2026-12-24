# The brain: overview

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

The brain is an **optional second box** that watches this firewall with a model you choose. It tells you
what it sees and, only if you allow it, blocks an address or isolates a device for a limited time.
**Every limit is enforced by the firewall, not by the brain.** The firewall is complete without it.

</div>

This page is the short version. The [full guide](brain.md) is a set of pages with every detail; it opens with a map.

![Add-ons → Brain](../images/console/brain.png#gh-light-mode-only)
![Add-ons → Brain](../images/console/brain-dark.png#gh-dark-mode-only)

## What it is

- **A second box** running swirlgate's agent, `swirlagent`: one package for Debian, Ubuntu and Raspberry Pi OS,
  on x86-64 or ARM; a Raspberry Pi 4 is enough ([where the agent runs](brain-install.md#where-the-agent-runs)). It ships no
  model; you bring one, on that machine, on an inference server on your network, or hosted.
- **It reads the firewall's own evidence** through the firewall's MCP endpoint, with a credential of its own:
  health and doctor checks, Suricata, Zeek and CrowdSec alerts, the audit trail and, if you grant them, DHCP
  leases, DNS lookups and traffic counters.
- **It writes to the Brain page:** a checkup every 6 hours, a daily digest, and a report for every incident.
- **It is an untrusted client.** The firewall decides which tools it has, what arguments they take and which
  devices it may never touch. Nothing depends on what the model is told or says.
- **It sees and cuts only what passes through the firewall.** Two devices behind the same switch or access
  point talk to each other without the box.

## What it can do, and what it never can

| It can, if you allow it | It never can, in any mode |
|---|---|
| Block an address for a limited time | Change, stage or apply the configuration |
| Isolate a device for a limited time | Install updates or reboot the box |
| Release an action it started itself | Touch users, tokens or notification channels |
| Refresh block lists, feeds and update lists | Change its own permissions or limits |
| Send you a message | Release an action a person started |
| Propose noisy Suricata rules to turn off, when you ask | Turn one off: you pick, stage and apply |

Every action it takes **ends by itself** (the kernel removes it when its time is up) and is limited per hour.
You can end any action early on **Firewall → Actions**.

## Three modes

You tick what each mode may do on **Add-ons → Brain → Permissions**. The firewall shows the brain only the
tools of its current mode.

| Mode | For | What the page proposes |
|---|---|---|
| `management` | A normal day: health, backups, updates | look at the box, send messages |
| `monitoring` | A suspicion: closer look | also see devices, DNS lookups and traffic |
| `defense` | An attack | also block and isolate |

The brain may raise its own mode only up to the ceiling you set (`may_enter`). Defense falls back to
monitoring by itself unless it is renewed. A new brain starts in `management`.
[Modes and permissions](brain-permissions.md#modes-and-permissions) has the details.

## What happens in an attack

- **An attack on a device you protect:** a fixed rule acts **in about 40 seconds** (measured from the attacker's
  first packet in seven runs: 36 to 89 seconds, median 39). It isolates the attacking
  inside device for 30 minutes, with or without a model, unless the model calls it a false alarm.
- **An attack only the model can judge** (no protected device involved, no spreading pattern): the brain waits
  for the model's verdict. The model works on one thing at a time, so this **can take 1.5 to 3.5 minutes**
  (measured in testing).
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
| `[brain] fallback = "notify"` | The fixed rules only tell you, they do not act. |

The firewall refuses a protected or tester target itself, whatever the brain asks, by address or by MAC (it ties the two through its leases, `[[host]]` entries and neighbour table).
[Testers and attacks on protected hosts](brain-defense.md#testers-and-attacks-on-protected-hosts) has the rest.

## Where the model runs

What the brain sees goes to the model, so where the model runs is the choice that matters most for your
privacy. The firewall decides by the model URL's host:

| The model runs | What leaves your network |
|---|---|
| on the brain box (`localhost`) | Nothing. The strongest choice. |
| on your network (a private address) | Nothing; it stays on your network. |
| anywhere else, **every host name included** | What the brain sends goes to that provider. The console first shows you what would be sent. |

We recommend a model on your own network: defending the network should not depend on the internet being up.
See [Choosing a model](brain-model.md#choosing-a-model).

## Setting it up

1. **Install the AI add-on** on **Add-ons**. Until then there is no Brain page.
2. **Connect the brain box.** Start on a `lan` link (the brain is a host on one of your networks) while you
   try models; move to a `direct` link (a port of the firewall for the brain alone) once you have settled on
   one. On a `lan` link any device on that network can silence or impersonate the brain.
   [Two ways to connect](brain-link.md#two-ways-to-connect).
3. **Install the agent** on the brain box: `sudo apt install ./swirlagent_<version>_all.deb`.
   [Installing the agent](brain-install.md#installing-the-agent).
4. **Pair it:** **Add-ons → Brain → Pair a brain** shows a code; run `sudo swirlagent pair` on the brain
   box, compare the fingerprint, give it the code. [Pair](brain-install.md#pair).
5. **Set the model and tick the permissions**, then **Changes → Apply**. The first checkup comes right
   after pairing, urgent things first. [The first checkup](brain-running.md#the-first-checkup).
6. **Give the model's key, if it wants one.** The key is not part of the configuration; the model's form takes it
   and stores it on the box as soon as you press the button, the model itself waits for the Apply. A model server
   that asks for a key answers nothing until then, and the brain says *the model did not answer* (it still checks and reports, without words).
   The agent picks a new key up within a few minutes. [The API key](brain-model.md#the-api-key).
7. **Add a notification channel** on **System → Notifications**, or the brain's messages stay in the console.
   The channel's secret goes in the same form: [Add a channel](notifications.md#add-a-channel).

## Known limits

- **The daily digest is the model's writing.** The model writes it from the firewall's records, without the
  brain's own incident notes. It can describe an isolation the brain declined on purpose as a failure, or
  misstate the state of updates. **The message sent at the time of the incident is the one to trust.**
- **Attacks only the model can judge wait for the model:** 1.5 to 3.5 minutes in testing. Attacks on
  protected devices do not wait: the rule acts in about 40 seconds.
- **Isolation cuts only what passes the box.** Split devices into separate networks or VLANs, or use the box's
  own ports, if you want the box between them.
- **A `lan` link can be silenced or impersonated** by any device on that network. Use the `direct` link.
- **Notifications go out once a minute**, so an urgent message can wait up to about a minute.
- **`management` reacts later** than the other modes; nothing acts until the mode is raised.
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
- **Without a model, the fallback rule acts only on a severe alert together with a spreading pattern or a scan,** not on
  a later scan alone.
- **A step of the firewall's clock of more than about 2.5 seconds is not followed:** keep NTP on the firewall.
- **Upgrade the firewall together with the brain:** with an older firewall the brain falls back to weaker checks.

The [full guide](brain-troubleshooting.md#known-limits) lists every limit of this version.

## Read on

- [The full brain guide](brain.md): the map of its pages.
- [What you see on the phone](brain-messages.md#what-you-see-on-the-phone) · [How to undo it](brain-messages.md#how-to-undo-it)
  · [The limits](brain-permissions.md#the-limits) · [What the model does and does not do](brain-model.md#what-the-model-does-and-does-not-do)

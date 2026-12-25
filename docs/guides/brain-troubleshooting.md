# The brain: limits, checks and what is kept where

Something looks wrong, or you want to know what this version does not do: the known limits, the brain box's own doctor, and the files each box keeps. The other pages are listed in [the map of the guide](brain.md#the-pages).

## Known limits

What this version does not do, or does in a way you may not expect. Each is described in full in the section named.

- **Failed logins alone in `management` are not isolated.** The model sees no MACs there, so an incident of failed
  SSH logins alone is raised to defense by its verdict but not isolated: the message asks a person to isolate the
  device. Alerts get the second look in defense and are isolated
  ([What the brain does in an attack](brain-defense.md#what-the-brain-does-in-an-attack-in-order)).
- **`management` reacts later than the other modes.** It polls every `poll_management` seconds (30 by default) and
  acts only once a verdict or a rule has raised the mode.
- **Small firewall clock steps are not followed.** A step of the firewall's clock up to about 2.5 seconds is not
  noticed, so a decision of yours made within 2.5 seconds of an attack's evidence may be overridden by that
  evidence. Keep NTP on the firewall ([How a direct-link brain keeps its clock](brain-link.md#how-a-direct-link-brain-keeps-its-clock)).
- **A slow scan is not caught.** A scan that stays below the scan signal's threshold you set (by default 10 hosts, or
  50 ports of one host, in 10 minutes, mostly unanswered) raises nothing, and nothing is counted for a host after its incident
  has closed ([Who changes the mode](brain-permissions.md#who-changes-the-mode)).
- **An attacker that never stops is isolated again every 30 minutes, not for longer.** With the default 30-minute
  action, each isolation ends and the next one starts within about a minute, as a new incident with a new message.
  Lengthening the action across incidents is not in this version ([The limits](brain-permissions.md#the-limits)).
- **A `lan` link can be silenced or impersonated** by any device on that network. A device on the direct-link cable
  that alone answers for the brain's address looks like the brain when the firewall learns its MAC: pair again if
  anyone else can reach that cable ([What a `lan` link cannot protect](brain-link.md#what-a-lan-link-cannot-protect)).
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
- **Upgrade the firewall with the brain.** Several rules need a current firewall (alert and scan times, the marks
  for testers and protected hosts listed by MAC). With an older firewall the brain falls back to weaker checks, as
  the other pages of the guide say.

## Hardening the brain

The brain is a target. Whoever is already inside will try to silence it or steer it before anything
else, and the brain box holds the one credential the firewall gives it. Everything the firewall enforces
(see [What it never can](brain-permissions.md#what-it-never-can)) still holds against a brain that was taken over, but a
well-kept brain box is one that is hard to take over in the first place. The agent checks its own box:

```
sudo swirlagent doctor           # --json for the same as JSON
```

It prints one line per check — **OK**, **WARN**, **FAIL** or **SKIP** — with the fix for anything that
is not OK, and exits **0** (all fine), **1** (a warning) or **2** (a failure). In plain words:

| Check | It is fine when |
|---|---|
| `pairing` | the box is paired, the token file is readable by the agent's own user only, and the firewall still shows the key you compared when you paired |
| `channel` | the firewall answers a heartbeat now |
| `unit` | the agent runs, in its sandbox, and may reach the firewall and its model and nothing else |
| `listen` | nothing on the box listens on the network except SSH. The usual find is a model server listening on every address: bind it to `127.0.0.1`; systemd-resolved's LLMNR port (5355) is switched off with `LLMNR=no` in `resolved.conf` |
| `routes` | on a direct link, the firewall is the box's only way out: no Wi-Fi, no second cable with an address |
| `ssh` | there is no SSH server, or it takes keys only and no root login |
| `sudo` | no account may use sudo without a password |
| `updates` | security updates install by themselves, and a package source has answered within the last 14 days (on a direct link: through the firewall's update proxy) |
| `agent-updates` | new `swirlagent` versions install by themselves from the package source that offers it |
| `disk` | the disk is encrypted: the pairing token is on it |
| `model` | the model answered the agent's own last probe (an endpoint that lists no model counts as not answering; one that answers but does not list the configured name is a warning), and it is on this box or on your network (outside your network is a warning, in the same words as the firewall's `brain-model` check), and on a direct link its traffic leaves over the interface toward the firewall (the line names it; over another interface it is a warning, *round the firewall: see `routes`*). The doctor reads what the agent saw and asks the kernel for the route; it never calls the model itself |
| `clock` | this box's clock is within a minute of the firewall's |

`swirlagent-doctor.timer` runs it as root about a minute after the agent starts (the timer adds up to five
minutes of random delay, so allow six) and then every 6 hours, and keeps the
result in `/var/lib/swirlagent/doctor.json`; the next [checkup](brain-running.md#the-first-checkup) reports every warning and
failure in it as a finding `brain.<check>`, so you hear about the brain box the same way as about the
firewall. The agent's own sandbox cannot look at any of this, which is why a separate root unit does.

The first checkup after pairing runs seconds after the agent starts, before the first doctor run, so it has
nothing from the doctor yet; the first doctor run's findings arrive with the checkup after it. A result left
by a `sudo swirlagent doctor` you ran **before** pairing is deleted by `pair` (and a result older than the
pairing is never read), so it cannot report a box that is paired and running as unpaired.

A result more than 15 minutes old (the checkup right after a restart reads the last timer run, up to six hours
back) is listed with its time, "(as of HH:MM UTC)", and is never what the model puts under "Do this first":
it may have been fixed since; the next doctor run says.
Each check is described in the [agent doctor reference](../reference/doctor.md#brain-agent).

Beyond the checks: keep the brain box for this job only, close to the firewall and without a desktop
session that anyone uses, and fill in `[actions] protected` before you tick `block` or `isolate`.

**A damaged incident book:** when `/var/lib/swirlagent/incidents.json` cannot be read, or some of its incidents
are damaged, the agent starts with what it can read (an empty book if nothing), keeps the file as
`incidents.json.bad-<time>` (one copy, the time in UTC; a newer one replaces it) and writes `book_damaged` to its
journal.

## What is kept where

On the **firewall**:

| What | Where |
|---|---|
| The link, the grants, the limits and the model's address | `[brain]`, `[brain.grants]`, `[brain.model]` in `swirlgate.toml`: no secret in it |
| The model's API key | `/etc/swirlgate/brain-model.secret`, readable by root and the console |
| The update proxy's config (direct link, `updates = true`) | `/run/swirlgate/brain-proxy.conf`, rendered at apply; squid's own `/etc/squid` is never read |
| The pairing (the token's hash), the mode, online or offline, the last heartbeat | the console's database |
| The brain's reports (the newest 200) | the console's database, shown on **Add-ons → Brain** |
| The last request for rules to silence, its table and its answer | the console's database (one, replaced by the next) |
| Its timed actions | the actions ledger in the console's database, and the kernel's sets while they run |
| Everything it did and was refused | the audit trail, actor `brain:<name>` |

On the **brain** (`/etc/swirlagent` is `root:swirlagent 0750`, `/var/lib/swirlagent` is the agent's own):

| What | Where |
|---|---|
| The firewall's address, the pinned key, the brain's name | `/etc/swirlagent/pairing.json` (`root:swirlagent 0640`) |
| The brain's token | `/etc/swirlagent/token` (`swirlagent 0400`) |
| The unit's address allow-list | `/etc/systemd/system/swirlagent.service.d/10-addresses.conf` |
| The last heartbeat and the firewall's mode, for `swirlagent status`; the agent's last model probe and the firewall's incident counters | `/var/lib/swirlagent/state.json` |
| A key pin that replaced an old certificate pin | `/var/lib/swirlagent/pin.json` |
| The last checkup (codes, severities, titles, the model's last first step) | `/var/lib/swirlagent/checkup.json` |
| The last doctor run | `/var/lib/swirlagent/doctor.json` |
| Incidents of the last seven days (their shape, no text) and defense's clock (when it began, when it was last renewed) | `/var/lib/swirlagent/incidents.json` |
| The incidents whose final report was written (their ids, the last 200) | `/var/lib/swirlagent/reports-written.json` |
| One line per model run (no prompt, no answer) | `/var/lib/swirlagent/runs.jsonl` |
| The day of the last digest, and the online period of the last catch-up | `/var/lib/swirlagent/digest.json` |
| The model's address for the allow-list (one word) | `/var/lib/swirlagent/allow-request` |
| Whether apt goes through the firewall's update proxy (one word: `off` or the port) | `/var/lib/swirlagent/apt-request` |
| apt's proxy through the firewall | `/etc/apt/apt.conf.d/80swirlagent-proxy` |
| The package source new swirlagent versions come from | `/etc/apt/apt.conf.d/52swirlagent-unattended-upgrades` |
| The model's API key | the agent's memory only |

The agent's log is the journal (`journalctl -u swirlagent`): one line per event, never a secret.

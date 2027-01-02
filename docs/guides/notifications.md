# Notifications

The box can tell you when something needs you: a change that rolled back because nobody confirmed
it, or a health check that started failing. Messages go to **channels** you configure — a Telegram
chat or a webhook — and the credential for a channel never leaves the firewall.

![System → Notifications](../images/console/notifications.png#gh-light-mode-only)
![System → Notifications](../images/console/notifications-dark.png#gh-dark-mode-only)

## What it sends

Every message has an **event class** and a **severity**.

| Event class | What |
|---|---|
| `system` | the box itself: [the list below](#the-system-messages) |
| `actions` | a [timed action](firewall.md#timed-actions) that was started (`warn`: "Blocked 203.0.113.9 for 30 min", with who started it and why; `urgent` when the [brain](brain.md) started it, with its reason, and then also sent to a channel that wants only `brain`), that was lengthened (`warn` by the brain, `info` by a person) or that was released early (`info`). One that ran out says nothing |
| `brain` | the [brain](brain.md): paired (`warn`, when it is switched on), unpaired (`warn`, when it is switched off), silent (`urgent`), back (`info`), a model that did not come up after the switch online (`warn`); its mode changes (`urgent` into defense, `warn` to monitoring, `info` to management); and the brain's own messages, whose titles start with `[brain]` |

Severities are `info`, `warn` and `urgent`. A channel gets a message when its `events` list holds the
class and the message is at least its `min_severity` (default `warn`, so an `info` that answers no problem
only reaches a channel set to `info`).

### The `system` messages

| About | Messages | Severity |
|---|---|---|
| A change | it was rolled back, because nobody confirmed it or because the box restarted while it was on trial | `warn` |
| A change that did not settle | a rollback that could not tell what to go back to, a change on trial that no timer will roll back, a box that does not run its confirmed configuration or whose file in `/etc` does not hold it | `urgent` |
| An upgrade | the new version refuses the configuration in `/etc` ([what happens then](updates-config.md#what-the-upgrade-does-with-your-config)) | `urgent` |
| A boot without the configuration in `/etc` | the box runs an earlier configuration, a management network only, or nothing at all | `urgent` |
| The configuration file | it was edited outside apply and now counts as the confirmed one, or the copy of the confirmed one was unusable and was replaced | `warn` |
| A health check ([doctor](../reference/doctor.md)) | it turned to `fail`; it recovered | `warn`; `info` |
| A restart | [nobody asked for it](#when-the-box-hangs) | `warn` |
| The nightly backup | it failed; the first good one after that | `warn`; `info` |
| Timed actions | they were put back into their sets | `warn` |
| The [canary](canary.md) | a device inside touched a decoy | `warn` |
| [Several uplinks](multiwan.md) | one is down; only the restricted one is left; every one is down; each of these is over | `warn`; `warn`; `urgent`; `info` |
| SSH logins | failed ones from inside cannot be read, so the brain does not see them (once a day) | `warn` |
| The [UPS](ups.md#what-the-messages-mean) | the power is gone; it is back; the battery is low or the box shuts down; its page has the others | `warn`; `info`; `urgent` |

**Some recoveries follow their problem.** A message that says a problem is over is an `info`, and it also goes to every
channel that was sent the problem, whatever the channel's `min_severity`: whoever was told that the power is out is told
that it is back. This holds for a [UPS](ups.md) (*The power is back*, *The UPS answers again*), for a health check that
recovers (*Doctor check recovered*) and for the nightly backup (*The backup works again*). A channel that was not sent the problem
gets the recovery only if its `min_severity` is `info`. A channel that is switched off, or no longer takes the event
class, gets neither. The box remembers per channel what it was told of for 30 days, across restarts, so this holds
after a power cut that switched the box off. A recovery waits while its problem has not been delivered yet, and the hourly
cap on ordinary messages does not hold it back.

`swirlgate-watch.timer` runs doctor hourly (the first run 10 minutes after boot) and compares each
check with the last look. A check that turns to `fail` sends a `system` warn; when it recovers, an
info. **The first run sends nothing**: a box that already has a failing check is not news at install
time. Before doctor it compares the timed actions' nft sets with their ledger; when they differ and the
ledger can be read, it loads the ledger into them and sends one `system` warn, *Timed actions put back
into their sets*, naming what differed ([Firewall](firewall.md)).

### When the box hangs

A box that hangs cannot send a message. Two things take its place:

- **It restarts by itself**, if it has a hardware watchdog, as many x86 boxes and VMs do: a timer in the chipset
  that resets the box when nobody feeds it. The package has systemd feed it, so a box that stops for 60 seconds is
  reset. A reboot that gets stuck after the services have stopped is cut short the same way, after four minutes.
- **It tells you afterwards.** An orderly shutdown leaves a mark on the disk. A start that finds none sends one `system`
  warn and says so under **Uptime** on the Status page until the next restart: *The box hung and its watchdog
  restarted it* when the hardware reports its reset, otherwise *The box restarted without being asked*, which can also
  be a power cut, the reset button or a crash. Many watchdogs do not report it.

The [doctor](../reference/doctor.md#watchdog) says whether the box has a watchdog and whether it is fed. On a box
without one, a hang lasts until somebody restarts it. To turn the feeding off, or to change the time:

```
sudo mkdir -p /etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=0\n' | sudo tee /etc/systemd/system.conf.d/90-watchdog.conf
sudo systemctl daemon-reload
```

## Add a channel

In the console: **System → Notifications**. Admins add, edit and delete channels (staged like every
other change: Apply, then Confirm) and see the status of each one: last success, last error and how
many messages were suppressed. A channel's settings and its secret open from the **Edit** line under its row.
Viewers see the list without the forms.

<div class="admonition note" markdown>
<p class="admonition-title"><strong>The channel and its secret in one form</strong></p>

The form that adds a channel has a field for its secret (a Telegram channel cannot send until its bot token
is set). The channel is staged and starts with the next **Apply**; the secret is stored on the box as soon as you
send the form, and is removed again if the channel is discarded or rolled back before it was ever applied. The
secret is kept out of the configuration on purpose ([The secret](#the-secret)).

</div>

```toml
[[notify]]
name = "phone"                  # 1-32 characters: a-z, 0-9, -; starting with a letter or digit
kind = "telegram"               # telegram | webhook
chat = "100200300"              # telegram only: the chat id (digits, optional leading -)
min_severity = "warn"           # info | warn | urgent
events = ["system", "actions", "brain"]
enabled = true

[[notify]]
name = "hook"
kind = "webhook"
url = "https://example.net/hook"   # https, or http only to a private address
```

At most 8 channels, names unique; `chat` only with `telegram`, `url` only with `webhook`. A name may not start
with `-` (the console hands it to the root helper, which refuses such an argument; a running config that already
has one still boots, but its secret and test buttons never worked). Every key is
in the [configuration reference](../reference/configuration.md#notify).

### The secret

The secret is not in `swirlgate.toml`. It lives in `/etc/swirlgate/notify/<name>.secret` (one line,
readable by root and the `swirlgate` group):

- **Telegram:** the bot token (from BotFather). Required: without it the channel cannot send, and
  [doctor](../reference/doctor.md#notify) fails.
- **Webhook:** an optional bearer token, sent as `Authorization: Bearer ...`.

Set it in the **Add a channel** form, with **Set secret** under the channel's **Edit** line (a password field; the
console never shows it again; a new one replaces the stored one at once, and a discard or a rollback does not bring
the old one back) or on the box, with the secret on standard input:

```
sudo swirlgate priv notify-secret phone
```

then paste the token, press Enter and then Ctrl+D, which ends the input. (Not `echo TOKEN | …`: that leaves the token in your shell
history.)

Printable ASCII without spaces, up to 256 characters; an empty line removes it, and no input at all (an empty pipe, `</dev/null`) is refused and changes nothing. The page sets, replaces or removes a secret (**Remove secret**); on the box, send the empty line to the command. Deleting an applied channel
from the config removes its secret file when you **confirm** the change (an audit row `notify.secret`
says so): a change on trial, and the rollback that undoes it, leave that secret where it was. A secret
stored for a channel that was never applied goes when the change is discarded or rolled back
([how this works](../explanation/how-it-works.md#a-secret-typed-with-its-record)). [Backups](backup.md) carry the secrets, so a
restore keeps the channels working.

## Try it

**Send test** on the page, or `sudo swirlgate priv notify-test phone`, queues one info message to
that channel only. It ignores the channel's filters. Status of every channel:
`sudo swirlgate priv notify-status`.

## How delivery works

`swirlgate-notify.timer` starts the sender every minute, so a message can take **up to about a
minute**, an `urgent` one too: the brain's *NOT isolated …* or an action's message waits for the next run like
any other. It reads the spool (`/var/lib/swirlgate/notify/spool/`, at most 200 messages; a message
that finds it full is dropped and counted) and posts to each channel that wants the message, with a
10 second timeout.

- A failed send is **retried every minute**; a message nobody took is **dropped after 24 hours** of the box's uptime (counted on a clock that also runs while the box is suspended, while the box stays in the boot that queued it, so a date that is set wrong and corrected neither drops it early nor keeps it; across a reboot, by the dates it was stamped with). The sender does not
  wait for the uplink after a boot: a message the boot itself queued is tried as soon as the box has a network, so a
  destination on the LAN is reached while the uplink is still down.
- At most **30 messages per channel and clock hour** that are not `urgent`. Past that a message is suppressed;
  when the hour turns, one message, *swirlgate: messages held back*, names the first five suppressed titles and
  how many more there were (at `warn` when one of them was a warning).
- **An `urgent` message is never suppressed.** Urgent messages do not count towards the 30; they have a ceiling of
  their own, 80 per channel and clock hour, of which the [brain](brain.md)'s own urgent messages may take 45, so
  the box's own (an action the brain took, a refusal, a silent brain) always have the other 35.

    The brain's own
  budgets (below the channel: 20 + 10 about actions + 10 about hosts to isolate + 1 *kept busy*) add up to **41**
  an hour, so its share of 45 is a backstop the brain's tools cannot reach on their own.

    One past that ceiling is
  **held**, not dropped: it goes first when the hour turns, and the hour's summary says how many were held.

    The
  same holds for the few messages whose number the firewall bounds itself, whatever their severity: *Brain
  notifications are being held back*, the brain's *being kept busy* (once an hour each), and the brain's messages
  about an action it took or a host a person should isolate (their own budgets, see [the brain](brain-messages.md#what-it-says-back)). (The
  box's own urgent messages are bounded long before that: one per action, `actions_per_hour`, and once-an-hour
  notices.)

    Held means held for as long as any message: up to 24 hours, in the spool of 200, whose last 40 places
  are kept for the box's own messages (the brain's cannot fill them).

- A message that waited in the spool for more than ten minutes (the channel was down) begins *(Sent late: queued 8 h ago; …)*, how long ago and never a clock time (a box with a wrong clock would print the wrong one), so an old state is not read as now. A brain's *The brain is silent since …* and its *The brain is back* that
  both waited, neither delivered, go as **one** `info` message, *The brain was silent from … to …*, not an urgent
  about something that ended hours ago beside its all-clear.
- **The sender works when the configuration in `/etc` does not load**, which is when a message such as *Booted on an
  earlier configuration* has to reach you. It uses the file in `/etc` when this version reads it; else the
  configuration the box is running (the one a fallback boot chose, or the newest confirmed one in the history this
  version reads); else, when there is no such entry, the `[[notify]]` channels in the file, each kept when it is valid
  on its own. A channel that none of them has is never sent to.
- The last error shown per channel never contains the token or the URL's query string.

## Webhook body

A `POST` with a JSON body:

```json
{"title": "Configuration rolled back", "text": "The config was rolled back because the change was not confirmed in time.",
 "severity": "warn", "event": "system", "source": "swirlgate",
 "at": "2026-01-15T10:20:30Z", "host": "gateway"}
```

Keys: `title`, `text`, `severity`, `event`, `source`, `at` (UTC), `host`.

## What leaves the box

- **Telegram:** messages are plain text and pass through **Telegram's servers**. They can contain
  device names and addresses (for example `192.0.2.10`). Use a chat only you can read, or a webhook
  to a service you run.
- **Webhook:** the message goes to the URL you set. Prefer `https`; plain `http` is accepted only to
  a private address. The URL names another machine: one that names the box itself (`127.0.0.1`,
  `0.0.0.0`, `::1`, `localhost`) is refused when the change is made. So is an address in a form the resolver reads as
  another one (`192.0.2.010` is 192.0.2.8, `0x7f.1` is 127.0.0.1): write it as four decimal numbers.
- The bot token or bearer token stays in the secret file and the sender's memory: it is not in the
  config, the history, the logs or the console.

## When it does not work

The doctor check `notify` is `fail` for an enabled Telegram channel with no secret and `warn` when a
channel's last error is more than an hour old with no success since. Then: `sudo swirlgate priv
notify-status` (the error), `journalctl -u swirlgate-notify`, and **Send test**. The units are
`swirlgate-notify.timer` / `.service` (the sender) and `swirlgate-watch.timer` / `.service` (the
doctor watch).

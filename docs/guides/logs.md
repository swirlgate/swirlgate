# Logs and disk writes

A router writes to its disk all day, even when nothing happens: the journal, the filesystem's own
bookkeeping, the add-ons' logs. On an SSD that is harmless — a 256 GB NVMe drive is rated for about
150 TB written, decades at a router's pace. On flash (an SD card, eMMC, a USB stick) it wears the
medium out. Swirlgate picks per box.

![Status → Logs](../images/console/logs.png#gh-light-mode-only)
![Status → Logs](../images/console/logs-dark.png#gh-dark-mode-only)

## Where the logs live

`[system] logs` in the config:

| value | what it does |
|---|---|
| `auto` (the default) | RAM when the root disk is flash (an SD card or eMMC, anything on USB, a removable disk); disk otherwise |
| `disk` | the journal stays on disk, is written to it every 15 minutes, and is capped |
| `ram` | the journal lives in RAM (`Storage=volatile`) and the add-ons' logs on tmpfs: **lost at a reboot** |

```toml
[system]
logs = "auto"
```

A change takes effect at once. Going from `ram` to `disk`, the journal lines that were in RAM move to the disk too.

Keeping logs on disk is what you want when the box is on an SSD: the logs of a crash or a power
cut are still there after the reboot. Logs in RAM are the right trade on flash — and the way to keep
them anyway is to send them elsewhere: `[journal_export]` streams every journal line to a log
collector, the add-ons can write to a NAS or a SIEM.

## Fewer writes, on every box

Whatever the mode, swirlgate:

- remounts the root filesystem's btrfs/ext4 mounts `noatime,commit=120`: a read no longer writes
  an access time, and the filesystem commits every two minutes instead of every 30 seconds, so many
  small writes become one;
- lets dirty pages wait as long (`vm.dirty_expire_centisecs = 12000`,
  `vm.dirty_writeback_centisecs = 6000`): the journal's files and any log reach the disk every two
  minutes, not every 30 seconds.

`fsync` still writes at once: swirlgate's config, the confirm and the rollback, and the journal's
critical lines are not delayed. What a power cut can cost is the last two minutes of everything
else.

## What the console logs

The console's own traffic stays out of the journal: it does not log each HTTP request (Status
reloads itself every 10 seconds), it reads the apply state without starting the root helper, and
the root helper's read-only questions (status pages, the add-on list) are not logged. What
changes the box — an apply, a confirm, a password, a reboot — and every refused request are still
logged, as are failed console logins. On a small box, per-page lines would be most of what the
journal writes with a console tab open.

## The caps, by RAM

The journal's cap and the add-ons' log cap follow the box's RAM:

| tier | RAM | journal | Suricata / Zeek logs |
|---|---|---|---|
| xs | 4 GB | 64 MB | 128 MB |
| s | 8 GB | 128 MB | 256 MB |
| m | 16 GB | 256 MB | 512 MB |
| l | 32 GB | 512 MB | 1 GB |
| xl | 64 GB and more | 1 GB | 2 GB |

Every ten minutes `swirlgate-logtrim.timer` keeps each add-on under its cap: the oldest files go
first, never one written in the last five minutes, and Suricata's live log is rotated when it grows
past half the cap: renamed to `eve.json.1` (the one before it goes), then `swirlgate-suricata` gets a `HUP` and
reopens its files.

A file some program still holds open is never deleted (an old `suricata.log` would
otherwise be deleted while Suricata kept writing into it, and its own log lost until its next restart): Suricata's is renamed to `.1` and Suricata gets a `HUP` instead, so the space comes back at a later
trim; Zeek's open files are left to Zeek, which rotates its own. Only logs are trimmed: Zeek's
working files in the same directory (each node's state, the installed scripts) and any file whose name starts with
a dot stay, however old. In `ram` mode the cap is also the size of the
add-on's tmpfs.

That is the only rotation of `/var/log/suricata`. Debian's own `/etc/logrotate.d/suricata` (from the suricata
package) copied and emptied the files every night and then signalled the pid file of Debian's `suricata.service`,
which swirlgate does not run, so `logrotate.service` failed each night and the copy hid alerts from the brain's
reads.

The swirlgate package therefore diverts that file to `/etc/logrotate.d/suricata.swirlgate.disabled`
(`dpkg-divert --list swirlgate` shows it), a name logrotate skips; dpkg keeps it there through suricata's upgrades.
`apt remove swirlgate` leaves the diversion in place; `apt purge swirlgate` puts Debian's file back. After the
upgrade that diverts it, a `logrotate.service` marked failed by the night before clears at its next run, or with
`sudo systemctl reset-failed logrotate.service`.

## Reading the journal in the console

![Status → Logs](../images/console/logs.png#gh-light-mode-only)
![Status → Logs](../images/console/logs-dark.png#gh-dark-mode-only)

**Status → Logs** (admins only; a viewer sees neither the page nor a menu entry) shows the box's
journal without SSH — the page to open after a power cut or an unexpected reboot. Three filters,
all GET parameters, so a selection is a link you can keep:

| filter | choices |
|---|---|
| Boot | this boot (`boot=0`, the default) or the previous one (`boot=-1`) |
| Level | warnings and worse (`priority=warning`, the default), info and worse (`info`), everything (`all`) |
| Source | Swirlgate services (`source=swirlgate`, units `swirlgate-*`, the default), uplink (`uplink`), kernel (`kernel`), everything (`all`) |

The table shows the newest 2000 entries that match, newest first: time (the box's local time),
level, unit, PID and message. When there were more, the count line says "N entries, cut at 2000" —
narrow the level or the source. **Download** serves the same selection as a plain-text file.

- **Uplink** is the PPPoE session's service, `swirlgate-pppoe` (one for each session when several uplinks use PPPoE),
  which includes pppd's own lines.
  systemd-networkd's lines for the uplink are not included: networkd is one service for every
  link, so they cannot be picked out by service. Choose Everything (and look for the interface
  name in the message) to see them.
- **Previous boot** needs a journal that survived the reboot. With `[system] logs = ram` (or `auto`
  on flash storage) the journal is lost at every reboot, and the page says so instead of showing
  an empty table. That is the case for which `[journal_export]` exists. With logs on disk the
  previous boot appears from the second boot on, and shows what happened up to the power cut
  (the last two minutes can be missing, see above).
- **What is blanked.** Messages are text that devices and peers can choose (a DHCP host name, a
  peer's data), so they are shown as plain text, control characters are removed and each message
  is cut at 2000 characters. A line that could carry a secret is blanked first: pppd's
  PAP/CHAP exchange, private keys, `password=`, `secret=`, `token=`, `psk=` pairs, credentials in
  URLs, bot tokens and bearer headers. Swirlgate itself does not log such values — pppd runs
  with `hide-password` — this is the second lock.

The console does not read the journal itself and its user is not in `systemd-journal`: the page
asks the read-only root helper (`swirlgate-priv journal`), which runs `journalctl -o json` with
each argument checked against the lists above. No MCP tool and no brain tool reads the journal:
log text is the easiest place to hide an instruction for a model.

## Seeing it

The **System** cards on **Status → Overview** show the box itself. Each card is there only when the box has the
figure behind it:

| Card | What it shows | Yellow | Red |
|---|---|---|---|
| CPU | busy share, load, the last ten minutes | 80% | 95% |
| Memory | used of the total | 80% | 95% |
| Disk | used space of the root filesystem, counted as `df` counts it | 85% | 95% |
| CPU temperature | the package and the hottest core | 80 °C | 90 °C |
| NVMe temperature | the hottest drive | 65 °C | 75 °C |
| Fans | the fastest fan, and the slowest when there are several; absent on a box whose board reports no fan | | |
| Uptime | time since boot, and a line when the box restarted without being asked | | |
| Disk writes | see below | | |
| Tracked connections | the connections the firewall tracks, as a share of the most it can track. At the limit new connections are dropped | 80% | 95% |

The **Disk writes** card shows how much the box writes per minute (averaged since boot), the total
since boot, and whether the logs are in RAM or on disk. Measured on a box with an NVMe drive
(with the settings on this page off): about 3.3 MB a minute at rest, from the journal and the
filesystem's commits rather than from the log lines themselves.

From a shell, what was decided and why:

```
cat /run/swirlgate/storage.json            # mode, tier, the disk, whether it is flash
cat /run/systemd/journald.conf.d/50-swirlgate.conf
findmnt -t btrfs,ext4 -o TARGET,OPTIONS     # noatime,commit=120
sudo swirlgate-priv logs-trim               # trim now, and what it did
```

The decision is made at boot and whenever `[system] logs` or an add-on changes
(`swirlgate-priv logs-tune`).

# Root and the directories the add-ons own

`/var/log/suricata` belongs to the user `suricata`; `/opt/zeek/logs` and `/opt/zeek/spool` to `swirlgate-zeek`. Those
users run the engines that parse what strangers send, so whatever is in the directories is hostile input to root: a
link, a FIFO, a directory swapped for a link between two steps, a sparse file of any size, any line of text. The
directories' own names are in root's directories: their owner cannot replace the top itself.

## Who touches what

| Root process | Operation | What a hostile owner could make it do, unguarded | What stops it |
|---|---|---|---|
| `storage.trim` (`swirlgate-logtrim.service`, every 10 min) | walk, stat, rename to `.1`, unlink, all by full path | swap a directory for a link between the walk and the unlink: root deletes or renames a file of the same name anywhere. A directory at `eve.json.1` makes the rename raise, which would end trimming for every add-on | names under directory descriptors, the file must still be the one listed, no links, no other filesystem; a failed rename is skipped; the unit is sandboxed |
| `addon_summary` (`swirlgate-addon-summary.service`, every minute) | open and read `eve.json`, `conn.log`, `known_hosts.log`; walk the log directories for their size; follow `logs/current` | a FIFO blocks the open for good (a oneshot has no start timeout by default), and the counters of every sensor stop; a line that is JSON but no object raises before the cursor is saved, so the same line fails every minute; a link has root read any file | `safefs`; each line and each section fails alone, the cursor moves on; `TimeoutStartSec` |
| `alert_stamp` (`swirlgate-alert-stamp.service`, every second; not root) | open and read `eve.json` | the same as above, against a user that owns nothing but its stamp | `addon_summary.read_appended` (`safefs`); a line that cannot be used is stepped over; past its memory limit the unit starts again at the log's end |
| `suricata_alerts` (`suricata-alerts`, `suricata-window`, `suricata-host`, read-only helper) | open, seek, stat, read `eve.json` and `eve.json.1` | the same block and links; a file without a newline is collected in memory (up to 512 MiB, or the whole file where one line was skipped) | `safefs`; a line has a maximum length |
| `zeek_conns` (`zeek-conns`, read-only helper) | open and read `conn.log` and the newest rotated one, unpacking it when it is compressed; list the logger's directory and the two newest days | the same block and links; an archive that unpacks without end, or one that is cut off | `safefs`; 32 MiB unpacked and 2 seconds for both files, and the answer says what was not reached |
| `zeek_status` (`zeek-status`, `doctor`) | list `logs/current/*.log`, stat each | a link at `current` or at a log: names and sizes of files elsewhere reach the console | `safefs`; `zeekctl` itself runs as Zeek's user |
| `suricata_stats` (`swirlgate suricata-stats`, root's shell) | open, read the end of `eve.json` | block, links; escape sequences in a timestamp reach root's terminal | `safefs`; printable text only |
| `apply.check` | `suricata -T` over rules the unprivileged updater wrote | see below; a FIFO in place of the ruleset keeps the test waiting | runs as `suricata`; what is not a file at that path is refused first |
| `storage.tune` | `mkdir -p`, `mount`, `umount` of the three directories | nothing: the last component is in root's directory. But a fresh tmpfs over a prepared directory would be root's, and the engine could not write | the mount carries the user's `uid=` and `gid=` |
| `addons/install.py` `delete_data` | recursive delete | nothing: descriptors, no links, no other filesystem | shares its descent with the rest |
| `swirlgate.suricata_prep`, `zeek-prepare` | chown of the trees | nothing found: links are changed, not followed; hard links to others' files need `fs.protected_hardlinks = 0` | nothing more needed |
| `ConditionPathExists=` in units | `access(2)` by systemd | whether some path exists, as a unit that is skipped | accepted |
| `crowdsec.service` (its own root daemon, vendor unit with swirlgate's drop-in) | tails `eve.json` by name: open, stat, inotify, reopen | see below | **open** |
| `swirlgate-priv@.service` | none of the reads above (it refuses read-only verbs); runs `apply` | `suricata -T`, as above | as `apply.check` |

Hard links are not refused: `fs.protected_hardlinks = 1` (set by the package) stops a user from linking a file it does
not own, and an administrator may keep hard-linked copies of logs. Sizes are `st_size`, so a sparse file reaches the cap
for free; what that costs is the log files of the same add-on, which its user can delete anyway.

What is deeper than `safefs.MAX_DEPTH` directories is neither counted nor trimmed. A hostile user can hide disk use
there, as it can by holding a file open.

The trim stays root rather than the add-on's user: it has to see every process's open files (`CAP_SYS_PTRACE`), ask
systemd for the HUP, and remove what is root-owned there. The descriptors close the way out, and the
unit's writable paths are a second lock.

## Why `suricata -T` does not run as root (Suricata 7.0.10, from its source and user guide; the dataset write also run)

- **Datasets: a file written anywhere.** `datasets.rules.allow-write` is on by default. A rule with `dataset: ... save F`
  or `state F` gets the path `<data dir>/F`; absolute names and `../` are refused, links are not looked at, and
  `/var/lib/suricata` is the updater's to put links in. Loading a `state` set opens the file with `fopen(..., "a+")`,
  which creates it (`src/datasets.c`). A configuration test ends through `GlobalsDestroy()`, which calls
  `DatasetsSave()`: `fopen(save, "w")`. So one rule and one link would have root truncate and rewrite any file. Run on the bench: as root the file behind the
  link is rewritten and the test passes; as `suricata` the test fails on that rule and the file is untouched.
- **Reading.** `suricata.rules`, `filemd5:` lists and dataset files can be links. A line that is no rule is quoted in the
  error, and `apply` shows the error's end to the administrator.
- **Lua** rules are off (`security.lua.allow-rules`, default false). There is no include in a rule file.
- **The parser itself**: any memory error in the rule or list parsers would be root's.

As the `suricata` user none of these reaches more than that user already has.

## Capabilities

`man capabilities` and the code each unit runs. One thing is easy to miss: `/proc/<pid>/fd` and `/proc/<pid>/exe` of
another process need `CAP_SYS_PTRACE`, even between two processes of uid 0 when the other one holds more capabilities
(checked in a user namespace). Without it the trim would see no open files, and delete live logs, without any error.

| Unit | Set | Why |
|---|---|---|
| `swirlgate-logtrim.service` | `CAP_DAC_OVERRIDE` | read, rename and delete in the engines' directories (it includes what `CAP_DAC_READ_SEARCH` gives) |
| | `CAP_SYS_PTRACE` | which files are held open |
| `swirlgate-addon-summary.service` | `CAP_DAC_READ_SEARCH` | the logs are 0640 in 0750 directories |
| | `CAP_CHOWN` | `zeek-scans.json` is root:swirlgate |
| `swirlgate-priv-ro@.service` | `CAP_DAC_READ_SEARCH` | the logs, the console's certificate and database |
| | `CAP_NET_ADMIN` | `nft list`, `wg show` |
| | `CAP_SYS_ADMIN` | `btrfs` queries, the read-only mount of the btrfs top level, one restricted sysctl the doctor reads |
| | `CAP_SYS_PTRACE` | `ss -p` in the doctor, `/proc/<pid>/exe` of pmacctd |
| | `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` | `setpriv` for `zeekctl`: another user, an empty bounding set |
| | `CAP_KILL` | the doctor's 30 s limit on that `zeekctl`, which is another user's process |

`swirlgate-priv-ro@.service` has no `CAP_DAC_OVERRIDE`, so its root writes nothing that is not root's own:

- `/opt/zeek/spool` stays in `ReadWritePaths`. Root does not need it, but the mount is the whole unit's, and `zeekctl
  status` (as Zeek's user) takes its lock and opens its state database there (`ZeekControl/lock.py`, `state.py`). Root
  itself can no longer write there.
- `/run/chrony` (`_chrony`'s, closed to others) leaves the list: chronyc cannot make its socket there and asks over
  127.0.0.1, which is what it does for every ordinary user (checked on the bench).

`swirlgate-priv@.service` is not bounded: it runs `apply` and apt.

## Still open

CrowdSec's engine is root and tails `eve.json` by name (`pkg/acquisition/modules/file/run.go`): it stats and opens the
path following links, before any check of the type. A FIFO blocks that data source, a link makes it parse another file
as Suricata events, and a line without an end grows in the memory of the root daemon. Nothing it reads there is
printed at the default log level. The Suricata user can also write alerts that never happened, and so have an address
banned; that is inherent in trusting the log. swirlgate's drop-in bounds what a mistake there costs: one capability
(`CAP_DAC_READ_SEARCH`), writes only under `/var/lib/crowdsec`, `/etc/crowdsec` and `/var/log`, no way to systemd. The
link, the FIFO and the endless line stay.

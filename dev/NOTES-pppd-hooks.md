# pppd's hooks and its sandbox

Read on Debian 13: `ppp` 2.5.2-1+1, `chrony` 4.6.1-3+deb13u2, `systemd` 257.13-1~deb13u1. Debian's pppd runs as root, and its
hooks write to `/etc` and call systemd and chrony: whoever takes over such a pppd has the box. The scripts are short, so they
were read, not traced.

## The hooks, in the order they run

`/etc/ppp/ip-up` and `ip-down` export `PPP_*`, append to `/var/log/ppp-ipupdown.log` when it exists, hand over to
`/etc/ppp/ip-up.local` when there is one (nothing below runs then), and else call `run-parts` on the `.d` directory. `ip-up`
also looks for `/run/ppp-quick`. `ip-pre-up.d`, `ipv6-up.d` and `ipv6-down.d` are empty.

| hook | on | writes | runs, talks to | on a swirlgate box |
|---|---|---|---|---|
| `0000usepeerdns` (ppp) | up | `/etc/resolv.conf` by `.tmp` and rename, `/etc/resolv.conf.pppd-backup.<if>`; reads `/etc/ppp/resolv.conf` | `systemctl is-active systemd-resolved` | diverted |
| `0000usepeerdns` (ppp) | down | renames the backup over `/etc/resolv.conf` | the same | diverted |
| `chrony` (chrony) | up, down | | `chronyc onoffline`, a socket in `/run/chrony` | finds no chronyd in the sandbox and does nothing |
| `swirlgate-forwarding` | up | `/proc/sys/net/ipv4/conf/<if>/forwarding` | | |
| `swirlgate-uplink-dns` | up, down | `/run/swirlgate/uplink-dns/<if>` and `.changed` beside it | | |

What has to follow a session (dnsmasq's servers, `/etc/resolv.conf`, chrony, the UPnP engine) is not a hook's work: one
service does it from the notes, see "The design".

## What pppd itself writes

- `/etc/ppp/resolv.conf`, with `usepeerdns`. Its only reader is Debian's `0000usepeerdns` (`resolvconf` and
  `systemd-resolved` do not read it). `noresolvconf` switches it off (pppd(8)); the hooks get `DNS1` and `DNS2` either way.
- `/run/<if>.pid`, `/run/ppp-<linkname>.pid` and `/run/pppd2.tdb` (multilink). Nothing of swirlgate reads them.
- `/var/log/ppp-connect-errors` only with `connect` scripts, `/var/lock/LCK..*` only for serial lines: neither here.
- syslog through `/dev/log`, which is `/run/systemd/journal/dev-log`. `nolog` leaves that way open: it is about the copy
  on standard output. So `AF_UNIX` stays.

## Who needs what, how soon

- dnsmasq's servers: at once, clients wait for names. The race: a path unit does not watch while its service runs, and
  after the service ended it looks only at conditions that can be true or false now, not at changes it missed. Two hooks a few
  hundredths of a second apart (a redial) could leave the first one's servers standing. Hence the marker file of the design.
- `/etc/resolv.conf`: the box's own lookups, seconds matter little. It must be the old file again after the session.
- the UPnP engine: once per new session, because a session is a new device with a new index.
- chrony: once per change. A source left offline stays offline until the next change.
  With `[multiwan]` pppd adds no default route; the multi-uplink service does, one to two seconds after ip-up. Seen: chrony was
  told at ip-up, found no route, and every source stayed offline. So that service tells chrony too, when a default came or went.

## Sockets under /run through which root is trusted

From `ss -xl`: systemd's private socket and its varlink ones (`io.systemd.*`, `userdb`, `journal/io.systemd.journal`), the
bus, `udev/control`, `swirlgate-priv.sock` and its read-only twin, `charon.vici` when strongSwan is there, `ssh-unix-local`,
`uuidd`. None is needed by pppd, and an add-on can bring one more, so nothing is listed as closed: pppd gets an empty
`/run` with the log's socket in it. No abstract socket was listening.

More ways out, for a uid 0 with `CAP_NET_ADMIN` and `CAP_NET_RAW` and nothing else:

- `/proc/<pid>/root` of another uid 0 process that holds no more capabilities. The kernel allows it (`ptrace_may_access`, read
  mode, which yama does not restrict), and it leads to that process's `/run`. The multi-uplink service and the step below are
  such processes. Tried: with an empty `/run`
  and these two capabilities, a process connected to `/proc/<pid>/root/run/systemd/private` of one that held `CAP_NET_ADMIN`
  only. A PID namespace closes it, and signals to root's processes with it.
- `/dev`: writable by its owner, root. A link in the place of `/dev/null` receives what root's programs throw away.

- Terminals. `DevicePolicy=closed` allows all of `/dev/pts`, and opening a device needs no write to `/dev`. Tried: the real
  unit's pppd could open the terminal of another root session. `DevicePolicy=strict` with a list of six devices closes it.
- Device events. udevd drops an event that does not come from the kernel. PID 1 listens on udevd's own netlink group (2) and
  checks only that the sender is uid 0; sending there takes `CAP_NET_ADMIN`. With `TAGS=:systemd:` and `SYSTEMD_WANTS=<unit>` it
  starts that unit. Tried from inside the real unit: an installed oneshot ran; the same event on the kernel's group (1) was
  not tried apart. Nothing in the unit can close this for a uid 0 that may open netlink sockets: the address family filter
  does not see the protocol. Hence the next section.

## pppd without uid 0

All of the above, and root's files, hang on the uid alone. So pppd is an ordinary user, `swirlgate-ppp`, with the two capabilities
as ambient ones. What stood in the way, and what was tried on the test host:

- pppd's own check. As a plain `User=` with `AmbientCapabilities=` it ends at once with "using the plugin option requires
  root privilege": `privileged` is `getuid() == 0`, and later it wants `geteuid() == 0`. No option of pppd takes
  capabilities instead. The kernel does: `/dev/ppp`, the interface's ioctls, routes and the switches under `/proc/sys/net` ask
  for `CAP_NET_ADMIN`, the discovery socket for `CAP_NET_RAW`. File capabilities would not help: the check is of the uid,
  and `NoNewPrivileges=` switches them off.
- So a seccomp filter answers `getuid` and `geteuid` with 0, and `setuid` and `setresuid` (glibc's `seteuid`) too, which pppd
  calls before a hook and around opening files: a filter may end a call with "errno 0", which is success. Read in pppd's source
  and its PPPoE plugin: the uid they set is 0 or what `getuid` just said. So the two are answered for 0 and for "no change" alone;
  for any other uid the kernel refuses, and a hook that wants to give its rights up hears of it. In systemd's own
  words that would be `SystemCallFilter=getuid:0`, but it says "Allow-listed system calls cannot take error number, ignoring". So
  setpriv(1) loads it (`tools/pppd_uid_filter.py` writes it at build time) and then becomes pppd. It takes no compiler and no
  interpreter at a dial, and pppd stays Debian's.
- `PrivateUsers=` (uid 0 in a user namespace of its own): with `yes`, `self` and `identity` alike the dial ends at "unrecognized option 'nic-…'": the
  plugin cannot open its socket, as the capabilities of a user namespace count for nothing in the host's network namespace.
- AppArmor for the uevent socket: the parser of 4.1 takes `network netlink raw` and nothing finer; a protocol is refused as an "invalid
  network rule conditional". So it is all of netlink or nothing.
- A network namespace of its own: not tried. The Ethernet port would have to move in and the ppp device out, away from networkd,
  the shaper, the MAC clone and the multi-uplink service, all of which hold the port by name in the host's.
- No `AF_NETLINK`: pppd still dials (it falls back to ioctls and logs two errors), and the hooks an owner keeps in `/etc/ppp`
  lose `ip` and `nft`. It would close the forged events and leave root's files open. Without uid 0 it is not needed.

What followed from the other uid:

- The user comes from `sysusers.d`. systemd-sysusers.service alone would not make it on a box whose upgrade was cut off before
  postinst: at a boot it runs only when `/usr` is newer than `/etc/.updated`, and dpkg leaves the time of `/usr` alone. So
  `swirlgate-pppd-prepare.service` runs systemd-sysusers on that one file before each start. `dip` is a fixed group of Debian's
  (gid 30), and the unit names it: the user is no member of it.
- An owner's files. With `/etc/ppp/options` (or `options.<port>`) closed to its user pppd logs "Warning: can't open options file",
  goes on without them and dials. A script without the right to run is passed over by run-parts and by Debian's ip-up without a
  word, one with the right to run and not to read ends with 2. The doctor's `ppp-hooks` looks at the modes.
- `/dev/ppp` is root's alone, mode 0600. Normally the node is there before the module (kmod's static nodes), and keeps its owner
  and mode when the first open of it loads the module. Where it is missing, the kernel makes one with the module, again root's
  alone. A udev rule with `static_node=` covers both, and `swirlgate-pppd-prepare.service` says it again before each start.
- Debian's pppd is 4754 root:dip, so the unit is in `dip`. What else that group may read, `/etc/ppp/peers` and
  `/etc/chatscripts`, is closed to it.
- The rendered options name the password's file, and may not change (a changed options file restarts the session of a box that
  upgrades). So systemd's copy of the password (`LoadCredential=`) is bound over that path.
- The notes' directory is root's and writable by the group, not a `RuntimeDirectory=`, which systemd would give to the unit's user. A
  session of an older version is uid 0 without `CAP_DAC_OVERRIDE`: with two uplinks, one restarted after an upgrade and
  one not, it could not write its note in a directory of `swirlgate-ppp`.
- Debian's ip-up appends to `/var/log/ppp-ipupdown.log` when it exists, and ends before any hook when it cannot. An ACL lets the user
  in, and `/var/log` is otherwise empty in the sandbox: a log made while a session is up is not seen, and cannot end the hooks of
  the next redial.
- `ip` drops its capabilities when it is run by a user; it asks `getuid` first, so with the filter it keeps them.

## The design

1. A hook leaves a note, `/run/swirlgate/uplink-dns/<if>` (up: the servers, by rename; down: no file), and then makes
   `.changed` beside it. No `systemctl`, no interpreter. Dynamic DNS watches the same directory.
2. `swirlgate-uplink-dns.path` has `PathExists=…/.changed`, a condition systemd looks at again when the service has ended.
3. `swirlgate-uplink-dns.service` takes `.changed` away, then reads the notes, then makes the box match them. A change after
   the first step makes the marker again. So no change is lost, and one run may serve many.
4. The one service does it all (`swirlgate/ppp_state.py`): dnsmasq's files, `/etc/resolv.conf`, `[upnp]`, chrony. It
   also runs for networkd's links, and a second writer of the same files would need a lock.
5. For what must happen once per session (`[upnp]`, chrony) it compares each note's inode and time with those of its last run.
6. The notes are hostile: a name is taken from the rendered options and never from the directory, the file through
   `safefs`, 4 KiB at most, two addresses at most. A hostile pppd can lie about its state and its servers, no more.
7. `/etc/resolv.conf` is replaced by rename, with the names and the `# PPP:` lines of Debian's hook. So an upgrade under a
   running session is finished here, and a remove under a session of a version without any sandbox by Debian's hook. A
   sandboxed pppd's Debian hook could not (`/etc` is read-only to it), so postrm puts the file from before the session back
   itself. Hence `/etc` is writable to the service. The copy and the file are two renames, and after a remove nothing runs
   the step again. So a SIGTERM lets the step finish its round (`KillMode=mixed`, so its `systemctl` is not hit), and the stop
   in prerm waits for that. For a step that was killed all the same, postrm removes a copy that equals the file.
8. Debian's two `0000usepeerdns` are diverted. chrony's stay: without `/run/chrony/chronyd.pid` in sight they do nothing.
9. pppd: a `/run` of its own (`TemporaryFileSystem=`) with the options, the log socket and the notes; `PrivatePIDs=`;
   `/dev`, `/proc/sys` and `/sys` read-only but for `/proc/sys/net`; `/etc` read-only with no exception. And no uid 0 (above).
10. `noresolvconf` stands in the unit and not in the rendered options: a changed options file restarts the session, and an
    upgrade renders them again.

## What systemd 257 does otherwise than its manual says

- With `PrivatePIDs=yes` or `ProtectControlGroups=yes`, `ReadOnlyPaths=` and `TemporaryFileSystem=` for `/dev` or `/sys` do
  nothing beside `ProtectSystem=strict`: the entry strict makes for the same path wins, and that one is read-write. `/proc/sys`
  is not such a path and is read-only as asked. `BindReadOnlyPaths=/dev /sys` holds. Look at the options in
  `/proc/<pid>/mountinfo`, not at a failed write: the mode bits of `/sys` refuse one too.
- With `PrivatePIDs=yes` the main process is forked by a process in between, and at times systemd looks at it before it is
  systemd's own child ("Supervising process … which is not our child"). It does not wait for such a process on a stop: SIGTERM
  and SIGKILL go out together. For pppd that is no PADT, no ip-down, and the default route it had replaced is lost. Seen in 2 of
  15 stops on an idle host and more often under load. Hence `ExecStop=` (`packaging/lib/pppd-stop`), which asks and waits.
  The rest of the message, "We'll most likely not notice when it exits", does not come true here: the end of the process is
  noticed and `Restart=always` starts another, in 52 of 52 such starts whose main process was killed (busy host).
- For the first few hundredths of a second `$MAINPID` is that process in between. A stop asked for then signals a process that is
  gone. So the script looks for pppd in the unit's cgroup.
- The first process of a PID namespace does not get a signal it has no handler for, so a SIGTERM in pppd's first moments
  is lost, systemd's own too: the stop then lasts until `TimeoutStopSec=`. The script asks again every two seconds.
- `ExecStop=+` leaves the sandbox out but not the unit's `BindPaths=` and `TemporaryFileSystem=`. A bind whose source is gone
  ends it with 226/NAMESPACE before it ran. The rendered options are gone when a config change ends the session, so that bind is
  optional.

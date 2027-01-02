# Backup and restore

A swirlgate backup is one archive of the box's configuration and of what the console keeps, made on demand or, when `[backup]` is
configured, every night.

## What a backup holds

One `tar.gz` with owners and modes kept:

| Path | What |
|---|---|
| `etc/swirlgate/` (without `brain-agent/`, the brain's token) | `swirlgate.toml` and [every secret kept beside it](#the-secrets-in-it); also `port-drivers.json` (the driver each port's network card showed, kept so the early boot names ports before `/var/lib` is mounted), `initramfs-links` (the stamp of the port-naming files in the initramfs) and `appliance` (the marker of a box the installer made) |
| `var/lib/swirlgate/history/` | every confirmed config (System → Maintenance → History) |
| `var/lib/swirlgate/confirmed.toml` | the last confirmed config, the copy a rollback goes back to |
| `var/lib/swirlgate/console/swirlgate.db` | console accounts, MCP tokens, the audit log, the names you gave devices (copied with SQLite's backup API) |
| `var/lib/swirlgate/console/tls.crt`, `tls.key`, `var/lib/swirlgate/console-keys/selfsigned.crt`, `selfsigned.key` | the console's certificate and its private key (and the first, self-signed pair, when another has replaced it) |
| `swirlgate-backup.json` | when and on which host it was made |

<a id="the-secrets-in-it"></a>**The secrets in it:** the WireGuard private and preshared keys (`wireguard/`), the IPsec pre-shared
keys (`ipsec/`), the OpenVPN certificate authority and the server's keys (`openvpn/`), the PPPoE passwords (`pppoe.secret`,
`pppoe-<network>.secret`), the DNS providers' tokens for the console's certificate and for Dynamic DNS (`acme.secret`,
`ddns.secret`), the notification tokens (`notify/`), the UPS passwords (`ups/`), the brain's model key
(`brain-model.secret`), and under `sources/` the Suricata source codes, the credentials of the block feeds and the Zeek intel
feeds, and the CrowdSec Console enrollment key.

Not in it: anything under `/run` (rendered from `swirlgate.toml` again), blocklist caches (downloaded again), DHCP
leases, and the token of the [brain](#restore)'s agent. **The archive holds secrets** — it is written `0600`; protect
where it goes.

## Making one

- Now: `sudo swirlgate backup` (into the current directory) or `sudo swirlgate backup --out FILE`.
- Now, from the console: System → Maintenance → Backup → **Download a backup** (admins only). Type your own password again and
  your browser receives the archive: the same content and the same file name as `sudo swirlgate backup`, so the
  [restore](#restore) below works on it unchanged. It is made at that moment and nothing of it stays on the box.

    Every download, and every refused attempt from a signed-in user (wrong password, no admin, a bad token), is
  written to the audit log (Status → Audit), never the file or the password. A request without a session is sent
  to the sign-in and leaves no row. A wrong password has its own counter, per address: five tries, then a wait that
  grows (1, 2, 5, 15, 30 minutes; [details](../explanation/hardening.md#in-place-the-sign-ins-growing-wait)). The archive has to fit in 5 MiB; with a large archive the console says so, and
  `sudo swirlgate backup` still works.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>The file holds every secret on the box</strong></p>

[Every key, password and token](#the-secrets-in-it) the box keeps is in it, with the console's accounts and its TLS private key. Anyone who has the file has them. Keep it where only you can read it, never in
a mail or a shared folder, and delete it when you no longer need it. If it gets out, treat the keys as lost:
set new ones.

The password you type again protects against a stolen session and a cross-site request. It is not a barrier
against code running as the console's own user (`swirlgate`): the console, the notification sender and the brain
watch run as it and can ask the root helper for the archive.

</div>

- Every night: see below. **Back up now** on System → Maintenance → Backup runs the nightly backup at once, with the settings that are
  applied (`sudo systemctl start swirlgate-backup.service` does the same).

## Every night

System → Maintenance → Backup, or `[backup]` in `swirlgate.toml`. The archives go to one of three places:

| Place | You | Swirlgate |
|---|---|---|
| [A directory](#a-directory-you-mounted) | mount something there, or use a local disk | writes into it |
| [A USB disk](#a-usb-disk) | plug it in and choose it | mounts it for the backup, then lets it go |
| [An NFS share](#an-nfs-share) | name the server and the path | mounts it for the backup, then lets it go |

Two keys belong to all three:

```toml
[backup]
keep = 14          # the newest archives of this box that stay, older ones are deleted
time = "03:10"     # when it runs, on the box's own clock; this is the default
```

`swirlgate-backup.timer` starts the backup within 20 minutes after `time` (**Hour** on the page). A box that was off at
that hour makes it up after it starts.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>The archives are not encrypted</strong></p>

On a disk or a share the archive has left the box, with every secret in it. Whoever finds the disk, administers the server
or can read the share has the WireGuard keys, the PPPoE password and the console's accounts. Keep the disk locked away, and
give the box a share nobody else can read.

</div>

### A directory you mounted

```toml
[backup]
dir = "/srv/backup/swirlgate"
```

A directory of the box. If it is a disk or a share, mounting it is yours to do (`/etc/fstab`). When `dir` does not exist the run
fails.

A mount point is still a directory while nothing is mounted on it, and then it is on the box's own disk. So run a backup
once while the disk or share is mounted (**Back up now**): swirlgate remembers that `dir` was not on the box's own disk, and
from then on a run that finds it there fails and writes nothing. Before the first good run it cannot tell the two apart.

The box's own disk is a place you may choose. The page and the doctor then say so, because those archives are lost with
the disk. To go from a mounted disk to the box's own one, name another directory.

Several boxes can share the directory: each prunes only its own archives (matched by host name and time
stamp, so `box` never touches `box-2`). Hosts whose names differ only in characters outside letters, digits,
`.` and `-` (`my_host`, `my-host`) get the same file name and so share one set of archives.

### A USB disk

```toml
[backup]
target = "usb"
usb_uuid = "0b2c6a52-6c1e-4d1f-9a57-3f0e6c1d2b3a"
folder = "gw"      # optional: the directory on the disk, the host name when left out
```

Plug the disk in and open System → Maintenance → Backup: the page lists the removable disks that are there. It has to be formatted as **ext4,
exFAT or FAT32**; other filesystems are listed with the reason they cannot be chosen. The disk is remembered by the UUID of its
filesystem, not by the socket it is in, so formatting it again means choosing it again.

The disk is mounted only while a backup runs. You can pull it at any other time, and a second disk with a copy of the
filesystem is refused while both are plugged in. A disk that is mounted on the box already is refused too.
A disk that is not removable is not on the page; its UUID (`lsblk -f`) can be written into the file.

### An NFS share

```toml
[backup]
target = "nfs"
nfs_server = "nas.example.org"
nfs_export = "/export/backup"
folder = "gw"      # optional, as above
```

It needs the **NFS client**, an [add-on](addons.md): install it on Add-ons → Install first. The install masks `rpcbind`, which would
listen on port 111. If `rpcbind` is already enabled or running on the box, for an NFS version 3 mount or an NFS server
of your own, the install is refused and says what to do; the `backup` check of the doctor names an `rpcbind` that is not
masked. The server has to speak NFS version 4.1: with
an older one the kernel would open a port on this box for the server's calls. The export has to let this box write. With root squash, the usual setting, the box writes as the server's anonymous
user: the shared directory has to be writable for that user.

NFS proves nothing and hides nothing: the server is trusted by its address, and the archive crosses the network readable. Use a
network you trust, or reach the server through a VPN.

### When a backup fails

A disk or share that cannot be reached fails the run, and nothing is written anywhere else: always for a disk or share that
swirlgate mounts, and for `dir` from the first good run on ([above](#a-directory-you-mounted)). The archives already there stay. The reason is one line on System → Maintenance → Backup, with the
last good backup under it, and in `journalctl -u swirlgate-backup`. A [notification](notifications.md) (`system`) goes out
for the first failed night, not for the failed nights that follow it, and another when a backup works again.

A place that lets the box write and not delete (an append-only share) is fine: the backup counts as good, and the page and the
doctor say that the old archives stay. Then delete them yourself before the place is full.

The `backup` check of `swirlgate doctor` warns when the last run failed, when the last good backup is more than three days old, and
when the place could not be used now: `dir` is missing, not writable or not mounted, the disk is not plugged in, the NFS client is
not installed. It also says when the file that opens the service's sandbox for the place is missing, as it can be after
an upgrade during a change that waited for its confirmation; `sudo swirlgate-priv reactivate` writes it again. For a disk or a share the page and the check show what the last run saw. Neither mounts it to look.

## Restore

On a fresh install of the same or a newer swirlgate:

```
sudo tar --numeric-owner -xpzf swirlgate-<host>-<time>.tar.gz -C /
sudo swirlgate backup --after-restore swirlgate-<host>-<time>.tar.gz
sudo systemctl restart swirlgate-priv.socket swirlgate-priv-ro.socket swirlgate-web.service
sudo swirlgate validate /etc/swirlgate/swirlgate.toml
```

`--after-restore` matters for an archive made by a version that kept no confirmed copy: the box's own copy (of the config it
ran before the restore) is removed, so that a rollback returns to the restored file, not to what the box ran before. An
archive that has its own copy needs nothing there, and the command says so. For every archive it gives the configuration and
its history the owner and mode they need on this box: the archive carries the group number of the box it was made on,
and the console could not read them. It lists each file it changed, and ends with an error when one could not be set.

A configuration that uses add-ons does not validate until they are installed on the new box. `validate` lists every
one that is missing, in one run, each with the command that installs it (for example
`brain: needs the AI add-on, which is not installed: …` and `suricata: needs the Suricata add-on …`; Zeek and
CrowdSec are named too when their sections are on, also though the restored file is the one the box runs). Install them on
the console's Add-ons page, or with `sudo swirlgate priv addon-install NAME` (`ai`, `suricata`, `zeek`, `crowdsec`,
`ipsec`, `openvpn`, `ups`, `unbound`, `metrics`, `nfs-client`). A configuration made by an earlier version may also hold `[brain]` keys that
are gone (`link`, `network`, `address`, `updates` and the `update_…_hosts` lists): `validate` names each one; delete those
lines. When `validate` is quiet:

```
sudo swirlgate apply /etc/swirlgate/swirlgate.toml && sudo swirlgate confirm
```

The console's accounts come from the backup and replace the account made on the new box. So do the console's
certificate and key: the restored box serves the same key, so a browser that trusted the certificate carries on. Restart
the console, as in the commands above, before you look: it reads the pair when it starts. Restoring onto a box with another address or name keeps
the certificate's old names; the key is unaffected.

**The brain's pairing is not in a backup.** Its token is a credential for one box's console, so the archive leaves
`/etc/swirlgate/brain-agent/` out. When the brain was on, switch it off and on once after the restore (Brain → Status, or
`sudo swirlgate addon-remove brain`, then `sudo swirlgate priv addon-install brain`): that installs the agent and makes
a new pairing. Until then the console calls the brain silent and `swirlgate doctor` says why. The model's API key is in
the backup, and the agent's own notes, its incident book, are not.

Port names are pinned by MAC: on different hardware, fix the `[[port]]` MACs (`ip -br link` and `swirlgate ports` list the machine's NICs; `swirlgate ports` says `missing` for a port whose NIC is not there)
before applying. The restore itself copies files and does not map MACs, and a boot renders the restored config
whatever NICs the machine has. `swirlgate apply` does look: when no port of the config is a wired NIC of this machine
it refuses and lists both sides, so a backup of another box is not applied by accident (`--allow-unmatched-ports`
overrides it); when only some are missing it warns for each and applies.

Two different rollbacks share one word: `sudo swirlgate rollback` (no argument) puts the running
**config** back to the last confirmed one — it undoes a bad apply that is not confirmed yet in seconds, no
reboot (a confirmed one stays: apply the earlier config from History). The backup carries that confirmed copy
(`/var/lib/swirlgate/confirmed.toml`) beside the file in `/etc`. `sudo swirlgate rollback <n>` rolls the whole **operating system** back to a btrfs
snapshot, and a reboot finishes it; that is [Snapshots](snapshots.md), not a backup restore.

# Backup targets: a USB disk or an NFS share the box mounts itself

`[backup] dir` is a directory the administrator mounted. A *target* is a place swirlgate mounts, for the length of one
backup and for nothing else. This page is the design and the reasons; the user's page is
[Backup and restore](../docs/guides/backup.md).

## Config

```toml
[backup]
keep = 14
time = "03:10"
target = "usb"                                       # or "nfs"; absent: `dir`, as ever
usb_uuid = "0b2c6a52-6c1e-4d1f-9a57-3f0e6c1d2b3a"    # usb: the filesystem, never a /dev name
nfs_server = "nas.example.org"                       # nfs
nfs_export = "/export/backup"                        # nfs
folder = "gw"                                        # one directory on the target; absent: the host name
```

- The keys are flat and carry the kind's name, so a further kind adds its own keys and changes none. Exactly one of `dir`
  and `target`; the keys of one kind next to another kind are refused. Every refusal names both keys.
- A USB disk is named by filesystem UUID. `/dev/sdX` is whatever was plugged in first. Two filesystems with the UUID
  present at once are refused: one of them is a copy, and nothing says which. A UUID is a name, not a proof: whoever
  knows it can make another disk with it.
- NFS is version 4.1 only: one TCP connection, made by this box; no rpcbind, no statd, no mountd. Version 3 needs all three,
  listening on a firewall. Version 4.0 needs a port on the client as well: the kernel opens one, on all addresses, for the server's
  callbacks. `vers=4` would let `mount.nfs` go down to 4.0 when the server says so. `mount.nfs` has no "at least": a minor
  version in `vers=` is taken as exactly that one, so 4.2 is not used either. It has nothing one written file needs, and
  servers that speak 4.2 speak 4.1.
- `folder` is one path component, so nothing in the config can climb out of the target.

## The mount

The unit mounts in **its own mount namespace** (`PrivateMounts=yes`) at its own `RuntimeDirectory`,
`/run/swirlgate-backup`. No other process ever sees the target, and the kernel takes the mount away when the last process
of the unit is gone, whichever way it went: a crash, a kill and a time limit need no cleanup code. The run still
unmounts by itself, because a disk that is going to be pulled should be clean when the unit ends.

The alternative was a mount made outside (a `.mount` unit, or a `+` step) and a backup process without `CAP_SYS_ADMIN`.
It loses on three counts: the target is visible to every process on the box while the backup runs, it stays when the
cleanup fails, and the program that talks to the server (`mount.nfs`) runs with no sandbox at all.

What it costs: `CAP_SYS_ADMIN` in the unit. With it a process can also remount what `ProtectSystem=` made read-only, so
against code running inside this unit the read-only file system is a guard rail and not a wall.

The packaged unit has neither the capability nor the mount calls, no network and no devices. `swirlgate/modules/backup.py`
renders a drop-in with what the chosen kind needs and no more: `dir` gets its one writable path, `usb` the block devices, `nfs`
the network. The two that mount get `CAP_SYS_ADMIN` and `@mount`. The drop-in lives in `/run`, and the early boot
writes it after systemd has read its units; `apply.boot_state` therefore reloads systemd, and the unit waits for it.

Because of the namespace, `swirlgate backup --scheduled` refuses a target when it is run from a shell: there the mount
would be the whole box's. `systemctl start swirlgate-backup.service` is the way.

Options: `nosuid,nodev,noexec` on both.

- USB adds `nosymfollow`, `errors=remount-ro` (an ext4 superblock can ask for `errors=panic`, which would let a stick stop
  the router) and, for the FAT family, `uid=0,fmask=0177,dmask=0077`. `mount -w`, or a write-protected disk would be
  mounted read-only with a warning only.
- NFS adds `vers=4.1,sec=sys,soft,timeo=100,retrans=2,retry=0`: a server that is gone is an I/O error after about a minute.
  A `soft` mount can fail a write late, so the archive is flushed (`fsync`) under its temporary name, and only then renamed.
- Each `mount` and `umount` call has its own time limit, and the unit has one over all.

## The target is hostile

Filesystems: **ext4, vfat, exfat**. ext4 is what a Linux box writes by itself, the FAT family what a disk from a shop has.
btrfs and xfs are left out: larger drivers, no need they alone meet. ntfs is left out as well. The list in
`packaging/modprobe/swirlgate.conf` stays closed. The type is passed to `mount`, so the kernel never guesses with other drivers.

A disk that is mounted anywhere on the box is refused: that is how the box's own system disk, and a disk somebody works
on, are kept out. The page offers only removable disks; a fixed one can be named in the file.

| What the target can hold | What happens |
|---|---|
| A link, a file or a device where the folder should be | the folder is opened by descriptor, `O_NOFOLLOW` and `O_DIRECTORY`; anything else fails the run |
| Another filesystem below the folder's name | refused (`safefs.descend`, `one_filesystem`) |
| A directory swapped while root works | every step names a file relative to the open folder |
| A link, FIFO, device or directory with an archive's name | not a regular file: not counted, not deleted, not opened |
| A file already standing at the temporary name | the name is random and made with `O_EXCL` |
| Archives of the future, to push the real ones out | the archive just written is never pruned. A hostile target can delete the others without our help |
| Millions of names, or a server that never ends its list | the listing stops at a limit and the run says so |
| Names with escape sequences | only names that match this box's pattern are ever printed or stored |
| A full target | the partial file is removed, nothing is pruned, the run fails |
| A mount that silently did not happen | the mount point must be another directory than before, or nothing is written |

Order: write and flush the new archive, rename, then prune. An old archive only goes when the new one is safe, its name included (the
folder is flushed as well). One that cannot be deleted makes a warning in the result and not a failed run: the backup is there.
Partial files of this box from an interrupted run are removed at the next one.

What remains: a filesystem image made to attack the kernel's driver, and a server that attacks the NFS client. Both run in the
kernel, below any sandbox of the unit. Two things the NFS client does for a server are outside the unit's limits too: the upcall
for an owner given as a name (`request-key` starts `nfsidmap` as root), and a referral, for which the kernel connects to the server
it names. The rule that starts `nfsidmap` is a file of Debian's packages which any NFS mount of the administrator's uses as well, so the
add-on leaves it. The user's text says so
([hardening](../docs/explanation/hardening.md#in-place-backup-targets)).

## The result

`/var/lib/swirlgate/backup/state.json`, written by the run: which target, the last run (when, ok, the one-line reason), the last good
one, and the archives on the target as that run left them. The page, the doctor and the MCP tool read this file and never
mount anything. It is written once at the start too, so a run that was killed shows as one that did not finish. A state of
another target than the configured one counts as none.

A failure is one line in the journal, on the page, and in a `system` notification; the first good run after a failure says
so. When a target fails nothing is written to the box's own disk instead. For `dir`, which the administrator mounts, the state also holds
`own_disk`: whether the directory was on the filesystem of `/` at the last good run. Only the change from no to yes fails a run, so
a local directory stays a valid choice. It holds a yes or no and not a device number, which is another one after a boot. The doctor warns when the last good backup is older than three scheduled runs
(`backup.STALE_AFTER_S`).

## The NFS client

`nfs-common` is the add-on `nfs-client`. It has no config section (`Addon.section`); `[backup] target = "nfs"` asks for it
through `addons/needs.py`. Debian's package depends on `rpcbind`, which would listen on port 111 of a firewall. NFS 4 has
no use for it, so rpcbind, statd and blkmapd are masked before the install, and `rpcbind` is in the add-on's package list so
that a removal, which lifts the masks, takes it away too.

`nfs-common` may have been on the box before, for a mount the administrator made; the page then shows the add-on as installed. So
the install is refused while rpcbind is enabled or running, and the removal while an NFS share is mounted or named in `/etc/fstab`.

## Left for later, and what each needs

- **Encrypting the archive** (`encrypt`): a flat key next to these. The passphrase is a secret: a root verb that reads stdin,
  a file under `/etc/swirlgate`. That file must not travel only inside the archive it opens. The archive's
  suffix changes, so `backup.archive_pattern`, the one place that knows the name, has to match both, or old archives are never pruned.
- **SMB** (`target = "smb"`, `smb_server`, `smb_share`, `smb_user`): `cifs-utils` as a second add-on, the password as a secret file handed to
  the unit with `LoadCredential=`, a branch in `backup_target.mount_argv` and one in the drop-in. `mount.cifs` takes a credentials file, so
  the password never reaches an argument.
- **Restoring from a target in the console**: reading is what this design never does. It would need a listing by mount, a size and content
  check of an archive somebody else could have written (it is unpacked as root), and a person's confirmation. Until
  then a person mounts the disk and follows the guide.

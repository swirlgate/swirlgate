# Snapshots and the OS rollback

## What is snapshotted, and when

![System → Snapshots & OS rollback](../images/console/snapshots.png#gh-light-mode-only)
![System → Snapshots & OS rollback](../images/console/snapshots-dark.png#gh-dark-mode-only)

An install from swirlgate's ISO puts `/` on btrfs in a subvolume (`@rootfs`) and keeps snapper's
snapshots in a subvolume of their own (`@snapshots`, mounted at `/.snapshots`); `/var/log` and
`/var/lib/swirlgate` are subvolumes too. Debian's apt hook (`/etc/apt/apt.conf.d/80snapper`) takes a
**pre/post pair around every apt run** — the nightly unattended-upgrades and `swirlgate upgrade`
included. The newest ten pairs are kept and snapper's own cleanup prunes the rest; the timeline
timer is off (swirlgate's install sets `TIMELINE_CREATE=no`). Nothing in swirlgate creates a snapshot:
the pairs are already there when you need one.

`swirlgate snapshots` (or System → Snapshots) shows the layout, the list, and the space.

## What goes back, and what does not

| goes back with the rollback | stays as it is |
|---|---|
| the operating system: every package, the kernel | `/var/log` — the logs of what went wrong |
| `/etc`, **including `/etc/swirlgate/swirlgate.toml`**: the box boots the config it had then | `/var/lib/swirlgate` — the config history, the console's accounts and audit, the leases |

After the reboot the box runs the config it had at that moment; the newer confirmed configs are
still in System → History, so bringing one back is an Apply away.

The rollback is a **rename**, not `snapper rollback`: a writable copy of the snapshot is made, the
current `@rootfs` is moved aside as `@rootfs.before-<n>-<time>`, the copy takes its name, and the
box reboots into it. (Grub and fstab name the subvolume `@rootfs` at every boot, which is exactly
why switching snapper's default subvolume would do nothing — and why renaming works.) Until the
box reboots it keeps running the system it was running, and until then the rollback can be
cancelled.

## The two `swirlgate rollback`

`swirlgate rollback` with no argument is the **config** rollback: the running config goes back the
way it was before the last `swirlgate apply` that is still waiting for its confirmation (what the confirm window
does when you never confirm). With nothing waiting it changes nothing and says so (exit code 2, as `swirlgate
confirm`): a confirmed change stays, and going back means applying the earlier config again (History).
`swirlgate rollback <n>` and `swirlgate rollback --cancel` are the **OS** rollback: boot snapshot
`n` instead of the current system, or undo a staged one before the reboot. Same word, different
reach — one file in seconds, versus renaming subvolumes and waiting for a reboot.

## The console page (System → Snapshots)

The list with each `post` folded into the `pre` it closes; "Roll back to here" on every `pre` and
`single`, behind a confirmation that says what goes back and what does not. While a rollback is
staged, every page of the console carries the banner; the page offers the reboot (the console's
one reboot confirmation, the same as System → Updates) and Cancel. After the reboot it says
"rolled back to snapshot N", lists the old root the rollback left behind, and offers **Delete old
root** to free its space. A viewer reads; an admin acts.

## From a shell

```
sudo swirlgate snapshots            # the layout, the list, the space, the rollback state
sudo swirlgate rollback 7           # boot snapshot #7 again (asks; --yes to skip)
sudo systemctl reboot              # the rollback takes effect here — swirlgate never reboots
sudo swirlgate rollback --cancel    # ... until the box has rebooted
```

A `post` is never a target: it is the state after the apt run that caused the problem, and the
refusal names the `pre` to use instead. Cancelling deletes the copy and puts the box's own root
back under `@rootfs`; nothing else changes.

## A box whose root is not btrfs

A box whose `/` is not btrfs (an install on an existing Debian, say) has nothing to rename: the
page and `swirlgate snapshots` say so — "root is ext4: no OS rollback" — and doctor skips the
checks. There is no upgrade path in place; the way to get a rollback-able box is to reinstall from
the ISO and restore from a backup ([Backup](backup.md)).

## When it goes wrong

- **Space.** Snapshots and the old roots hold space. `swirlgate snapshots` prints the device's
  size, use and free estimate; `btrfs filesystem usage /` says more. snapper's cleanup prunes the
  oldest pairs (with quotas off, its space limit cannot do anything — the number limit still
  does). Deleting an old root you no longer need is the biggest single win: the page's button or
  `swirlgate priv snapshots-drop-old-root NAME`.
- **The rolled-back system does not boot.** The system you left is still there under
  `@rootfs.before-...`. From a rescue system (or any way in that gets you a shell with btrfs
  tools): mount the filesystem's top level (`mount -o subvolid=5 /dev/<fs> /mnt`), move
  `@rootfs` aside and move that name back to `@rootfs`, unmount, reboot. Nothing else on the
  box needs to change.

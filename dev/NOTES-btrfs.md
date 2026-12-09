# Btrfs root — measurements (installer side)

Measured on an installer test machine (OVMF, Secure Boot on, 16 GB disk) with a swirlgate ISO and
the `swirlgate` partman recipe (EFI 538 MB + swap 1–4 GB + btrfs `/`).

## What Debian 13's installer does with a btrfs `/`

- It creates the root in a subvolume **`@rootfs`** (top level 5), not in the top level.
- fstab: `UUID=… / btrfs defaults,subvol=@rootfs`; mount options `discard=async,space_cache=v2`.
- grub `10_linux` adds `rootflags=subvol=@rootfs` (line 94: `rootflags=subvol=${rootsubvol}`); the kernel
  path is `/@rootfs/boot/vmlinuz-…`: **`/boot` lives inside `@rootfs`**, grub reads its `grub.cfg` there.
- ⇒ `snapper rollback` (sets the default subvolume) has no effect: every boot names `@rootfs`.
  **Rollback = rename** (top level mounted with `subvolid=5`): writable snapshot of
  `@snapshots/<n>/snapshot` → `@rootfs.new`; `@rootfs` → `@rootfs.before-…`; `@rootfs.new` → `@rootfs`;
  reboot. Verified: Secure Boot boot OK, a package installed after the snapshot gone, every snapshot
  still listed, console up. The running system keeps working on the renamed subvolume until the reboot.
- Secure Boot (shim + signed grub on the ESP) is unaffected: the ESP is not in any snapshot.

## Layout `late.sh` builds (verified on a fresh install)

```
@rootfs        /               (installer)
@snapshots     /.snapshots     snapper's; top level so a rename of @rootfs keeps them
@var_log       /var/log        not rolled back
@var_lib_swirlgate /var/lib/swirlgate  not rolled back: config history, console accounts + audit, leases
```

- `snapper create-config /` insists on creating a nested `/.snapshots`; `late.sh` deletes it and
  mounts `@snapshots` there (fstab line). `snapper --no-dbus` works inside the installer's chroot.
- snapper 0.10.6: Debian ships `/etc/apt/apt.conf.d/80snapper` (pre/post pair, description `apt`, on
  every apt run) and enables `snapper-timeline.timer`, `snapper-boot.timer` (a snapshot per boot),
  `snapper-cleanup.timer`. swirlgate: `TIMELINE_CREATE=no`, `NUMBER_LIMIT=10`, `NUMBER_LIMIT_IMPORTANT=5`,
  timeline + boot timers disabled, cleanup kept.
- The installer's own apt runs (the swirlgate .deb) leave no snapshot; the first one is the first
  apt run after installation.
- `grub-btrfs` (boot menu entries for snapshots) is not in Debian 13; not needed with rename rollback.
- A fresh install: 1.3 GB used on `/`.

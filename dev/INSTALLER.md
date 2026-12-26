# swirlgate — installer

swirlgate is a product, installed from a swirlgate ISO (option B of three:
A = the owner installs Debian and `apt install swirlgate` — still possible; C = a full A/B disk
image — only if a non-technical audience ever needs it).

## What it is

Debian's own netinst ISO, checked against Debian's signed checksums, with:
- `preseed.cfg` in the initrd: every question answered except **the keyboard**, **the admin password**
  and **the one that erases the disk** (`partman/confirm`, default No);
- our boot menus (`grub.cfg` for UEFI, `isolinux.cfg` for BIOS) — Debian's signed shim, GRUB and
  kernel are untouched, so it boots with **Secure Boot on**. The UEFI menu starts the install after
  10 s; the BIOS menu starts it at once;
- the swirlgate `.deb` on the medium (`/swirlgate/`), and the apt repository's public key next to it
  when `packaging/apt/swirlgate.gpg` exists in the tree; the rest of the packages come from deb.debian.org.

Build: `installer/build-iso.sh [swirlgate.deb]` → `dist/swirlgate-installer-<version>-amd64.iso` (+ `.sha256`).
Runs on the build host (arm64 is fine, it only rearranges files; needs `curl gpg xorriso cpio gzip`).
The Debian ISO is cached in `installer/cache/` and checked against the signed list on every build; with
the cache filled a build takes about 10 s. Write it to a USB stick with `dd` or any image writer.

### The source archive

`installer/source-archive.sh <iso> <outdir>` → `<outdir>/swirlgate-installer-<version>-sources.tar` (+ `.sha256`
with a bare file name). Run it on the ISO that is to be published, right after `build-iso.sh`; the two are one
build. It reads the medium itself, not a list: every `.deb` and `.udeb` in `/pool` and `/firmware`, the udebs of
the installer's initrd (from its dpkg status) with the `debian-installer` build, the `Built-Using` sources of
those packages (GRUB carries lzo2; the signed kernel, GRUB and shim come from `linux`, `grub2` and `shim`), and
the sources `README.source` names (syslinux, for isolinux). Binary → source: the `Source:` field's version, else
the binary's without a binNMU `+bN`. Each source is fetched with `apt-get source --only-source <name>=<version>`
under a private apt configuration (`~/.cache/swirlgate-source-archive/apt`; `/etc/apt` is not touched, nothing
is installed), then from snapshot.debian.org if the mirrors have moved on (each case is written to
`FALLBACKS.txt` in the archive and printed), and every file is checked against the `.dsc`'s sha256 list. A
source that cannot be fetched is in `MISSING.txt` and the script exits 1. Needs `xorriso dpkg-deb apt-get
apt-cache curl jq cpio gzip tar`, network access to deb.debian.org and snapshot.debian.org, and room: the
0.0.60 archive is 1.5 GB, and the working files are as large again until the run ends (`KEEP_WORK=1` keeps them).
The tar holds `MANIFEST.tsv` (binary, version, source, source version, files, sha256 of the `.dsc`),
`SOURCES.tsv`, `SHA256SUMS`, and for the packages from non-free, non-free-firmware and contrib `NONFREE.tsv`
(licences named in the copyright file, firmware file count, whether the Debian source is built from source or
is the vendor's binary) with the copyright files in `nonfree-copyright/`. It covers the medium only: the
installer downloads the rest of the installed system from deb.debian.org, and that never passes through us.
What is not checked: the `.dsc`'s maintainer signature (apt checks the `.dsc` against the signed Sources index;
a snapshot `.dsc` is checked only by the checksums and the file's hash name).

### A test ISO for a VM

A VM run answers everything with `SWIRLGATE_TEST_PRESEED` (build-iso.sh appends the file to the
preseed). Never set it for a release ISO. The file used for the VM runs:

```
d-i keyboard-configuration/xkb-keymap select us
d-i passwd/user-password password <throwaway>
d-i passwd/user-password-again password <throwaway>
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
```

`partman/confirm` is the erase question the product leaves to the owner; `confirm_nooverwrite` was
added with it (whether it is needed on an empty disk is untested). Such an ISO carries a password in
its initrd: keep it to test machines.

## What the install does

1. **Keyboard:** the installer's own "Keymap to use" question — unanswered in the preseed on purpose
   (the installer's own question). It comes before the password question, so the admin password is typed on the layout the
   owner picked; `late.sh` reads the answer from the installer's debconf
   (`keyboard-configuration/xkb-keymap`; the target's `/etc/default/keyboard` is only the fallback)
   and puts it in the factory config as `[system] keymap`, which `modules/keymap.py` writes back to
   `/etc/default/keyboard` — the box keeps the layout after the install. A layout the config does not
   accept is left out, and the install goes on. Language and locale stay `en_US.UTF-8`. The boot line
   is `priority=high` with **no `auto=true`**: auto mode defers the keyboard step and then skips it, so the install would use `us` without asking (and the password would be typed on the wrong layout). With `priority=high` "Keymap to use" is the first screen, nothing else is asked but the password and the
   erase, and the chosen Turkish (Q) is the console's layout after the install.
2. **Network during the install:** the first port with a link, by DHCP; the installer downloads
   Debian's packages through it. This port gets **no special role** on the installed box: `late.sh`
   passes it to `factory-config --mgmt`, which only checks that it is a wired NIC.
3. **Disk:** the largest disk that is neither removable nor the install medium (`pick-disk.sh`). EFI
   (about 0.5 GB), swap (1–4 GB) and one **btrfs** root. The owner confirms erasing it. `late.sh` then
   lays out the subvolumes (`dev/NOTES-btrfs.md`): `/` in `@rootfs` (fstab and GRUB pin
   `subvol=@rootfs`, `/boot` inside it), and beside it `@snapshots` (`/.snapshots`), `@var_log`
   (`/var/log`) and `@var_lib_swirlgate` (`/var/lib/swirlgate`), so logs, config history and console
   accounts survive an OS rollback. snapper is installed with `TIMELINE_CREATE=no`,
   `NUMBER_LIMIT=10`, `NUMBER_LIMIT_IMPORTANT=5`, its timeline and boot timers off: the only snapshots
   are the pre/post pairs Debian's apt hook takes around every apt run (a fresh box has none, hence
   doctor's `snapshots` WARN).
4. **Account:** `swirlgateadmin` (sudo, password asked); no root password. (`admin` is reserved by
   Debian.) It is in group `systemd-journal`, so it reads the journal without sudo.
5. `late.sh`, in this order: writes `/etc/swirlgate/appliance` (postinst reads it to put the SSH
   hardening in place without a key), disables the medium as an apt source, creates the btrfs
   subvolumes and the snapper config (3. above), installs swirlgate from the medium, then
   (`apt-source.sh`) writes the apt.swirlgate.org source and `/usr/share/keyrings/swirlgate.gpg`
   **only when the ISO was built with `packaging/apt/swirlgate.gpg` in the tree** — without it the
   install log says `no repository key on the medium; no swirlgate apt source written`, and the box
   gets new swirlgate versions only from a `.deb` until the source is added by hand
   (`docs/guides/updates.md`). Then the factory config (`swirlgate factory-config --mgmt <install NIC>
   --keymap <layout[:variant]>`, `swirlgate/factory.py`):
   - every wired NIC is a port pinned by MAC, named by bus order: `nic0` is the NIC with the lowest PCI
     address, then `nic1`, `nic2` …; USB NICs come after every PCI one;
   - **with two or more NICs** the box is a router: `nic0` is the **WAN**, a DHCP client in zone `wan`
     (input and forward dropped, masquerade); `nic1` is the **LAN**, `192.168.2.1/24` in zone `lan`,
     with a **DHCP server** (`.100`–`.250`, 12 h) and the box as gateway and DNS server; the console and
     SSH are reached from the LAN only; every other port is named and down;
   - **with one NIC** it cannot route: `nic0` is a DHCP client in zone `mgmt`, where the console
     answers;
   - the install's keyboard under `[system]`.
   It renders once so the port names reach the initramfs (`swirlgate-priv boot`, `boot-state`), adds
   the admin account to `systemd-journal`, hands the ports from ifupdown to systemd-networkd, and sets
   GRUB's menu to 2 s (7. below).
6. **First boot:** the login screen shows the version, the console address (`https://192.168.2.1:8443
   (on nic1)` on a router; on a one-NIC box the address DHCP gave `nic0`), the certificate fingerprint,
   the console key, the setup code and which account logs in on the screen (`swirlgate-issue.service`,
   written to `/run/issue.d/`, readable by root only). SSH is keys only and there are no keys yet: the console, from the LAN,
   is the way in. On a router the WAN drops what is sent to the console and SSH (zone `wan`, input `drop`: no
   answer at all, not a refusal). So a
   box installed with only the install port connected (the port that becomes `nic0`) shows no console
   until a computer is on `nic1`.
7. GRUB's menu waits **2 s** (Debian: 5): `late.sh` writes `/etc/default/grub.d/50-swirlgate.cfg`
   (`GRUB_TIMEOUT=2`) and runs `update-grub` (Debian's default is 5 s; shorter boots faster and still leaves time to reach the menu).

### Package diet

What the ISO and a fresh box leave out of what plain Debian would carry, because nothing on a swirlgate
box uses it (none of it needs a change to the swirlgate package):

- **Left off the medium** (`build-iso.sh`): Debian's graphical installer `install.amd/gtk/` (77 MB initrd)
  and its Xen PV installer `install.amd/xen/` (67 MB initrd). Our menus boot only `install.amd/vmlinuz` +
  `install.amd/initrd.gz`, and only that initrd carries the preseed; the ISO is 144 MB smaller. Debian's
  package pool is kept as Debian built it (debootstrap installs the base from it; much of the rest is
  firmware, kernel and boot loaders that some hardware path picks).
- **No tasksel** (`preseed.cfg`): `pkgsel/run_tasksel false` and `pkgsel/include openssh-server`. tasksel
  also installed the locale's task (`task-english`: `util-linux-locales`, `ispell` and three word lists) and
  stayed on the box itself. openssh-server is now a manually installed package.
- **Purged by `late.sh`** with `dpkg --purge` (which refuses anything a package still depends on and takes
  nothing else along): `installation-report`, `laptop-detect`; `xauth` and the X11 libraries only it uses
  (sshd runs with `X11Forwarding no`); `libgpg-error-l10n`, `libglib2.0-data` (message catalogs; the box runs
  en_US), `python3-babel` + `python-babel-localedata` (jinja2's Recommends; swirlgate reads its own `.mo`
  files), `iso-codes` (python3-apt's Recommends, read only by `aptsources`), `xdg-user-dirs`. `gnupg-l10n`
  stays: the `gnupg` package depends on it.
- **Also purged**: `os-prober` (as root it mounts every filesystem it finds, at each GRUB update), `tasksel`,
  `tasksel-data`, `task-english` and `task-ssh-server` where the base brought them, and `ifupdown` + `dhcpcd-base`: the
  ports are systemd-networkd's from the first boot. Then `apt-get autoremove --purge` for what only they had brought in.
- **setuid bits off** (`late.sh`, `dpkg-statoverride`, so package upgrades keep it): `chfn`, `chsh`, `newgrp`,
  `gpasswd`, `ssh-keysign`, `pppd`.
- **No cron** (`late.sh`): `cron` and `cron-daemon-common` are purged; Debian's jobs in `/etc/cron.*` have systemd
  timers. If a package came to depend on it, dpkg refuses and `cron.service` is disabled instead (the install log says
  which happened).

Debian brings none of these back on its own: apt installs Recommends only for packages it newly installs, and an add-on that needs
one of them names it as a dependency.

### Harmless lines in the install log

- `base-installer: warning: apt update failed: 100` — the medium is still an apt source at that point
  and our ISO has no Release file for it. Debian's packages come from the network mirror;
  `late.sh` disables the medium source later.
- `in-target: swirlgate: systemd-networkd is not enabled …` — postinst says it before `late.sh`
  enables networkd a few steps later.

## Testing on a VM

- **The reinstall loop.** On a VM the installer's eject does not stop the next boot from the ISO: the
  ISO's menu starts a second full install 10 s after the reboot. Detach the ISO and boot the disk
  (`--ide2 none --boot order=scsi0` on the hypervisor) when the installer leaves its screens. A small
  watcher on the hypervisor does it: it takes a screendump every 3 s and, once the blue d-i screens
  have been seen and then are gone for three samples, detaches the ISO and resets the VM. OVMF also
  keeps booting the old disk when one is bootable: wipe the disk header (or use a new disk) for a
  reinstall.
- **The LAN port serves DHCP.** With two NICs, the second one (`nic1`) runs a DHCP server from the
  first boot. It must never share a network with other machines: give the VM's second NIC no bridge
  (the hypervisor then uses a user-mode network inside QEMU) and set its link down; check in the guest
  that `nic1` is `NO-CARRIER`. The first NIC (`nic0`, the WAN, a DHCP client) may sit on a network with
  internet; the install needs it.
- The console answers on `192.168.2.1:8443` from the box itself even with `nic1` link-down (the address
  is configured), so the setup page can be checked from inside the guest: `curl` is not installed on a
  fresh box, use `python3` with an unverified TLS context.
- With the guest agent enabled on the VM (`--agent 1`), the checks run through it (`qm guest exec`) with
  nothing installed on the box and no SSH key needed: the agent answers
  from the first boot (Debian's installer adds `qemu-guest-agent` on a QEMU guest).

## Tested

A test install on a VM (q35, OVMF with Microsoft keys enrolled = Secure Boot on, 2 vCPU, 4 GB, 16 GB disk, two
virtio NICs: `nic0` on a network with internet, `nic1` bridge-less and link-down) runs unattended with a test
ISO in about 6 minutes. A release-shaped ISO (no test preseed, the apt key in the tree) asks three questions
(keymap, password twice, erase) and nothing else. What a good first boot shows:

- `SecureBoot enabled`; doctor `secure-boot` on and `boot-entries` boots through shim; `grub.cfg` has
  `set timeout=2`.
- `/` is `btrfs …[/@rootfs]` with `@snapshots`, `@var_log` and `@var_lib_swirlgate` mounted;
  `systemctl --failed` is empty and `is-system-running` says running.
- The login screen shows `https://192.168.2.1:8443 (on nic1)`; `/healthz` answers on `127.0.0.1` and
  `192.168.2.1`, the served certificate is the one on the screen; the setup code makes the first account and the
  browser lands on `/welcome` (a wrong code is a 403, the setup page then redirects to `/login`).
- The WAN address does not let 8443 and 22 through (zone `wan`, input `drop`: no answer at all, not a refusal);
  `sshd -T` says `passwordauthentication no`, `permitrootlogin no`; the nftables input and forward base chains
  have policy `drop`.
- Doctor runs 35 checks (0.0.60) with two expected WARNs on a fresh box, `timezone` (UTC) and `snapshots` (none
  yet; gone after the first apt run, which takes a pre/post pair).

Upgrading a box installed from an older ISO with `apt install ./swirlgate_<version>_all.deb`: the apt hook takes
a pre/post pair, the config stays byte for byte, console and doctor come back. `swirlgate rollback <pre> --yes`
plus a reboot boots the previous version with the same config; `swirlgate priv snapshots-drop-old-root` frees the
old root; upgrading again works. After a hard power stop (idle, during an apply, while an apply waits for its
confirmation) the box comes back with the old config, nothing pending and no failed unit; a hard stop 2 s after
`swirlgate confirm` leaves the new config on disk and running.

**Legacy BIOS** (SeaBIOS, same VM otherwise): the isolinux menu starts the install at once. The disk is an MBR
(`dos`) table: `sda1` btrfs root (boot flag), an extended partition with the swap, no ESP and no `bios_grub`
partition: `grub-pc` embeds GRUB's core in the gap before sector 2048 (`grub-pc/install_devices` is the disk by id,
the MBR carries the `GRUB` stage 1). Subvolumes and the snapper `root` config are as on UEFI; `grub.cfg` waits 2 s
(the `30` is only the `recordfail` branch) and `/sys/firmware/efi` is absent. Doctor ends with three WARNs:
`timezone`, `snapshots` and `secure-boot` (*booted in legacy BIOS mode*, fix: "reinstall in UEFI mode and turn
Secure Boot on in the firmware"); `boot-entries` is SKIP (*not booted in UEFI mode*).

**Package diet** (see above): the ISO shrinks 799,342,592 → 655,687,680 bytes and a fresh box has 353 packages
instead of 381, exactly the 28 listed and nothing else changed (same versions, `openssh-server` now manual,
nothing left in `rc` state). The wizard, an apply + confirm, an unattended-upgrades dry run, installing and
removing Suricata and CrowdSec from the console (a pre/post pair each) and a reboot all work: doctor 20 OK / 14
SKIP, no failed unit. Removing CrowdSec leaves `crowdsec-hubupdate.timer` failed (not-found) until the next
boot, with or without the diet.

Pitfalls to keep in mind when changing the installer:

- `admin` is a reserved name in Debian (hence `swirlgateadmin`).
- apt in the target waits for "the disc" (a cdrom source with our volume label): `late.sh` disables it.
- postinst's `systemctl enable --now` fails in a chroot: start only when systemd runs; `sshd -t` in the chroot
  needs `/run/sshd`; `echo` in dash eats agetty's `\4`: use `printf`.
- On a preseeded run d-i records `keyboard-configuration/xkb-keymap` but never writes `/etc/default/keyboard`
  (`cp: can't stat '/etc/default/keyboard'` in base-installer), so the target defaults to `us`: `late.sh` reads
  `debconf-get` first.
- Debian moves the previous point release to `cdimage/archive/` (the old one is a 404 on the main path), so
  `build-iso.sh` looks there too.
- A nested `<form>` in the wizard's step 3 made Next do nothing in a real browser; `tests/test_web_html_forms.py`
  fails on any nested form.
- The factory config is hand-formatted and the staged copy is `config.dumps`, so the review / Changes diff would
  show untouched sections: both sides are compared in the written form (`staging.canonical`).

On real hardware: remove the stick when the installer says so.

## Before an ISO is published

An ISO is not put on a release page until every line here is done:

1. **The source of what the ISO carries.** The medium redistributes Debian's packages (GPL, LGPL and others) and
   non-free firmware under the vendors' redistribution licences, so the corresponding source goes out with it
   (GPL-2.0 section 3, GPL-3.0 section 6): one archive of the Debian source packages for the exact versions in the
   medium's pool, published next to the ISO with its own `.sha256`, built in the same run as the ISO so the
   versions cannot drift: `installer/source-archive.sh <iso> <outdir>` writes
   `swirlgate-installer-<version>-sources.tar` and `.sha256` (see "The source archive" above). It lists the
   medium itself (pool, firmware, the initrd's udebs, `README.source`), so it must be run on the ISO that is
   published, and its output stays empty-handed (exit 1, `MISSING.txt`) if a source cannot be fetched.
   `docs/explanation/third-party.md` says where that archive is (the release page, next to the ISO). A link to
   Debian's own archives alone is not enough for a medium we hand out ourselves.
2. The ISO is built with `packaging/apt/swirlgate.gpg` in the tree (else the installed box has no swirlgate apt
   source) and from the release commit.
3. One install each on UEFI with Secure Boot, on BIOS (done with 0.0.60, see Tested), and on real hardware.
4. The ISO's `.sha256`, and both in the release notes with the archive key's and the release key's fingerprints.
5. The ISO and the source archive are in the release's signed `SHA256SUMS` (`RELEASE-SIGNING.md`).

## Open

- Where the ISO is published (and the apt repo for updates: an ISO built without
  `packaging/apt/swirlgate.gpg` writes no swirlgate source, so the release ISO needs the key in the tree).
- A real hardware run on a spare multi-NIC box.
- A serial-console boot entry for headless boxes (`console=ttyS0,115200`).

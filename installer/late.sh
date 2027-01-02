#!/bin/sh
# preseed/late_command (busybox sh, inside the Debian installer; the new system is /target).
# Turns the plain Debian into a swirlgate box: the package from the install medium, the factory config,
# port names in the initramfs, and systemd-networkd in place of ifupdown.
set -e
log() { logger -t swirlgate "$*"; echo "swirlgate: $*"; }

# Before the package: postinst reads this to put the SSH hardening in place without waiting for a
# key (on an appliance, SSH keys are added later; the console is the way in).
mkdir -p /target/etc/swirlgate
: > /target/etc/swirlgate/appliance

# The target still lists the install medium as an apt source until the installer's last step; apt
# would stop and wait for "the disc" (our ISO's label is not Debian's). Everything comes from the
# network mirror; swirlgate's own .deb is copied in.
sed -i 's/^deb cdrom:/# deb cdrom:/' /target/etc/apt/sources.list 2>/dev/null || true
for f in /target/etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && grep -q '^URIs: cdrom:' "$f" && sed -i '1i Enabled: no' "$f"
done

# The installer puts the root in the btrfs subvolume @rootfs (fstab and grub pin subvol=@rootfs, /boot inside it). Beside it: @snapshots (snapper's, so a rollback that
# swaps @rootfs keeps every snapshot), @var_log and @var_lib_swirlgate (logs, config history, console
# accounts and audit survive a rollback). Done before the package so its postinst writes into them.
# The two data directories get nosuid,nodev,noexec: nothing is run from them (swirlgate/mounts.py, which adds the
# same to a box installed without them and knows this line by its exact text).
rootdev=$(awk '$2 == "/target" && $3 == "btrfs" { print $1; exit }' /proc/mounts)
if [ -n "$rootdev" ]; then
    rootid=$(awk '$2 == "/" && $3 == "btrfs" { print $1; exit }' /target/etc/fstab)
    [ -n "$rootid" ] || { log "btrfs root without an fstab line"; exit 1; }
    log "btrfs root: subvolumes and snapper"
    in-target sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q snapper'
    # create-config makes /.snapshots a nested subvolume; replace it with the top-level @snapshots
    in-target snapper --no-dbus -c root create-config /
    in-target btrfs subvolume delete /.snapshots
    # mounted inside the target so the target's btrfs tool does the work (the installer may lack one)
    mkdir -p /target/mnt/swirlgate-top
    mount -t btrfs -o subvolid=5 "$rootdev" /target/mnt/swirlgate-top
    for pair in @snapshots:/.snapshots @var_log:/var/log @var_lib_swirlgate:/var/lib/swirlgate; do
        sub=${pair%%:*}; mp=${pair#*:}
        in-target btrfs subvolume create "/mnt/swirlgate-top/$sub"
        if [ -d "/target$mp" ]; then
            cp -a "/target$mp/." "/target/mnt/swirlgate-top/$sub/"
            rm -rf "/target$mp"
        fi
        mkdir -p "/target$mp"
        mount -t btrfs -o "subvol=$sub" "$rootdev" "/target$mp"
        case $sub in @snapshots) opts=defaults ;; *) opts=defaults,nosuid,nodev,noexec ;; esac
        echo "$rootid $mp btrfs $opts,subvol=$sub 0 0" >> /target/etc/fstab
    done
    umount /target/mnt/swirlgate-top
    rmdir /target/mnt/swirlgate-top
    chmod 750 /target/.snapshots
    # Only apt's pre/post pairs (/etc/apt/apt.conf.d/80snapper), the last 10; no hourly or boot ones. NUMBER_LIMIT counts
    # snapshots, and a pair is two.
    in-target snapper --no-dbus -c root set-config TIMELINE_CREATE=no NUMBER_LIMIT=20 NUMBER_LIMIT_IMPORTANT=5
    in-target systemctl disable snapper-timeline.timer snapper-boot.timer
fi

deb=$(ls /cdrom/swirlgate/swirlgate_*_all.deb | tail -n1)
cp "$deb" /target/tmp/swirlgate.deb
log "installing $(basename "$deb")"
in-target sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q /tmp/swirlgate.deb'
rm -f /target/tmp/swirlgate.deb

# Where the next swirlgate comes from (apt.swirlgate.org), when this ISO carries the repository's
# key; an ISO built without packaging/apt/swirlgate.gpg writes nothing here.
sh /swirlgate/apt-source.sh /cdrom/swirlgate /target || log "could not write the swirlgate apt source"

# The NIC the installer used (netcfg wrote it to the target's ifupdown config). The factory config names
# and assigns the ports by bus order (nic0 WAN, nic1 LAN — swirlgate/factory.py); this NIC is only checked.
iface=$(awk '$1 == "iface" && $2 != "lo" { print $2; exit }' /target/etc/network/interfaces)
[ -n "$iface" ] || { log "no install NIC found in /etc/network/interfaces"; exit 1; }
log "install NIC: $iface"

# The keyboard the owner chose. The admin password was typed on that layout, so the box keeps it —
# keymap = "<layout[:variant]>" in the factory config, which modules/keymap.py puts back on the box's
# own screen. A value the config would not accept is left out (below): the install goes on.
# The answer is read from the installer's own debconf first: on a preseeded run d-i records it
# (keyboard-configuration/xkb-keymap) but never writes /etc/default/keyboard, and the target then
# defaults to `us` (`cp: can't stat '/etc/default/keyboard'`). d-i's value is
# `layout` or `layout(variant)`. The target's file is only the fallback.
kanswer=$(debconf-get keyboard-configuration/xkb-keymap 2>/dev/null || true)
case "$kanswer" in
    *"("*")") klayout=${kanswer%%(*}; kvariant=${kanswer#*(}; kvariant=${kvariant%)} ;;
    *) klayout=$kanswer; kvariant="" ;;
esac
if [ -z "$klayout" ]; then
    klayout=$(sed -n 's/^XKBLAYOUT=//p' /target/etc/default/keyboard 2>/dev/null | tr -d '"' | cut -d, -f1)
    kvariant=$(sed -n 's/^XKBVARIANT=//p' /target/etc/default/keyboard 2>/dev/null | tr -d '"' | cut -d, -f1)
fi
keymap=$(printf '%s%s' "$klayout" "${kvariant:+:$kvariant}" | tr -cd 'A-Za-z0-9:_-')
kmarg=""
if [ -n "$keymap" ]; then
    log "keyboard: $keymap (from the installer's answer)"
    kmarg="--keymap '$keymap'"
else
    log "no keyboard answer from the installer; the box keeps its own"
fi
in-target sh -c "swirlgate factory-config --mgmt '$iface' $kmarg > /etc/swirlgate/swirlgate.toml.new"
# A layout the config does not take must not stop the install: keep the box's own keyboard instead.
if [ -n "$kmarg" ] && ! in-target swirlgate validate /etc/swirlgate/swirlgate.toml.new >/dev/null 2>&1; then
    log "keyboard '$keymap' is not a keymap the config takes; the factory config leaves it out"
    in-target sh -c "swirlgate factory-config --mgmt '$iface' > /etc/swirlgate/swirlgate.toml.new"
fi
mv /target/etc/swirlgate/swirlgate.toml.new /target/etc/swirlgate/swirlgate.toml
in-target python3 -I -m swirlgate.private_files        # root and the console's user read it, nobody else
in-target swirlgate validate

# Render once now: this writes the port-naming .link files to /etc/systemd/network, and the
# initramfs must carry them (the NIC drivers load there, before the real root). boot-state rebuilds
# the initramfs and stores the digest it was built with, so the first boot does not build it again.
in-target swirlgate-priv boot
in-target swirlgate-priv boot-state

# The admin account reads the system journal without sudo (`journalctl -b`, and doctor's log-based
# hints): after a power cut the first question is what the boot said. Read access only; the account's
# sudo still asks for its password.
admin=$(debconf-get passwd/username 2>/dev/null || true)
[ -n "$admin" ] || admin=swirlgateadmin
in-target usermod -aG systemd-journal "$admin" || log "could not add $admin to systemd-journal"

printf 'auto lo\niface lo inet loopback\n' > /target/etc/network/interfaces
in-target systemctl enable systemd-networkd.service

# Package diet: packages the installer leaves behind that nothing on a
# swirlgate box uses. dpkg, not apt: dpkg refuses to remove a package something still depends on and never
# takes anything else along, so a box where one of them is needed after all keeps it (and says so here).
# A name that is not installed is skipped.
# - installation-report, laptop-detect: installed by the installer's package step for its own report and for
#   tasksel's laptop task; nothing depends on them.
# - xauth and the X11 client libraries only it uses: openssh-server recommends xauth for X11 forwarding,
#   which swirlgate turns off (packaging/ssh/10-swirlgate.conf, X11Forwarding no; doctor checks it).
# - translations and data that only a Recommends brought in, for programs that never read them here: the
#   box runs in en_US (the console translates itself), so the message catalogs libgpg-error-l10n and
#   libglib2.0-data are unused (gnupg-l10n stays: the gnupg package depends on it); python3-babel +
#   python-babel-localedata (jinja2 recommends Babel, which swirlgate does not import: its catalogs are
#   plain .mo files, tools/msgfmt.py); iso-codes (python3-apt recommends it for aptsources, which neither
#   swirlgate nor unattended-upgrades imports); xdg-user-dirs (glib recommends it for desktop sessions).
# - os-prober: grub recommends it; it mounts every filesystem it finds, as root, to list other systems in the boot menu,
#   and this disk has one system.
# - tasksel and its tasks: not run (preseed.cfg), but a base install may bring them. task-ssh-server is only the
#   metapackage; openssh-server is installed by name.
# - ifupdown and dhcpcd-base: the ports are systemd-networkd's from the first boot, and /etc/network/interfaces, written
#   above, names nothing but the loopback, which systemd brings up itself.
diet="installation-report laptop-detect os-prober"
diet="$diet tasksel tasksel-data task-english task-ssh-server ifupdown dhcpcd-base"
diet="$diet xauth libx11-6 libx11-data libxau6 libxcb1 libxdmcp6 libxext6 libxmuu1"
diet="$diet libgpg-error-l10n libglib2.0-data python3-babel python-babel-localedata iso-codes xdg-user-dirs"
log "package diet: purging $diet"
in-target dpkg --purge $diet || log "package diet: dpkg left some of them installed (see above)"

# No cron: a root daemon with no sandbox whose directories are the first place to leave something that comes back. Every
# job in them is one Debian also ships as a systemd timer (apt-daily, dpkg-db-backup, e2scrub_all, logrotate), and the
# cron copy does nothing where systemd runs. An owner who wants it installs it. If a package needs it after all, dpkg
# refuses and the daemon is only kept from starting.
log "removing cron"
in-target dpkg --purge cron cron-daemon-common || {
    log "cron stays installed (a package needs it, see above) and is disabled"
    in-target systemctl disable cron.service || log "could not disable cron.service"
}

# What only the packages above had brought in. The packages swirlgate names (its Depends) and the ones installed by name
# are never in that list.
in-target sh -c 'DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y -q' || log "apt-get autoremove failed"

# setuid programs nothing on a router uses: a bug in one of them is a way from any account to root. An override and not
# a chmod: dpkg applies it again at every upgrade of the package. su, sudo, passwd, mount and umount keep theirs. pppd is
# started by systemd as a user of its own with the two capabilities it needs; the bit only lets other users dial.
for f in /usr/bin/chfn /usr/bin/chsh /usr/bin/newgrp /usr/bin/gpasswd /usr/lib/openssh/ssh-keysign /usr/sbin/pppd; do
    [ -f "/target$f" ] || { log "setuid: no $f on this system"; continue; }
    in-target dpkg-statoverride --force-statoverride-add --update --add root root 0755 "$f" \
        || log "setuid: could not take the bit off $f"
done

# GRUB's menu waits 2 s, not Debian's 5: a router should come back fast after a power cut, and 2 s is
# still enough to reach the menu with a keyboard on the box. A drop-in, so
# /etc/default/grub stays Debian's.
mkdir -p /target/etc/default/grub.d
printf '# swirlgate installer: the boot menu waits 2 s (Debian: 5)\nGRUB_TIMEOUT=2\n' \
    > /target/etc/default/grub.d/50-swirlgate.cfg
in-target update-grub || log "update-grub failed: the menu keeps Debian's 5 s"
log "done"

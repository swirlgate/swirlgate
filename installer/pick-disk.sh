#!/bin/sh
# partman/early_command (busybox sh, inside the Debian installer): preselect the disk to install on,
# so the installer does not ask which one. The largest disk that is neither removable nor the medium
# the installer itself runs from. With no candidate, nothing is set and the installer asks.
# The owner still has to confirm erasing it (partman/confirm is not preseeded).

# the install medium's disk: /dev/sdb1 → /dev/sdb, /dev/nvme0n1p1 → /dev/nvme0n1, /dev/sr0 stays
medium=$(awk '$2 == "/cdrom" { print $1 }' /proc/mounts | head -n1)
case "$medium" in
    /dev/nvme*|/dev/mmcblk*) medium=${medium%p[0-9]*} ;;
    /dev/sd*|/dev/vd*) medium=$(echo "$medium" | sed 's/[0-9]*$//') ;;
esac

best=
best_size=0
for dev in $(list-devices disk); do
    [ "$dev" = "$medium" ] && continue
    name=${dev#/dev/}
    [ "$(cat "/sys/block/$name/removable" 2>/dev/null)" = 1 ] && continue
    size=$(cat "/sys/block/$name/size" 2>/dev/null || echo 0)
    if [ "$size" -gt "$best_size" ]; then
        best=$dev
        best_size=$size
    fi
done

if [ -n "$best" ]; then
    logger -t swirlgate "installing on $best ($((best_size / 2048)) MiB); install medium: ${medium:-none}"
    debconf-set partman-auto/disk "$best"
else
    logger -t swirlgate "no disk preselected; the installer will ask"
fi

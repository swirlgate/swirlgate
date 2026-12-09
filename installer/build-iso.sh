#!/bin/sh
# Build the swirlgate installer ISO: Debian's own netinst, verified, with the preseed in its initrd, our
# boot menus, and the swirlgate .deb on the medium. Nothing Debian signs is changed (shim, GRUB, kernel),
# so the result boots with Secure Boot on. Runs on any Debian-ish host (arm64 is fine): it only
# rearranges files. Needs: curl gpg xorriso cpio gzip.
#
#   installer/build-iso.sh [path/to/swirlgate_X_all.deb]     (default: the newest in dist/)
#   → dist/swirlgate-installer-<swirlgate version>-amd64.iso      (write it to a USB stick with dd)
set -eu
cd "$(dirname "$0")/.."
HERE=installer
CACHE=$HERE/cache
DEBIAN_VERSION=${DEBIAN_VERSION:-13.8.0}
ISO_NAME=debian-$DEBIAN_VERSION-amd64-netinst.iso
# The current point release lives under debian-cd/; the day the next one is out, Debian moves the
# older one to cdimage/archive/. Try both, so a pinned version keeps building.
BASE=
for b in https://cdimage.debian.org/debian-cd/$DEBIAN_VERSION/amd64/iso-cd \
         https://cdimage.debian.org/cdimage/archive/$DEBIAN_VERSION/amd64/iso-cd; do
    if curl -fsSL -o /dev/null "$b/SHA512SUMS"; then BASE=$b; break; fi
done
[ -n "$BASE" ] || { echo "Debian $DEBIAN_VERSION netinst not found under debian-cd/ or cdimage/archive/" >&2; exit 1; }
# "Debian CD signing key" — https://www.debian.org/CD/verify
CD_KEY=DF9B9C49EAA9298432589D76DA87E80D6294BE9B

deb=${1:-$(ls dist/swirlgate_*_all.deb 2>/dev/null | sort -V | tail -n1)}
[ -f "$deb" ] || { echo "no swirlgate .deb (run packaging/build-deb.sh first)" >&2; exit 1; }
version=$(dpkg-deb -f "$deb" Version)
out=dist/swirlgate-installer-$version-amd64.iso

# 1. Debian's ISO, checked against the signed checksum list. A cached ISO is re-checked every time.
mkdir -p "$CACHE"
curl -fsSL -o "$CACHE/SHA512SUMS" "$BASE/SHA512SUMS"
curl -fsSL -o "$CACHE/SHA512SUMS.sign" "$BASE/SHA512SUMS.sign"
GNUPGHOME=$(mktemp -d); export GNUPGHOME
work=$(mktemp -d)
trap 'rm -rf "$GNUPGHOME" "$work"' EXIT
gpg -q --keyserver hkps://keyring.debian.org --recv-keys "$CD_KEY" 2>/dev/null
gpg --status-fd 1 --verify "$CACHE/SHA512SUMS.sign" "$CACHE/SHA512SUMS" 2>/dev/null |
    grep -q "^\[GNUPG:\] VALIDSIG $CD_KEY " || { echo "SHA512SUMS is not signed by $CD_KEY" >&2; exit 1; }
[ -f "$CACHE/$ISO_NAME" ] || curl -fL -o "$CACHE/$ISO_NAME" "$BASE/$ISO_NAME"
(cd "$CACHE" && grep " $ISO_NAME\$" SHA512SUMS | sha512sum -c --quiet) ||
    { echo "$ISO_NAME does not match the signed checksum" >&2; exit 1; }

# 2. The initrd with our three files appended (the kernel unpacks concatenated cpio archives).
xorriso -osirrox on -indev "$CACHE/$ISO_NAME" -extract /install.amd/initrd.gz "$work/initrd.gz" \
    -extract /md5sum.txt "$work/md5sum.txt" >/dev/null 2>&1
chmod u+w "$work/initrd.gz" "$work/md5sum.txt"
mkdir -p "$work/add/swirlgate"
cp "$HERE/preseed.cfg" "$work/add/preseed.cfg"
# Test builds only (VM runs): SWIRLGATE_TEST_PRESEED appends answers to the questions the product leaves
# to the owner (erase, password) and anything else a test needs. Never set for a release ISO.
if [ -n "${SWIRLGATE_TEST_PRESEED:-}" ]; then
    printf '\n# --- test answers (SWIRLGATE_TEST_PRESEED) ---\n' >> "$work/add/preseed.cfg"
    cat "$SWIRLGATE_TEST_PRESEED" >> "$work/add/preseed.cfg"
fi
cp "$HERE/pick-disk.sh" "$HERE/late.sh" "$HERE/apt-source.sh" "$work/add/swirlgate/"
(cd "$work/add" && find . | cpio -o -H newc --quiet | gzip -9) >> "$work/initrd.gz"

# 3. md5sum.txt (the installer's own "check the medium" step reads it) for what changed or was added.
mkdir -p "$work/iso/swirlgate"
cp "$deb" "$work/iso/swirlgate/"
# The apt repository's public key, only once it is in the repo; without
# it the medium is what it was, and late.sh writes no swirlgate source.
KEY=packaging/apt/swirlgate.gpg
[ ! -f "$KEY" ] || cp "$KEY" "$work/iso/swirlgate/swirlgate.gpg"
cp "$HERE/grub.cfg" "$work/grub.cfg"
cp "$HERE/isolinux.cfg" "$work/isolinux.cfg"
md5() { md5sum "$1" | cut -d' ' -f1; }
grep -v -e ' \./install.amd/initrd.gz$' -e ' \./boot/grub/grub.cfg$' -e ' \./isolinux/isolinux.cfg$' \
    -e ' \./install.amd/gtk/' -e ' \./install.amd/xen/' "$work/md5sum.txt" > "$work/md5sum.new"
{
    echo "$(md5 "$work/initrd.gz")  ./install.amd/initrd.gz"
    echo "$(md5 "$work/grub.cfg")  ./boot/grub/grub.cfg"
    echo "$(md5 "$work/isolinux.cfg")  ./isolinux/isolinux.cfg"
    echo "$(md5 "$deb")  ./swirlgate/$(basename "$deb")"
    [ ! -f "$KEY" ] || echo "$(md5 "$KEY")  ./swirlgate/swirlgate.gpg"
} >> "$work/md5sum.new"

# 4. Repack, replaying Debian's boot records (BIOS isolinux, UEFI efi.img, hybrid MBR/GPT for USB).
# Left out: Debian's graphical installer (install.amd/gtk, ~77 MB) and
# its Xen PV installer (install.amd/xen, ~67 MB). Our two menus boot only install.amd/vmlinuz with
# install.amd/initrd.gz, and only that initrd carries the preseed, so neither could install a swirlgate box.
# The kernel they shared (install.amd/vmlinuz) stays.
mkdir -p dist
rm -f "$out"
xorriso -indev "$CACHE/$ISO_NAME" -outdev "$out" \
    -volid "SWIRLGATE_$(echo "$version" | tr -c '0-9A-Za-z\n' '_')" \
    -rm_r /install.amd/gtk /install.amd/xen -- \
    -map "$work/initrd.gz" /install.amd/initrd.gz \
    -map "$work/grub.cfg" /boot/grub/grub.cfg \
    -map "$work/isolinux.cfg" /isolinux/isolinux.cfg \
    -map "$work/iso/swirlgate" /swirlgate \
    -map "$work/md5sum.new" /md5sum.txt \
    -boot_image any replay >/dev/null 2>&1
( cd "$(dirname "$out")" && sha256sum "$(basename "$out")" ) | tee "$out.sha256"   # a bare name: the file is checked next to a downloaded ISO

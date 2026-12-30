#!/bin/sh
# The project's apt source for an installed box, written by late.sh (busybox sh, in the Debian
# installer) or by a test. Only when the medium carries the repository's public key (build-iso.sh puts
# packaging/apt/swirlgate.gpg there when that file exists); without it nothing is written and the box is
# installed without it. No network is needed: the key comes from the medium.
#   sh apt-source.sh <medium dir with swirlgate.gpg> <target root>
set -e
medium=$1 target=$2
if [ ! -f "$medium/swirlgate.gpg" ]; then
    echo "swirlgate: no repository key on the medium; no swirlgate apt source written"
    exit 0
fi
mkdir -p "$target/usr/share/keyrings" "$target/etc/apt/sources.list.d"
cp "$medium/swirlgate.gpg" "$target/usr/share/keyrings/swirlgate.gpg"
chmod 644 "$target/usr/share/keyrings/swirlgate.gpg"
cat > "$target/etc/apt/sources.list.d/swirlgate.sources" <<'SRC'
# swirlgate's own packages (docs: OS updates). System → Maintenance → Updates installs them; the nightly run does not.
Types: deb
URIs: http://apt.swirlgate.org
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/swirlgate.gpg
SRC
chmod 644 "$target/etc/apt/sources.list.d/swirlgate.sources"
echo "swirlgate: apt source apt.swirlgate.org (stable) written"

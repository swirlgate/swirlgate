#!/bin/bash
# Build swirlagent_<version>_all.deb with dpkg-deb (no debhelper): the brain's agent, pure standard-library
# Python, for the box swirlgate runs on. It ships no model, no model server, no docs site.
# The version is the repo's one version (pyproject.toml). Run on Debian/Ubuntu (needs dpkg-deb). Output: dist/.
set -euo pipefail
# The package's modes come from here, not from the checkout or the caller: files the script writes get
# 0644/0755 under any umask, and the Python tree is copied as 0644 files in 0755 directories (no file in it
# is executable; the entry points, maintainer scripts and helpers are installed with explicit modes below).
umask 022
cd "$(dirname "$0")/.."
VERSION=$(python3 -c 'import tomllib;print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
ROOT=$(mktemp -d); trap 'rm -rf "$ROOT"' EXIT
PY=$ROOT/usr/lib/python3/dist-packages

install -d "$PY" "$ROOT/usr/bin" "$ROOT/usr/lib/systemd/system" "$ROOT/DEBIAN" "$ROOT/usr/share/doc/swirlagent"
rsync -a --chmod=D755,F644 --exclude __pycache__ swirlagent "$PY/"
# swirlagent.__version__ reads importlib.metadata: without a dist-info it falls back to 0.0.0+dev.
install -d "$PY/swirlagent-$VERSION.dist-info"
printf 'Metadata-Version: 2.1\nName: swirlagent\nVersion: %s\n' "$VERSION" > "$PY/swirlagent-$VERSION.dist-info/METADATA"
cat > "$ROOT/usr/bin/swirlagent" <<'PY'
#!/usr/bin/python3
import sys
from swirlagent.cli import main
sys.exit(main())
PY
chmod 755 "$ROOT/usr/bin/swirlagent"
install -m 644 packaging/agent/swirlagent.service \
    packaging/agent/swirlagent-state.service packaging/agent/var-lib-swirlagent.mount \
    packaging/agent/swirlagent-apt.service packaging/agent/swirlagent-apt.path \
    packaging/agent/swirlagent-doctor.service packaging/agent/swirlagent-doctor.timer \
    "$ROOT/usr/lib/systemd/system/"
# What makes the agent's state file system, once, as root (swirlagent-state.service)
install -d "$ROOT/usr/lib/swirlagent"
install -m 755 packaging/agent/state-image "$ROOT/usr/lib/swirlagent/state-image"
# The self-upgrade origin is derived again after every successful apt update (not a conffile: removed with
# the package, and the hook checks that the program is there)
install -d "$ROOT/etc/apt/apt.conf.d"
install -m 644 packaging/agent/51swirlagent-origin "$ROOT/etc/apt/apt.conf.d/51swirlagent-origin"
# The archive key (public key only), in a directory this package owns: the postinst puts it into
# /usr/share/keyrings/swirlgate.gpg (swirlgate does the same from its own directory; dpkg would refuse one
# file owned by both). A tree without the key builds without it and says so.
if [ -s packaging/apt/swirlgate.gpg ]; then
    install -d "$ROOT/usr/share/swirlagent/keyring"
    install -m 644 packaging/apt/swirlgate.gpg "$ROOT/usr/share/swirlagent/keyring/swirlgate.gpg"
else
    echo "build-agent-deb: packaging/apt/swirlgate.gpg is missing; this package carries no archive key" >&2
fi
install -m 644 packaging/copyright "$ROOT/usr/share/doc/swirlagent/copyright"
install -m 755 packaging/agent/postinst packaging/agent/prerm packaging/agent/postrm "$ROOT/DEBIAN/"
# (no comments inside the control file: dpkg-deb refuses them)
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: swirlagent
Version: $VERSION
Architecture: all
Maintainer: Swirlgate maintainers <packages@swirlgate.org>
Depends: python3 (>= 3.10), adduser, ca-certificates, e2fsprogs
Section: net
Priority: optional
Description: The brain's agent for a swirlgate firewall
 swirlagent runs on the firewall itself, as a user of its own in a unit that shows it none of
 the firewall's files. It opens no port, talks to the console over a socket on the box and to
 the one model the firewall's configuration names. The console's Brain page turns it on.
CTRL
mkdir -p dist
dpkg-deb --root-owner-group --build "$ROOT" "dist/swirlagent_${VERSION}_all.deb" >/dev/null
echo "dist/swirlagent_${VERSION}_all.deb"

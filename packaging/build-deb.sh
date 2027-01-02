#!/bin/bash
# Build swirlgate_<version>_all.deb with dpkg-deb (no debhelper): the package is pure Python on top of
# Debian's own python3-* packages. Run on Debian (needs dpkg-deb). Output: dist/.
set -euo pipefail
# The package's modes come from here, not from the checkout or the caller: files the script writes get
# 0644/0755 under any umask, and the Python tree is copied as 0644 files in 0755 directories (no file in it
# is executable; the entry points, maintainer scripts and helpers are installed with explicit modes below).
umask 022
cd "$(dirname "$0")/.."
VERSION=$(python3 -c 'import tomllib;print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
ROOT=$(mktemp -d); trap 'rm -rf "$ROOT"' EXIT
PY=$ROOT/usr/lib/python3/dist-packages

install -d "$PY" "$ROOT/usr/sbin" "$ROOT/usr/bin" "$ROOT/usr/lib/systemd/system" \
           "$ROOT/DEBIAN" "$ROOT/usr/share/doc/swirlgate"
rsync -a --chmod=D755,F644 --exclude __pycache__ --exclude '*.mo' swirlgate "$PY/"
# The console's translation catalogs. The .po files came with the rsync above (they are inside
# the package, next to the templates that ask for the words); the binary .mo the console reads is
# compiled here, beside each .po, and is never in the repo. So it lands in the package at
# /usr/lib/python3/dist-packages/swirlgate/web/locale/<lang>/LC_MESSAGES/swirlgate.mo — the path
# swirlgate/web/app.py's LOCALE_DIR resolves to when the package is imported.
while IFS= read -r -d '' po; do
    python3 tools/msgfmt.py "$po" "${po%.po}.mo"
done < <(find "$PY/swirlgate/web/locale" -name '*.po' -print0 2>/dev/null)
# What each configuration key means: the console's search looks in it (swirlgate/web/search.py)
install -m 644 tools/config-keys.toml "$PY/swirlgate/web/config-keys.toml"
# The documentation, served by the console at /docs (swirlgate/web/app.py DOCS_DIR): built fresh each
# time, so a package never carries docs from another version. `make docs` needs the network once, for
# its own venv (Zensical); the site it builds reaches nothing outside the box.
# `docs-box`, not `docs`: the same pages without the brand kit and the README's pictures (about 1.6 MB a box never
# shows; the website keeps them, tools/build-website.sh runs `make docs`).
make docs-box
install -d "$ROOT/usr/share/swirlgate/docs"
cp -r site-box/. "$ROOT/usr/share/swirlgate/docs/"
find "$ROOT/usr/share/swirlgate/docs" -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
# swirlgate.__version__ reads importlib.metadata: without a dist-info it falls back to 0.0.0+dev.
install -d "$PY/swirlgate-$VERSION.dist-info"
printf 'Metadata-Version: 2.1\nName: swirlgate\nVersion: %s\n' "$VERSION" > "$PY/swirlgate-$VERSION.dist-info/METADATA"
cat > "$ROOT/usr/sbin/swirlgate-priv" <<'PY'
#!/usr/bin/python3
import sys
from swirlgate.priv import main
sys.exit(main())
PY
cat > "$ROOT/usr/bin/swirlgate" <<'PY'
#!/usr/bin/python3
import sys
from swirlgate.cli import main
sys.exit(main())
PY
chmod 755 "$ROOT/usr/sbin/swirlgate-priv" "$ROOT/usr/bin/swirlgate"
# swg: the short name for typing (sg is taken: /usr/bin/sg ships in Debian's essential login package)
ln -s swirlgate "$ROOT/usr/bin/swg"
install -m 644 packaging/systemd/*.service packaging/systemd/*.socket packaging/systemd/*.timer packaging/systemd/*.path \
    "$ROOT/usr/lib/systemd/system/"
# Debian's journal uploader needs one condition of its own (see swirlgate/modules/journal_export.py):
# without it an enabled unit on a box with no [journal_export] section retries a missing URL forever.
install -d "$ROOT/usr/lib/systemd/system/systemd-journal-upload.service.d"
install -m 644 packaging/systemd/systemd-journal-upload.service.d/swirlgate.conf \
    "$ROOT/usr/lib/systemd/system/systemd-journal-upload.service.d/"
for u in apt-daily apt-daily-upgrade; do
    install -d "$ROOT/usr/lib/systemd/system/$u.service.d"
    install -m 644 "packaging/systemd/$u.service.d/50-swirlgate.conf" "$ROOT/usr/lib/systemd/system/$u.service.d/"
done
# networkd-wait-online: one uplink up is online (modules/network.py, _online)
install -d "$ROOT/usr/lib/systemd/system/systemd-networkd-wait-online.service.d"
install -m 644 packaging/systemd/systemd-networkd-wait-online.service.d/50-swirlgate.conf \
    "$ROOT/usr/lib/systemd/system/systemd-networkd-wait-online.service.d/"
# systemd feeds the hardware watchdog, on every box that has one
install -d "$ROOT/usr/lib/systemd/system.conf.d"
install -m 644 packaging/systemd/system.conf.d/50-swirlgate-watchdog.conf "$ROOT/usr/lib/systemd/system.conf.d/"
install -d "$ROOT/usr/lib/swirlgate"
install -m 755 packaging/lib/zeek-setup "$ROOT/usr/lib/swirlgate/zeek-setup"
install -m 755 packaging/lib/zeek-prepare "$ROOT/usr/lib/swirlgate/zeek-prepare"
install -m 755 packaging/lib/crowdsec-setup "$ROOT/usr/lib/swirlgate/crowdsec-setup"
# CrowdSec: the vendor units run only while [crowdsec] is configured
for u in crowdsec crowdsec-firewall-bouncer crowdsec-hubupdate; do
    install -d "$ROOT/usr/lib/systemd/system/$u.service.d"
    install -m 644 "packaging/systemd/$u.service.d/50-swirlgate.conf" "$ROOT/usr/lib/systemd/system/$u.service.d/"
done
install -m 755 packaging/lib/sqm "$ROOT/usr/lib/swirlgate/sqm"
install -m 755 packaging/lib/pppd-stop "$ROOT/usr/lib/swirlgate/pppd-stop"
# pppd without root: the filter it is started with, and what is open to its user
python3 tools/pppd_uid_filter.py > "$ROOT/usr/lib/swirlgate/pppd-uid.bpf"
install -d "$ROOT/usr/lib/tmpfiles.d" "$ROOT/usr/lib/sysusers.d"
install -m 644 packaging/sysusers/swirlgate-ppp.conf "$ROOT/usr/lib/sysusers.d/swirlgate-ppp.conf"
install -m 644 packaging/sysusers/swirlgate-alert-stamp.conf "$ROOT/usr/lib/sysusers.d/swirlgate-alert-stamp.conf"
install -m 644 packaging/tmpfiles/swirlgate-pppd.conf "$ROOT/usr/lib/tmpfiles.d/swirlgate-pppd.conf"
# The UPS add-on: upsmon's hook, and the very last step of a shutdown on battery (it ends at once in any other).
install -m 755 packaging/lib/ups-notify "$ROOT/usr/lib/swirlgate/ups-notify"
install -d "$ROOT/usr/lib/systemd/system-shutdown"
install -m 755 packaging/lib/ups-killpower "$ROOT/usr/lib/systemd/system-shutdown/swirlgate-ups"
install -m 755 packaging/lib/issue "$ROOT/usr/lib/swirlgate/issue"
install -m 755 packaging/lib/hostname "$ROOT/usr/lib/swirlgate/hostname"
install -m 755 packaging/lib/timezone "$ROOT/usr/lib/swirlgate/timezone"
install -m 755 packaging/lib/suricata-sources "$ROOT/usr/lib/swirlgate/suricata-sources"
# The script the transient swirlgate-upgrade unit runs, and the two hook directories it walks
# (empty in the package: a snapshot hook can go into pre/).
install -m 755 packaging/lib/upgrade "$ROOT/usr/lib/swirlgate/upgrade"
install -d "$ROOT/usr/lib/swirlgate/upgrade.d/pre" "$ROOT/usr/lib/swirlgate/upgrade.d/post"
printf '' > "$ROOT/usr/lib/swirlgate/upgrade.d/pre/.keep"
printf '' > "$ROOT/usr/lib/swirlgate/upgrade.d/post/.keep"
install -d "$ROOT/etc/ppp/ip-up.d"
install -m 755 packaging/ppp/swirlgate-forwarding "$ROOT/etc/ppp/ip-up.d/swirlgate-forwarding"
install -d "$ROOT/etc/ppp/ip-down.d"
install -m 755 packaging/ppp/swirlgate-uplink-dns-up "$ROOT/etc/ppp/ip-up.d/swirlgate-uplink-dns"
install -m 755 packaging/ppp/swirlgate-uplink-dns-down "$ROOT/etc/ppp/ip-down.d/swirlgate-uplink-dns"
# Hardening: sysctls (vendor dir, admin overrides in /etc), the sshd drop-in postinst places only
# when nobody can be locked out, and daily security updates (a conffile: the admin may tune it).
install -d "$ROOT/usr/lib/sysctl.d" "$ROOT/usr/share/swirlgate" "$ROOT/etc/apt/apt.conf.d"
install -m 644 packaging/sysctl/90-swirlgate.conf "$ROOT/usr/lib/sysctl.d/90-swirlgate.conf"
install -d "$ROOT/usr/lib/modprobe.d"
install -m 644 packaging/modprobe/swirlgate.conf "$ROOT/usr/lib/modprobe.d/swirlgate.conf"
# The egress chain of a network device that udev adds or renames (swirlgate/egress.py)
install -d "$ROOT/usr/lib/udev/rules.d"
install -m 644 packaging/udev/90-swirlgate-egress.rules "$ROOT/usr/lib/udev/rules.d/90-swirlgate-egress.rules"
install -m 644 packaging/udev/60-swirlgate-ppp.rules "$ROOT/usr/lib/udev/rules.d/60-swirlgate-ppp.rules"
install -m 644 packaging/ssh/10-swirlgate.conf "$ROOT/usr/share/swirlgate/sshd-hardening.conf"
install -d "$ROOT/usr/share/swirlgate/crowdsec/parsers" "$ROOT/usr/share/swirlgate/crowdsec/scenarios"
install -m 644 packaging/crowdsec/parsers/*.yaml "$ROOT/usr/share/swirlgate/crowdsec/parsers/"
install -m 644 packaging/crowdsec/scenarios/*.yaml "$ROOT/usr/share/swirlgate/crowdsec/scenarios/"
# Sshd also reads the keys set in the console (/run/swirlgate/ssh/<user>.keys). Always installed:
# it only adds a place keys are read from, it locks nobody out. A conffile, like the other /etc files.
install -d "$ROOT/etc/ssh/sshd_config.d"
install -m 644 packaging/ssh/09-swirlgate-keys.conf "$ROOT/etc/ssh/sshd_config.d/09-swirlgate-keys.conf"
install -m 644 packaging/apt/52swirlgate-unattended-upgrades "$ROOT/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades"
install -m 644 packaging/apt/53swirlgate-addon-services "$ROOT/etc/apt/apt.conf.d/53swirlgate-addon-services"
# The archive key (public key only), in a directory this package owns: the postinst puts it into
# /usr/share/keyrings/swirlgate.gpg. A tree without the key builds without it and says so.
if [ -s packaging/apt/swirlgate.gpg ]; then
    install -d "$ROOT/usr/share/swirlgate/keyring"
    install -m 644 packaging/apt/swirlgate.gpg "$ROOT/usr/share/swirlgate/keyring/swirlgate.gpg"
else
    echo "build-deb: packaging/apt/swirlgate.gpg is missing; this package carries no archive key" >&2
fi
install -m 644 examples/example.toml "$ROOT/usr/share/doc/swirlgate/example.toml"
install -m 644 packaging/copyright "$ROOT/usr/share/doc/swirlgate/copyright"
install -m 755 packaging/debian/preinst packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm \
    "$ROOT/DEBIAN/"
printf '/etc/ppp/ip-up.d/swirlgate-forwarding\n/etc/ppp/ip-up.d/swirlgate-uplink-dns\n/etc/ppp/ip-down.d/swirlgate-uplink-dns\n/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades\n/etc/apt/apt.conf.d/53swirlgate-addon-services\n/etc/ssh/sshd_config.d/09-swirlgate-keys.conf\n' > "$ROOT/DEBIAN/conffiles"
# Suggests (not Recommends: apt installs those, and a firewall must not start announcing itself
# over mDNS) avahi-daemon — it is only the mDNS reflector's program ([mdns], modules/mdns.py): a box that never
# turns it on should not have gained a running avahi, and one that wants the reflector can
# `apt install avahi-daemon` (the module's validate says exactly that when it is missing). The same goes
# for certbot and its DNS plugin: only [console] tls = "acme" needs them, and apply says what to install.
# miniupnpd-nftables is a Depends: port mapping ([upnp], modules/upnp.py) must work on every install without a
# further apt run. Naming the nftables build (and not the arch-all `miniupnpd`, whose own dependency is
# `miniupnpd-nftables | miniupnpd-iptables`) is what makes apt pick it: the nftables build depends on `miniupnpd`
# and conflicts with the iptables one. The unit swirlgate runs needs only /usr/sbin/miniupnpd. postinst masks
# Debian's own miniupnpd.service, so installing the package starts nothing.
# conntrack is a Depends too: the multi-uplink service ends the connections of an uplink that went down with it
# (swirlgate/multiwan.py), so clients start again at once instead of waiting for a timeout.
# adduser: the maintainer scripts call adduser and deluser.
# (no comments inside the control file: dpkg-deb refuses them)
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: swirlgate
Version: $VERSION
Architecture: all
Maintainer: Swirlgate maintainers <packages@swirlgate.org>
Depends: python3 (>= 3.13), python3-fastapi, python3-uvicorn, python3-jinja2, python3-python-multipart,
 python3-tomli-w, nftables, dnsmasq-base, dnscrypt-proxy, pmacct, systemd-journal-remote,
 systemd (>= 256), util-linux (>= 2.41), openssl, gpg, wireguard-tools, chrony, ppp, iproute2, unattended-upgrades, console-setup,
 miniupnpd-nftables, conntrack, adduser
Section: net
Priority: optional
Suggests: avahi-daemon, certbot, python3-certbot-dns-cloudflare
Description: Debian-based firewall with one declarative config and a web console
 swirlgate renders /etc/swirlgate/swirlgate.toml into systemd-networkd units, an nftables table
 and a dnsmasq config under /run, applies changes with an automatic rollback unless
 they are confirmed, and serves a small web console (https://<box>:8443).
 Installing it changes nothing on the network until a config with zones exists.
CTRL
mkdir -p dist
dpkg-deb --root-owner-group --build "$ROOT" "dist/swirlgate_${VERSION}_all.deb" >/dev/null
echo "dist/swirlgate_${VERSION}_all.deb"

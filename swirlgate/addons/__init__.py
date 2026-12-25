"""Add-ons: applications swirlgate can install and drive (Suricata, Zeek, CrowdSec, OpenVPN, IPsec, UPS, Unbound, Prometheus
metrics, the NFS client, AI, the brain).

An add-on is a manifest (what to install, from where, which services the distribution package would
start on its own) plus a swirlgate module that renders its config. Installing is a root-helper verb that
takes only an add-on NAME: the package list always comes from the manifest below, never from the
console, so a stolen console session cannot install arbitrary packages.

A built-in add-on (`ai`) has no packages: its code ships in swirlgate itself, and installed means
a marker file the root helper writes under /var/lib/swirlgate/addons. No apt, no source, no unit.

An add-on with `own` set (`brain`) is a package built from swirlgate's own tree: it comes from the source the box
takes `swirlgate` from, at exactly swirlgate's version (swirlgate/addons/install.py).

Sources, in order of trust:
  debian   the distribution's own archive
  vendor   the project's own signed apt repository: its key is pinned by fingerprint, the repo is
           trusted only for its own `signed-by` key, and apt pinning lets it supply only the packages
           listed here (it cannot replace a Debian library)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Source:
    """A vendor apt repository."""
    name: str                      # file stem under /etc/apt/sources.list.d and /usr/share/keyrings
    uri: str
    suite: str                     # "/" for flat repos (OBS)
    key_url: str
    key_fingerprint: str           # uppercase hex, no spaces; the key is refused if it differs
    components: tuple[str, ...] = ()


@dataclass(frozen=True)
class Addon:
    name: str
    title: str
    summary: str
    packages: tuple[str, ...]
    # Units the distribution package enables and starts by itself (with its own default config):
    # masked before install, so they never run on a box swirlgate drives.
    mask: tuple[str, ...] = ()
    # swirlgate's own units for the add-on (shipped in the swirlgate package, inert until configured).
    units: tuple[str, ...] = ()
    timers: tuple[str, ...] = ()
    source: Source | None = None
    after_install: tuple[tuple[str, ...], ...] = field(default_factory=tuple)
    # debconf answers fed to debconf-set-selections before apt installs the packages
    debconf: tuple[str, ...] = ()
    # The code is already in swirlgate; installed = a marker file (`marker`), not dpkg
    builtin: bool = False
    # the console page the Add-ons list links an installed add-on to (default /<name>)
    page: str = ""
    # Units the add-on's own package ships (not swirlgate's): stopped and cleared of a "failed" state when the
    # package is removed, because their unit files go with it and a failed timer would keep systemd degraded.
    package_units: tuple[str, ...] = ()
    # Where the add-on's settings and data live (absolute paths): a plain removal never deletes them
    # (`apt remove`, not purge; the owner's keys, certificates, rules and logs are not the add-on's to throw away)
    # and says which of them exist on the box. "Also delete its data" deletes exactly these and nothing else, so
    # every secret that swirlgate stores for the add-on must lie under one of them. A path that the owner writes
    # by hand (Suricata's local rules) is deliberately not listed.
    keeps: tuple[str, ...] = ()
    # It has a config section of its own name. False: another section asks for it (swirlgate/addons/needs.py).
    section: bool = True
    # The package is one of swirlgate's own: from the source that offers `swirlgate` here, at swirlgate's version.
    own: bool = False
    # Add-ons that must be installed first, and cannot be removed while this one is.
    needs: tuple[str, ...] = ()


REGISTRY: dict[str, Addon] = {
    "ipsec": Addon(
        name="ipsec",
        title="IPsec site-to-site",
        summary="strongSwan IKEv2 tunnels as routed interfaces in a zone (route-based, PSK).",
        # Debian main, no vendor repository. charon-systemd is the daemon behind strongswan.service;
        # strongswan-swanctl is the tool that reads /etc/swanctl/conf.d and the thing we reload with.
        packages=("charon-systemd", "strongswan-swanctl"),
        # Debian's package starts its own charon with its default config; swirlgate brings it up only
        # when a tunnel is applied (modules/ipsec's reload), so the unit is enabled, never started here.
        mask=(),
        units=("strongswan.service",),
        keeps=("/etc/swirlgate/ipsec", "/etc/swanctl"),
    ),
    "suricata": Addon(
        name="suricata",
        title="Suricata",
        summary="Signature-based intrusion detection, and prevention if you choose, on the networks you pick.",
        packages=("suricata", "suricata-update"),
        mask=("suricata.service",),
        units=("swirlgate-suricata.service",),
        timers=("swirlgate-suricata-update.timer",),
        # The user and its directories first, so the first ruleset is built by the user that rebuilds it.
        after_install=(("/usr/bin/python3", "-I", "-m", "swirlgate.suricata_prep"),
                       ("setpriv", "--reuid=suricata", "--regid=suricata", "--clear-groups",
                        "suricata-update", "--no-reload")),
        keeps=("/etc/suricata", "/var/lib/suricata", "/var/log/suricata", "/etc/swirlgate/sources/suricata"),
    ),
    "zeek": Addon(
        name="zeek",
        title="Zeek",
        summary="Network metadata (conn, dns, tls, http, dhcp, software, known hosts) as JSON logs.",
        # The Zeek project's own Debian builds (openSUSE Build Service). Core + zeekctl only: the
        # `zeek-lts` meta package also pulls the dev, spicy and zkg packages.
        packages=("zeek-lts-core", "zeekctl-lts"),
        units=("swirlgate-zeek.service",),
        source=Source(
            name="zeek",
            uri="https://download.opensuse.org/repositories/security:/zeek/Debian_13/",
            suite="/",
            key_url="https://download.opensuse.org/repositories/security:zeek/Debian_13/Release.key",
            # "security OBS Project <security@build.opensuse.org>"; OBS extends its expiry in place,
            # which is why swirlgate-addon-keys.timer refreshes the keyring.
            key_fingerprint="F9FA0223B56B116C363737EF5DA57BDD6DD785CA",
        ),
        after_install=(("/usr/lib/swirlgate/zeek-setup",),),
        keeps=("/opt/zeek",),
    ),
    "crowdsec": Addon(
        name="crowdsec",
        title="CrowdSec",
        summary="Bans attackers from the box's logs and the community blocklist; drops them in nftables.",
        packages=("crowdsec", "crowdsec-firewall-bouncer-nftables"),
        # Masking is refused here: crowdsec-firewall-bouncer ships its unit as a conffile under
        # /etc/systemd/system, and masking makes its install fail; crowdsec's own postinst unmasks its
        # unit anyway. So nothing is masked, and the units below are only enabled for boot, never
        # started by the install.
        mask=(),
        units=("crowdsec.service", "crowdsec-firewall-bouncer.service"),
        source=Source(
            name="crowdsec",
            uri="https://packagecloud.io/crowdsec/crowdsec/debian/",
            # No `trixie` suite in that repo (404); bookworm has crowdsec 1.8.2 and the packages are
            # static Go builds, so they run on Debian 13.
            suite="bookworm",
            components=("main",),
            key_url="https://packagecloud.io/crowdsec/crowdsec/gpgkey",
            # packagecloud's signing key for this repository.
            key_fingerprint="6A89E3C2303A901A889971D3376ED5326E93CD0C",
        ),
        after_install=(("/usr/lib/swirlgate/crowdsec-setup",),),
        # the postinst registers with the Central API unless told not to; swirlgate registers only when
        # [crowdsec] community is share or receive (swirlgate/crowdsec_sync.py)
        debconf=("crowdsec crowdsec/capi boolean false",),
        package_units=("crowdsec-hubupdate.timer", "crowdsec-hubupdate.service"),
        keeps=("/etc/crowdsec", "/var/lib/crowdsec", "/etc/swirlgate/sources/crowdsec"),
    ),
    "openvpn": Addon(
        name="openvpn",
        title="OpenVPN",
        summary="A VPN server for remote clients that cannot use WireGuard or only get TCP 443 out.",
        packages=("openvpn",),
        # Debian's openvpn.service starts every /etc/openvpn/*.conf; swirlgate runs its own unit
        # on /run/swirlgate/openvpn/server.conf (swirlgate/modules/openvpn.py)
        mask=("openvpn.service",),
        units=("swirlgate-openvpn.service",),
        keeps=("/etc/swirlgate/openvpn", "/etc/openvpn"),
    ),
    "ups": Addon(
        name="ups",
        title="UPS",
        summary="Watches a UPS (NUT): tells you when the power goes and returns, and shuts the box down in time.",
        # nut-server brings the drivers, upsd and nut-client (upsmon, upsc) with it. Both are named so that removing the
        # add-on takes both. The `nut` metapackage is the same two.
        packages=("nut-server", "nut-client"),
        # Debian's units read /etc/nut, which swirlgate does not write, and with a UPS set up there two monitors would
        # run. The enumerator would make a driver unit out of /etc/nut/ups.conf each time that file changes.
        mask=("nut-server.service", "nut-monitor.service", "nut-driver-enumerator.service",
              "nut-driver-enumerator.path", "nut-driver.target", "nut.target"),
        units=("swirlgate-ups-driver.service", "swirlgate-upsd.service", "swirlgate-upsmon.service"),
        # The package's udev rules give a UPS to the group nut. One that was plugged in before is told of them here
        # (the package's own step for that needs a file Debian 13 does not have).
        after_install=(("udevadm", "trigger", "--subsystem-match=usb", "--action=change"),),
        keeps=("/etc/swirlgate/ups", "/etc/nut"),
    ),
    "unbound": Addon(
        name="unbound",
        title="Unbound",
        summary="A resolver of the box's own: names are looked up from the root servers down and their signatures "
                "(DNSSEC) checked, with no DNS provider in between.",
        # dns-root-data: the root key Unbound starts from; apt would leave it out (only a Recommends)
        packages=("unbound", "dns-root-data"),
        # Debian's unit would answer on port 53 with Debian's config, and its helper would write the resolver into
        # /etc/resolv.conf where resolvconf is installed
        mask=("unbound.service", "unbound-resolvconf.service"),
        units=("swirlgate-unbound.service",),
        timers=("swirlgate-unbound-clock.timer",),
        # /var/lib/unbound (the root key's current copy) goes with the package
        keeps=("/etc/unbound",),
        page="/dns",
    ),
    "metrics": Addon(
        name="metrics",
        title="Prometheus metrics",
        summary="Two exporters a Prometheus server reads on the networks you pick: the machine, and the firewall's own state.",
        packages=("prometheus-node-exporter",),
        # Debian's unit listens on every address with every default collector
        mask=("prometheus-node-exporter.service",),
        units=("swirlgate-node-exporter.service", "swirlgate-metrics.service"),
        # the directory Debian's own unit would read hand-written metrics from; swirlgate's never reads it
        keeps=("/var/lib/prometheus/node-exporter",),
    ),
    "nfs-client": Addon(
        name="nfs-client",
        title="NFS client",
        summary="Lets the nightly backup go to an NFS share (System → Backup).",
        # rpcbind comes with nfs-common in any case; named, a removal takes it away again. Left behind with its mask
        # lifted, it would listen on port 111 from the next boot on.
        packages=("nfs-common", "rpcbind"),
        # NFS 4.1, which the backup uses, is one TCP connection to the server. These belong to version 3 and to block layouts, and rpcbind
        # and statd would listen on a firewall.
        mask=("rpcbind.service", "rpcbind.socket", "rpc-statd.service", "rpc-statd-notify.service", "nfs-blkmap.service"),
        page="/backup",
        keeps=("/etc/nfs.conf", "/var/lib/nfs"),
        section=False,
    ),
    "ai": Addon(
        name="ai",
        title="AI",
        summary="MCP access for AI clients, and what the brain needs from the firewall.",
        packages=(),
        builtin=True,
        page="/mcp-tokens",
    ),
    "brain": Addon(
        name="brain",
        title="Brain",
        summary="An agent on this box that watches with the model you choose and, within limits, acts.",
        packages=("swirlagent",),
        package_units=("swirlagent.service", "swirlagent-allow.path", "swirlagent-allow.service"),
        page="/brain",
        keeps=("/var/lib/swirlagent",),
        # [brain] is a section of the core's schema: it is valid, and renders nothing, without the agent
        section=False,
        own=True,
        needs=("ai",),
    ),
}

# The direct-link brain's update proxy. Not an add-on on the Install page (so not in REGISTRY): it is
# installed for that one feature, from Add-ons → Brain or `swirlgate brain proxy-install`, through the same
# path (Debian's squid.service masked before apt, so it never starts with /etc/squid), by its own root
# verb `swirlgate-priv brain-proxy-install` that takes no argument. Not a Depends of swirlgate: squid's
# postinst would start Debian's instance on every box, AI or not, before anything could mask it.
BRAIN_PROXY = Addon(
    name="brain-proxy",
    title="Brain update proxy",
    summary="squid, run by swirlgate on the brain's direct link only: the brain's apt reaches its update hosts.",
    packages=("squid",),
    mask=("squid.service",),
    units=("swirlgate-brain-proxy.service",),
    page="/brain",
)

# Config sections owned by add-on modules. A built-in add-on owns no config section of its own.
SECTIONS = frozenset(n for n, a in REGISTRY.items() if not a.builtin and a.section)

# Where the root helper records a built-in add-on as installed (root's, 0755; the files 0644 so the
# console, the brain watch and the CLI can read them)
MARKERS = Path("var/lib/swirlgate/addons")


def marker(name: str, root: Path | str = Path("/")) -> Path:
    return Path(root) / MARKERS / name

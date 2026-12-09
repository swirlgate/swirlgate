"""Add-ons: applications swirlgate can install and drive (Suricata, Zeek, CrowdSec, OpenVPN, IPsec, AI).

An add-on is a manifest (what to install, from where, which services the distribution package would
start on its own) plus a swirlgate module that renders its config. Installing is a root-helper verb that
takes only an add-on NAME: the package list always comes from the manifest below, never from the
console, so a stolen console session cannot install arbitrary packages.

A built-in add-on (`ai`) has no packages: its code ships in swirlgate itself, and installed means
a marker file the root helper writes under /var/lib/swirlgate/addons. No apt, no source, no unit.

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
    ),
    "suricata": Addon(
        name="suricata",
        title="Suricata",
        summary="Signature-based intrusion detection on the networks you choose (AF_PACKET, IDS only).",
        packages=("suricata", "suricata-update"),
        mask=("suricata.service",),
        units=("swirlgate-suricata.service",),
        timers=("swirlgate-suricata-update.timer",),
        after_install=(("suricata-update", "--no-reload"),),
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
    ),
    "ai": Addon(
        name="ai",
        title="AI",
        summary="MCP access for AI clients and the brain (a second box with a local model that watches and, "
                "within limits, acts).",
        packages=(),
        builtin=True,
        page="/brain",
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
SECTIONS = frozenset(n for n, a in REGISTRY.items() if not a.builtin)

# Where the root helper records a built-in add-on as installed (root's, 0755; the files 0644 so the
# console, the brain watch and the CLI can read them)
MARKERS = Path("var/lib/swirlgate/addons")


def marker(name: str, root: Path | str = Path("/")) -> Path:
    return Path(root) / MARKERS / name

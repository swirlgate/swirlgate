"""The search in the header: which page has what the person typed.

A page is found by its name, by the words of its row in PAGES, by the short labels its template prints (so in the
language the user has, from the same catalogue as the page) and by the configuration keys it is about, with their
descriptions from tools/config-keys.toml. The descriptions are English only: they find a page, and what is shown for them
is the key. Every word typed has to belong to the page; the order is by where it was found.

The pages, their names and who is offered them come from the tables in base.html, so a page that is in the menu can be
found even before it has a row here."""
from __future__ import annotations

import functools
import re
import tomllib
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from jinja2.ext import extract_from_ast

HERE = Path(__file__).parent
# packaging/build-deb.sh puts the file beside this one; a source tree has it under tools/
KEYS_FILES = (HERE / "config-keys.toml", HERE.parents[1] / "tools" / "config-keys.toml")

QUERY_MAX = 100
LABEL_MAX = 40          # a longer string is a sentence, and a sentence's words say little about its page
LABEL_PAGES = 3         # a label on more pages than this (Save, Name, Delete) tells none of them apart
HITS_SHOWN = 3


@dataclass(frozen=True)
class Page:
    template: str
    words: str = ""                 # msgid: what the page is for, in the words a person would type; the results show it
    # The keys the page shows or sets: "section" (all of it), "section: key key" (these), "section: -key" (all but this
    # one, which only the file has)
    keys: tuple[str, ...] = ()


PAGES = {
    "/": Page("status.html", "uptime, load, memory, temperature, disk, power, leases"),
    "/traffic": Page("traffic.html", "bandwidth, usage per network and per device"),
    "/logs": Page("logs.html", "journal, errors, what the services wrote"),
    "/health": Page("health.html", "health check, doctor, checks, warnings, failures"),
    "/devices": Page("devices.html", "device, host, lease, MAC, last seen"),
    "/audit": Page("audit.html", "who changed what, sign-ins"),
    "/networks": Page("networks.html", "LAN, WAN, bridge, address, uplink, PPPoE, internet connection",
                      ("network: name ports zone proto address gateway username mtu",)),
    "/ports": Page("ports.html", "network cards, MAC address, VLAN, cable", ("port", "vlan")),
    "/dns": Page("dns.html", "resolver, upstream servers, encrypted DNS, DoH, Unbound, local records",
                 ("dns: upstream rebind_domains doh_fallback log_queries nxdomain", "dns.doh", "dns_record",
                  "unbound")),
    "/adblock": Page("adblock.html", "ads, trackers, block lists, allowed names, parental control",
                     ("dns: allow", "dns.feed", "dns.policy")),
    "/dhcp": Page("dhcp.html", "leases, static address, address pool, devices", ("dhcp", "host")),
    "/mdns": Page("mdns.html", "Bonjour, Avahi, AirPlay, Chromecast, printers between networks", ("mdns",)),
    "/ddns": Page("ddns.html", "public name, Cloudflare, changing address", ("ddns",)),
    "/ntp": Page("ntp.html", "time, clock, time servers", ("ntp",)),
    "/upnp": Page("upnp.html", "game consoles, NAT-PMP, PCP, automatic port mappings", ("upnp",)),
    "/multiwan": Page("multiwan.html", "two internet lines, failover, load balancing, policy routing",
                      ("network: weight priority uplink restricted fallback", "multiwan", "multiwan.rule")),
    "/networks/sqm": Page("networks_sqm.html", "bufferbloat, latency, bandwidth limit, traffic shaping, QoS", ("sqm", "sqm.also")),
    "/networks/ipv6": Page("networks_ipv6.html", "prefix delegation, router advertisements, anti-spoofing",
                           ("network: ipv6 address6 gateway6 pd_length subnet_id antispoof", "ipv6")),
    "/wireguard": Page("wireguard.html", "remote access, phone, tunnel, peers, QR code", ("wireguard: -address6", "wireguard_peer")),
    "/openvpn": Page("openvpn.html", "remote access, client profiles, certificates", ("openvpn",)),
    "/ipsec": Page("ipsec.html", "site-to-site tunnel, IKEv2, strongSwan, preshared key", ("ipsec",)),
    "/firewall": Page("firewall.html", "zone policy, NAT, masquerade, which network reaches which", ("zone", "forwarding")),
    "/firewall/rules": Page("firewall_rules.html", "allow, reject, drop, open a port, schedule", ("rule",)),
    "/firewall/redirects": Page("firewall_redirects.html", "port forwarding, DNAT, reach a server from outside", ("redirect",)),
    "/firewall/quarantine": Page("firewall_quarantine.html", "cut a device off by its MAC address", ("quarantine",)),
    "/firewall/feeds": Page("firewall_feeds.html", "threat lists, bad addresses, blocklist from a URL", ("block_feed: -auth",)),
    "/firewall/countries": Page("firewall_countries.html", "GeoIP, country database", ("geoip",)),
    "/firewall/canary": Page("canary.html", "decoy, honeypot, intruder alarm", ("canary",)),
    "/firewall/actions": Page("actions.html", "timed block, isolate a device, protected addresses, testers",
                              ("actions", "actions.expected")),
    "/addons": Page("addons.html", "install and remove: Suricata, Zeek, CrowdSec, OpenVPN, IPsec, UPS, metrics, AI, NFS"),
    "/suricata": Page("suricata.html", "intrusion detection, IDS, IPS, alerts, rules", ("suricata",)),
    "/zeek": Page("zeek.html", "connection logs, network monitoring, threat intel", ("zeek", "zeek.intel: -url -auth")),
    "/crowdsec": Page("crowdsec.html", "bans, community blocklist, attackers", ("crowdsec",)),
    "/ups": Page("ups.html", "battery, power cut, shut down in time", ("ups",)),
    "/mcp-tokens": Page("mcp_tokens.html", "tokens for AI clients"),
    "/brain": Page("brain.html", "AI agent, mode, online, offline, detection thresholds",
                   ("brain: fallback start_minutes actions_per_hour", "brain.thresholds")),
    "/brain/model": Page("brain_model.html", "language model, endpoint, API key, measurement", ("brain.model",)),
    "/brain/permissions": Page("brain_permissions.html", "what the brain may read and do, limits",
                               ("brain: may_enter defense_minutes incident_reads",
                                "brain.grants")),
    "/brain/schedule": Page("brain_schedule.html", "daily window, Wake-on-LAN", ("brain: window wake_mac",)),
    "/brain/reports": Page("brain_reports.html", "incidents, daily digest"),
    "/changes": Page("changes.html", "apply, discard, compare with the running configuration"),
    "/changes/pending": Page("pending.html", "confirm, roll back, countdown"),
    "/general": Page("general.html", "host name, time zone, keyboard, setup wizard, kernel modules",
                     ("system: hostname timezone keymap module_lock",)),
    "/users": Page("users.html", "accounts, password, viewer, administrator, language, theme, dark mode"),
    "/security": Page("security.html", "SSH keys, who may log in to the box", ("ssh_key",)),
    "/updates": Page("updates.html", "upgrade, packages, security fixes, reboot, shut down"),
    "/snapshots": Page("snapshots.html", "roll the system back, btrfs, snapper"),
    "/history": Page("history.html", "earlier configurations, bring one back"),
    "/backup": Page("backup.html", "restore, USB disk, NFS share, download", ("backup",)),
    "/export": Page("export.html", "NetFlow, IPFIX, log server, collector", ("netflow", "journal_export")),
    "/metrics": Page("metrics.html", "Prometheus, Grafana, node exporter", ("metrics",)),
    "/notifications": Page("notify.html", "Telegram, webhook, messages, alarms", ("notify",)),
    "/certificate": Page("certificate.html", "TLS, HTTPS, Let's Encrypt, browser warning", ("console: -docs_public -allowed_hosts",)),
}


@dataclass(frozen=True)
class Entry:
    """One page of the menu, as base.html's tables have it. The names are msgids."""
    url: str
    name: str
    trail: tuple[str, ...]          # the menu group, and the sub-menu entry when the page is one of its tabs
    addon: str | None
    admin_only: bool


@dataclass(frozen=True)
class Result:
    entry: Entry
    words: str = ""
    labels: tuple[str, ...] = ()    # msgids
    keys: tuple[str, ...] = ()      # "[section] key"
    score: int = field(default=0, compare=False)


def fold(text: str) -> str:
    """Lower case without accents, so `guncelleme` finds Güncellemeler and either I finds the other."""
    plain = unicodedata.normalize("NFKD", text.casefold())
    return "".join(c for c in plain if not unicodedata.combining(c)).replace("ı", "i")


def split(text: str) -> list[str]:
    return re.findall(r"[^\W_]+", fold(text))


def _keys_text() -> dict:
    for path in KEYS_FILES:
        if path.is_file():
            return tomllib.loads(path.read_text(encoding="utf-8"))
    return {}                       # the search still has the names, the words and the labels


def keys_of(page: Page, doc: dict) -> list[tuple[str, str]]:
    """(the key as the file writes it, its description) for each key the page is about."""
    out = []
    for item in page.keys:
        section, _, names = item.partition(":")
        # the file has `["dns.feed"]` for a core section and `[zeek.intel]`, a table in a table, for an add-on's
        outer, _, inner = section.partition(".")
        table = doc.get(section) or doc.get(outer, {}).get(inner, {})
        named = [name for name in names.split() if not name.startswith("-")]
        if not named:
            out.append((f"[{section}]", table.get("_", "")))
        for key in named or [k for k in table if k != "_" and f"-{k}" not in names.split()]:
            text = table.get(key, "")
            if isinstance(text, dict):              # an add-on's key with its type, or that inner table
                text = text.get("text")
            if text is not None:
                out.append((f"[{section}] {key}", text))
    return out


def _labels(env, template: str) -> set[str]:
    source = env.loader.get_source(env, template)[0]
    asked = (m[0] if isinstance(m, tuple) else m for _, _, m in extract_from_ast(env.parse(source)))
    return {m for m in asked if m and len(m) <= LABEL_MAX and not re.search(r"[<>{}]|%\(|\.$|· swirlgate$", m)}


class Index:
    def __init__(self, env):
        """Reads the templates and the keys once, at the console's start: a package that replaces them while the console
        runs does not change what the search knows."""
        # The tables are assignments at the top of base.html, so the module of the rendered template holds them.
        # Without a user it renders the bare frame.
        base = env.get_template("base.html").make_module({"page_path": "/", "request": {"url": {"path": "/"}}})
        group_names = dict(base.NAV)
        self.entries: list[Entry] = []
        for group, urls in base.SUBNAV.items():
            for url, label in urls:
                for turl, name in base.TABS.get(url, [(url, label)]):
                    trail = (group_names[group], label) if url in base.TABS else (group_names[group],)
                    self.entries.append(Entry(turl, name, trail, base.ADDON_OF.get(turl), turl in base.ADMIN_ONLY))
        doc = _keys_text()
        labels = {e.url: _labels(env, PAGES[e.url].template) - {e.name} if e.url in PAGES else set() for e in self.entries}
        seen = Counter(label for found in labels.values() for label in found)
        self.labels = {url: sorted(label for label in found if seen[label] <= LABEL_PAGES) for url, found in labels.items()}
        self.keys = {e.url: [(key, split(key), split(text)) for key, text in keys_of(PAGES[e.url], doc)] if e.url in PAGES else []
                     for e in self.entries}

    def offered(self, is_admin: bool, installed: Iterable[str]) -> list[Entry]:
        return [e for e in self.entries if (is_admin or not e.admin_only) and (e.addon is None or e.addon in installed)]

    def exact(self, query: str, entries: list[Entry], tr: Callable[[str], str]) -> str | None:
        """The one page whose name this is, with or without its spaces and dashes. A name that is a menu's as well
        (Status) could mean either, so it has no page of its own here."""
        asked = "".join(split(query))
        menus = {"".join(split(word)) for e in self.entries for part in e.trail for word in (part, tr(part))}
        found = {e.url for e in entries if asked in ("".join(split(e.name)), "".join(split(tr(e.name))))}
        return found.pop() if asked and len(found) == 1 and asked not in menus else None

    def find(self, query: str, entries: list[Entry], tr: Callable[[str], str]) -> list[Result]:
        tokens = split(query)
        results = [r for e in entries if (r := self._match(e, tokens, tr))] if tokens else []
        # of two pages that score the same, the one that has more to do with it
        return sorted(results, key=lambda r: (-r.score, -len(r.labels) - len(r.keys)))

    def everything(self, entries: list[Entry]) -> list[Result]:
        return [Result(e, PAGES[e.url].words if e.url in PAGES else "") for e in entries]

    def _match(self, entry: Entry, tokens: list[str], tr: Callable[[str], str]) -> Result | None:
        def has(words: list[str], token: str) -> bool:
            return any(w.startswith(token) for w in words)

        page_words = PAGES[entry.url].words if entry.url in PAGES else ""
        name = split(entry.name) + split(tr(entry.name))
        name += ["".join(split(entry.name)), "".join(split(tr(entry.name)))]          # `multiwan` for Multi-WAN
        words = split(page_words) + split(tr(page_words) if page_words else "")
        trail = [w for part in entry.trail for w in split(part) + split(tr(part))]
        labels = [(label, split(label) + split(tr(label))) for label in self.labels[entry.url]]
        score, labels_hit, keys_hit = 0, [], []
        for token in tokens:
            in_labels = [label for label, ws in labels if has(ws, token)]
            in_keys = [key for key, ws, _ in self.keys[entry.url] if has(ws, token)]
            in_texts = [key for key, _, ws in self.keys[entry.url] if has(ws, token)]
            if has(name, token):
                score += 100 if token in name else 80
            elif has(words, token):
                score += 40
            elif has(trail, token):
                score += 20
            elif in_labels:
                score += 15
            elif in_keys:
                score += 12
            elif in_texts:
                score += 3
            else:
                return None
            labels_hit += in_labels
            keys_hit += in_keys or ([] if in_labels else in_texts)
        return Result(entry, page_words, tuple(dict.fromkeys(labels_hit))[:HITS_SHOWN],
                      tuple(dict.fromkeys(keys_hit))[:HITS_SHOWN], score)


@functools.lru_cache(maxsize=1)
def index(env) -> Index:
    return Index(env)

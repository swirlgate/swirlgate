"""metrics (add-on): [metrics] → what the two Prometheus exporters listen on, and what the snapshot job looks at.

    [metrics]
    enabled = true
    networks = ["lan"]               # inside networks whose own address answers a scrape
    allow = ["192.168.10.20"]        # optional: the only sources let in (addresses or networks)

Two exporters answer `GET /metrics` on the box's address in each listed network: Debian's node exporter (the
machine: CPU, memory, disks, interfaces) on 9100 and swirlgate's own (swirlgate/metrics.py: uplinks, cake, conntrack,
leases, add-ons, doctor) on 10099. 10099 is not in the Prometheus project's list of default port allocations; its
own range (9100-9999) is full and the list grows from 10000 upwards, one port at a time.

Neither exporter has TLS or a password. What stands in for them is where they answer: they bind the listed networks'
addresses and no other, and the firewall accepts the two ports from those networks' interfaces only (from `allow`
only, when it is set) and drops them for everybody else ahead of every zone, so a zone whose input accepts opens
nothing.

Two files under /run/swirlgate/metrics:

    listen.json    the addresses and ports. Both units start only when it exists, and a change restarts them (a changed
                   `allow` too: a scraper's open connection would outlive the rule that let it in).
    sources.json   what the snapshot job (swirlgate/metrics_snapshot.py) counts: the uplinks, the shaped devices, the
                   DHCP pools, the add-ons that are on. Rendered, not read from swirlgate.toml, because during a trial the
                   running configuration is not in /etc yet. Read at every run, so a change needs no restart.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from swirlgate import config
from swirlgate.config import Config, ConfigError, Network

DIR = Path("/run/swirlgate/metrics")
LISTEN = DIR / "listen.json"
SOURCES = DIR / "sources.json"
KEYS = {"enabled", "networks", "allow"}
NODE_PORT = 9100                         # the node exporter's registered port
PORT = 10099                             # swirlgate's own exporter
PORTS = (NODE_PORT, PORT)
# Open at once from one source, both ports together. Prometheus keeps one connection to each. The node exporter limits
# neither the number of connections nor their age, and each costs it up to 2 MB: without this one device could fill its
# MemoryMax=, or hold every slot of the other exporter.
CONNECTIONS_PER_SOURCE = 8
CONN_SET = "metrics_conn"
NODE_BIN = Path("/usr/bin/prometheus-node-exporter")
NODE_UNIT = "swirlgate-node-exporter.service"
UNIT = "swirlgate-metrics.service"
SNAPSHOT_TIMER = "swirlgate-metrics-snapshot.timer"      # started and stopped with UNIT (PartOf=)


def settings(cfg: Config) -> dict | None:
    """The table while it is switched on, else None."""
    s = cfg.extra.get("metrics")
    return s if isinstance(s, dict) and s.get("enabled") is True else None


def listed(cfg: Config) -> list[Network]:
    """The networks that answer a scrape, in the config's order; what validation refuses is left out."""
    s = settings(cfg)
    names = s.get("networks") if s else None
    if not isinstance(names, list):
        return []
    return [n for n in cfg.networks if n.name in names and n.proto == "static" and n.interface is not None]


def allowed(cfg: Config) -> list[str]:
    """`allow` as Python read it and not as it was written: nft reads the prefix length /024 as octal, a /20."""
    s = settings(cfg)
    out = []
    for x in s.get("allow") or [] if s else []:
        net = _network(x)
        # validation refuses what is no network; as written it opens nothing, because nft refuses it too
        out.append(str(x) if net is None else str(net.network_address) if net.prefixlen == 32 else str(net))
    return out


def set_lines(cfg: Config) -> list[str]:
    """The set the limit per source counts in: one element per source with a connection open, dropped with its last one."""
    if not listed(cfg):
        return []
    return [f"\tset {CONN_SET} {{", "\t\ttype ipv4_addr", "\t\tsize 65535", "\t\tflags dynamic", "\t}", ""]


def input_rules(cfg: Config) -> list[str]:
    """In `input`, before any zone: the limit per source, the one way in, then the ports closed on those addresses for
    everybody else."""
    nets = listed(cfg)
    if not nets:
        return []

    def group(items) -> str:
        items = [str(i) for i in items]
        return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"
    to = f"ip daddr {group(n.interface.ip for n in nets)} tcp dport {group(PORTS)}"
    devs = group(f'"{n.device}"' for n in nets)
    allow = allowed(cfg)
    src = f"ip saddr {group(allow)} " if allow else ""
    return [f'iifname {devs} {src}{to} ct state new add @{CONN_SET} {{ ip saddr ct count over {CONNECTIONS_PER_SOURCE} }} '
            'reject with tcp reset comment "metrics: connections per address"',
            f'iifname {devs} {src}{to} accept comment "metrics"', f'{to} drop comment "metrics"']


def _network(value) -> ipaddress.IPv4Network | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.IPv4Network(value)              # strict: 192.0.2.7/24 is a typing mistake, not a network
    except ValueError:
        return None


def _spans(spec) -> list[tuple[int, int]]:
    return config._port_spans(spec)


def _taken(spec) -> list[int]:
    return [p for p in PORTS if any(lo <= p <= hi for lo, hi in _spans(spec))]


def _conflicts(cfg: Config, nets: list[Network]) -> list[ConfigError]:
    """Settings that want one of the two ports on a listed network's address for something else: refused, both named."""
    from swirlgate.modules import openvpn
    zones = {n.zone for n in nets}
    own = {n.interface.ip for n in nets}

    def err(port: int, what: str, how: str) -> ConfigError:
        return ConfigError("metrics.networks", f"port {port} of the metrics exporters is also {what}: {how}, or switch "
                                               "[metrics] off")
    out = []
    for r in cfg.redirects:
        if r.src in zones and r.proto == "tcp":
            out += [err(p, f"forwarded by [[redirect]] '{r.name}' (src_dport {r.src_dport}) in zone '{r.src}'",
                        "give the forwarding another port") for p in _taken(r.src_dport)]
    for r in cfg.rules:
        if r.src not in zones or r.dest is not None or r.proto != "tcp" or not r.dest_port:
            continue
        try:
            if r.dest_ip and not any(a in ipaddress.ip_network(r.dest_ip, strict=False) for a in own):
                continue
        except ValueError:                              # its own key names it
            continue
        out += [err(p, f"decided by [[rule]] '{r.name}' (dest_port {r.dest_port}) in zone '{r.src}'",
                    "leave the port out of the rule ([metrics] opens it itself, to `allow` when that is set)")
                for p in _taken(r.dest_port)]
    out += _shut_out(cfg, nets)
    ovpn = openvpn.settings(cfg)
    if ovpn is not None and str(ovpn.proto).startswith("tcp") and ovpn.port in PORTS:
        out.append(err(ovpn.port, f"the OpenVPN server's ([openvpn] port {ovpn.port})", "give the server another port"))
    return out


def _shut_out(cfg: Config, nets: list[Network]) -> list[ConfigError]:
    """The rules that keep a source away from the box altogether, or from all its TCP ports. The exporters' accept comes
    ahead of every zone, so it would let in the very device such a rule names."""
    own = {n.interface.ip for n in nets}
    allow = [a for a in map(_network, allowed(cfg)) if a is not None]
    out = []
    for r in cfg.rules:
        if r.src not in {n.zone for n in nets} or r.dest is not None or r.target not in ("drop", "reject") \
                or r.proto not in ("any", "tcp") or r.dest_port:
            continue
        try:
            src = ipaddress.ip_network(r.src_ip, strict=False) if r.src_ip else None
            if r.dest_ip and not any(a in ipaddress.ip_network(r.dest_ip, strict=False) for a in own):
                continue
            if src is not None and src.version != 4:
                continue
            # a source in a network that is not listed meets the exporters' own drop
            if src is not None and any(n not in nets and n.proto == "static" and n.interface is not None
                                       and src.subnet_of(n.interface.network) for n in cfg.networks):
                continue
        except ValueError:                              # its own key names it
            continue
        if allow and src is not None and not any(src.overlaps(a) for a in allow):
            continue
        out.append(ConfigError("metrics.networks",
                               f"[[rule]] '{r.name}' ({r.target}) keeps {r.src_ip or 'every source'} in zone '{r.src}' away "
                               "from this box, and [metrics] would still answer it on ports 9100 and 10099: "
                               + (f"name your collector in metrics.allow, without {r.src_ip}" if r.src_ip else
                                  "give the rule a src_ip or a dest_port")
                               + ", or switch [metrics] off"))
    return out


class Metrics:
    name = "metrics"

    def validate(self, cfg: Config) -> list[ConfigError]:
        s = cfg.extra.get("metrics")
        if s is None:
            return []
        if not isinstance(s, dict):
            return [ConfigError("metrics", "a table")]
        e = [ConfigError(f"metrics.{k}", "unknown key") for k in sorted(set(s) - KEYS)]
        if not isinstance(s.get("enabled", False), bool):
            e.append(ConfigError("metrics.enabled", "true or false"))
        names = s.get("networks", [])
        if not isinstance(names, list) or any(not isinstance(n, str) for n in names):
            return e + [ConfigError("metrics.networks", "a list of network names")]
        if s.get("enabled") and not names:
            e.append(ConfigError("metrics.networks", "pick at least one inside network whose address answers the collector"))
        if len(set(names)) != len(names):
            e.append(ConfigError("metrics.networks", "a network is listed twice"))
        uplinks = {n.name for n in config.uplinks(cfg)}
        wan = {n.zone for n in cfg.networks if n.name in uplinks or n.v6_uplink}
        for name in dict.fromkeys(names):
            n = cfg.network(name)
            if n is None:
                e.append(ConfigError("metrics.networks", f"no network named '{name}'"))
            elif name in uplinks or n.v6_uplink:
                e.append(ConfigError("metrics.networks", f"network '{name}' is an uplink: the exporters have no password "
                                                         "and answer inside networks only"))
            elif n.zone in wan:
                e.append(ConfigError("metrics.networks", f"network '{name}' is in zone '{n.zone}', which an uplink is in "
                                                         "too: the exporters answer inside networks only"))
            elif n.proto != "static" or not n.address:
                e.append(ConfigError("metrics.networks", f"network '{name}' has no static address to answer on"))
            elif cfg.brain is not None and cfg.brain.link == "direct" and cfg.brain.network == name:
                e.append(ConfigError("metrics.networks", f"network '{name}' is the brain's own link ([brain] network)"))
        allow = s.get("allow")
        if allow is not None:
            e += self._allow(cfg, allow, names)
        if not e and s.get("enabled"):
            e += _conflicts(cfg, listed(cfg))
        return e

    @staticmethod
    def _allow(cfg: Config, allow, names: list[str]) -> list[ConfigError]:
        if not isinstance(allow, list) or not allow:
            return [ConfigError("metrics.allow", "a list of IPv4 addresses or networks; leave the key out to let every "
                                                 "device of the listed networks in")]
        e, seen = [], []
        for x in allow:
            net = _network(x)
            if net is None:
                e.append(ConfigError("metrics.allow", f"'{x}' is not an IPv4 address or network "
                                                      '("192.0.2.20", "192.0.2.0/28")'))
                continue
            if net.prefixlen == 0:
                e.append(ConfigError("metrics.allow", f"'{x}' is every address: leave the key out instead"))
                continue
            if any(net.overlaps(o) for o in seen):
                e.append(ConfigError("metrics.allow", f"'{x}' overlaps another entry"))
            seen.append(net)
            # An address of a network that is not listed can never get in: the packet arrives on that network.
            homes = []
            for n in cfg.networks:
                try:
                    if n.proto == "static" and n.interface is not None and n.interface.network.overlaps(net):
                        homes.append(n.name)
                except ValueError:                      # its own key names it
                    continue
            for w in cfg.wireguard:
                try:
                    if ipaddress.IPv4Interface(w.address).network.overlaps(net) and not homes:
                        e.append(ConfigError("metrics.allow", f"'{x}' is on WireGuard interface '{w.name}': the exporters "
                                                              "answer the listed networks only, not a tunnel"))
                except (ValueError, TypeError):
                    continue
            if homes and not set(homes) & set(names):
                e.append(ConfigError("metrics.allow", f"'{x}' is in network '{homes[0]}', which is not in metrics.networks: "
                                                      "add the network, or drop the address"))
        return e

    def render(self, cfg: Config) -> dict[Path, str]:
        nets = listed(cfg)
        if not nets:
            return {}
        listen = {"addresses": [str(n.interface.ip) for n in nets], "node_port": NODE_PORT, "port": PORT,
                  "networks": [n.name for n in nets], "allow": allowed(cfg)}
        return {LISTEN: json.dumps(listen, indent=2) + "\n", SOURCES: json.dumps(sources(cfg), indent=2) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        if LISTEN not in changed:
            return []
        # Off is a stop and not a restart: a start whose condition fails would still pull in the snapshot timer.
        # The exporters' users read that directory, whatever umask the apply that made it ran with. Here and not in their
        # units: those see it read-only, and of /run/swirlgate nothing else.
        return [["sh", "-c", f"if [ -f {LISTEN} ]; then chmod 0755 {DIR}; systemctl restart {NODE_UNIT} {UNIT}; "
                             f"else systemctl stop {NODE_UNIT} {UNIT} {SNAPSHOT_TIMER}; fi"]]


def sources(cfg: Config) -> dict:
    """What there is to count, by names the configuration gives: no address, no MAC, no host."""
    from swirlgate.addons import needs
    from swirlgate.modules import brain_proxy
    pools = []
    for n in cfg.networks:
        d = cfg.dhcp.get(n.name)
        if d is None or n.proto != "static" or n.interface is None:
            continue
        pools.append({"network": n.name, "subnet": str(n.interface.network), "start": d.start, "size": d.limit})
    shaped = []
    lines = [] if cfg.sqm is None else [cfg.sqm, *cfg.sqm.also]
    for q in lines:
        n = cfg.network(q.network)
        if n is not None:
            shaped += [{"network": n.name, "direction": "upload", "device": n.link, "mbit": q.upload},
                       {"network": n.name, "direction": "download", "device": f"ifb-{n.name}", "mbit": q.download}]
    addons = [name for name, _ in needs.wanted(cfg)]
    if cfg.ipsec:
        addons.append("ipsec")
    if brain_proxy.enabled(cfg):
        addons.append("brain-proxy")
    return {"uplinks": [{"name": n.name, "device": n.device, "proto": n.proto} for n in config.wan_uplinks(cfg)],
            "cake": shaped, "pools": pools, "addons": addons}


MODULE = Metrics()

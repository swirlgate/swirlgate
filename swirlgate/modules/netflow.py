"""netflow: [netflow] → `/run/swirlgate/netflow.json` + one pmacctd config per instance, and the flows
a flow collector counts.

The exporter is pmacctd (Debian's softflowd 1.1.1-1 with libpcap 1.10.5-2 captures but never
hands the packets to its flow tracker at ordinary rates). The package Depends on pmacct, postinst masks
Debian's own pmacct units (their configs live under `/etc`, which swirlgate never writes) and enables
`swirlgate-netflow.service`.

A collector that counts these flows breaks silently under sampling, so the feed is exported
**without sampling** (no `sampling_rate`, no `pmacctd_ext_sampling_rate`, no `nfprobe_dont_cache`) and with
fixed settings: NetFlow v9 by default (IPFIX with `version = 10`), at most 16384 flows and `maxlife=300`
unless the section says otherwise, IPv4 only. In pmacct 1.7.8 `nfprobe_version` takes 5, 9 or 10 (IPFIX),
and `nfprobe_receiver` an "IP address/hostname and port", so the collector may be a name (resolved when
pmacctd starts).

pmacctd watches one interface per process, so one unit (`swirlgate-netflow.service`) runs
`python3 -m swirlgate.netflow run`: it reads this JSON and starts one pmacctd per listed network, each with
its own rendered config under `/run/swirlgate/netflow/`. Debian's own `pmacctd.service` and friends read
`/etc/pmacct/`, so a box that runs this feed must not start them; nothing under `/etc` is written here.

The filter is the part that has to be right. A flow between two of swirlgate's own networks crosses two
interfaces, so both instances would export it and the collector would count it twice; a flow that
leaves through the uplink is seen by exactly one instance. So the BPF expression drops a flow when
**both** ends are inside any of swirlgate's static subnets — `not (src net A and dst net A)` with the
union of the subnets, written by De Morgan:

    not (src net A or src net B) or not (dst net A or dst net B)

and it leads with `ip and`: pmacctd is built with IPv6 and tracks it whether or not we ask, so IPv4-only
has to be in the filter. The uplink can never be one of the listed networks (config.load refuses it), so
swirlgate's own export datagrams never cross a watched interface and the feed never reports itself.

An empty config renders nothing: no files, and the unit (ConditionPathExists) stays down.
"""
from __future__ import annotations

import json
from pathlib import Path

from swirlgate.config import Config, ConfigError, Network

PATH = Path("/run/swirlgate/netflow.json")
CONF_DIR = Path("/run/swirlgate/netflow")
# The unit's RuntimeDirectory=: the runner is unprivileged and cannot write beside the root-rendered configs.
PID_DIR = Path("/run/swirlgate-netflow")
AGGREGATE = "src_host, dst_host, src_port, dst_port, proto, tos"


def bpf_filter(networks: list[Network]) -> str:
    """The BPF expression for every instance: drop only flows with both ends inside swirlgate's own
    subnets, and nothing that is not IPv4. `networks` are the static ones the config lists
    (config.load checked the address)."""
    subnets = [str(n.interface.network) for n in networks if n.interface is not None]
    if not subnets:
        # config.load needs every listed network to have an address, so this is unreachable. An empty
        # union would render `not ()`, which libpcap refuses, and a pmacctd that refuses to start would
        # look like a broken feed rather than like the impossible config it came from.
        return "ip"
    src = " or ".join(f"src net {net}" for net in subnets)
    dst = " or ".join(f"dst net {net}" for net in subnets)
    return f"ip and (not ({src}) or not ({dst}))"


def conf_path(name: str) -> Path:
    return CONF_DIR / f"{name}.conf"


def pmacctd_conf(name: str, interface: str, collector: str, filter: str, version: int = 9,
                 max_flows: int = 16384, maxlife: int = 300) -> str:
    """One pmacctd config. `pidfile` is where the status verb finds the core PID to ask for counters, and
    `logfile` is left out on purpose: pmacctd then writes to stderr, which is the journal. Nothing here
    thins the feed, and the default `maxlife=300` is a common one: a long flow is exported at least every
    five minutes."""
    return (
        "daemonize: false\n"
        f"pcap_interface: {interface}\n"
        f"pcap_filter: {filter}\n"
        "promisc: false\n"
        f"aggregate: {AGGREGATE}\n"
        "plugins: nfprobe\n"
        f"nfprobe_receiver: {collector}\n"
        f"nfprobe_version: {version}\n"
        f"nfprobe_maxflows: {max_flows}\n"
        f"nfprobe_timeouts: maxlife={maxlife}\n"
        f"pidfile: {PID_DIR / (name + '.pid')}\n"
    )


def payload(cfg: Config) -> dict:
    nets = [n for n in (cfg.network(name) for name in cfg.netflow.networks) if n is not None]
    return {"collector": cfg.netflow.collector,
            "instances": [{"network": n.name, "interface": n.device, "filter": bpf_filter(nets),
                           "config": str(conf_path(n.name))} for n in nets]}


class Netflow:
    name = "netflow"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if cfg.netflow is None:
            return {}
        doc = payload(cfg)
        out = {PATH: json.dumps(doc, indent=2) + "\n"}
        for inst in doc["instances"]:
            nf = cfg.netflow
            out[Path(inst["config"])] = pmacctd_conf(inst["network"], inst["interface"],
                                                      doc["collector"], inst["filter"], nf.version,
                                                      nf.max_flows, nf.maxlife)
        return out

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # With the section gone the files are gone too, and the restart stops the set: the unit's
        # ConditionPathExists skips the start, and the runner's SIGTERM handler stops its children.
        # A config alone can change (the JSON names only networks and paths): the running set must reread it.
        ours = PATH in changed or any(p.parent == CONF_DIR for p in changed)
        return [["systemctl", "restart", "swirlgate-netflow.service"]] if ours else []


MODULE = Netflow()

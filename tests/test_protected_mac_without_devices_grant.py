"""`[actions] protected` holding a MAC only (the form both guides show), in a mode without the `devices`
grant, where the agent cannot read the leases to match the attacked address to a MAC.

The firewall resolves "is this address a protected host" itself (an unexpired lease, a `[[host]]` reservation,
the neighbour table for a static address) and its answers say only which destinations are protected
(`alerts.suricata.protected_dsts`, `scans.origins[].protected_responders`): addresses, never a MAC (no read
tool hands the brain a MAC it may not read in its mode). The agent's rule takes the firewall's word besides
its own match, so it fires with a hung, slow or absent model. Covered: address only, MAC only, both, a static
address without a lease, a lease that moved."""
import ipaddress
import time
from pathlib import Path

import pytest

from swirlgate import config, mcp, status
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE

ATTACKER, HOME, OTHER = "192.168.40.140", "192.168.40.131", "192.168.40.150"     # invented, in the reference config's home network
HOME_MAC, ATTACKER_MAC = "02:00:5e:00:53:31", "02:00:5e:00:53:8c"                   # locally administered, invented
STATIC, STATIC_MAC = "192.168.40.77", "02:00:5e:00:53:77"
SEVERE = 2014520


def cfg_text(protected, hosts=()):
    text = EXAMPLE.read_text() + "\n[actions]\nprotected = [" + ", ".join(f'"{p}"' for p in protected) + "]\n"
    for name, mac, ip in hosts:
        text += f'\n[[host]]\nname = "{name}"\nmac = "{mac}"\nip = "{ip}"\n'
    return text


class Ctx(mcp.Context):
    pass


def ctx_for(tmp_path, text, leases=(), neighbours=(), alerts=()):
    """A firewall context: the running config, the dnsmasq lease file under sys_root, the root helper's answers."""
    root = tmp_path / "root"
    lf = root / status.LEASE_FILE
    lf.parent.mkdir(parents=True, exist_ok=True)
    lf.write_text("".join(f"{exp} {mac} {ip} host-{i} *\n" for i, (exp, mac, ip) in enumerate(leases)))
    cfg, errors = config.loads(text)
    assert not errors, errors
    dev = next(n.device for n in cfg.networks if n.name == "home")
    rows = [{"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(time.time() - 20)),
             "src_ip": s, "dest_ip": d, "signature_id": SEVERE, "severity": 1, "count": 3, "signature": "x",
             "category": "y", "proto": "TCP"} for s, d in alerts]

    def priv(verb, *args, input=None):
        if verb == "neighbours":
            return 0, {"neighbours": [{"dev": dev, "address": a, "mac": m, "state": "reachable"} for a, m in neighbours]}
        if verb == "suricata-window":
            return 0, {"rows": rows, "complete": True, "severe_complete": True, "covered_s": 600}
        if verb == "crowdsec-status":
            return 0, {"running": False}
        return 1, {}
    return mcp.Context(running_text=lambda: text, priv=priv, sys_root=root,
                       client=Client(1, "b", "brain", kind="brain", mode="management",
                                     groups=frozenset({"brain", "alerts", "health", "notify", "config"})))


FUTURE = int(time.time()) + 3600


@pytest.mark.parametrize("protected, leases, neighbours, hosts, want", [
    ([HOME], [], [], [], set()),                                                 # address only: the nets do it
    ([HOME_MAC], [(FUTURE, HOME_MAC, HOME)], [], [], {HOME}),                     # MAC only, leased
    ([HOME, HOME_MAC], [(FUTURE, HOME_MAC, HOME)], [], [], {HOME}),               # both
    ([STATIC_MAC], [], [(STATIC, STATIC_MAC)], [], {STATIC}),                     # static address, no lease
    ([STATIC_MAC], [], [], [("nas", STATIC_MAC, STATIC)], {STATIC}),              # a [[host]] reservation
    ([HOME_MAC], [(FUTURE - 7200, HOME_MAC, HOME), (FUTURE, HOME_MAC, OTHER)], [], [], {OTHER}),   # expired, moved
    ([HOME_MAC], [(FUTURE - 60, HOME_MAC, HOME), (FUTURE, "02:00:5e:00:53:99", HOME)], [], [], set()),  # reassigned
    ([HOME_MAC], [(FUTURE, "02:00:5e:00:53:99", HOME)], [(HOME, HOME_MAC)], [], set()),   # the lease names the owner
])
def test_the_firewall_resolves_protected_macs_to_addresses_now(tmp_path, protected, leases, neighbours, hosts, want):
    ctx = ctx_for(tmp_path, cfg_text(protected, hosts), leases, neighbours)
    assert mcp.protected_by_mac(ctx, ctx.running()) == want


@pytest.mark.parametrize("protected, leases, neighbours", [
    ([HOME], [], []),
    ([HOME_MAC], [(FUTURE, HOME_MAC, HOME)], []),
    ([HOME, HOME_MAC], [(FUTURE, HOME_MAC, HOME)], []),
    ([HOME_MAC], [], [(HOME, HOME_MAC)]),
])
def test_alerts_name_the_protected_destination_and_never_a_mac(tmp_path, protected, leases, neighbours):
    ctx = ctx_for(tmp_path, cfg_text(protected), leases, neighbours,
                  alerts=[(ATTACKER, HOME), (ATTACKER, "192.168.40.20")])
    out = mcp._suricata(ctx, 1, None)
    assert out["protected_dsts"] == [HOME]
    text = str(out).lower()
    assert HOME_MAC not in text and ATTACKER_MAC not in text
    [src] = [r for r in out["sources"] if r["src"] == ATTACKER]
    assert src["severe"][0]["inside_dst_list"] == ["192.168.40.20", HOME]


def test_scans_name_the_protected_responders(tmp_path, monkeypatch):
    ctx = ctx_for(tmp_path, cfg_text([HOME_MAC]), [(FUTURE, HOME_MAC, HOME)])
    monkeypatch.setattr(mcp, "_zeek_on", lambda cfg: True)
    now = time.time()
    monkeypatch.setattr(ctx, "clock", lambda: now)
    monkeypatch.setattr(mcp, "_helper", lambda c, verb, *a: {
        "available": True, "updated": now - 5, "window_s": 600,
        "origins": [{"origin": ATTACKER, "responders": 12, "ports": 3, "max_responder_ports": 3, "conns": 40,
                     "failed": 38, "top_responders": [HOME, "192.168.40.20"]}]})
    [row] = mcp._scans(ctx, {})["origins"]
    assert row["protected_responders"] == [HOME] and HOME_MAC not in str(row)


# --- the agent: the rule in management with the guide's grants (no `devices`), no model -----------------------

def test_the_agents_rule_fires_for_a_mac_only_protected_host_without_the_leases(tmp_path, monkeypatch):
    import sys
    sys.path.insert(0, str(Path(__file__).parent / "agent"))
    from pipeline_fakes import MS, TOOLS, Chan

    from swirlagent import incidents, reports, signals
    from swirlagent.calibration import Owner
    from swirlagent.pipeline import Pipeline
    from swirlagent.signals import Poll
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    fw_ctx = ctx_for(tmp_path, cfg_text([HOME_MAC]), [(FUTURE, HOME_MAC, HOME), (FUTURE, ATTACKER_MAC, ATTACKER)],
                     alerts=[(ATTACKER, HOME)])
    suri = mcp._suricata(fw_ctx, 1, None)

    class Firewall(Chan):
        """management: no leases, no isolate; mode_set raises defense, whose grants hold both."""

        def __init__(self):
            super().__init__({"leases": {"leases": [{"mac": ATTACKER_MAC, "ip": ATTACKER, "hostname": "x"}]},
                              "actions": {"live": []}, "isolate_device": {"id": 60}})
            self.mode = "management"

        def tools(self):
            names = {"alerts", "doctor", "report", "notify", "mode_set"} if self.mode == "management" \
                else {t["name"] for t in TOOLS}
            return [t for t in TOOLS if t["name"] in names]

        def call(self, tool, args=None):
            if tool == "mode_get":
                return {"mode": self.mode}
            if tool == "mode_set":
                self.calls.append((tool, args))
                self.mode = args["mode"]
                return {"mode": self.mode}
            if tool not in {t["name"] for t in self.tools()} | {"heartbeat"}:
                self.calls.append((tool, args))
                from swirlagent.channel import ToolRefused
                raise ToolRefused(f"{tool}: not granted", "not_granted")
            return super().call(tool, args)

    ms = MS(None)
    ms.owner = Owner.from_config({"protected": [HOME_MAC]})
    p = Pipeline(ms, book=incidents.Book(), save=False)
    nets = [ipaddress.ip_network("192.168.40.0/24")]
    monkeypatch.setattr(signals, "_inside", lambda a: any(ipaddress.ip_address(a) in n for n in nets))
    empty = {"minutes": 1, "suricata": {"available": True, "by_sid": [], "sources": []}, "untrusted": []}
    now = time.time()
    ch = Firewall()
    p.on_poll(ch, Poll(now - 10, "management", {"alerts": empty}), Poll(now, "management", {"alerts": {
        "minutes": 1, "suricata": suri, "untrusted": []}}))
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"]
    assert [x["mac"] for x in ch.told("isolate_device")] == [ATTACKER_MAC]
    reports.reset()

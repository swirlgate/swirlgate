# Canary on the internet side, banned by CrowdSec

## What a decoy on the WAN side means

`[canary] tcp_ports` / `udp_ports` cannot be declared for an uplink: `canary.problems` refuses an uplink in
`networks`, and those ports are the inside canary's. The smallest addition that does not change the inside
canary is one key, `[canary] wan_tcp_ports`: TCP ports on the box's own address on **every uplink**
(`config.uplinks`: PPPoE, DHCP client, static with a gateway). There is no list of uplinks or zones to keep in
step, and no UDP variant: a UDP datagram must never ban (below), so a UDP decoy on the internet would only be noise.

The key sits in `[canary]`, not `[crowdsec]`, so that it still says something without CrowdSec: touches are
recorded as canary hits either way, and `doctor` warns that nothing bans while CrowdSec is absent or off.

The decoy **address** is an inside concept (seen through ARP, or routed between inside networks). It has no
meaning on an uplink and is left out.

Refused, with both sides named: a port the box serves on an uplink's zone (the same list the inside decoys are
checked against: console, SSH, DNS, VPN listeners, port forwardings, accept rules, ...), the port-mapping
engine's own ports, an accept rule from that zone that takes every port from anywhere, a config with no uplink, and
`[crowdsec] outbound = true` (below).
The port-mapping engine never gives a decoy port to a device.

## What counts as a touch (spoofing)

- UDP: never.
- TCP: only a segment with SYN and none of ACK, RST, FIN, on a connection the kernel has not seen. A late reply
  or backscatter (SYN+ACK, RST) is not a touch, although connection tracking calls it new.
- One SYN is enough. A bare SYN can be forged. Asking for more SYNs does not prove the source either (a forger
  sends as many as it likes), and a proof would need a listener that completes the handshake, which a decoy
  does not have. The port-scan scenario makes the same trade with more packets. What bounds the damage of a
  forged one: the ban drops only connections the banned address *starts* (`ct direction original`), so replies to
  connections from this box or its networks still arrive, and it expires after `[crowdsec] ban`.
  The feature is off until the key is set.
- `outbound = true` takes that bound away: its drop also matches the packets of a connection that is already open, so
  one forged SYN would cut the box and everything behind it off from a resolver, a name server or any site. Not all of
  those can be listed (a resolver of the box's own asks the whole DNS tree), so the two keys are refused together.
- The number of forged bans is the log rule's limit for all sources: one line a second. The limit per source holds
  nothing here, because a forger is a new source with every packet. A decoy needs no throughput.

## Never banned

| Who | Where it is enforced |
|---|---|
| Private and reserved source ranges (10/8, 172.16/12, 192.168/16, 100.64/10, 127/8, 169.254/16, 0/8, 224/4, 240/4) | the whitelist parser shipped next to the scenario (touches are still recorded as hits) |
| The box's own addresses | the log rule (`fib saddr type != local`) and the `swirlgate` allowlist |
| Uplinks' gateways, DNS servers from `[dns] upstream` and `[[dns.doh]] ip`, `[multiwan] probe_targets`, WireGuard endpoints and IPsec peers written as an address | the allowlist, from the config at render |
| Gateways and DNS servers an uplink learnt (DHCP, PPPoE) | the allowlist, read from the system by each sync |
| Inside and WireGuard networks, `[crowdsec] allow` | the allowlist, reconciled at every apply |

The learnt ones are as fresh as the last Apply: a lease that changes them is covered again at the next one. Until
then a forged SYN could ban a new gateway or resolver, with the limits above (replies still arrive). Refreshing on a lease change would need the uplink's sandboxed
unit to write CrowdSec's database, which is not worth that.

A peer written as a host name is not in the list.

The allowlist is written before the scenario is linked. When it cannot be written, nothing is linked, the Apply says so,
and the next one tries again.

## Parser and scenario

`packaging/crowdsec/` ships them; the package installs them under `/usr/share/swirlgate/crowdsec/`. Nothing is
downloaded from the hub. `crowdsec_sync` links them into `/etc/crowdsec/` while the key is set and removes the
links when it is not (at Apply, so a box that had the add-on before the upgrade gets them too).

The kernel journal is acquired once: by the port scan's `portscan.yaml` when `portscan` is set, else by
`canary.yaml`. Two acquisitions would count every line twice.

The hub's `iptables-logs` parser may take the line before swirlgate's own parser does (stage order is CrowdSec's).
So the scenario and the whitelist filter on the log prefix, not on which parser set `source_ip`. The prefix counts only
at the start of the message: the kernel also logs text a device chose (the product name of a USB stick), and that text
could otherwise ban an address of its choice.

## Noise

The internet tries common ports all day, and no try needs anything from the owner. So the internet side sends no
notification, and writes one audit row per day at most, counting distinct sources and logged attempts and naming a
few. The first touch is written at once, so that setting the key shows that it works. What waits for the next row is
kept in the reader's state file, readable by the console's group, so the Canary page can show it without a root
verb. It is kept apart from the inside touches, so a busy uplink can neither crowd an inside hit out of a read nor off
the page. The log rule has its own source set for the same reason.

# softflowd does not export live flows on Debian 13

Measurement note: softflowd 1.1.1-1 captures packets but does not hand them to its flow tracker at ordinary
rates, so it exports nothing on a quiet network and only delayed batches on a busy one. Swirlgate therefore
does not use it; the NetFlow exporter is pmacctd (`dev/NOTES-pmacctd.md`).

## The measurement

`softflowd -d -i <iface>` captures (libpcap counts the packets) but never hands them to its flow tracker,
so no flow is created and nothing is exported, until tens of thousands of packets have piled up. Then it
processes them in one batch and exports.

Measured on a test machine (Debian 13, kernel 6.12.117+deb13-amd64, `softflowd` 1.1.1-1,
`libpcap0.8t64` 1.10.5-2), watching `eth0` while the machine itself pinged 8.8.8.8:

| traffic on the watched interface | libpcap received | softflowd processed | flows exported |
|---|---|---|---|
| 6 pings | 120 | **0** | **0** |
| 300 pings (1 per 20 ms) | 643 | **0** | **0** |
| 9000 flooded pings (18000 packets) | 18891 | 18029 | 65 (4 UDP datagrams) |

`softflowctl -c <sock> statistics` reports these numbers; `expire-all` exports nothing in the first two
rows because there are no flows to expire.

Reproduce (as root, on a Debian 13 machine with `softflowd` installed and a collector socket that is not
read):

```sh
udp() { awk '/^Udp:/{s+=$5} END{print s}' /proc/net/snmp; }
/usr/sbin/softflowd -d -i eth0 -n <collector>:2055 -v 9 -T full -m 16384 -t maxlife=300 -c /tmp/r.ctl &
sleep 2; ping -c 300 -i 0.02 -W1 8.8.8.8 >/dev/null; sleep 2
/usr/sbin/softflowctl -c /tmp/r.ctl expire-all; sleep 2
/usr/sbin/softflowctl -c /tmp/r.ctl statistics      # Packets processed: 0, Flows exported: 0
pkill -f 'tmp/r.ctl'
```

Not the cause, each tried with about 300 packets: the libpcap buffer size (`-B`), the flow-table cap (`-m`, which is also
the batch size of a read), the multithread path (`-M`), a real NIC or a veth, traffic of the machine's own or forwarded.
The export path is fine: once flows exist the datagram leaves, and reading a pcap file with `-r` exports correctly.

## What the source says

`softflowd.c` (1.1.1 orig tarball, as Debian ships it):

- `1607`: `pcap_set_timeout(*pcap, 0)`. With libpcap 1.10 a zero timeout means the read is bounded by
  nothing but the packet count;
- `2456`: `pcap_dispatch(pcap, flowtrack.param.max_flows, flow_cb, ...)`. The round asks for `max_flows`
  packets (8192 by default, `softflowd.h:79`), and libpcap's read does not return to the callback until
  that many have arrived or the capture buffer turns over;
- `1670`: `ft->param.max_flows = DEFAULT_MAX_FLOWS`.

So the round never completes at ordinary rates: the poll loop sees the socket readable, `pcap_dispatch` is
entered, and it sits. "Packets received by libpcap" (`pcap_stats`, the kernel-side count) keeps climbing
while "Packets processed" (softflowd's own counter, incremented in `flow_cb`) stays at zero. A small `-B`
appears to move libpcap off its mmap ring onto the plain read path, which waits for `max_flows` packets and
stalls the same way.

`pcap_set_immediate_mode(pcap, 1)` or a non-zero `pcap_set_timeout` is what libpcap 1.10 wants here;
softflowd 1.1.1 has no such option. Upstream (`irino/softflowd`) still calls
`pcap_dispatch(pcap, max_flows, ...)` on master, which was not re-tested against a newer build.

## What follows for swirlgate

A collector's rules count flows. This exporter would send nothing on a quiet network and delayed batches on a busy one,
while the console showed a feed that is running. Worth a new test if Debian ships a newer version.

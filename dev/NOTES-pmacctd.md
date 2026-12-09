# pmacctd exports live flows on Debian 13

Measurement note: does pmacctd work as swirlgate's NetFlow exporter, where softflowd 1.1.1-1 does not hand
live packets to its flow tracker at ordinary rates (`dev/NOTES-softflowd.md`)?

Result: it does. It uses the same `libpcap.so.0.8` (1.10.5-2) softflowd stalled on, so the difference is
the capture loop around it.

Measured on a test machine: Debian 13 trixie, kernel 6.12.117+deb13-amd64, `pmacct` 1.7.8-2+b2,
`libpcap0.8t64` 1.10.5-2. Everything was run by hand from `/var/tmp` with a config in `/var/tmp`; nothing
was installed under `/etc`. The collector was `tests/vm/nfrecv.py` on the test machine's own address
(`<collector>:2055`).

## Flows on a live interface

pmacctd watched `eth0` while the machine pinged out. The config is the one `swirlgate/netflow.py` renders,
with only the timeouts shortened so the table does not take an hour:

```
daemonize: false
pcap_interface: eth0
pcap_filter: ip and (not (src net 192.168.4.0/24) or not (dst net 192.168.4.0/24))
promisc: false
aggregate: src_host, dst_host, src_port, dst_port, proto, tos
plugins: nfprobe
nfprobe_receiver: <collector>:2055
nfprobe_version: 9
nfprobe_maxflows: 16384
nfprobe_timeouts: icmp=10:general=10:expint=10:maxlife=300
pidfile: /var/tmp/nf/pid
```

| traffic on eth0 | pmacctd's own counters (SIGUSR1 → log) | v9 record at the collector |
|---|---|---|
| 6 pings | `received_packets=64 dropped_packets=0` | **15 s** |
| 300 pings (1 per 20 ms) | `received_packets=697 dropped_packets=0` | **14 s** |
| `ping -f -c 9000` (18000 packets) | `received_packets=18966 dropped_packets=0` | **12 s** |

softflowd on the same three tests: `processed=0, exported=0`, `0`, `18029 / 65 flows` (libpcap counted
120 / 643 / 18891 there, with a different filter and different windows, so the received columns do not
match; received against processed is the point). With pmacctd every row delivers. The arrival time is the
timeout plus the expiry scan, not a stall: with `icmp=10` and `expint=10` the record lands 10–20 s after the
traffic stops. These rows are fast because every timeout was shortened; the quiet-network case under the
shipped values is measured further down and is the figure to quote.

Kernel drops: pmacctd's `dropped_packets` stayed 0 through the flood, and the interface's own RX counter did
not move during it (`ip -s -s link show eth0`: dropped 207 before the flood, 207 after; the 207 predates
pmacctd).

What arrived is ordinary v9: one datagram carrying two records (both directions of the ping), `unparsed=0`
in `tests/vm/nfrecv.py`, so the listener needs no change for pmacctd's templates.

## Flush on stop

Timeouts were set to 120 s so that anything reaching the collector inside 10 s can only be a flush:

| signal to the core | record at the collector |
|---|---|
| SIGTERM | arrived in 0 s |
| SIGINT | arrived in 0 s |
| SIGKILL (control) | nothing within 10 s |

pmacct's own `SIGNALS` document (`/usr/share/doc/pmacct/docs/SIGNALS`) says SIGTERM is "not handled … if the
daemon is started in background; otherwise it works like SIGINT". pmacctd runs with `daemonize: false` in a
`Type=simple` unit, so it is in the foreground and SIGTERM is the graceful path. systemd's default
`StopSignal` already does the right thing; no extra flush signal and no `ExecStop` are needed.

The flush does not export everything: the core hands the packets it captured to its aggregation cache, and
that cache to the plugin, on a timer of its own. A SIGTERM that follows the traffic at once therefore sends
nothing at all. Measured under the unit (swirlgate's own rendered config on `lan2`, the collector already
listening, one TCP connection to 198.51.100.1, nothing else named pmacct on the machine):

| seconds between the traffic and SIGTERM | at the collector within 8 s |
|---|---|
| 0 | nothing at all |
| 2 | one datagram, both directions of that flow |
| 5 | one datagram, same |

A flush exports what the core has swept, not everything it saw, so the bench lets the traffic settle five
seconds before signalling (`nf_flush` in `tests/vm/bench.sh`). The timers move flows to the collector
without any signal; that is what makes the feed work at all.

Datagram shape, relevant to `tests/vm/nfrecv.py`: a 20-octet header (no `unix_nsecs`), records packed with
no padding, and **four templates sent together**: two describing IPv4 records (fields 8 and 12) and two
IPv6 ones (fields 27 and 28, 16 octets each) that pmacctd keeps because the build has `--enable-ipv6`,
whatever the filter says. They ride along with the first datagram that carries data; later datagrams are
data-only, so a collector has to be listening before the first export to place anything.

Two sharp edges:

- **SIGKILL of the core leaves the nfprobe plugin child alive**, still holding its cached flows, and it goes
  on exporting them by itself. Inside a unit `KillMode=control-group` (the default) kills both; do not run
  the exporter outside one.
- **Stats must be asked of the core only.** `systemctl kill --signal=USR1` signals every process in the
  cgroup; the plugin has no SIGUSR1 handler and dies, and the core then logs
  `connection lost to 'default_nfprobe-nfprobe'` / `no more plugins active. Shutting down.` The core PID is
  in the `pidfile`, which is why the unit sets one.

## Counters: capture yes, export no

- **SIGUSR1 to the core** writes, to stderr (so to the journal, with `logfile` unset):

      NOTICE ( default/core ): stats [eth0,0] time=1795253471 received_packets=18966 dropped_packets=0

  The same line is written once more on graceful exit. This is libpcap's `pcap_stats`: what the interface
  handed pmacctd and what the kernel dropped before it saw them. It needs no socket and no second plugin,
  and it is the source for `dropped_by_interface`.
- **Flows exported is not a figure pmacctd gives.** The binary contains three stats formats: `stats [%s,%u]`
  (pmacctd's pcap counters, above), `stats [%s:%u] agent=` and `stats [%s:%u] time=`. The last two belong
  to nfacctd/sfacctd and count datagrams a *collector receives*. With `debug: true` nothing beyond the pcap
  line appears. The only other route is the memory (imt) plugin, which answers `pmacct -p <socket> -s` with
  the current cache table (measured: one row per aggregated flow with PACKETS/BYTES); that needs a
  long-running unix socket and is not a count of what left the box either. So `flows_exported` stays `None`
  in `netflow-status`: a figure pmacctd does not give is not derived, and the console says so rather than
  showing a number that is not there.

## Footprint

`apt-get install --no-install-recommends pmacct` on a machine that already has swirlgate pulls 11 packages,
**22.6 MB** of installed size, all 11 new:

| package | KB | why it is there |
|---|---|---|
| pmacct | 14947 | the daemons and plugins |
| librdkafka1 | 2510 | kafka plugin |
| libndpi4.2t64 | 1892 | nDPI deep packet inspection |
| libpq5 | 1099 | pgsql plugin |
| net-tools | 988 | legacy networking tools (Depends) |
| libmariadb3 | 587 | mysql plugin |
| libavro24 | 273 | avro output |
| librabbitmq4 | 119 | amqp plugin |
| libsnappy1v5 | 93 | compression for kafka |
| mariadb-common | 70 | |
| mysql-common | 33 | |

Debian builds it with `--enable-avro --enable-mysql --enable-pgsql --enable-sqlite3 --enable-rabbitmq
--enable-zmq --enable-kafka --enable-ndpi --enable-ebpf --enable-nflog --enable-geoipv2 …`; the feed uses
none of that, but the binary links it, so most of it arrives. The rest of what `ldd` shows (`libzmq5`,
`libbpf1`, `libjansson4`, libcurl, gnutls, maxminddb) was already on the test machine, so a pristine
swirlgate box may pull a few more than the eleven above. Trixie has no `pmacct-nfprobe`-style split.

## Debian's units

The package ships `pmacctd.service`, `nfacctd.service`, `sfacctd.service` and `uacctd.service`
(`/usr/lib/systemd/system/`). After install all four are **disabled**, none is started, no socket is
listening. They are `Type=forking` and read `/etc/default/<name>` plus `/etc/pmacct/<name>.conf`; the
package ships example configs there, so a stray `systemctl start` would read `/etc`. swirlgate therefore
masks all four the way it masks dnscrypt-proxy's units, and postrm unmasks them on purge.

## Privileges

Capture and export work with **CAP_NET_RAW and nothing else**:

- a copy of `/usr/sbin/pmacctd` in `/var/tmp` with `cap_net_raw+ep`, run as an unprivileged user with `-z`,
  captured (`received_packets=17 dropped_packets=0`) and exported on SIGTERM;
- the same as a transient unit with `User=` + `AmbientCapabilities=CAP_NET_RAW` (`CapEff 0x2000`), which
  exited 0 on SIGTERM.

`/tmp` is mounted `nosuid`, so file capabilities set on a copy there are ignored (the first attempt failed
with `You don't have permission to perform this capture`); this does not matter for a unit. With
`promisc: true` under only CAP_NET_RAW the interface never enters promiscuous mode and pmacctd logs nothing
about it, so a unit that wants promisc must ask for CAP_NET_ADMIN. swirlgate ships `promisc: false` (a
router's own interface already sees the traffic it routes). Whether a bridged network needs more has not
been measured. The unit could run as `User=` + CAP_NET_RAW instead of root.

## The keys, checked against 1.7.8

From `/usr/share/doc/pmacct/CONFIG-KEYS.gz` and `pmacctd -h` / `-V`:

| key | default | what swirlgate sets |
|---|---|---|
| `daemonize` | false | false (systemd watches the process) |
| `pcap_interface` | chosen by the OS | the network's device |
| `pcap_filter` | none | `ip and (…)`, see below |
| `promisc` | **true** | false |
| `aggregate` | src_host | src_host, dst_host, src_port, dst_port, proto, tos |
| `plugins` | — | nfprobe |
| `nfprobe_receiver` | 127.0.0.1:2100 | The collector |
| `nfprobe_version` | **10 (IPFIX)** | 9 |
| `nfprobe_maxflows` | 8192 | 16384 |
| `nfprobe_timeouts` | tcp=3600, tcp.rst=120, tcp.fin=300, udp=300, icmp=300, general=3600, maxlife=604800, expint=60 | `maxlife=300` |
| `pidfile` (`-F`) | none | `/run/swirlgate/netflow/<network>.pid` (plugins get `<path>-<type>-<name>`) |
| `logfile` | none (stderr) | unset, so the journal gets it |

`pidfile` and `logfile` are GLOBAL keys; `-z` is the flag that lets a capability-holding non-root process
run. Nothing that thins the feed is set: `sampling_rate`, `pmacctd_ext_sampling_rate` and
`nfprobe_dont_cache` exist and are left alone; `nfprobe_dont_cache` in particular would turn the feed into
per-packet export, which is not what the collector's counting rules want.

`aggregate` is exactly what v9 defaults to anyway, so the template is the one `nfrecv.py` already parses.
IPv4-only has to come from the filter: the build has `--enable-ipv6`, so pmacctd tracks IPv6 whether or not
it is asked, unlike softflowd without `-6`. Hence the leading `ip and`.

The rendered filter leaves no hole for the collector. On an instance that watches the uplink, swirlgate's
own export datagrams leave that interface towards the collector, so they would be a flow (UDP,
router→collector:2055) that the filter passes and the collector would count once per export batch, for as
long as the feed runs. `config.load` prevents it by refusing an uplink network in `[netflow] networks`
(`network 'wan' is an uplink: every flow behind it carries swirlgate's own address`), so no instance ever
watches the interface the export leaves through and the feed cannot report itself. The bench cannot see this
either way: its collector is the machine itself, so the export goes over loopback, and the watched devices
are LAN interfaces.

## The quiet-network case, with the shipped timeouts

softflowd's failure was exactly this: a flow that sees nothing but 6 pings on an otherwise idle interface.
With the shipped timeouts (`maxlife=300`, everything else at nfprobe's defaults: icmp 300, general 3600,
expint 60), six pings to 203.0.113.7 produced a record at the collector **126–148 s** after the traffic:
148 s in one run and between 126 and 136 s in a second, both on a machine with no other pmacctd running.

A leftover instance from an earlier test can answer in place of the one under test. A hand-started copy of
the binary keeps its own `comm` (`pmacctd-cap`), so `pkill -x pmacctd` does not reach it; the bench matches
on the name prefix.

What decides that delay is not obvious from the documentation, so it was measured:

| run | timeouts | record at the collector |
|---|---|---|
| shipped | `maxlife=300` | 126–148 s |
| `icmp=60:general=60` | maxlife=300 | 121–126 s |
| `maxlife=600` | otherwise as shipped | **not there after 308 s** |

The passive `icmp=`/`general=` values do not move it; `maxlife` does, and the record lands well inside
`maxlife`. Two timers are visible in the package's own keys: pmacctd's *core* keeps an aggregation cache in
front of the plugins with `pmacctd_flow_lifetime` defaulting to 60 s ("how long a non-TCP flow could remain
inactive before considering it expired"; the memory plugin's table is empty about a minute after the traffic
stops), and nfprobe's `expint` scan runs once a minute. Which of the two sets the ~130 s is not documented
and nothing in swirlgate depends on it; the delay tracks `maxlife` and stays inside it.

Reproduce (as root on the test machine, `pmacct` installed, the listener from `tests/vm/nfrecv.py` already
running on 2055, and nothing else named pmacctd on the machine):

```sh
cat > /var/tmp/q.conf <<EOF
daemonize: false
pcap_interface: eth0
pcap_filter: ip
promisc: false
aggregate: src_host, dst_host, src_port, dst_port, proto, tos
plugins: nfprobe
nfprobe_receiver: <collector>:2055
nfprobe_version: 9
nfprobe_maxflows: 16384
nfprobe_timeouts: maxlife=300
pidfile: /var/tmp/q.pid
EOF
/usr/sbin/pmacctd -f /var/tmp/q.conf &  sleep 3
ping -c 6 -W1 203.0.113.7            # the flow starts here
# poll tests/vm/nffind.py <log> --dst 203.0.113.7 ; it turns yes at about t+130 s
kill -TERM $(cat /var/tmp/q.pid)
```

## What follows for the code

- A quiet flow is exported in about two and a half minutes. The bound the console promises is **six
  minutes** (maxlife 300 s plus up to a minute of expiry scan), so the bench's quiet-network check waits
  375 s, not the 315 s a "timeout + 15 s" rule would give. No non-default timeout is needed.
- SIGTERM in the foreground flushes: the runner's contract and systemd's default already do the right
  thing.
- The counters that exist are `received_packets` / `dropped_packets` from SIGUSR1 on the core: no extra
  socket and no second plugin. `netflow-status` keeps `flows_exported` as `None`. If a count of what left
  the box were a hard requirement, the only route is the memory plugin's socket, which this design rules
  out.

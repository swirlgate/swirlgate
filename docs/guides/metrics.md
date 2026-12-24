# Prometheus metrics

A Prometheus server on one of your networks can read this box's figures: how busy the machine is, whether the
uplinks work, how the shaper behaves, how many connections and leases there are, and what `swirlgate doctor` found in
its last hourly run. Swirlgate keeps no history of its own for these; it answers when it is asked, and the collector stores.

It is an [add-on](addons.md): **Add-ons → Install → Prometheus metrics** installs Debian's
`prometheus-node-exporter`. After that **System → Metrics** has its settings. Until you apply `[metrics]`, nothing
listens.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>No password, no encryption</strong></p>

Neither exporter asks who is calling, and the answer crosses the network in clear text. That is the custom for
Prometheus exporters inside a trusted network. What protects the figures here is where they are answered: only on the
networks you list, and only to the sources in `allow` when you set it. Set it, to your collector's address.

</div>

## Turn it on

```toml
[metrics]
enabled = true
networks = ["lan"]
allow = ["192.0.2.20"]
```

- **`networks`** are inside networks with a static address. The box answers on its own address in each of them. There
  is no default, and an uplink, or a network in the zone of one, is refused.
- **`allow`** are the collector's addresses or networks (IPv4). Left out, every device of the listed networks can read
  the figures. An address in a network of this box that is not listed is refused, because it could never get in.

Apply and confirm as with any change. The collector must be in a listed network, or reach the box through one: a
scrape that arrives on another network, over a VPN tunnel or from the internet is dropped, whatever that zone's policy
or your firewall rules say.

Two ports are used, and a `[[redirect]]`, a `[[rule]]`, an OpenVPN server or a canary port that wants one of them in
the same place is refused with both settings named. So is a `[[rule]]` that drops or rejects everything a source in a
listed network sends to the box (no `dest`, no `dest_port`): the exporters would still answer that source. With your
collector in `allow`, only a rule that covers the collector is refused.

| Port | Exporter | What it describes |
|---|---|---|
| 9100 | Debian's node exporter | the machine |
| 10099 | swirlgate's own | the firewall |

## Tell Prometheus

The Metrics page shows this with your own address in it. One address of the box is enough: every one gives the same figures.

```yaml
scrape_configs:
  - job_name: node
    static_configs:
      - targets: ["192.0.2.1:9100"]
  - job_name: swirlgate
    static_configs:
      - targets: ["192.0.2.1:10099"]
```

The page also shows when swirlgate's exporter was last read. If that stays empty after Prometheus has started, look
at `allow` first, then at the network the collector is in.

## What the firewall's exporter says

| Metric | Labels | Meaning |
|---|---|---|
| `swirlgate_build_info` | `version` | The installed swirlgate version, as a label; the value is always 1. |
| `swirlgate_snapshot_fresh` | | 1 while the figures below are current, 0 when they are too old and left out. |
| `swirlgate_snapshot_age_seconds` | | Seconds since the figures were collected on the box. |
| `swirlgate_uplink_up` | `uplink` | 1 while the uplink works: its probes are answered with several uplinks in use, else its device is up. |
| `swirlgate_uplink_active` | `uplink` | 1 while the uplink takes new connections. |
| `swirlgate_uplink_share_ratio` | `uplink` | The uplink's share of new connections, 0 to 1. |
| `swirlgate_uplink_probe_duration_seconds` | `uplink` | Round trip of the last answered probe (several uplinks only). |
| `swirlgate_uplink_probe_failed_rounds` | `uplink` | Probe rounds in a row without an answer (several uplinks only). |
| `swirlgate_cake_sent_bytes_total` | `network`, `direction` | Bytes the shaper sent. |
| `swirlgate_cake_dropped_packets_total` | `network`, `direction` | Packets the shaper dropped. |
| `swirlgate_cake_backlog_bytes` | `network`, `direction` | Bytes waiting in the shaper. |
| `swirlgate_cake_rate_bits_per_second` | `network`, `direction` | The configured rate of the shaper. |
| `swirlgate_conntrack_entries` | | Connections the firewall tracks. |
| `swirlgate_conntrack_entries_limit` | | The most connections the firewall can track. |
| `swirlgate_dhcp_leases` | `network` | Current DHCP leases of the network, static ones included. |
| `swirlgate_dhcp_pool_addresses` | `network` | Addresses in the network's DHCP pool. |
| `swirlgate_dhcp_pool_used_addresses` | `network` | Addresses of the pool that are leased now. |
| `swirlgate_addon_unit_up` | `addon`, `unit` | 1 while the service of an add-on that is switched on runs. |
| `swirlgate_doctor_check_status` | `check` | Result of the check in the last hourly doctor run: 0 ok, 1 warn, 2 fail. A check that does not apply is left out. |
| `swirlgate_doctor_age_seconds` | | Seconds since that doctor run. |

Things to know when you write an alert:

- **The figures are collected every 30 seconds**, not at the scrape, so asking more often shows nothing new. When the
  collecting stops for three minutes the exporter leaves everything out but the version, the age and
  `swirlgate_snapshot_fresh 0`: alert on that one, and on `absent()` of what you rely on.
- **Doctor results are those of the hourly run.** A scrape never starts a doctor. `swirlgate_doctor_age_seconds` says how
  old they are; on a new box they appear about ten minutes after the start. A warning you accepted is still 1.
- **With one uplink, `swirlgate_uplink_up` only says that its device is up** (for PPPoE: that the session is there), not
  that the internet answers. The probes, and with them the round trip and the failed rounds, exist only with
  [several uplinks](multiwan.md). There is no loss percentage: the probe counts rounds that got no answer.
- **An uplink that has not been judged yet has no `swirlgate_uplink_up`**, and neither has any uplink when the service that
  probes them has stopped.
- **A [restricted uplink](multiwan.md) always has `swirlgate_uplink_active` 0**, also while a rule sends traffic over it: it
  has no share in what is distributed.
- **A lease counts until it runs out**, also when the device has left: `swirlgate_dhcp_leases` says how many addresses are
  taken, not how many devices are there now.
- **`swirlgate_addon_unit_up` covers the add-ons your configuration has switched on.** One that is installed and off has no
  line.
- The shaper's counters start again at zero when the shaper is set up again (an apply that changes SQM, a reboot);
  `rate()` handles that.

```yaml
groups:
  - name: swirlgate
    rules:
      - alert: UplinkDown
        expr: swirlgate_uplink_up == 0
        for: 2m
      - alert: DoctorFails
        expr: swirlgate_doctor_check_status == 2
      - alert: DhcpPoolNearlyFull
        expr: swirlgate_dhcp_pool_used_addresses / swirlgate_dhcp_pool_addresses > 0.9
      - alert: FiguresStopped
        expr: swirlgate_snapshot_fresh == 0
        for: 5m
      - alert: ExporterDown
        expr: up{job=~"node|swirlgate"} == 0
        for: 5m
      - alert: ExporterNotScraped
        expr: absent(up{job="node"}) or absent(up{job="swirlgate"})
        for: 5m
```

The last two matter as much as the others: when an exporter does not answer, or Prometheus has lost the job, there are no
figures, and an alert on a figure that is not there never fires. `up` is Prometheus's own, one per target; the job names are
those of the example above.

## What the node exporter says

Its default set tells more than a router should, so swirlgate starts it with everything off but these collectors:

| Collector | For |
|---|---|
| `cpu` | processor time per core and mode |
| `diskstats` | reads, writes and the time they took; no serial number, model or WWN |
| `filesystem` | size and free space of the box's own disks; no network share, no `/home`, `/root` or `/var/lib/swirlgate` (on a box from the installer that one shares the root disk's space) |
| `hwmon` | temperatures, fans, voltages |
| `loadavg` | load |
| `meminfo` | memory |
| `netdev` | bytes, packets, errors and drops per interface; not of a USB adapter you have not configured, whose name is its MAC address |
| `pressure` | how long work waited for processor, memory or disk |
| `stat` | boot time, processes, interrupts |
| `uname` | the box's host name and kernel version |
| `vmstat` | paging, and processes ended for lack of memory |

`uname` is in the list because the common node-exporter dashboards choose the machine by its host name. Among those left out:
the ones that list neighbours (`arp`), describe hardware and system in detail (`dmi`, `os`), read files other programs
write (`textfile`), or ask systemd (`systemd`).

## What is never in it

No label holds a MAC address, an IP address, the name of a device or a user, or any secret, and no message text of
the doctor. The labels are names from your configuration (networks, uplinks), the names of units and checks, and in the
node exporter the names of interfaces, disks and sensors, and the box's own host name. The figures still tell
something: when the network is busy, which add-ons run, which checks fail, which swirlgate version and kernel are
installed. That is a reason for `allow`.

## Limits

- No TLS and no password, as said above.
- IPv4 only: the exporters answer on the networks' IPv4 addresses.
- The node exporter also serves Go's own profiling pages under `/debug/pprof/` on its port, and has no switch for them. They
  show nothing of your network, but whoever can scrape can make it spend processor time: at most half of one core for
  each exporter.
- One source may have eight connections open to the two ports together; one more is refused. Prometheus keeps one to each.
  Each exporter may use 128 MB of memory; one that reaches that is ended and starts again after ten seconds.
- A collector that reaches the box through WireGuard, OpenVPN or IPsec is not let in. Put it, or a Prometheus agent that
  forwards, in a listed network.

## What it costs

Each exporter holds 20 to 30 MB of memory. Collecting the firewall's figures starts a short job twice a minute; a scrape
of either exporter takes a few milliseconds of processor time.

## When it does not answer

```
sudo swirlgate doctor                                           # the check `metrics`
sudo systemctl status swirlgate-metrics swirlgate-node-exporter
curl http://192.0.2.1:10099/metrics                             # from the collector
```

`swirlgate doctor` warns when an exporter does not run, when nothing listens where it should, when the ports are also
answered at another address (a node exporter somebody started by hand), and when the figures have stopped.
Both exporters run without root and without any capability: see [hardening](../explanation/hardening.md).

Switching `[metrics]` off closes the ports and stops both exporters. Removing the add-on takes the package with it.
Debian's own `prometheus-node-exporter.service`, which would answer on every address, stays masked while the add-on is
installed.

# Prometheus metrics: why it is built this way

The user's page is [`docs/guides/metrics.md`](../docs/guides/metrics.md). Code: `swirlgate/modules/metrics.py` (the
table, the firewall rules), `swirlgate/metrics.py` (the exporter, and the start of the node exporter),
`swirlgate/metrics_snapshot.py` (the root job), `swirlgate/addons/metrics_status.py`.

## A snapshot file, not a question to the root helper

The exporter needs figures only root has: the doctor's last levels (`watch.json`, 0640) and the uplink service's state.
Two ways were open:

| | The exporter asks `swirlgate-priv-ro@` | A root job writes a file |
|---|---|---|
| Age of the figures | none | up to 30 s, exported as `swirlgate_snapshot_age_seconds` |
| What a scrape costs | a root process each time, as often as anybody on the network likes | one small file read |
| What a taken-over exporter can do | ask root for every read-only verb: leases, alerts, neighbours, the journal | read the figures it serves anyway |

A collector asks every 15 to 60 seconds, so half a minute of age costs little, and the exporter keeps no way to root at all
(its unit does not even allow Unix sockets). The job takes counts and times out of files that name devices; the device
data never reaches the process that faces the network. The job needs no capability: the kernel answers `tc`'s and
conntrack's questions without one, and a service's state is read from its control group instead of from systemd.

Age is measured with `CLOCK_BOOTTIME`: a box without a clock battery sets its time after boot, and a snapshot from before
that would look years old.

## Binding the addresses, not the loopback or everything

- **Everything plus a firewall rule** would leave the figures open whenever the rules are not there, and to the box's other
  addresses whenever a zone accepts input.
- **Loopback plus a redirect** hides the listener from `ss` and needs `route_localnet`.
- **The networks' addresses plus a firewall rule** says in `ss` what is open, and either half holds alone.

The problem with it is an address that does not exist yet: a VLAN made by the same apply, or a port with no cable at boot.
`IP_FREEBIND` solves that and needs no privilege. The node exporter has no such option, but it takes sockets from systemd
(`--web.systemd-socket`, which reads `LISTEN_FDS` and `LISTEN_PID`), so `python3 -m swirlgate.metrics node` opens them and
then replaces itself with the exporter. A `.socket` unit with `FreeBind=yes` does the same, but its addresses would have
to be rendered into `/run/systemd/system`, with a `daemon-reload` in every apply and a unit with no address (which systemd
refuses to load) while the add-on is off.

The firewall needs both rules. The accept lets the collector in where the zone's input rejects; the drop after it closes
the ports where the zone's input accepts, for a second network in no list and for a source outside `allow`.

## The node exporter 1.9.0, as Debian 13 ships it

Tried with Debian's binary, unpacked and started without root, with the unit's system call filter and socket limits:

- `--web.systemd-socket` takes several sockets, one per address.
- `netdev` asks the kernel by netlink unless it is told not to; with only IPv4 sockets allowed it then fails.
  `--no-collector.netdev.netlink` reads `/proc/net/dev` and gives the same counters.
- `diskstats` puts the disk's serial number, model and WWN into `node_disk_info`, from udev's database.
  `--path.udev.data` pointed at nothing leaves those labels empty. It says so in one error line at each start.
- The default filesystem list includes network shares, whose device label is the server's address and path, and asks
  them for their size, which hangs when the server is gone. Only local filesystem types are included.
- `filesystem` reads the mount table of process 1. With `ProtectProc=invisible` it falls back to its own, in which
  `ProtectSystem=strict` has made every disk read-only, so the unit leaves `ProtectProc=` out. `/home`, `/root` and
  `/var/lib/swirlgate` (a subvolume of its own on a box from the installer) are excluded: in the sandbox a size
  asked there is that of the empty directory systemd put over them.
- `/debug/pprof/` is always served, on the same port, and no flag turns it off.
- `pressure` reports no success on a kernel started with pressure figures off, `hwmon` on a machine without sensors.
- It limits neither the number of its connections nor their age, and has no option for either (`--web.max-requests` counts
  requests that have arrived). 400 half-sent requests took it from 19 to 717 MB: hence the firewall's limit per source.
- It holds about 19 MB of memory; fifty scrapes used 0.4 s of processor time on a small four-core machine.

## The port

9100 is the node exporter's in the Prometheus project's list of default port allocations. That list's 9100-9999 is full; new
exporters get the next free number after 10000, one at a time. 10099 was free, and far enough ahead of the last one given
out (10066) to stay so for a while. It is not registered there.

## What TLS and a password would take

- **Node exporter:** `--web.config.file` with a YAML file (exporter-toolkit): `tls_server_config` with `cert_file` and
  `key_file`, and `basic_auth_users` with bcrypt hashes. The unit would read the key through `LoadCredential=`. The toolkit
  covers `/debug/pprof/` too.
- **Swirlgate's exporter:** `ssl.SSLContext.wrap_socket` around each connection, in the connection's own thread so that a slow
  handshake holds only one slot, and a check of the `Authorization` header. The standard library has no bcrypt, so the
  same hash for both would need `python3-bcrypt`, or a second hash (scrypt) of the same password.
- **Settings:** `tls = true` and a password stored by a root verb that reads it from stdin, as the notification secrets are;
  the hashes under `/etc/swirlgate/metrics/`, which then belongs in the add-on's `keeps`.
- **Certificate:** the console's own is self-signed by default, so Prometheus would need `ca_file` or
  `insecure_skip_verify`. With `[console] tls = "acme"` it could be shared, and both exporters restarted at its renewal.

## Not there, on purpose or for now

- Probe loss as a percentage: `multiwan` keeps the last probe and the count of failed rounds in a row, no history of rounds.
- Collectors behind a tunnel: `networks` takes networks, not WireGuard interfaces. It would need the interface's address
  in the listen list and its device in the rule.
- IPv6: the networks' IPv6 addresses may be delegated and change.
- The bench suite `metrics` (`tests/vm/bench.sh`) covers what unit tests cannot: the package, the units, who reaches the
  ports.

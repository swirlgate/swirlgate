# Zeek

Zeek is an add-on that writes a log line for every connection, DNS query, HTTP request and TLS
handshake on the networks you pick, plus an inventory of the devices and services it sees. It does not
block anything: it is the record you look at when you want to know what a device has been doing.
For blocking, see [Suricata](suricata.md) and [CrowdSec](crowdsec.md).

![Add-ons → Zeek](../images/console/zeek.png#gh-light-mode-only)
![Add-ons → Zeek](../images/console/zeek-dark.png#gh-dark-mode-only)

## Install and turn on

Install it from **Add-ons → Install** (the packages come from the Zeek project's own Debian
repository). Then, on the **Zeek** page, tick **Watch traffic (enabled)**: installing the add-on does not switch the
watching on, and a network list alone changes nothing. Tick the networks to watch, save, then **Changes →
Apply** and confirm. Or in the config:

```toml
[zeek]
enabled = true
networks = ["lan", "iot", "guest"]
```

Check that it runs: `systemctl is-active swirlgate-zeek.service` says `active`, and a minute or two later
`/opt/zeek/logs/current/conn.log` has lines in it.

## Which networks

Pick the **inside** networks, not the uplink. Each internet connection is then logged once, with the
device's real address instead of the box's. A connection between two watched networks is logged on
both. Traffic between two devices behind the same external switch or access point never reaches the
box and is not seen. Traffic between two of the box's own ports on one bridged network does cross the
bridge device Zeek listens on (Suricata in `ids` mode sees it there, measured; for Zeek, which captures
the same way, it is expected but was not measured).

## Where the logs are

JSON, rotated hourly, under `/opt/zeek/logs` on the box: `conn.log`, `dns.log`, `http.log`,
`ssl.log`, and the inventory in `known_hosts.log`, `known_services.log` and `software.log`. Each
connection carries a Community ID, so it can be matched with the same flow in Suricata's `eve.json`.

The logs belong to Zeek's own user, `swirlgate-zeek`, and are closed to other accounts: read them with `sudo`, for
example `sudo tail /opt/zeek/logs/current/conn.log`.

## On the Status page

With Zeek on, **Status** has an *Inspection* card for it: the connections of the last hour, the
devices of the watched networks seen in the last 24 hours (any that started a connection, or that
Zeek's inventory logged) and the size of its logs. A timer updates it once a minute from what was
added to `conn.log` and `known_hosts.log`; the card shows counts, never addresses.

## What the brain uses

With a [brain](brain.md) paired and its `alerts` group granted, the same minute timer also keeps, per
inside address that starts connections, what it did to **other inside hosts** in the last 10 minutes:
how many distinct hosts and ports it reached, how many connections, and how many of them failed (no
answer, refused, or reset before the other side sent anything). Connections to the internet are not
counted. The numbers go to `/var/lib/swirlgate/zeek-scans.json`, readable by root and the console only
(the addresses are those of your own devices), at most 50 addresses, the busiest first; the brain reads them with
the `scans` tool.

A device that knocks on many hosts or ports and mostly gets no answer is a scan, which
Suricata's rules do not see from inside: the brain raises `zeek.scan` for it (see
[the signals](brain-monitoring.md#the-signals)). Without Zeek the tool says *Zeek is not running on any network*.

## How it runs

One Zeek cluster on the box: a manager, a proxy, a logger, and one capture worker per watched network.
Its internal ports listen on `127.0.0.1` only. None of its processes runs as root
([Zeek without root](../explanation/hardening.md#in-place-zeek-without-root)). If you run `zeekctl` by hand, run it
as that user (`sudo -u swirlgate-zeek /opt/zeek/bin/zeekctl status`), not as root. `swirlgate-zeek.service` runs the cluster and installs the
config swirlgate rendered before every start, so an apply that changes `[zeek]`, or a network Zeek watches,
restarts it (Zeek cannot re-read its layout while it runs). Systemd allows three starts in five minutes; an
apply clears that count before it restarts Zeek, so a few changes applied and rolled back in a row do not leave
the unit failed. A Zeek that dies by itself still stops at the limit, and `swirlgate doctor` and the Status page
show it as failed; a restart an apply cannot complete is reported by that apply.
Zeek's own files under `/opt/zeek` (`etc/node.cfg`, `etc/networks.cfg` and `share/zeek/site/local.zeek`) are links
to files swirlgate renders in `/run/swirlgate/zeek/`. While Zeek is installed but `[zeek]` is absent or off, those
files hold a comment saying so and nothing else, and the service does not start; the links never point at nothing,
so upgrading or reinstalling Zeek's packages works whether Zeek is on or not.
A box whose Zeek packages an earlier update left half-configured is finished by hand once, before the next update:
`sudo install -d /run/swirlgate/zeek && sudo touch /run/swirlgate/zeek/{node.cfg,networks.cfg,local.zeek} && sudo dpkg --configure -a`.
zeekctl picks those control and broker ports itself, so `swirlgate doctor`'s `listen` check accepts any
loopback socket owned by `zeek` while the add-on is installed; a `zeek` socket on any other address
still warns.

`swirlgate doctor` has a `zeek` check for a box with `[zeek]` on: it warns when the add-on is missing or its
package is not fully installed, when `swirlgate-zeek.service` is not active (and says when systemd stopped
because of the start limit, with the command that clears it, or when `swirlgate-zeek-prepare.service`, which
runs before it, failed), and when a cluster node is not running. It is a
warning, never a failure. The Status page shows the same nodes.

A worker per network costs memory: on a small box, watch the networks that matter.

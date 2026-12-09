# Zeek

Zeek is an add-on that writes a log line for every connection, DNS query, HTTP request and TLS
handshake on the networks you pick, plus an inventory of the devices and services it sees. It does not
block anything: it is the record you look at when you want to know what a device has been doing.
For blocking, see [Suricata](suricata.md) and [CrowdSec](crowdsec.md).

![Add-ons → Zeek](../images/console/zeek.png#gh-light-mode-only)
![Add-ons → Zeek](../images/console/zeek-dark.png#gh-dark-mode-only)

## Install and turn on

Install it from **Add-ons → Install** (the packages come from the Zeek project's own Debian
repository). Then, on the **Zeek** page, tick the networks to watch and apply. Or in the config:

```toml
[zeek]
enabled = true
networks = ["lan", "iot", "guest"]
```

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
(the addresses are your household's), at most 50 addresses, the busiest first; the brain reads them with
the `scans` tool.

A device that knocks on many hosts or ports and mostly gets no answer is a scan, which
Suricata's rules do not see from inside: the brain raises `zeek.scan` for it (see
[the signals](brain.md#the-signals)). Without Zeek the tool says *Zeek is not running on any network*.

## How it runs

One Zeek cluster on the box: a manager, a proxy, a logger, and one capture worker per watched network.
Its internal ports listen on `127.0.0.1` only. `swirlgate-zeek.service` runs it and installs the
config swirlgate rendered before every start, so an apply that changes `[zeek]` restarts it.
zeekctl picks those control and broker ports itself, so `swirlgate doctor`'s `listen` check accepts any
loopback socket owned by `zeek` while the add-on is installed; a `zeek` socket on any other address
still warns.

A worker per network costs memory: on a small box, watch the networks that matter.

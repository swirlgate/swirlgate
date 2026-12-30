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

## Threat-intel feeds

A threat-intel feed is a list of indicators: addresses, networks, domains, URLs, file hashes. Name one by its URL, and
Zeek looks for what it lists in the traffic of the watched networks and writes a notice when something matches. Nothing
is blocked: to drop the traffic of an address list, add the list as a [block feed](firewall.md) too.

```toml
[zeek]
enabled = true
networks = ["lan", "iot"]

[[zeek.intel]]
name = "vendor"
url = "https://feeds.example/indicators.txt"
every = "1h"            # from 1m to 7d; 1d when left out
```

Feeds are set in the config file, not on the page; the page's form leaves them as they are. A feed needs Zeek to be on:
with `enabled` off or missing the config is refused, and both are named. The address is `https://` only. There are at
most 16 feeds. A feed is not taken when it is larger than 20 MiB or has more than 100,000 indicators, and its line on the
page says so. Zeek keeps every indicator in memory, in its manager and again in the worker of each watched network.

### What a feed may look like

swirlgate looks at the content, not at who made it. Two forms are read:

- **Zeek's own intel format**: tabs between the columns and a `#fields` line that names `indicator` and `indicator_type`.
  Read are the types `Intel::ADDR`, `SUBNET`, `DOMAIN`, `URL`, `FILE_HASH`, `CERT_HASH`, `PUBKEY_HASH` and `EMAIL`. The
  other columns are ignored.
- **One indicator a line.** Its type is read from its shape: an address, a network, a domain, a URL, or an MD5, SHA-1 or
  SHA-256 hash. Lines that begin with `#`, `;` or `//` are comments, and what follows the indicator after a space, a
  comma, a `;` or a `#` is a remark.

A line that is none of these is skipped, and the page counts such lines. So are an address with a port, a wildcard
(`*.bad.example`), and an address or network that would match your own traffic: loopback, link-local, multicast, and
anything that overlaps one of the box's own networks. A large number of skipped lines means that the feed has another
form.

- A domain matches that name exactly, not the names below it. Zeek sees names in DNS queries, in the server name of a TLS
  handshake, in certificates and in HTTP.
- A URL matches only unencrypted HTTP: inside HTTPS Zeek sees the server's name and no path.
- A file hash matches a file Zeek saw whole and in the clear. With a feed configured Zeek hashes every such file, which
  costs CPU time.
- An address matches a TCP connection that was established, in either direction.

### Where a match shows

- `notice.log`: a line with the note `Intel::Notice`, the indicator and the connection. Zeek does not repeat the notice for the same indicator
  between the same two hosts for an hour. The line does not name the feed.
- `intel.log`: every match, with the feed's name under `sources`.
- The **Zeek** page: each feed's matches in the last 24 hours, its last update, its entries, its last error and the lines that
  were skipped. *At least* before a number says that the logs of the day were too large to read in full.

Matches go to Zeek's logs and to the page. swirlgate sends no message for a Zeek notice.

### A feed behind a sign-in

Add `auth = "basic"` (user and password) or `auth = "bearer"` (a token) to the feed, apply, and store the credential:

```
sudo swirlgate zeek-intel-secret vendor
```

The command asks for it, or reads one line from standard input: `user:password` for `basic`, the token alone for `bearer`.
Until one is stored the feed is not fetched, and the page and `swirlgate doctor` say so. It is kept in
`/etc/swirlgate/sources/zeek_intel/<name>.secret`, never in `swirlgate.toml`, a log line or a page; it is sent to the
feed's own server only, `swirlgate backup` carries it, and it is removed when a confirmed config no longer has the feed or its `auth`.

### How it is updated

`swirlgate-zeek-intel.timer` runs every minute and fetches the feeds whose `every` has passed. The first fetch comes within
about a minute after you confirm. A feed that fails, comes back empty or holds no indicator at all keeps its last good list. One that has
not updated for longer than twice its `every` is marked *late* on the page, and `swirlgate doctor` names it in its `sources` line.

Adding or removing a feed restarts Zeek, like any change of `[zeek]`. A changed list does not: Zeek reads the new file by itself, and an
indicator that left the feed stops matching. The files Zeek reads are `/var/lib/swirlgate/zeek-intel/<name>.dat`.

Zeek's package manager (`zkg`) is not supported: its packages are code from elsewhere that would run inside Zeek.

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

When the brain asks about one inside address (`host_view`, with the `traffic` group or for a
[triggered device](brain-permissions.md#logs-of-a-triggered-device)), the box also reads `conn.log` for that address: which
outside addresses it sent to, how much, and how regularly. Zeek logs a connection when it ends, so one that is still open is
not shown ([One host in one answer](mcp.md#one-host-in-one-answer)).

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

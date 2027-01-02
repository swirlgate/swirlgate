# Internet uplink

The uplink is a `[[network]]` on the port that faces your provider, in a zone of its own (usually
`wan`) with `masquerade = true`, so the inside networks leave with the box's address. How it gets its
address is `proto`.

## DHCP

The provider's modem or ONT hands out the address and the default route.

```toml
[[network]]
name = "wan"
ports = ["lan1"]
proto = "dhcp"
zone = "wan"
```

An uplink plugged into the inside network by mistake gets an address too: from the box's own DHCP server. It then looks
connected, and nothing reaches the internet. `sudo swirlgate doctor` says so
([`uplink-address`](../reference/doctor.md#uplink-address)), and also when the network in front of the box uses the same
range as one of your inside networks.

## PPPoE

The provider asks for a user name and password. The address and the default route come over PPP, so
there is no `address` line.

```toml
[[network]]
name = "wan"
ports = ["lan1"]
proto = "pppoe"
username = "you@your.isp"
zone = "wan"
```

The password is never in the config (the config is kept in the history, shown in the console and
copied into backups). Store it once:

```sh
sudo swirlgate pppoe-password
```

The wizard's internet step and the Networks page ask for it too: the form that adds or edits a network takes the
password in the same step as the network (stored as soon as you send the form, while the network waits for
**Apply**; an empty field keeps the stored one, and a password stored for a network that is discarded or rolled back
before it was ever applied is removed with it, see [how this works](../explanation/how-it-works.md#a-secret-typed-with-its-record)).
An Apply that leaves the uplink without a password says so, with the command above.
The PPP MTU is 1492 unless you set `mtu`.

### Something of your own when the session comes up

Scripts in `/etc/ppp/ip-up.d` and `/etc/ppp/ip-down.d` still run, but inside the sandbox of the session's service
([what it can reach](../explanation/hardening.md#in-place-the-services-that-read-the-network)). There a script is not root: it
runs as the user `swirlgate-ppp`, so that user must be able to read and run it (`sudo chmod 755 <script>`). It can read what every user
of the box can read, and change the network (addresses, routes, `nft`), with pppd's variables (`PPP_IFACE`, `PPP_LOCAL`, `DNS1`, …). It
cannot call `systemctl`, write a file outside the notes directory, or see other programs and what they keep in `/run`. The
script fails at that point. To see its messages, create `/var/log/ppp-ipupdown.log` and restart the session.
`id` says `root` in there; that is what `pppd` has to be told, and gives a script no rights. A script cannot change to another
user either.

For anything else, let systemd react to the session. Swirlgate keeps a file per session that is up,
`/run/swirlgate/uplink-dns/ppp-<network>`, writes it again at every redial and removes it when the session ends. A path unit on
that directory runs your own service, with no sandbox but the one you give it:

```ini
# /etc/systemd/system/wan-changed.path
[Path]
PathChanged=/run/swirlgate/uplink-dns

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/wan-changed.service
[Unit]
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wan-changed
```

```sh
sudo systemctl enable --now wan-changed.path
```

One change of a session starts the service more than once, and systemd allows five starts in ten seconds. Past that it
fails the path unit too, which then watches nothing until the next boot; `StartLimitIntervalSec=0` takes that limit away.

Several changes can end in one run, and a change during a run starts no other, so have the script look at what is there
(`test -e /run/swirlgate/uplink-dns/ppp-wan`, `ip -4 addr show ppp-wan`) and not count its starts. The files are written from
inside the sandbox: test for them, and do not run or trust what they contain.

### <a id="what-changed-for-your-own-ppp-scripts-and-etcresolvconf"></a>Your own ppp files and `/etc/resolv.conf`

- **What only root may read or run in `/etc/ppp` is passed over:** a script in `ip-up.d`, `ip-down.d`, `ip-pre-up.d`,
  `ipv6-up.d` or `ipv6-down.d`, an `ip-up.local` or another `*.local`, and options of your own in `/etc/ppp/options`. The
  session still comes up, and `swirlgate doctor` ([`ppp-hooks`](../reference/doctor.md#ppp-hooks)) names such files. Make
  them readable with `sudo chmod 755 <script>` and `sudo chmod 644 /etc/ppp/options`, after a look that no password is in them.
- **`/etc/resolv.conf` is written at every change of an uplink while a session is up.** The servers are always the session's,
  your other lines stay, and the file from before comes back when the session ends. To edit it by hand, do it while the
  session is down. A `/etc/resolv.conf` that is a link into `/run` (another program's file) is left as it is.
- **An upgrade that changes the sandbox does not restart the session.** The one that is up keeps its old limits until it
  restarts, which may be a reboot weeks later. If you have files of your own in `/etc/ppp`, run `sudo systemctl restart swirlgate-pppoe.service` at a time
  when a short outage is fine, and look whether they still do their work.
  The sandbox came with [0.0.63](../releases/0.0.63.md), and the session's own user with [0.0.66](../releases/0.0.66.md).

## A fixed address

```toml
[[network]]
name = "wan"
ports = ["lan1"]
address = "203.0.113.2/29"
gateway = "203.0.113.1"
zone = "wan"
```

With a fixed address, also set `[dns] upstream` to your provider's resolvers or any public ones: a
fixed address learns no DNS servers. A DHCP or PPPoE uplink does, and with `[dns] upstream` empty the
box asks those ([DNS](dns.md)).

## A tagged uplink (VLAN)

Some providers want the uplink frames tagged with a VLAN id. Make a `[[vlan]]` on the port and put
the uplink network on it:

```toml
[[vlan]]
name = "wan35"
port = "lan1"
id = 35

[[network]]
name = "wan"
ports = ["wan35"]
proto = "pppoe"
username = "you@your.isp"
zone = "wan"
```

## MAC clone

Some providers only talk to the router whose MAC address they registered, so a replacement router has to answer with that MAC. A port
can answer on the wire with a MAC that is not its NIC's: add `clone_mac` to its `[[port]]`. The Ports
page calls the same field **MAC on the wire**.

```toml
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"        # the NIC's own permanent MAC: how swirlgate finds the port
clone_mac = "02:00:00:00:aa:01"  # what the wire sees: the MAC the provider registered
```

`mac` never changes, so the port stays the same socket after a reboot. The clone is set from boot,
and an Apply changes it on a running box without a reboot; removing `clone_mac` puts the NIC's own
address back. A clone must be a unicast address, not all zeros, and not another port's MAC: two ports
answering to one MAC confuse switches.

Only `mac` says which NIC a port is: `swirlgate ports`, `validate` and `apply` all compare it with the permanent
addresses of this machine's NICs, and a `clone_mac` never makes a port match one.

## Keeping latency low (SQM)

When the line is full, a router's queues fill and every connection waits behind them: a video call
stutters while a download runs. `[sqm]` shapes the uplink with cake so the queue stays in the box,
where it is kept short and fair.

```toml
[sqm]
network = "wan"
download = 900   # Mbit/s: a little under the line's real speed
upload = 60
```

Measure the line's real speed without SQM first, then set both rates about 5–10 % under it. Too
high and the shaping does nothing; too low and you lose speed. The Network → SQM page sets the same
three values.

### What the shaper does on a PPPoE uplink

The egress cake sits on the Ethernet port, below the ppp device, and the port's ingress is redirected to `ifb-<network>`:
it is there from boot and survives every redial, but it sees PPPoE frames. On the way out the packets have already been
through the box's connection tracking, so `nat` can tell the devices behind the box apart; on the way in they have not (the
session is decapsulated later), so on download the flows are isolated by their addresses as they arrive, without that
help. Both are fine for fairness between connections.

What deserves a measurement is the overhead. With no `overhead` set the shaper uses cake's `conservative`, which is
`overhead 48` with **ATM cell** accounting: a safe guess for an unknown DSL line and wrong for fibre, where it makes cake count
a full-size packet as about 15 % larger and a 66-byte acknowledgement as about 2.4 times larger, so the line carries that much
less than the rate you set. On a fibre line set `overhead` to what the frame costs on the wire (cake's `ethernet` keyword is
38, the preamble, the gap and the frame check; the PPPoE header adds 8 where the size cake sees does not include it) and
set the rates by a measurement. A number without `atm` never turns ATM accounting on.

Values to start from, as the OpenWrt SQM guide gives them for cake:

| Line | `overhead` |
|---|---|
| Fibre, or plain Ethernet | 44 |
| VDSL with PPPoE | 34 |
| VDSL without PPPoE | 26 |
| Cable (DOCSIS) below 760 Mbit/s | 22 |
| Cable (DOCSIS) from 760 Mbit/s up | 42 |
| ADSL (ATM cells) | leave it unset: `conservative` is the ATM setting |
| Not known | 44 |

A value that is a little too high costs a little rate; one that is too low lets the queue build in the modem again, which
is what the shaper is there to prevent. So when in doubt take the larger number. To settle it on your line, take
the upload and download of a multi-connection test with the shaper off, with the default, and with `overhead` set, and
compare `tc -s qdisc show dev <port>` and `ifb-<network>` before and after (sent bytes, drops, backlog).

Several uplinks, each with its own rates, are shaped one by one: the first under `[sqm]`, each further one as a
`[[sqm.also]]` table with its own `network`, `download` and `upload` (only with `[multiwan]`; the console's SQM page
keeps them when you save it). A line left out stays unshaped, and `swirlgate doctor` says so.

```toml
[[sqm.also]]
network = "wan2"
download = 480
upload = 45
```

![Network → SQM: one block for each uplink, with its own rates](../images/console/sqm.png#gh-light-mode-only)
![Network → SQM: one block for each uplink, with its own rates](../images/console/sqm-dark.png#gh-dark-mode-only)

## Two or more uplinks

A second line (a second provider, or the same one twice) is a second `[[network]]` in the same zone. Add a
`[multiwan]` section and swirlgate uses them together: new connections are shared by weight, or the second line stands by
for the first, and a line that stops answering is left out until it answers again. Without the section a box with two
default routes keeps the first one and nothing watches the other. See
[Several uplinks](multiwan.md). The wizard sets up one uplink; add the second on the **Networks** page and tick
**Use it together with …** in its form, which adds the `[multiwan]` section in the same change.

## Check it

**Status** shows the uplink's address, the default route and the link. `swirlgate ports` shows the
port's link state from a shell.

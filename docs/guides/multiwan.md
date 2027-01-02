# Several uplinks (Multi-WAN)

<div class="admonition note" markdown>
<p class="admonition-title"><strong>What has been run on hardware</strong></p>

Multi-WAN has been run on hardware only in some forms so far. **Run:** a DHCP uplink with a PPPoE uplink,
in balance and in failover mode; two PPPoE uplinks of two providers in balance mode, the second on a USB network card, each
with its own shaper; a cable pulled and put back; a reboot; an upgrade in place; rules by destination, by name and
by device; a restricted uplink (a fibre line marked restricted stood in for a mobile one); a pinned network; removing the section;
a port forward, a WireGuard server and an OpenVPN server (UDP) reached from outside on each uplink's address.
**Not yet run:** two PPPoE uplinks in failover mode; a mobile modem as the restricted uplink; an IPsec server reached on
the second uplink; more than two uplinks. Start with a form from the first list, and tell us what the second one does.

</div>

Two internet lines on one box. Swirlgate can **share the connections** between them, or keep one as a **spare**
that takes over when the first stops answering. It is off until you add a `[multiwan]` section, and a box with several
uplinks and no section behaves as it always did (the first default route wins, nothing watches the others).

## What it does, and what it does not

- **It adds capacity across connections, not within one.** Each new connection leaves by one uplink and stays on it
  for its whole life. A browser, a backup, a speed test that opens eight or sixteen connections at once puts about half
  of them on each line, so together they use both. A single download over one connection uses one line and runs at that
  line's speed; no setting changes that (that would be bonding, which needs the provider's help).
  The uplinks take the new connections in turn; a device's DNS lookups have turns of their own, so a program that looks a
  name up before each connection still has its connections on both lines.
- **Failover is for new connections.** When an uplink stops answering, the connections that were on it end (they cannot
  go on from another address, and the box ends them at once, so clients reconnect instead of waiting for a timeout), and
  every new connection uses the other uplinks. When it answers again it takes new connections again; the ones that
  moved stay where they are. The one exception is the last uplink: when every uplink is down the box changes nothing, so
  the connections of the uplink that went down last are not ended at once; they time out as they would on a single
  line, and the box says so ("Every uplink is down") until one answers again.
- **Replies leave the way the request came.** A port forward, a VPN server or the console reached on the second
  uplink answers on the second uplink.
- **IPv4 only.** IPv6 is not balanced and not translated. The delegated prefix comes from the one uplink that has
  `ipv6` set (a second uplink with IPv6 is refused), and IPv6 traffic follows that line and stops with it.
  A pinned network, a rule (including `fallback = "block"` and `domains`) and a restricted uplink do not cover IPv6: a
  client that has an IPv6 address from one uplink reaches the internet over it whatever the pin, the rule or the
  restriction says.
- **Sites that tie a session to one address** (a bank, some download links with a signed address) can break when a
  page's connections leave by different lines. Tick **Keep a device's connections to one site on one uplink**
  (`sticky = true`): the connections of one device to one destination address then always use the same line. The cost
  is the point of the feature: a transfer from one device to one server is then one line again, so a speed test no
  longer adds the lines up. Leave it off unless a site needs it, or pin the device's network to one uplink.

## A two-line example

Two PPPoE lines of the same size, shared equally, with a guest network kept on the second line:

```toml
[[network]]
name = "wan1"
ports = ["lan1"]
proto = "pppoe"
username = "line-one@isp.example"
zone = "wan"

[[network]]
name = "wan2"
ports = ["lan2"]
proto = "pppoe"
username = "line-two@isp.example"
zone = "wan"

[[network]]
name = "guest"
ports = ["lan4"]
address = "192.168.20.1/24"
zone = "guest"
uplink = "wan2"
fallback = "any"

[multiwan]
```

An empty `[multiwan]` section is enough: two uplinks, mode `balance`, each with the weight 1. Both uplinks must be in
one zone (here `wan`, with `masquerade = true`), so a rule or a forwarding that names the zone covers both lines.
Store each line's password separately, as the two logins differ:

```sh
sudo swirlgate pppoe-password --network wan1
sudo swirlgate pppoe-password --network wan2
```

**On the console** the same takes one form. Name the second port on the **Ports** page, then on **Network → Networks** open
**Add a network**, pick the zone of the first uplink and how the line gets its address, and tick **Use it together with
wan (Multi-WAN)** (the form shows your first uplink's name). That stages the network and an empty `[multiwan]` section in one
change; the PPPoE password goes in the same form. Without the tick a second PPPoE line or a second gateway is refused, and
the page says why. Set the mode, the weights and the rest on **Network → Multi-WAN** before or after you apply it. To go back
to one line, tick **Switch Multi-WAN off with it** beside the uplink on the same page and delete it: the rules, weights and pins go too.

With one PPPoE uplink the command needs no `--network`. A line that already runs keeps its password when the second one
is added: the Apply gives it to the line's new session, a rollback puts everything back as it was, and after
**Confirm** the file nothing reads any more is removed. Going back to one PPPoE uplink works the same way, and so does
renaming a network (a line is recognised by its login). So on a box that already dials its first line, only the second one's
password has to be stored. An Apply that would leave a PPPoE uplink without a password names it, with the command to
run, on the **Changes** page, on the page where you confirm and in the output of `swirlgate apply`. It is a warning: the
other lines work, and the session dials as soon as the password is stored.

The same section works with any mix: a PPPoE and a DHCP
uplink, two DHCP uplinks, a static address with a gateway.

### The keys

| Where | Key | Meaning |
|---|---|---|
| `[multiwan]` | `mode` | `balance` (default) shares new connections by weight; `failover` uses the first uplink by priority that is up |
| `[multiwan]` | `sticky` | `true`: a device's connections to one destination address use one uplink (balance only) |
| `[multiwan]` | `probe_targets` | two to eight addresses asked through each uplink; default `1.1.1.1`, `9.9.9.9`, `8.8.8.8` |
| `[multiwan]` | `probe_interval`, `down_after`, `up_after` | seconds between rounds (3), failed rounds before an uplink is down (3), good rounds before it is up again (5) |
| an uplink `[[network]]` | `weight` | its share in balance mode, unset is 1; `0` makes it a standby that carries only when no uplink with a weight is up: new connections and the box's own traffic (name lookups, updates, a tunnel it dials) leave by the uplinks with a weight first |
| an uplink `[[network]]` | `priority` | its place in failover, lower first, and which line the box's own traffic uses |
| a `[[wireguard_peer]]` with an `endpoint` | `uplink` | the uplink the tunnel to that peer leaves by, or a list (the first that is up); see [A tunnel on one line](#a-tunnel-on-one-line) |
| an inside `[[network]]` | `uplink`, `fallback` | pin the network's new connections to one uplink; `fallback` is `any` (the others take them while it is down) or `block` (they are refused at once) |

Weights 2 and 1 give the first line two connections for every one on the second. Settings that contradict each other are
refused with both named: a tunnel's `uplink` and a rule that sends its endpoint by another line, a weight in failover mode, `sticky` in failover mode, a pin to a network that is itself an uplink,
uplinks in two zones, IPv6 on two uplinks, every weight 0, `[upnp]` or `[ddns]` with several uplinks and no uplink named.

## Which line a connection takes

Balancing is the default for everything. A **rule** says that some connections take one line, whatever the weights say. Rules
are `[[multiwan.rule]]` tables, tried in file order for each **new** connection; the first that matches decides, and a
connection no rule matches is shared by weight. A connection keeps the line it was given, and its replies come back on it. A
network's `uplink` key (a pin) is a rule with only a source: it is tried before the rules.

A rule has a `name`, an `uplink`, and what a connection must be: a **source** (one of `network`, `host`, `src_mac`,
`src_ip`), a **destination** (`dest`, an address or a network, or several separated by commas, or `domains`) and a **service** (`proto` with `dest_port`).
What a rule names is ANDed.

**A destination that accepts one address.** A service outside allows only the address of one line: connections to it must
leave by that line, and a rule says so.

```toml
[[multiwan.rule]]
name = "office_vpn"
dest = "203.0.113.9"
uplink = "wan1"
```

Without `fallback` a rule with a destination is `block`: while `wan1` is down the connection is refused at once
(unreachable), because leaving by the other line would be refused by the service too. The same holds for the box's own
connections, such as a tunnel it dials to that address.

**A device that must stay on one line.** An online game does not like its address to change mid-session, and the two
lines have different latency. A device is named by its `[[host]]` (its MAC address, so a new lease changes nothing):

```toml
[[host]]
name = "gaming"
mac = "02:00:5e:00:53:20"
ip = "192.168.10.20"

[[multiwan.rule]]
name = "game_pc"
host = "gaming"
uplink = "wan2"
```

Without `fallback` a rule with only a source is `any`: while `wan2` is down new connections of that device are shared by weight
like everything else (the game's session ended with the line; a new one starts on the other). Set `fallback = "block"` if it
must not use the other line at all. `network` takes a whole inside network, `src_mac` and `src_ip` (an address or a network)
the other ways of naming a device.

**A service.** Thirty users: web browsing on the first line, video conferencing on the second.

```toml
[[multiwan.rule]]
name = "meet"
domains = ["meet.google.com", "teams.microsoft.com"]
uplink = "wan2"

[[multiwan.rule]]
name = "calls"
proto = "udp"
dest_port = "3478-3481"
uplink = "wan2"
```

`domains` and `dest_port` are the two ways to name a service; swirlgate does not recognise applications.

**Names.** For a rule with `domains` the box's resolver (dnsmasq) adds the IPv4 addresses a name resolves to to a set as the
answer passes, and the rule matches connections to those addresses. An address stays in the set for up to an hour
without being looked up again (the set's own timeout). Know what that does and does not see:

- It sees devices that ask the box's resolver (and the box's own lookups, which go through it). A device with its own
  DNS-over-HTTPS is not seen; `block_doh` on its zone narrows that.
- The address is added when the answer passes, so a connection that starts in the same instant as the lookup can win the race
  and take the weights' choice; the next connection follows the rule.
- A name behind a shared address (a CDN) brings the other sites on that address along.
- A conferencing service's audio and video often go to addresses its names do not reveal. A rule by name catches the
  signalling and whatever resolves by name; the media needs the provider's published address ranges (`dest` with a network)
  or the ports it uses.
- The set is kept when the table is rewritten for a change of state, with the time each address has left. It is empty after
  a reboot until the names are looked up again.

**A metered backup line that carries only the company's systems.** A small site has a fibre line and a mobile line (a SIM in
a USB or Ethernet modem) as backup. While the fibre is up the mobile line carries nothing. When the fibre is gone, the
mobile line carries **only** what the rules name (the company's systems); everything else has no way out, and says so at once.

```toml
[multiwan]
mode = "failover"

[[network]]                  # the fibre
name = "fibre"
# ...

[[network]]                  # the mobile line
name = "mobile"
proto = "dhcp"
zone = "wan"
restricted = true            # no weights, no failover order, nothing the box does itself

[[multiwan.rule]]
name = "erp"
dest = "203.0.113.0/24"      # the company's systems, by address
uplink = ["fibre", "mobile"] # the fibre when it is up, the mobile line when it is not

[[multiwan.rule]]
name = "mail"
domains = ["mail.example.org"]
uplink = ["fibre", "mobile"]
```

A **restricted** uplink takes no part in the weights or the failover order, and nothing leaves by it unless a rule (or a pin)
names it. `uplink` in a rule is one name or a list: **the first that is up** carries the connection, and if none is up the
rule's `fallback` decides (the default for a rule with a destination is to refuse). The list reads the same for all the
cases above: `uplink = "wan2"` is a list of one.

What happens:

- **Fibre up:** nothing uses the mobile line except its probes. To keep a metered SIM quiet the mobile line is probed
  every 30 seconds (`restricted_probe_interval`) instead of every 3. A round is three ICMP echoes of 37 bytes and their
  replies, 222 bytes; that is about 0.64 MB a day, about 19 MB a month, counted as IP bytes (a carrier may count
  a little more for its own framing). The probes carry the line's own mark, so the restriction lets them through.
- **Fibre down:** the box says so (a notification, `swirlgate uplinks`, `swirlgate doctor`: "the box is on its restricted
  uplink: only the traffic of N rules passes"). Only the connections the rules name leave by the mobile line. Every other new
  connection, from a LAN device or from the box itself, is refused at once with an unreachable answer, not a timeout, so users
  and programs see it immediately. While the mobile line is the only one it is probed every 3 seconds like any other
  (about 6 MB a day).
- **Names:** the box's resolver asks the resolvers the mobile line learnt through that line (a lookup is a few hundred
  bytes), so the company's names resolve and fill the rules' address sets. This is the one exemption: general lookups may be
  answered through the mobile line too. With [Unbound](unbound.md#with-several-uplinks) those resolvers are not asked, and
  its queries need a rule of their own.
- **The box's own traffic:** updates, block-list fetches, time, dynamic DNS and certificates do **not**
  go out by the mobile line. Each attempt is refused at once and costs no data; the programs retry on their own timers, with
  nothing leaving the box. Name a destination in a rule if the box needs it (a tunnel to the head office, say).
- **Fibre back:** new connections use it at once. The connections running over the mobile line are left to finish.

A refused TCP connection is reset by the box at once, however many a client opens. For other protocols the refusal is an ICMP
error, which the kernel sends at a limited rate per destination: a program that tries UDP many times a second may wait for its
own timeout on some of them.

A rule says which line; it does not limit how much. The mobile line carries whatever the named systems send.

**USB modems.** An uplink is a `[[network]]` on a named port with DHCP or PPPoE. A USB stick or 5G router that shows up
as an Ethernet device (`cdc_ether`, RNDIS, `cdc_ncm`: most "HiLink" sticks and 5G routers that give a network port over USB)
works as one: name its port by MAC under `[[port]]` (plug it in when you add the port), and give the network `proto = "dhcp"`.
Plugged in later, or unplugged and back, it is picked up when the device appears; with it away the uplink is simply
down. A stick that changes its MAC at each plug does not match. Many sticks hand out `192.168.8.x`: keep that range out of the
inside networks. A modem that has to be dialled (ModemManager, QMI, MBIM) is not supported.

**Order, fallback, failover.** The first matching rule wins, so write the narrow rules before the wide ones; `swirlgate
doctor` says a rule that an earlier one always catches. While a rule's uplink is down: `any` hands the connection to the next
matching rule and then to the weights; `block` refuses it. When the uplink returns, new connections follow the rule again; the
ones that moved stay where they are. A connection on a line that goes down ends (a game player sees the session end, as on any dead
line). With `mode = "failover"` a rule can still send a destination out of the standby line. `sticky` applies to what no rule
matches. A rule with a source applies to what the box forwards, not to the box's own connections.

`swirlgate uplinks` lists the rules with their state (active, in fallback, blocking), the connections each decided and, for
names, how many addresses the set holds. A rule changing state is one line in `journalctl -u swirlgate-multiwan`.

## In the console


![Network → Multi-WAN: two uplinks in balance and the rules table](../images/console/multiwan.png#gh-light-mode-only)
![Network → Multi-WAN: two uplinks in balance and the rules table](../images/console/multiwan-dark.png#gh-dark-mode-only)

**Network → Multi-WAN.** The top table is what runs now, read from the service: each uplink's state, since when, its
address, the share of new connections it takes, the last probe (which target answered, how, how fast), the number of
connections it was given and the bytes in both directions since the service started. Below it are the settings
(staged like every other edit: **Changes → Apply → Confirm**), including each uplink's weight and priority and the
networks pinned to an uplink. Under the table are the **rules**: an ordered list with the live state of each (active, in fallback,
refusing), the connections it decided and, for names, the addresses learnt, with add, edit, delete, up and down. **Network → SQM** has one block for each uplink, each with its own rates, and says which
uplinks are not shaped. **Network → Networks** has a password form under every PPPoE network, so each session's password is
set there; the MAC address a provider knows is set on the **Ports** page. `swirlgate uplinks` prints the same table.

Reading the table: **up** means the probe answers through that uplink; **down** says why (no carrier, no address, no route,
no answer from the probe targets). An uplink is marked down only after `down_after` failed rounds in a row, so a lost
packet is not an outage, and up again only after `up_after` good rounds, so a line that flaps does not take traffic in
between. A missing device, address or route is down at once. **Share** is the part of the new connections that uplink
takes now. With every uplink down the box changes nothing, shows it, and sends one notification; `swirlgate doctor` fails
the `multiwan` check. A notification is sent each time an uplink goes down or comes back.

The state belongs to the service, not to a configuration: Apply, a rollback, a reboot, a redial and a restart of the firewall
all rebuild it from the settings and the probes, so there is nothing to confirm or to roll back.

## DNS, and the box's own traffic

- **Resolvers an uplink learned** (DHCP or PPPoE) are asked through that uplink: a provider's resolver usually refuses a query
  from another provider's address. With `[dns] upstream`, DoH or [Unbound](unbound.md#with-several-uplinks) set, the box's DNS follows
  the box's own route like any other traffic of the box.
- **The box's own lookups** (apt, certificates, the dynamic DNS update, list downloads) ask the box's own resolver. A PPPoE
  provider's servers, which stand in `/etc/resolv.conf` on a box with one uplink, do not answer a query that reaches them from
  another provider's address, so with `[multiwan]` swirlgate keeps `/etc/resolv.conf` pointing at `127.0.0.1` (its own
  dnsmasq, which asks each learnt server through the uplink it came from) and puts it back when something rewrote it. The old
  file is kept and comes back when `[multiwan]` is removed. This needs a DHCP network (that is what runs dnsmasq); without
  one the box's lookups keep using what `/etc/resolv.conf` says, and `swirlgate doctor` says so. A resolver an uplink
  learnt is also reached by that uplink for every device that asks it directly, a LAN client configured by hand included.
- **The box's own traffic** (DoH, time, updates, certificates, the dynamic DNS update, a WireGuard tunnel to an outside
  endpoint) leaves by the best healthy uplink (the first by priority) and moves to the next when that one fails. `[ddns]`
  publishes the address of the uplink it names (`network`), which it reads from that uplink itself.
- **`[upnp]`** opens ports on the one uplink `network` names; a mapping is on that line only.
- **A WireGuard, OpenVPN or IPsec server** is reached on either uplink and answers on the one the peer used; a tunnel the box
  dials out follows the box's own route, unless a WireGuard peer names its `uplink`
  ([A tunnel on one line](#a-tunnel-on-one-line)).

## A tunnel on one line

A WireGuard tunnel the box dials (a peer with an `endpoint`) follows the box's own traffic: the best healthy uplink, and
the next one when that fails. `uplink` on the peer ties the tunnel to a line instead: the far side allows one address
only, or the tunnel should stay off a line that is slow or metered.

```toml
[[wireguard_peer]]
interface = "wg0"
name = "office"
public_key = "…"
allowed_ips = ["10.20.0.0/24"]
endpoint = "203.0.113.9:51820"
keepalive = 25
uplink = "wan1"
```

- The tunnel's packets to that endpoint leave by `wan1`. While `wan1` is down the tunnel is down: its packets are
  refused at once and leave by no other line.
- `uplink = ["wan1", "wan2"]` is a preference: `wan1` while it is up, `wan2` while it is not, and `wan1` again when it
  is back. The tunnel moves within a keepalive or the next packet; the far side sees the box's other address, which a
  WireGuard peer follows by itself.
- The key is about the tunnel only: a device behind the box that talks to the same address is not affected.
- An endpoint written as a name works where the box runs its own resolver (a DHCP network): the addresses the name
  resolves to are followed.
- A `[[multiwan.rule]]` without a source that would send the same endpoint by other uplinks is refused, with both named.
  A tunnel that may use any line needs no key.
- `swirlgate uplinks` lists the tunnel among the rules as `tunnel <interface>/<peer>`, with its state, and
  `swirlgate doctor` says when it has been refused for more than five minutes.

In the console the field is on **VPN → WireGuard**, in the peer's form, on a box with several uplinks.

## Testing it

1. **Both lines up.** Run a speed test that uses many connections (a browser test, or `iperf3 -P 8` to a server) from a
   device on a balanced network. The result should be close to the two lines added together, less overhead. Watch
   **Network → Multi-WAN**: both lines' counters move.
2. **A server that is slow for one line.** A speed test picks one server: if it is far from one of your providers, that
   line is limited by the path, not the line. Pick a server per line, or use a test with several servers.
3. **Pull a cable.** The uplink goes down at once: for a PPPoE uplink the box watches the port under the session, whose
   carrier goes the moment the cable does (the session's own device would stay up until pppd gives up), so from the event on
   no new connection uses it. The connections that were on it end, new ones use the other line, and a notification goes
   out. Plug it back: once the port has its carrier, the session its address and the line its route, the uplink is probed
   straight away with a fresh probe, and it takes its share at the second good round in a row, one probe interval
   later, so the way back is the time the session needs to come up plus about four seconds. A line that answers once while it
   is still coming up therefore carries nothing. Every change of state is one line in `journalctl -u swirlgate-multiwan`, with the
   reason and what each target did.
   Some providers carry nothing for the first seconds of a new session: the provider's gateway answers at once, and an address
   beyond it gets no reply for a while (about 24 seconds, seen on one fibre line). That is why a returned line takes its share only
   after consecutive good rounds, and why `swirlgate uplinks` may show "answering again (n of 5 rounds)" for a while. The way back
   after a cable pull is therefore the session's own time, plus that silence if the provider has it, plus the good rounds (two for a
   line that came back from a cause the box could see, with the first probe sent as soon as the session has its address).
   A line that is new to a running box, added while another uplink carries the traffic, takes its share after `up_after` good
   rounds in a row from its first probe, so the same silence does not cost it the connections it was just given; at boot, with
   no uplink up yet, the first answer decides.
4. **Block the probe's answers** (or the line's upstream) with the cable in: the uplink goes down at the third failed
   round (`down_after`), every `probe_interval` seconds: nine seconds with the defaults, and up to a second and a half more
   for the last round. Until then about half of the new connections still go to the dead line. A line that went down because
   its probes failed is up again after five good rounds (`up_after`), about fifteen seconds: it has shown that it
   misbehaves, so it has to show that it is steady.

5. **The box's own lookups.** On the box, `getent hosts example.org` should answer at once, with each uplink as the best one
   (change the priorities) and with one uplink down; `cat /etc/resolv.conf` names `127.0.0.1`, also after the session of the
   PPPoE uplink went down and came back (`swirlgate-uplink-dns.service` looks at it at every change of a session). To check the second line, put a provider's
   resolver into `/etc/resolv.conf` by hand (as `nameserver`, ahead of `127.0.0.1`) while the other uplink is the best one:
   `getent hosts example.org` should still answer, by that provider's own line. On a LAN client, `dig @<a resolver of the
   second provider> example.org` does the same through the forwarding side (not tried on a box yet).

If the numbers do not add up, the usual causes are a test with one connection, a test server that is the bottleneck, a
box that cannot forward both lines (below), and a shaper (SQM) set on one line only.

## Sizing

Two PPPoE sessions and a shaper per line cost CPU: PPPoE and cake each run on one core per line. The figures for a
PPPoE line and for cake are in [what the hardware has to do](../explanation/hardware.md); with two lines the load
is about twice that, spread over two sessions. A box that just reaches one gigabit line on one core does not reach two.
Shape each line with its own rates, **Network → SQM** for the first and one `[[sqm.also]]` per further line; `swirlgate
doctor` warns when only some lines are shaped, because a speed test over both is then judged by the unshaped one's queue.

## What it leaves alone

- **A default route of your own in the main table** (`[[route]]` with `0.0.0.0/0`) is refused with `[multiwan]`: the
  routing policy skips every default in the main table, so it would never be used.
- **A host on an uplink's own subnet** (the router in front of a DHCP uplink and the other hosts behind it) is reached on that
  uplink, never by the weights: connections to it are not balanced. When two uplinks have the same subnet (two lines
  behind routers with the same LAN range) or the same resolver (two PPPoE lines of one provider), it belongs to the first
  uplink in order that is up; the other is left out of it and the journal says so once.
- **Connections that arrived on an uplink from its own side** (a management session from the network in front of it) are not
  ended when that uplink's internet goes away; only connections the box routed out through it are.

## Limits of this version

IPv4 only (a pin, a rule or a restricted uplink does not cover IPv6). At most eight uplinks. Pinned networks stay on their uplink only for new connections. An IPsec tunnel
the box dials out, and a WireGuard tunnel whose peer names no `uplink`, moves with the box's own route; after a failover it may need its next handshake. The first-login wizard
sets up one uplink: add the second one on the Networks page, with **Use it together with …** ticked. A 4G or 5G modem as an uplink, a time-limited stickiness and
an uplink for an IPsec tunnel are not built.

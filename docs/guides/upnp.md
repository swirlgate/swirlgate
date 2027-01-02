# UPnP, NAT-PMP and PCP

Game consoles, some video-call and file-sharing programs ask the router to open a port for them: a console asks for
UDP 3074 so that friends can reach it, and the router forwards that port from the internet to the console. UPnP, NAT-PMP
and PCP are the three ways a device asks. **Off by default**, and switched on per network.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>What it lets a device do</strong></p>

With `[upnp]` on, **any device on a listed network can open a port to itself from the internet**, and nobody confirms
it. Nothing checks what the program behind the port is. A camera, a TV or a laptop with malware can do it as well as a
game console. Turn it on only for a network whose devices you accept that of (a games network of its own, say), never
for a network with servers or cameras, and look at the list below from time to time. `swirlgate doctor` warns while it
is on.

</div>

What the box does hold to, whatever the device asks:

- **Only its own address.** A device can map a port to itself and to no other address on the network.
- **Only the networks you list.** A request from any other network, and from the uplink, is not answered; the engine's
  ports are closed to every other interface.
- **Only the allowed ports.** The external port must be inside `ports` (1024 and up) and is never one the box serves
  itself (the console, DNS and the engine's own ports are left out of the range). A range that overlaps a setting of
  yours, a `[[redirect]]` or a `[[rule]]` that opens a port on the uplink, a WireGuard `listen_port` or the OpenVPN
  port, is refused with both settings named: narrow `ports` or remove the other one. Nothing is settled in silence.
- **IPv4 only.** There are no IPv6 pinholes: a device behind the box's IPv6 prefix is reached under the firewall's own
  rules.
- **Nothing outside the box's rule set.** The mappings are rules in swirlgate's own table, in chains made for them and
  reached only by traffic that came in on the uplink.

## The engine

The engine is Debian's `miniupnpd`, built for nftables (the package `miniupnpd-nftables`). It is installed with
swirlgate, from the installer ISO and from a package install on plain Debian alike, and nothing listens for port
mapping until `[upnp]` is applied: swirlgate masks Debian's own `miniupnpd.service` when it is installed and starts
the engine only through its own unit, with a config it renders under `/run/swirlgate`. Nothing in `/etc/miniupnpd` is
read, and the package's helper scripts are never run.

A config with `[upnp]` is refused with a message that names the cause when the engine's program is missing (removed by
hand) or when the iptables build is the one installed; that build does not fit. Installing `miniupnpd-nftables`
replaces it.

Debian's package asks a few questions of its own when `apt` runs interactively (start the daemon, which interface,
which address); swirlgate uses none of the answers, so any answer will do, and the daemon stays masked whatever the
first one is.

## The config

```toml
[upnp]
networks = ["games"]            # inside networks whose devices may ask
ports = "1024-65535"            # external ports they may ask for: ports and "low-high" ranges, comma-separated, nothing below 1024
protocols = ["upnp"]            # "upnp", "natpmp" (NAT-PMP and PCP together) or both
max_lifetime = 86400            # seconds a PCP mapping may last, 120 to 86400
```

- **`networks`** is required and lists inside networks with an address of their own (a static address, no gateway).
  The network the default route leaves by, and any network in its zone, is refused, and so is a box with no uplink or
  with two, unless `[multiwan]` is on and `network` names the uplink the mappings are made on.
- **`network`** is the uplink the mappings are made on. With one uplink it may be left out. With [several uplinks](multiwan.md)
  it is required, and a mapping exists on that line only: a device is reached from the internet through that uplink and no
  other. The console asks for it when the box has more than one.
- **`ports`** defaults to `1024-65535`. Narrow it to what your devices need: single ports separated by commas, ranges with
  a hyphen, or both (`27000-27999`, `27015,27016,30000-40000`). A device asks for TCP or UDP with each mapping; the same
  ports are allowed for both.
- **`protocols`** defaults to `["upnp"]`. `natpmp` answers NAT-PMP and PCP, which the engine switches together.
- **`max_lifetime`** is the time limit the engine applies to a PCP mapping. See [Limits](#limits) for the others.

Everything else is fixed on purpose: secure mode (a device maps only its own address), the permission lines (first
match wins, ending in a deny of everything), the listening addresses (the listed networks') and the uplink as the
external interface.

## In the console


![Network → UPnP: the settings and the open mappings](../images/console/upnp.png#gh-light-mode-only)
![Network → UPnP: the settings and the open mappings](../images/console/upnp-dark.png#gh-dark-mode-only)

**Network → UPnP** has the form and, while the section is on, the list of open mappings: the device (its DHCP name, or
its MAC), the address and port inside, the protocol and port outside, the time left and the description the device sent.
The description is the device's own text; the page shows it cut to a short printable line and escaped.

**Remove** drops one mapping. The engine has no way to be told to forget one, so it is stopped, the mapping is taken
out of its lease file and it is started again: every other mapping is down for a moment and comes back with the time it
had left. A device that asks again gets the mapping back, so Remove is for a mapping you did not expect; to stop a
device from doing it at all, take its network out of the list.

## Apply, Confirm and rollback

Every apply replaces swirlgate's rule set in one step, and that empties the engine's chains. The engine keeps a lease
file with each mapping and its expiry, and swirlgate restarts it after any apply that touched the rule set or the
config: the engine reads the file when it starts and adds every mapping again, under the permission lines of the new
config. So an apply or a rollback keeps the mappings that are still allowed for the seconds the restart takes. A
mapping the new config no longer allows (a narrower `ports`, a network taken out of the list) is not added back.
Taking `[upnp]` out stops the engine and forgets its mappings.

## Restart and reboot

The engine keeps its lease file in `/var/lib/swirlgate/upnp` (a directory only root can enter), not in `/run`. After a
service restart or a reboot the engine reads it and opens again each mapping whose lifetime has not run out, so a game
console that mapped a port for a day still has it after the box restarts, with the time it had left. On a PPPoE uplink
the same happens each time the session comes up (after a boot, after a redial): the mappings are written against the
session's device, which is a new one each time, so swirlgate restarts the engine then. What does not
come back:

- a mapping whose lifetime ended while the box was off (the engine skips an entry whose time has passed);
- a mapping the configuration no longer allows: the engine checks every entry it reads against the permission lines
  of the config that is running, so a narrower `ports`, a network taken out of the list or a device whose address is
  now outside its network leaves the entry out, and the file is written again without it;
- every mapping, once `[upnp]` is removed and applied: the file is deleted;
- a mapping on another box: a backup does not contain the lease file, so a restore starts with none.

On an install from the ISO, `/var/lib/swirlgate` is a subvolume of its own that an OS rollback leaves alone. On a
package install on one file system, an OS rollback brings back the older lease file, and the engine checks its entries
against the config and the clock as above before it opens any of them. If the box's clock is wrong when it starts (no
battery-backed clock and no time yet from the network), the lifetimes the engine works out are wrong by the same
amount, and Remove drops a mapping at once.

## Limits

- **A mapping's lifetime is the engine's:** a UPnP mapping lasts at most seven days (a request for none gets seven
  days), a PCP mapping at most `max_lifetime`, and NAT-PMP has no limit of its own in this engine. The list shows what
  is left, and `swirlgate doctor` counts the open mappings.
- **The uplink's address must be a public one.** Behind a modem that does its own NAT, or on a provider's shared
  (carrier-grade) address, a mapping cannot be reached from the internet; `swirlgate doctor` says so
  (`upnp-engine`).
- **Hairpin:** a device on the network that asks for the box's public address and port gets nothing: the mapping is for
  traffic from the uplink.
- **One mapping per external port and protocol**, as the protocols define it; a second device asking for a taken port
  is refused or offered another.

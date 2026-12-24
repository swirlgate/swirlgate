# Networks and VLANs

Three layers make up the box's network: **ports** (the sockets), **networks** (an address on one or
more ports) and **zones** (the firewall policy a network is in). This page covers the first two;
[Firewall](firewall.md) covers zones.

![Network → Networks](../images/console/networks.png#gh-light-mode-only)
![Network → Networks](../images/console/networks-dark.png#gh-dark-mode-only)

## Ports

Each NIC is a `[[port]]`, found by its permanent MAC address, so a name stays with its socket however
the kernel numbers the NICs. `swirlgate ports` (or the **Ports** page) lists the config's ports with their link
state, and says `missing` for a port whose NIC is not on this machine; the verb also lists, below them, the wired
NICs the config does not name.

```toml
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
```

A port you name but put in no network is **taken down**: a cable plugged into an unplanned socket
must not quietly become a network.

A port runs with TCP segmentation offload (TSO for IPv4 and IPv6, and GSO) **off**. A router forwards packets
rather than sending its own, so the offload buys nothing on a physical NIC, and on Intel's I217/I218/I219 NICs
(the `e1000e` driver, common on mini PCs) it makes the NIC hang under a full-speed upload. The one exception is
a port whose NIC is a virtio network device (a VM): there the offloads stay at the NIC's own setting, which is
on, because forcing them off halves the routed rate
([the measurement](../explanation/hardware.md#a-firewall-vm-on-proxmox)). The driver is read from the running
box and written down per MAC in `/etc/swirlgate/port-drivers.json` once a NIC has been seen (the early boot renders
the port files before udev has bound a driver that is a module, and the remembered driver keeps the file from
changing with the moment it is rendered). A port whose NIC has never been seen, or whose driver is any other, stays off. With
[Suricata](suricata.md) or [Zeek](zeek.md) on, every port stays off, because neither was measured with the
offloads on. The setting is in the port's `.link` file, so after an upgrade, or after a change of those add-ons, it takes
effect at the next reboot.

## A network on one port

```toml
[[network]]
name = "lan"
ports = ["lan2"]
address = "192.168.10.1/24"   # the box is the gateway and the DNS server here
zone = "lan"
```

An **uplink** is a network that has a gateway, runs DHCP, or is a PPPoE session. A box with two of them can use them together:
see [Several uplinks](multiwan.md). With `[multiwan]` an inside network can also be **pinned** to one uplink
(`uplink = "wan2"`, with `fallback = "any"` or `"block"` for the time that line is down); the keys `weight` and
`priority` on an uplink say how the lines share the traffic. Each key is refused without `[multiwan]`, on a
network of the wrong kind, and when it contradicts another setting, naming both.

## Several ports as one switch (bridge)

List more than one port and they are bridged (`br-lan`): one network, one address, devices on any of
the ports see each other.

```toml
[[network]]
name = "lan"
ports = ["lan2", "lan3", "lan4"]
address = "192.168.10.1/24"
zone = "lan"
```

## VLANs

A `[[vlan]]` is a tagged 802.1Q VLAN on a port. A network uses it like any other port. One cable to a
managed switch can then carry several networks:

```toml
[[vlan]]
name = "iot20"
port = "lan5"
id = 20

[[network]]
name = "iot"
ports = ["iot20"]
address = "192.168.20.1/24"
zone = "iot"
```

The parent port (`lan5`, the trunk) may also carry one untagged network of its own, but it cannot be
in a bridge.

On the Ports page the VLAN's name opens its form, filled in, for the name, the port and the VLAN id; **Save**
changes the VLAN where it stands, staged like any other change. A VLAN that is in a network cannot be renamed
until it is taken out of it, and a save from a form that is out of date is refused.

## DHCP

A `[dhcp.<network>]` section hands out addresses on a static network. `start` and `limit` count
inside the network: with `start = 100` and `limit = 50` on a /24, the pool is `.100` to `.149`.

```toml
[dhcp.lan]
start = 100
limit = 50
lease = "12h"
```

A device that should always get the same address is a `[[host]]`; it also gets a DNS name:

```toml
[[host]]
name = "printer"
mac = "02:00:00:00:10:01"
ip = "192.168.10.20"
```

On the DHCP page the static lease's name opens its form, filled in, for the name, the MAC and the address;
**Save** changes the lease where it stands, staged like any other change. A name, a MAC address or an
address that another static lease already has is refused (by the add form, by this one and in a file you apply),
and so is a save from a form that is out of date.

The box answers DNS on every network it hands out addresses on, and gives itself as the DNS server
and the gateway.

## Static routes

A network behind another router on one of your networks needs a `[[route]]`:

```toml
[[route]]
target = "10.20.0.0/16"
via = "192.168.10.2"
```

## Check it

The **Status** page shows each network's address and link. `swirlgate render` prints the networkd
units the config becomes, if you want to see them.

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

The wizard's internet step and the Networks page ask for it too. The PPP MTU is 1492 unless you set
`mtu`.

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
high and the shaping does nothing; too low and you lose speed. The Networks → SQM page sets the same
three values.

## Check it

**Status** shows the uplink's address, the default route and the link. `swirlgate ports` shows the
port's link state from a shell.

# IPv6

A network has no IPv6 at all until you choose a mode for it (Network → IPv6, or `ipv6 =` in its
`[[network]]` section).

| `ipv6` | For | What swirlgate does |
|---|---|---|
| `off` | (default) | nothing: no address, not even link-local |
| `dhcpv6` | the uplink | takes an address by RA/DHCPv6 and asks for a delegated prefix (`pd_length`, default /56) |
| `static` + `gateway6` | an uplink with a fixed range | the address you give, the default route through `gateway6` |
| `static`, no gateway | an inside network with its own /64 | the address, and announces the /64 (RA) |
| `delegated` | an inside network | one /64 of the uplink's delegated prefix (`subnet_id` picks which), announced by RA |

## Turn it on

On the console, **Network → IPv6**:

1. Open **Edit** under the uplink, choose `dhcpv6` and **Save**. The prefix size can stay empty (`/56`); fill it in when your
   provider hands out another one.
2. Open **Edit** under each inside network that should have IPv6, choose `delegated` and give it a subnet number of its own
   (`1`, `2`, …), then **Save**.
3. **Changes → Apply**, then **Confirm**.

Or in the config, in the sections these networks already have:

```toml
[[network]]
name = "wan"
# … what it has already
ipv6 = "dhcpv6"

[[network]]
name = "lan"
# … what it has already
ipv6 = "delegated"
subnet_id = 1                       # which /64 of the prefix; no two networks share one

[ipv6]                              # optional
ula_prefix = "fd12:3456:789a::/48"  # pick a random one
```

`delegated` needs an uplink with `dhcpv6`, or a `ula_prefix`; with a `ula_prefix` every delegated network needs its
`subnet_id`. Only one network can be the IPv6 uplink.

## Check that it works

- **Network → IPv6**, column **Now**: the uplink and each inside network have an address, and **Right now** shows a default
  route. From a shell: `sudo swirlgate priv ipv6-status`.
- On a device of an inside network, `ping -6 <an address outside>` is answered, and the device has an address that starts with the
  prefix of its network.
- **The uplink has an address and the inside networks have none:** the provider gave no prefix, or not one of the size asked
  for. Ask it which size it delegates and set that.
- **Nothing has an address:** the provider may offer no IPv6 on your line. With a `ula_prefix` your networks still have
  IPv6 among themselves.

## What devices and the firewall do

Devices on an inside network configure themselves (SLAAC) and learn swirlgate's DNS from the
announcement (RDNSS) when the network has DHCP turned on. With `[ipv6] ula_prefix` (a random
`fdxx:xxxx:xxxx::/48`), every delegated network also gets a stable `<prefix>:<subnet_id>::/64` that
keeps working when the provider's prefix changes.

Firewall: the same zones, forwardings and rules cover IPv6. Neighbour discovery and the ICMPv6 errors
IPv6 cannot work without are always let through; ping still follows your rules. There is **no NAT
for IPv6**: masquerade applies to IPv4 only, and a port forward on IPv6 is a `[[rule]]` to the
device's address. Anti-spoofing (`antispoof`, on by default) drops packets whose source address could
not be answered through the port they arrived on, for both families.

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

Devices on an inside network configure themselves (SLAAC) and learn swirlgate's DNS from the
announcement (RDNSS) when the network has DHCP turned on. With `[ipv6] ula_prefix` (a random
`fdxx:xxxx:xxxx::/48`), every delegated network also gets a stable `<prefix>:<subnet_id>::/64` that
keeps working when the provider's prefix changes.

Firewall: the same zones, forwardings and rules cover IPv6. Neighbour discovery and the ICMPv6 errors
IPv6 cannot work without are always let through; ping still follows your rules. There is **no NAT
for IPv6**: masquerade applies to IPv4 only, and a port forward on IPv6 is a `[[rule]]` to the
device's address. Anti-spoofing (`antispoof`, on by default) drops packets whose source address could
not be answered through the port they arrived on, for both families.

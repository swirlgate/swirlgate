# Replace a router

Most people install swirlgate to replace a router that already runs their network. The work is in
copying what the old router knows before you unplug it. Do this with the old router still in place.

## Write down from the old router

| What | Where it goes in swirlgate |
|---|---|
| How the uplink connects: DHCP, PPPoE (user name and password) or a fixed address, gateway and DNS | the uplink network ([Internet uplink](guides/uplink.md)) |
| The **WAN MAC address**, if your provider registered it | `clone_mac` on the uplink port ([MAC clone](guides/uplink.md#mac-clone)) |
| The VLAN id, if the provider wants the uplink tagged | a `[[vlan]]` on the uplink port |
| Each inside network: address, prefix, DHCP range and lease time | `[[network]]` and `[dhcp.<network>]` ([Networks and VLANs](guides/networks.md)) |
| Fixed DHCP leases (MAC → address) | `[[host]]` |
| Port forwards | `[[redirect]]` ([Firewall](guides/firewall.md#port-forwarding)) |
| Local DNS names | `[[dns_record]]` ([DNS](guides/dns.md)) |
| VPN peers and their keys | `[[wireguard]]` / `[[wireguard_peer]]` ([WireGuard](guides/wireguard.md)) |

Keep the inside addresses the same as the old router's. Then every device, every fixed lease and
every bookmark keeps working, and the swap is one cable for the network side.

## Build the config before the swap

Install swirlgate on the new box with its WAN port (`nic0`) on a spare port of your current network:
it takes an address there and has internet. Put a computer on its LAN port (`nic1`, `192.168.2.0/24`)
and build the whole config from the console there; nothing changes for anyone on the old network yet. `swirlgate validate` and the console's **Changes** page show what will
be applied.

## The swap

1. Apply the config on the new box and confirm it (the uplink has no link yet, which is fine).
2. Unplug the old router's uplink and LAN cables; plug them into the new box's ports.
3. Check on the **Status** page that the uplink has an address and a default route.
4. Renew a device's DHCP lease (or reconnect it) and open a web page.

If the provider does not answer — no DHCP lease, no PPPoE session — the most common reason is a
provider that only talks to the router whose MAC it registered: set `clone_mac` and apply again.
Some providers also hold the old session for several minutes; power-cycling their modem or ONT
clears it.

## If it goes wrong

Put the old router's cables back. Nothing on the old router changed, so the network is as it was.

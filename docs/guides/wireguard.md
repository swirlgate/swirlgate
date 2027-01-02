# WireGuard

`[[wireguard]]` is an interface on this box; `[[wireguard_peer]]` is a device allowed to use it.
The interface belongs to a zone, so what its peers may reach is set with the same zones,
forwardings and rules as any other segment (Firewall page). A peer's tunnel address goes in its
`allowed_ips`; the networks it should reach through the tunnel go there too, and the firewall still
decides.

![Network → VPN → WireGuard](../images/console/wireguard.png#gh-light-mode-only)
![Network → VPN → WireGuard](../images/console/wireguard-dark.png#gh-dark-mode-only)

```toml
[[wireguard]]
name = "wg0"
address = "10.8.0.1/24"
zone = "vpn"
listen_port = 51822          # a listen port also needs a [[rule]] letting the upstream zone
                             # reach this box on that UDP port

[[wireguard_peer]]
interface = "wg0"
name = "phone"
public_key = "…"             # the peer's own public key; make it on the peer
allowed_ips = ["10.8.0.2/32"]
preshared_key = true         # optional: a second secret for this peer
```

With the [brain](brain-defense.md#a-vpn-client) switched on, a peer that dials in is watched as a device of your
networks is, and stopped by a block of its address. Give each such peer one address (`/32`, `/128`) in the
interface's own network: that is what makes it a client, and what ties a block to it.

A peer reaches this box at the uplink's address; on a line whose address changes, [Dynamic DNS](ddns.md) gives
that address a name the peer can use as its endpoint. With [several uplinks](multiwan.md) the peer can use either address:
the box answers on the uplink the peer's packets came in on, so a peer that dials the second line's address gets its replies
from that line. A tunnel the box dials out to an outside endpoint leaves by the box's best healthy uplink and moves with it
when that one fails; the peer may need its next handshake to pick the new path. A peer with an `endpoint` can name the
line its tunnel leaves by (`uplink`, [A tunnel on one line](multiwan.md#a-tunnel-on-one-line)).

## Editing in the console

On the WireGuard page the interface's name opens a form for its address, zone and listen port, and a peer's
name opens a form for its name, public key, allowed addresses, endpoint and keepalive (and, on a box with several
uplinks, the uplink its tunnel leaves by); **Save** changes the
record where it is and stages it like any other change. What stays as it is, on purpose:

- **An interface keeps its name.** Its private key is stored under the name and the peers' configuration holds
  the public key made from it; to use another name, make a new interface. The IPv6 address the form does not
  show is kept.
- **A preshared key is never shown and an edit never replaces or removes it.** A peer that has none can be
  given one by ticking the box; a peer that has one keeps its name, because the key is stored under it (remove
  the peer and add it again to rename it).
- **Changing a peer's public key** makes it a different device: the device must be given the new key.

A save from a form that is out of date (the record was changed or removed in another tab) is refused.

A peer's name is its own on its interface: a second peer with the same name there is refused, by the forms and in
a file you apply (`swirlgate validate` says `name 'phone' used twice on wg0`), because the name keys the peer's
preshared key file and the edit and remove. A box whose running configuration already has such a pair keeps
starting and takes unrelated changes; only a new duplicate is refused.

## Keys

Neither key is in `swirlgate.toml`, so neither is in the config history, the staged config or a config
backup. The first apply that adds an interface makes its private key:

```
/etc/swirlgate/wireguard/wg0.key          the interface's private key
/etc/swirlgate/wireguard/wg0.phone.psk    the peer's preshared key, with preshared_key = true
```

Both are 0640, `root:systemd-network`, in a 0750 directory: networkd reads them through
`PrivateKeyFile` / `PresharedKeyFile` in the interface's `.netdev`, and nothing else on the box has a
reason to. The console shows only the interface's *public* key and, for a peer, whether a preshared
key is on or off — it never displays or prints a secret. `sudo swirlgate priv wg-status` reports handshakes
and traffic without either key.

**A key is never rewritten.** Regenerating an interface's private key would lock out every peer at
once, and a new preshared key would lock out that one peer. So a key that already exists is left
exactly as it is — which is how a peer moves from another box:

1. copy the peer's existing preshared key into `/etc/swirlgate/wireguard/<interface>.<peer>.psk`
   (`install -m 640 -o root -g systemd-network`),
2. then apply the config with `preshared_key = true`.

Swirlgate finds the file there, keeps it, and points networkd at it. Apply it the other way round and
swirlgate makes a fresh key, which the peer's other configs do not have.

## Handing a peer its key

```
sudo swirlgate wg-psk wg0 phone      # prints that peer's preshared key, one line
```

Refused with one line when the peer has no `preshared_key` in the running config, when it is not in
it at all, or when the file is not there yet. It is a root shell command on purpose: the verb is not
one the console may ask for, so nothing in the web page or over the console's root-helper socket can
read a preshared key.

## Deleting a key

Removing `preshared_key`, the peer, or the whole interface leaves the file alone — the same rule as
the interface key, because the peer's own config on the other end would have to be rewritten with
it. When you are sure the peer is gone for good, delete it yourself:

```
sudo rm /etc/swirlgate/wireguard/wg0.phone.psk
```

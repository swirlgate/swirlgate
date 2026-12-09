# WireGuard

`[[wireguard]]` is an interface on this box; `[[wireguard_peer]]` is a device allowed to use it.
The interface belongs to a zone, so what its peers may reach is set with the same zones,
forwardings and rules as any other segment (Firewall page). A peer's tunnel address goes in its
`allowed_ips`; the networks it should reach through the tunnel go there too, and the firewall still
decides.

![Network → WireGuard](../images/console/wireguard.png#gh-light-mode-only)
![Network → WireGuard](../images/console/wireguard-dark.png#gh-dark-mode-only)

```toml
[[wireguard]]
name = "wg0"
address = "10.13.14.1/24"
zone = "vpn"
listen_port = 51822          # a listen port also needs a [[rule]] letting the upstream zone
                             # reach this box on that UDP port

[[wireguard_peer]]
interface = "wg0"
name = "phone"
public_key = "…"             # the peer's own public key; make it on the peer
allowed_ips = ["10.13.14.2/32"]
preshared_key = true         # optional: a second secret for this peer
```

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
key is on or off — it never displays or prints a secret. `swirlgate-priv wg-status` reports handshakes
and traffic without either key.

**A key is never rewritten.** Regenerating an interface's private key would lock out every peer at
once, and a new preshared key would lock out that one peer. So a key that already exists is left
exactly as it is — which is how a peer moves from another box:

1. copy the peer's existing preshared key into `/etc/swirlgate/wireguard/<interface>.<peer>.psk`
   (`install -m 640 -o root -g systemd-network`),
2. then apply the config with `preshared_key = true`.

swirlgate finds the file there, keeps it, and points networkd at it. Apply it the other way round and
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

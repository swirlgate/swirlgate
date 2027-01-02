# IPsec site-to-site

A tunnel between this box and another gateway, as a **routed interface**. Each `[[ipsec]]` becomes an
XFRM interface (`xfrm-<name>`) that sits in a zone exactly like a WireGuard interface: the zones, the
forwardings, the traffic rules, DNS forcing and the block feeds all work with it unchanged. The only
IPsec-specific thing in the firewall is letting IKE and ESP in on the uplink.

Network → VPN → IPsec shows the tunnels, their state and their traffic, and writes their keys.

## Install the add-on

strongSwan is an add-on, from Debian main (`charon-systemd`, `strongswan-swanctl`). A config with
`[[ipsec]]` is refused until it is installed: *install the IPsec add-on first*.

```
sudo swirlgate-priv addon-install ipsec       # or the console's Add-ons page
```

## The config

```toml
[[ipsec]]
name = "office"                 # a-z, 0-9, '-', at most 10: the interface is xfrm-<name>, ≤ 15
zone = "vpn"                    # an existing zone — put it in a zone of its own
remote = "203.0.113.9"          # the peer: an IPv4 address or a DNS name
local_subnets = ["192.168.40.0/24"]    # what this side offers into the tunnel
remote_subnets = ["10.20.0.0/24"]      # what is behind the peer
initiate = true                 # true: this box dials; false: wait for the peer
proposals = "modern"            # "modern" | "compatible"
# local_id = "office-gw.example"   # optional; default: this box's address
# remote_id = "peer-gw.example"    # optional; default: remote
```

- **Both ends must be named.** `local_subnets` and `remote_subnets` are the tunnel's two sides: they
  become the child SA's traffic selectors *and* the routes on the interface (one `[Route]` per remote
  subnet). They may not overlap each other. IPv4 only for now.
- **The tunnel needs a zone.** A tunnel in `wan` would be an interface in the zone the internet lives
  in. Make a `[[zone]] name = "vpn"`, put the tunnel there, and write the forwardings you want
  (`src = "home"`, `dest = "vpn"` and back).
- **The two identities must match across the ends.** What this box sends as `local_id` is what the peer has to
  expect as its `remote_id`, and the other way round; the key is looked up by the peer's identity too. With neither
  key set, each end sends its own address and expects the value of its own `remote`, which is what the examples on
  this page use. That works when `remote` is the peer's address; when it is a DNS name, or the peer is behind NAT,
  set the ids.
- **A dynamic uplink** (DHCP or PPPoE) works: with no `local_id` strongSwan uses this box's current
  address, and the firewall opens IKE/ESP on the uplink without naming a source.
- `proposals`: `modern` is IKE `aes256gcm16-prfsha384-ecp384` and ESP `aes256gcm16-ecp384`.
  `compatible` adds `aes256-sha256-modp2048` to both, for older commercial gear. Nothing weaker is
  offered.
- A tunnel whose key is missing is skipped at apply and reported:
  `ipsec office: no pre-shared key; sudo swirlgate ipsec-psk office`.

## The key

The pre-shared key is **not** in swirlgate.toml: it lives in `/etc/swirlgate/ipsec/<name>.psk`
(root 0600), like the WireGuard keys. Write it with:

```
sudo swirlgate ipsec-psk office                      # asked for with no echo, or piped on stdin
sudo swirlgate ipsec-psk office --generate           # a random 32-byte key, printed once
```

`--generate` prints the key once, because the other end needs the same one; it is not stored
anywhere else. A key shorter than 20 characters is refused — with a PSK the threat is an offline
dictionary attack. An existing key is kept unless you pass `--replace`: changing one mid-tunnel locks
the peer out.

On the console, the form that adds a tunnel takes the key (typed, or **Make a key for me and show it once**) and stores
it as soon as you send the form, while the tunnel waits for **Apply**; the tunnel's edit form has a **New pre-shared
key** field, and an empty field keeps the stored key. A key stored for a tunnel that is discarded or rolled back
before it was ever applied is removed with it ([how this works](../explanation/how-it-works.md#a-secret-typed-with-its-record)).

At apply swirlgate writes `/etc/swanctl/conf.d/swirlgate-secrets.conf` (root 0600) from those files.
It is never part of the console's preview or diff and never in the config history. The key files under
`/etc/swirlgate/ipsec/` are in the box's [backup](backup.md), like every secret there. `/etc/swanctl/conf.d/swirlgate.conf` — the connections — carries no secret at all.

## The console page

Network → VPN → IPsec (shown once the add-on is installed):

- **The tunnels**: each one's zone, peer, the two sides of the tunnel, its proposals, who dials,
  whether its key is set, and live state — up / connecting / down, since when, rx/tx — read as root
  from `swanctl --list-sas`. A tunnel that is only staged shows no live state: it starts on the
  next apply.
- **Set key / Generate** (admins only; the add form and the edit form carry the key too): the key form sends the key to the root helper on stdin —
  never an argument, never an audit row (the audit records `ipsec.psk` with the tunnel name), never
  back to the browser. "Generate" makes a random key in the console and shows it **once**, on that
  answer only: the other end needs it, and nothing reads a stored key back out. After either one
  the page says what it means: the key is stored, but the running tunnel reloads only on **apply**. A tunnel that is only staged
  shows its key as *stored* once one was set.
- **Add a tunnel / Remove**: staged like every other page; a refused form says what the config's
  own validation says. Removing a tunnel does not delete its key file.
- **Editing a tunnel**: the tunnel's name opens the add form, filled in, for its zone, peer, subnets,
  proposals, who dials and the two ids; **Save** changes the tunnel where it is, staged like any other change.
  The name stays (the interface `xfrm-<name>` and the key file are called after it); the key is not shown, an empty
  **New pre-shared key** field keeps the stored one and a typed one replaces it at once. A save from a form that is out of date is refused.
- **The other end**: for each tunnel, the values the peer needs — its `remote` is this box, the two
  subnet lists swapped, the proposals spelled out as the IKE and ESP strings. Never the key.

`sudo swirlgate doctor` has an `ipsec` line. It warns when a tunnel has no pre-shared key (naming
the tunnel and the verb that fixes it), when strongSwan is configured but not active, and otherwise
reports "N tunnel(s), M up".

## The other end, a strongSwan peer

The same shape on the peer, with the two halves swapped:

```
[[ipsec]]
name = "home"
zone = "vpn"
remote = "198.51.100.9"                 # this box
local_subnets = ["10.20.0.0/24"]        # its own LAN
remote_subnets = ["192.168.40.0/24"]    # this box's LAN
initiate = false                        # this end waits
proposals = "modern"
```

and the same key: `sudo swirlgate ipsec-psk home` (or `--replace`, with the generated one).

By hand, on a plain strongSwan box, the matching `swanctl.conf` is:

```
connections {
    home {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384
        local_addrs = 203.0.113.9
        remote_addrs = 198.51.100.9
        local {
            auth = psk
            id = 203.0.113.9
        }
        remote {
            auth = psk
            id = 198.51.100.9
        }
        children {
            home {
                local_ts  = 10.20.0.0/24
                remote_ts = 192.168.40.0/24
                esp_proposals = aes256gcm16-ecp384
                start_action = start
            }
        }
    }
}
secrets {
    ike-home {
        id = 198.51.100.9
        secret = "the-same-key"
    }
}
```

A peer that does not know XFRM interfaces (most appliances) does not need `if_id_*`: it negotiates a
**policy-based** SA. That works as long as the traffic selectors match exactly — its local_ts is this
box's remote_subnets and the other way round — and it is the one case where `initiate = false` on both
ends is the wrong setting: one side has to dial. With a policy-based peer the traffic is matched by
the kernel's SPs rather than the interface, so swirlgate's zone rules see it as it enters and leaves
the xfrm interface; the routes and the firewall behave the same way.

Commercial gear (Cisco, SonicWall, Fortinet): IKEv2, the two proposal sets above, and SHA-256 with
modp2048 for the `compatible` case. Check that the peer sends no compression payload and that its
lifetime is not shorter than strongSwan's default rekey interval.

## What swirlgate does with it

- `50-swirlgate-xfrm-<name>.netdev` / `.network` — the interface, `InterfaceId` = its position in the
  config + 100, and one route per remote subnet.
- `/etc/swanctl/conf.d/swirlgate.conf` — one connection per tunnel with a key, nested under `connections { }`;
  `start_action = start` when this box dials, `dpd_action = restart`, `close_action = start`.
- Reload: `systemctl start strongswan.service` then `swanctl --load-all`. With no `[[ipsec]]` left, the
  service is stopped and both files are removed.
- The firewall: `udp dport { 500, 4500 }` and `meta l4proto esp` on the uplink, scoped to the peer's
  address when `remote` is a literal address; the xfrm interfaces join the anti-spoofing chain.
- The block feeds never drop a tunnel: both ends of every tunnel count as the box's own networks.

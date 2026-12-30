# OpenVPN

One OpenVPN server for **remote clients** (road warrior). Use it for the devices that cannot run
WireGuard, and for networks that only let TCP 443 out, such as hotels and some offices. Everywhere
else WireGuard is simpler and faster ([WireGuard](wireguard.md)). OpenVPN does not do site-to-site
here; that is IPsec's job.

OpenVPN is an **add-on**. Install it first, from the console (Add-ons) or with
`sudo swirlgate priv addon-install openvpn`. An `[openvpn]` section on a box without the add-on is
refused at Apply, with "install the OpenVPN add-on first".

## The config

```toml
[openvpn]
zone = "vpn"                 # an existing zone; the tunnel interface is always "ovpn0"
network = "10.9.0.0/24"      # the client pool, /16 to /29; the box takes .1
port = 1194
proto = "udp"                # "udp", or "tcp" for networks that only pass 443 (then port = 443)
dns = true                   # clients use this box (10.9.0.1) for DNS
routes = ["192.168.40.0/24"] # networks the clients are given a route to; [] = the box only
full_tunnel = false          # true: all client traffic goes through the box
host = "vpn.example.org"     # optional: what the profiles dial (see below)
clients = ["laptop", "phone"]
```

- **zone**: what the clients may reach is up to that zone's rules and forwardings, as for any other
  interface. A pushed route does not open anything by itself.
- **dns**: dnsmasq answers on `ovpn0` as well. The zone must let DNS in: turn `force_dns` on, or add
  a rule for udp/tcp 53.
- **full_tunnel**: the zone needs a forwarding to the uplink's zone with masquerade, as for an inside
  network.
- **network** must not overlap a configured network or a WireGuard address. The box keeps the pool out
  of every drop list (block feeds, GeoIP, CrowdSec), so a feed can never lock the clients out.
- **port**: 22, 53, 67, 123, 8080 and 8443 are taken by the box's own services, and
  5053 while `[[dns.doh]]` is set. The firewall opens the
  port on the uplink, the network that holds the default route. A box with no uplink in its config
  opens it on every interface.

## Certificates

The box has **its own certificate authority**. Nothing about it is in the config or in a config
backup. Everything lives in `/etc/swirlgate/openvpn/`, made at Apply time with `openssl`:

| File | What |
|---|---|
| `ca.key`, `ca.crt` | the CA, ECDSA P-256, 10 years |
| `server.key`, `server.crt` | the server (CN `swirlgate-server`), 825 days |
| `clients/<name>.key`, `.crt` | one per client (CN = the name), 825 days |
| `tls-crypt.key` | wraps the whole handshake: packets without it are dropped unanswered |
| `crl.pem` | the revoked certificates |

- **Adding a name** to `clients` makes its certificate on the next Apply. Its profile can be
  downloaded once the change is confirmed.
- **Removing a name** shuts the client out as soon as the change is applied: the server restarts, so a
  session that is still connected ends, and the name is no longer on its allow-list. The certificate
  is **revoked when you confirm** the change (audit row `openvpn.revoke`, and `swirlgate confirm`
  prints it). The files stay on disk; deleting them is up to you.
- **Putting a revoked name back** gives it a new key and certificate; the old profile stays revoked.
- **Turning the server off** (removing `[openvpn]`) revokes nothing. The CA and every certificate stay,
  so putting the section back with the same names brings the same profiles back. A name you do not
  put back is revoked when that change is confirmed.
- **A lost CA**: if `ca.crt` is gone but certificates were issued, Apply refuses. Restore the file from
  a full backup (`swirlgate backup`) rather than starting over, which would invalidate every client.

What the server accepts: TLS 1.2 or newer, ECDHE only (`dh none`), AES-256-GCM or
ChaCha20-Poly1305. Client certificates are required and checked against the CRL. The certificate's
name must also be in `clients`: the server keeps an allow-list, one file per client in
`/run/swirlgate/openvpn/ccd/`, and refuses any other name (`ccd-exclusive`), even with a valid
certificate. There is no compression, and no `client-to-client`: clients reach each other only through
the firewall.

**Upgrading from an older version**, which had no allow-list: the upgrade renders it and restarts the server once by
itself. The clients connected at that moment are dropped and reconnect on their own within seconds; their
profiles and certificates stay as they are, and every name in `clients` is let in as before.

### A change on trial

An Apply is a trial until you confirm it, and a trial revokes no certificate, because a revocation
cannot be undone:

- **Not confirmed** (you roll back, or the window runs out): a client the change removed is back on
  the allow-list and its **existing profile works again**, with the same certificate. Nothing needs
  to be handed out again.
- A certificate the trial issued for a new name is revoked by the rollback (audit row
  `openvpn.revoke`). Nobody can hold its profile: the download reads the confirmed config only.
- While the trial runs, a client it removes gets no profile either: the download says *'laptop' is being
  removed by the change on trial: confirm or roll back first* (the server would refuse it until then).
- **Confirmed**: the removed clients' certificates are revoked for good.

If a revocation fails at the confirm (openssl refused), the confirm still stands and says
`kept, but: openvpn: …`; the client stays shut out by the allow-list and the next confirm tries again.
A name whose revocation failed is revoked at the next confirm only while it stays out of `clients`:
put back before that, it keeps its old certificate, and its old profile works again.

Two cases leave a certificate valid that no confirmed config lists, shut out by the allow-list (or
with no server running) until a confirmed config with `[openvpn]` revokes it: a trial cut short by a
power loss (the boot undoes it like any other), and a trial that turned the server on for the first
time and was rolled back (the CA and that trial's certificates stay on disk).

## The console page

Network → VPN → OpenVPN (shown once the add-on is installed):

- **The server settings**: everything in `[openvpn]` except the client list. Saving stages the
  change like every other page; "Turn the server off" removes the section.
- **The clients**: each one's certificate (issued, with its end date, or "made on the next apply"),
  whether it is connected now, from where, its tunnel address and its traffic. A client removed from
  the config is listed under "Removed" until its certificate is revoked (at the confirm).
- **Download profile** (admins only): the same file `openvpn-profile` prints. The audit log records
  who downloaded which client's profile, never the file itself.

`sudo swirlgate doctor` has an `openvpn` line. It warns when `[openvpn]` is configured but the server
is not running, and a month before the server or CA certificate expires.

## A client's profile

```sh
sudo swirlgate openvpn-profile laptop > laptop.ovpn
```

This prints one `.ovpn` file with everything inline: the CA, the client's certificate **and its
private key**, and the tls-crypt key. Treat the file like a password. Hand it over privately, and
delete it once it is imported. Any OpenVPN client imports it: OpenVPN Connect, NetworkManager, or
`openvpn --config`. This command is the only way a client key leaves the box, and it is never logged.

The profile dials, in this order:

1. `[openvpn] host`. Set it when the box's address changes (a DNS name, or a dynamic DNS name).
2. The uplink's static address.
3. The address the uplink has right now (DHCP, PPPoE). If the address changes, the profile does too.
   Behind another router (double NAT), the profile carries a private address. Set `host` and forward
   the port on that router.

## Renewing

Client and server certificates last 825 days; renewal is not automatic.

- **A client**: take it out of the list, apply and confirm (that revokes it), put it back, apply and
  confirm, and hand over the new profile.
- **The server**: `sudo rm /etc/swirlgate/openvpn/server.crt`, then apply. The box issues a new
  server certificate from the same CA, so the clients' profiles keep working.

## Running

The server is `swirlgate-openvpn.service`. It runs Debian's `openvpn` with the file swirlgate renders
(`/run/swirlgate/openvpn/server.conf`) and drops to `nobody` once it is up. The package's own
`openvpn.service` is masked by the add-on install. The connected clients are listed in
`/run/swirlgate-openvpn/status`.

Not supported: automatic certificate renewal, username/password login, and IPv6 inside the tunnel.

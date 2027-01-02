# Dynamic DNS

Many home and small-office lines get a new public address now and then. Anything that reaches the box from outside
by that address (a WireGuard peer on the road, a service you open to the internet) stops working when it changes.
Dynamic DNS fixes that by keeping a **name** pointed at the uplink's address: the box tells your DNS provider the new
address within seconds of a change, and you use the name instead of the number.

This is built in, off until you set `[ddns]`, and kept narrow on purpose:

- one name, one provider (Cloudflare today), IPv4 `A` records;
- the address is read from the box's own uplink. No "what is my address" service is asked, ever;
- an address that cannot be reached from the internet is not published (see
  [Behind carrier-grade NAT](#behind-carrier-grade-nat-or-a-private-address)).

## What you need

1. **A zone at Cloudflare** that holds the name, such as `example.org` for `home.example.org`.
2. **A token** that may read the zone and edit its DNS records, and nothing else. In Cloudflare, create an API
   token (*API Tokens → Create Token*, the custom form) with two permissions, **Zone: Read** and **DNS: Edit**, for
   the one zone (*Include → Specific zone*). Cloudflare's page lists them as the rows *Zone* and *DNS* under
   *DNS & Zones*; older pages call them *Zone → Zone → Read* and *Zone → DNS → Edit*. The updater looks the zone up
   by name (that is the *Zone: Read*), finds the one record, and creates or changes only that record.

You do not need to create the record first: if the name has no `A` record, swirlgate creates it (not proxied,
TTL 120). If it has one, swirlgate changes only its address and leaves its proxy setting and TTL as they are. A name
with more than one `A` record is refused: swirlgate does not guess which one is yours.

## Set it up


![Network → Names → Dynamic DNS: the applied name and the published address](../images/console/ddns.png#gh-light-mode-only)
![Network → Names → Dynamic DNS: the applied name and the published address](../images/console/ddns-dark.png#gh-dark-mode-only)

On **Network → Names → Dynamic DNS**, tick *Keep a name pointed at the uplink's address*, type the name, save, and apply the
change on the **Changes** page like any other. Then type the token under **API token**. Or in the config:

```toml
[ddns]
name = "home.example.org"
provider = "cloudflare"       # the default; the only one so far
zone = "example.org"          # optional: left out, swirlgate asks Cloudflare which zone holds the name
network = "wan"               # optional when the box has exactly one uplink
```

`network` names the uplink whose address is published: a network with a gateway or a PPPoE session, or else a DHCP
client. With two uplinks you must say which one; the name follows that one only.

The token can also be stored from a shell, on standard input (never as an argument):

```
sudo swirlgate priv ddns-secret
```

Paste the token, press Enter and then Ctrl+D, which ends the input. An empty line removes it. The token lives in `/etc/swirlgate/ddns.secret`, owned by
root and readable by root alone (mode 0600), like the ACME token. The updater runs as the `swirlgate` user and gets
the token from systemd, which copies it into the unit's own credentials directory at each start; the console, which
runs as the same user, cannot read the file. It is never in `swirlgate.toml`, the config history, the audit log,
a log line or a page, and the console learns only whether it is set. With no token stored the updater's runs are
skipped quietly, and the console and `swirlgate doctor` say the token is missing. The [backup](backup.md) carries it with the other
secrets of `/etc/swirlgate`.

## When it runs

`swirlgate-ddns.service` is a small job that starts

- when the uplink's address may have changed: a DHCP lease or a PPPoE session coming up or going down (it watches the
  same places the uplink's DNS servers are watched from);
- every five minutes, which catches anything the first missed;
- after an apply that changed `[ddns]`;
- when you press **Update now**.

Most runs end without asking the provider: the address on the uplink is compared with the last one that was sent. The
provider is asked when the address changed, after a failed attempt (not more often than once a minute), and every six
hours as a slow check that nobody changed the record by hand. **Update now** always asks.

The job runs as the unprivileged `swirlgate` user, in a sandbox that may talk to the network and write only its own
state directory (`/var/lib/swirlgate/ddns`). That directory holds the last address sent, when, and the last error; the
console and [doctor](../reference/doctor.md#ddns) read it.

## Behind carrier-grade NAT, or a private address

Some ISPs give the line a *shared* address (`100.64.0.0/10`) or a private one (`10.x`, `172.16.x`, `192.168.x`): the
box is then behind the ISP's own NAT and the internet cannot reach it, whatever the name says. Swirlgate does not
publish such an address. The page and [doctor](../reference/doctor.md#ddns) say that the name cannot be kept because the
uplink has no public address, and nothing is sent. Ask the ISP for a public address, or publish the name from a
machine that has one.

## What doctor says

The `ddns` check is quiet while `[ddns]` is off. With it on, it warns when

- no token is stored;
- the uplink has no public address to publish;
- the last update failed (the check shows the provider's reason, without the token);
- the address last sent is not the one on the uplink now, for longer than a quarter of an hour.

The check reads the updater's own record. It does not ask the provider or a public resolver, so a record changed by
hand at the provider shows up at the next six-hourly check, not at once.

## Several uplinks

With [several uplinks](multiwan.md) `network` is required: name the one whose address is published. The address is read from
that uplink itself, so it is the right one whichever line the update's own request leaves by. If that uplink is down the name
keeps its last address; it is not pointed at another line, because the address of a line that carries the traffic is not the
address a visitor can reach a port forward on.

## Limits

- **IPv4 only.** Only an `A` record is kept. IPv6 is left out: a delegated prefix and the address of one device behind
  it are not the uplink's own address, and publishing the wrong one is worse than publishing none.
- **One name, one provider.** The provider list is a table in the code (`swirlgate/ddns.py`), so more can follow.
- **The name must be inside a zone you control** at the provider; swirlgate does not register names.
- A record that Cloudflare proxies (orange cloud) keeps its setting, but a proxied record hides the address from
  DNS answers, so a WireGuard endpoint needs a name that is **not** proxied.

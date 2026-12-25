# A trusted certificate for the console

The console answers on port 8443 with a certificate the box made for itself. It is
self-signed, so every browser warns about it, and you click through once per device
([what it names, and how a client can trust it](#the-self-signed-certificate)). This page is
for the day you would rather open `https://swirlgate.example.net:8443` and see a padlock. The
[MCP endpoint](mcp.md) and the [brain](brain.md)'s channel are on the same port and use the same
certificate, so they get it too.

There are three ways, set in `[console]` or on **System → Certificate**:

| `tls` | The certificate is | You need |
|---|---|---|
| `"self-signed"` | [the box's own](#the-self-signed-certificate), with the key made at install. The default, and what a box with no `[console]` section does | nothing |
| `"acme"` | a free one from [Let's Encrypt](https://letsencrypt.org), renewed by the box | a domain at a DNS provider with an API (Cloudflare today) |
| `"file"` | a certificate and key you supply: any CA, your own internal one included | the two files on the box |

Nothing changes on the network side for any of them. The console stays reachable from the networks
it already was, and **nothing is opened on the internet side**.

![System → Certificate](../images/console/certificate.png#gh-light-mode-only)
![System → Certificate](../images/console/certificate-dark.png#gh-dark-mode-only)

## The self-signed certificate

It names the box's host name and every address the config gives the box: `address` and `address6` of each
`[[network]]` and each `[[wireguard]]`, 64 of them at most. An address the box gets from outside (DHCP, PPPoE, a
delegated IPv6 prefix) is not in it, because it can change at any moment. **System → Certificate** lists what the
certificate names. It is a server's certificate and nothing else: its key cannot sign a certificate for another name.

When an apply changes the host name or one of these addresses, the box makes the certificate again a few seconds later,
and the console restarts onto it (you stay signed in). An apply that changes neither leaves the certificate as it is. A
box upgraded from a version whose certificate names the host name only gets a new one once, after the upgrade.

- **The key stays**, so a [paired brain](#the-brains-pairing) stays paired.
- **The fingerprint changes**, so a browser that stored an exception for the old certificate warns once more. Compare
  the fingerprint with the one on the box's own screen, which shows the new one.

A program that checks certificates (an MCP client, a script) needs no switched-off check. Give it the certificate as
its own trust anchor and connect to an address the certificate names. On the box, print it:

```
sudo cat /var/lib/swirlgate/console/tls.crt
```

Save that text on the client, here as `swirlgate.crt`, and use it:

```
curl --cacert swirlgate.crt https://192.0.2.1:8443/
```

`tls.crt` is public; the `tls.key` next to it never leaves the box. Copy the file again after the certificate was made
again. If that is too often, a certificate for a name, from Let's Encrypt or a CA of your own, does not change with the
box's addresses.

## Let's Encrypt

swirlgate proves that it owns the name with a **DNS challenge**: it asks your DNS provider to
publish one short record, Let's Encrypt looks it up, and the record is removed again. Because the
challenge is in DNS, Let's Encrypt never has to connect to the box, and the box needs no open
port 80 or 443. That is what a firewall wants.

You need:

1. **A name** for the console, such as `swirlgate.example.net`, in a zone your DNS provider
   hosts. It does not have to be reachable from the internet. Many people point it at a private
   address.
2. **A token** from the provider that may edit DNS records of that zone and nothing else. For
   Cloudflare: *My Profile → API Tokens → Create Token*, the *Edit zone DNS* template, limited
   to the one zone.
3. **The packages.** certbot does the talking to Let's Encrypt, and a plugin for your provider
   talks to its API. They come from Debian and are not installed by default:

   ```
   sudo apt install certbot python3-certbot-dns-cloudflare
   ```

Then, on **System → Certificate**, choose *Let's Encrypt*, type the name, save, and apply the change
on the **Changes** page like any other. Or in the config:

```toml
[console]
tls = "acme"
name = "swirlgate.example.net"
provider = "cloudflare"            # the default; the only one so far
email = "you@example.net"          # optional: where Let's Encrypt may write about problems
```

Type the token in the **DNS API token** field of the same form (stored as soon as you press **Save**, while the
settings wait for **Apply**; while the console does not yet use Let's Encrypt, a discard or a rollback of the change
removes it again), or store it later with **Set token**, or on the box with the token on standard input:

```
sudo swirlgate-priv acme-secret cloudflare
```

then paste the token and press Enter. An empty line removes it; no input at all is refused and changes nothing. The token lives in
`/etc/swirlgate/acme.secret`, readable by root only. It is never in `swirlgate.toml`, the config
history, the audit log, a log line or a page, and the console only ever learns whether it is set.
The [backup](backup.md) carries it with the other secrets of `/etc/swirlgate`. An empty field keeps the stored token; a new
one replaces it at once, and a discard or a rollback does not bring the old one back ([how this
works](../explanation/how-it-works.md#a-secret-typed-with-its-record)).

After the apply (and the token), the first certificate is requested by itself and takes up to a
minute or two. **Renew now** on the page does the same on demand, and tries again after a failure.
When it works, the console restarts onto the new certificate a few seconds later. You stay signed in:
sessions are kept in the console's own database, not in the process.

### Trying it first

`staging = true` (the checkbox *Use Let's Encrypt's staging service*) asks Let's Encrypt's test
service instead. Its certificates are not trusted by browsers, but it has generous rate limits, so
you can get the token, the zone and the name right without using up the real ones. Switch it off
and apply again for the real certificate; swirlgate throws the test one away and starts a new one.

### The name has to lead to the box

A certificate for `swirlgate.example.net` is useless if that name does not reach the console. On a
network that swirlgate serves DNS to, give it a record:

```toml
[[dns_record]]
name = "swirlgate.example.net"
ip = "192.0.2.1"                  # the box's address on that network
```

See [DNS](dns.md#local-records). If the public DNS also answers this name with a private address
(some people publish one, so the name works on the road over a VPN), the box's own DNS drops that
answer as a rebinding attempt unless the domain is allowed: add it to `[dns] rebind_domains`.
[Doctor](../reference/doctor.md#console-name) checks that the name resolves, from the box, to one of
the box's own addresses, and says what to add when it does not.

The console also answers only under names that are the box's own, and `name` is one of them
([The `Host` header](../explanation/hardening.md#the-host-header)). A reverse proxy in front of the console that
sends its own public name needs that name in `[console] allowed_hosts`.

## A certificate of your own

```toml
[console]
tls = "file"
name = "swirlgate.example.net"     # optional; checked against what the certificate says
cert = "/srv/certs/console.pem"    # the certificate with its chain, PEM
key = "/srv/certs/console.key"     # its private key, PEM
```

Use this for a certificate from your own internal CA or any CA you buy from. Apply refuses it when
a file is missing, is not PEM, or the key does not belong to the certificate. The files are read
again every day: when you renew the certificate yourself (in the same place), the box picks it up
within a day, or at once with **Renew now**. A certificate that does not list `name` is not
refused. [Doctor](../reference/doctor.md#console-cert) warns about it.

The files are checked when the config is rendered, which at boot is before most disks are mounted. Keep them on the
root disk, or make the disk they are on mount before `swirlgate-render.service`; otherwise the boot cannot render the
config, runs the newest confirmed one from the history instead, and `swirlgate doctor` (`boot-config`) says that the
files could not be read and how to put it right.

## Renewal

`swirlgate-cert.timer` runs once a day (at a random time of the day, so every box does not ask at
once). A certificate is renewed when fewer than 30 days of its 90 are left, so on most days nothing
happens; swirlgate does this itself (the Debian certbot timer has nothing of swirlgate's to renew). A
renewal is a new request from the same key, signed the same way. It is put in front of the console by restarting
it, which takes a second or two and keeps everyone signed in.

If getting or renewing a certificate fails — the token expired, the DNS provider is down, Let's
Encrypt refused — **the console keeps serving the certificate it had** (the last good one, or the
self-signed one), and the page and doctor say why. The console is never left without TLS.

## When the certificate files are gone

The console reads `tls.crt` and `tls.key` from `/var/lib/swirlgate/console/` when it starts. Before every start,
`swirlgate-web.service` checks that the two are a matching pair and does nothing if they are, whoever made them (the
install, Let's Encrypt or a file of your own). If they are not (both deleted, one deleted or cut short, a key that
does not belong to the certificate, a link or anything else that is not a plain file), it puts the self-signed pair made at
install back when that copy is intact (the same key, so nothing has to be paired again), and otherwise makes a new self-signed certificate and key for the box's
host name; the `swirlgate-cert` run that starts beside the console adds the addresses and restarts the console onto the result a few seconds later (a fresh install gets its addresses the same way, at its first boot). It says so in the journal (`journalctl -u swirlgate-web`) and in `swirlgate doctor` for a week. A new key
means browsers ask to trust the certificate again and **a paired brain has to pair again**: it pins the old key and
refuses this one. With Let's Encrypt or a file of your own configured, the next `swirlgate-cert` run (daily, or
**Renew now**) puts that certificate back in front of the console.

The copy of the install-time pair is kept in `/var/lib/swirlgate/console-keys/`, a directory only root can write: the
console's own directory belongs to its user, so nothing there is trusted to be restored from. A box upgraded from an
earlier version has the copy in the console's directory; it is moved to the new place at the next start of the console
when it is a plain file with one name, a matching pair, and a self-signed certificate for the box's own name. Any other
copy is left where it is and not used, and the console gets a new pair if it needs one restored.

The step that does this runs inside the console unit's sandbox, where every writable path is a mount of its own: it
writes the new files in the console's directory itself and renames them there, and the unit lists the directory of
the saved pair as writable for it. If that directory cannot be written, the pair is still made (the saved copy is only
read). A console that cannot start is tried again every few seconds and is never given up on, and `swirlgate doctor`
fails `console-cert` while the files are unusable, with the reason the repair gave.

## What doctor says

[`console-cert`](../reference/doctor.md#console-cert) fails while the console's certificate files are unusable (the
console cannot start), and warns when the certificate ends in less than
14 days or has expired, when the packages or the token are missing, when the last attempt failed,
when the certificate does not cover the name, when the self-signed certificate does not name one of the box's
addresses an hour after the last apply (or there are more than 64 of them), and, for a week, when the console had to make its
certificate files again at its start. [`console-name`](../reference/doctor.md#console-name)
warns when the name does not lead to the box.

## The brain's pairing

A [brain](brain.md) pins the console's **public key** when it pairs, not its certificate, so a renewed
certificate with the same key changes nothing for it. That is why swirlgate keeps the console's own
private key through everything it does here: Let's Encrypt signs a certificate request made from that key
(`certbot certonly --csr`), a renewal is another request from the same key, and the self-signed certificate is always made from
it, also when the box's addresses change. **Switching to Let's Encrypt, renewing and switching back
never need a brain to pair again.**

The one thing that does is a **certificate file of your own** with a key of its own: the console then
has a different key. The page says so, and when a paired brain stops answering after the change,
[doctor](../reference/doctor.md#brain-link) names that as the reason. Pair it again on the brain
(`sudo swirlagent unpair`, then `sudo swirlagent pair`); or give the file the console's own key.

## Back to the self-signed certificate

Choose *the self-signed one made at install* (or remove `[console]`) and apply. The box's own
certificate is kept aside and put back, so the fingerprint on the login screen is the old one again, unless the box's
host name or addresses changed in the meantime: then it is made again for the new ones.
The key was the same all along. certbot's account stays under `/etc/letsencrypt`, and the last signed
certificate under `/var/lib/swirlgate/acme`, until you remove them.

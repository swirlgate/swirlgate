# A trusted certificate for the console

The console answers on port 8443 with a certificate made when swirlgate was installed. It is
self-signed, so every browser warns about it, and you click through once per device. This page is
for the day you would rather open `https://swirlgate.example.net:8443` and see a padlock. The
[MCP endpoint](mcp.md) and the [brain](brain.md)'s channel are on the same port and use the same
certificate, so they get it too.

There are three ways, set in `[console]` or on **System → Certificate**:

| `tls` | The certificate is | You need |
|---|---|---|
| `"self-signed"` | the one made at install. The default, and what a box with no `[console]` section does | nothing |
| `"acme"` | a free one from [Let's Encrypt](https://letsencrypt.org), renewed by the box | a domain at a DNS provider with an API (Cloudflare today) |
| `"file"` | a certificate and key you supply: any CA, your own internal one included | the two files on the box |

Nothing changes on the network side for any of them. The console stays reachable from the networks
it already was, and **nothing is opened on the internet side**.

![System → Certificate](../images/console/certificate.png#gh-light-mode-only)
![System → Certificate](../images/console/certificate-dark.png#gh-dark-mode-only)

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

Store the token on the same page (**Set token**), or on the box with the token on standard input:

```
sudo swirlgate-priv acme-secret cloudflare
```

then paste the token and press Enter. An empty line removes it. The token lives in
`/etc/swirlgate/acme.secret`, readable by root only. It is never in `swirlgate.toml`, the config
history, the audit log, a log line or a page, and the console only ever learns whether it is set.
The [backup](backup.md) carries it with the other secrets of `/etc/swirlgate`.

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

## Renewal

`swirlgate-cert.timer` runs once a day (at a random time of the day, so every box does not ask at
once). A certificate is renewed when fewer than 30 days of its 90 are left, so on most days nothing
happens; swirlgate does this itself (the Debian certbot timer has nothing of swirlgate's to renew). A
renewal is a new request from the same key, signed the same way. It is put in front of the console by restarting
it, which takes a second or two and keeps everyone signed in.

If getting or renewing a certificate fails — the token expired, the DNS provider is down, Let's
Encrypt refused — **the console keeps serving the certificate it had** (the last good one, or the
self-signed one), and the page and doctor say why. The console is never left without TLS.

## What doctor says

[`console-cert`](../reference/doctor.md#console-cert) warns when the certificate ends in less than
14 days or has expired, when the packages or the token are missing, when the last attempt failed,
and when the certificate does not cover the name. [`console-name`](../reference/doctor.md#console-name)
warns when the name does not lead to the box.

## The brain's pairing

A [brain](brain.md) pins the console's **public key** when it pairs, not its certificate, so a renewed
certificate with the same key changes nothing for it. That is why swirlgate keeps the console's own
private key through everything it does here: Let's Encrypt signs a certificate request made from that key
(`certbot certonly --csr`), a renewal is another request from the same key, and going back to the
self-signed certificate puts back the same key. **Switching to Let's Encrypt, renewing and switching back
never need a brain to pair again.**

The one thing that does is a **certificate file of your own** with a key of its own: the console then
has a different key. The page says so, and when a paired brain stops answering after the change,
[doctor](../reference/doctor.md#brain-link) names that as the reason. Pair it again on the brain
(`sudo swirlagent unpair`, then `sudo swirlagent pair`); or give the file the console's own key.

## Back to the self-signed certificate

Choose *the self-signed one made at install* (or remove `[console]`) and apply. The install-time
certificate is kept aside and put back, so the fingerprint on the login screen is the old one again;
the key was the same all along. certbot's account stays under `/etc/letsencrypt`, and the last signed
certificate under `/var/lib/swirlgate/acme`, until you remove them.

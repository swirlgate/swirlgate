# Country blocking (`[geoip]`)

`[geoip]` drops traffic from whole countries at the box, using the free, keyless **DB-IP Lite**
country database. It rides the block-feed machinery: the file is downloaded on an interval, kept as
a last-good cache, and loaded into nft sets without an Apply.

```toml
[geoip]
countries = ["RU", "CN"]     # ISO 3166-1 alpha-2, upper case
direction = "in"             # "in": from those countries; "both": also to them
every = "7d"                 # how often the file is downloaded: "1d" to "7d"
```

In the console: **Firewall → Blocking → Block countries**. The blocked countries are listed at the top, each with a
*Remove* button (removing the last one turns country blocking off); the form below it writes the same
section (codes separated by spaces or commas, any case; *Turn off country blocking* removes it), staged
like every other change.

![Firewall → Blocking → Block countries](../images/console/countries.png#gh-light-mode-only)
![Firewall → Blocking → Block countries](../images/console/countries-dark.png#gh-dark-mode-only)

No `[geoip]` section = off. The section is checked when the config is read: an unknown or lower-case
code, a country listed twice, a `direction` other than `in`/`both`, or an `every` shorter than a day
is refused with a line naming the key.

## What it does

The download turns each country's start/end address ranges into the smallest set of prefixes
(`ipaddress.summarize_address_range`) and loads them into the interval sets `geo_v4` / `geo_v6` in
`table inet swirlgate`. The rules sit with the block feeds' — before `ct state established` in
`input` and `forward` — so an open connection from a blocked country dies too, not just new ones:

- `direction = "in"`: `ip saddr @geo_v4` / `ip6 saddr @geo_v6` are dropped in input and forward.
- `direction = "both"`: `ip daddr @geo_v4` / `ip6 daddr @geo_v6` are dropped in forward and output
  as well (output is swirlgate's own traffic: its updates to a server in that country stop too).

The same safety filter as the block feeds applies to every entry: loopback, link-local, multicast,
unspecified, `0.0.0.0/8`, the whole internet, and anything overlapping one of swirlgate's own
networks or WireGuard subnets never enters a set — a country database contains everything, including
your own house.

## The download

`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz`, this month's name first, then the
two months before it (DB-IP republishes on the 1st; a box that checks in the first hours of a month
can find nothing under the new name yet). The fetch is size-capped, and any failure keeps both
caches: the compressed file under `/var/lib/swirlgate/geoip/cache/` and the last-good list of CIDRs
the sets are filled from. Change `countries` and the cached file is re-filtered at once — a new
country takes effect from the last file that actually arrived, without a download.

The block-feed timer (`swirlgate-blockfeed.timer`, every minute) runs it: each source's own `every`
decides what actually downloads, and `sudo swirlgate priv blockfeed-update` fetches everything now.
`sudo swirlgate priv blockfeed-status` carries the record under `geoip`: entries, last success, last error.
The Firewall → Blocking → Block countries page shows the last update, the number of ranges and the last error below the
list. `swirlgate doctor` warns when `[geoip]` is configured and the file has never downloaded (`geoip`: a country
whose ranges never arrived matches nothing, and nothing else would notice), and when it has not updated for longer
than twice `every` (`sources`).

## Licence and attribution

DB-IP Lite is **CC BY 4.0**: swirlgate says "IP geolocation by DB-IP (db-ip.com)" with a link on the
Block countries page, and never ships the database — it downloads it. No other database is supported.

## What it is not

It is not a proxy or a VPN filter: it is the address a packet carries, looked up in a monthly file.
Addresses move — a hosting provider's range can be re-labelled between two downloads — and any
country-wide rule drops the country's honest traffic with the rest. The sets are checked on the same
path as the block feeds, so they survive an Apply (which replaces the table) by being refilled from
the cache immediately after.

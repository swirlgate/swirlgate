# Unbound behind dnsmasq: who decides the upstream, and what was measured

Measured with Debian 13's packages `unbound` 1.26.3-0+deb13u1 and `dns-root-data` 2025080400~deb13u1, unpacked and run as
an ordinary user on an arm64 machine with a fibre line, partly under `systemd-run --user` with the unit's restrictions.
What needs the installed package (the AppArmor profile, the mounts, dnsmasq in front) is in `tests/vm/bench.sh unbound`.

## Every place that decides whom dnsmasq asks

`swirlgate/modules/dhcp.py` alone writes the upstream lines (`_dns_block`, `_dns_lines`); the main instance and every
policy instance get the same ones.

| Source | Without Unbound | With `[unbound] enabled` |
|---|---|---|
| `[dns] upstream` | `no-resolv`, one `server=` each | **refused**, both named: it names a forwarder, Unbound asks none |
| `[[dns.doh]]` | `server=127.0.0.1#5053`, with `doh_fallback = "plain"` the upstream after it | **refused**, both named |
| Servers from DHCP or PPPoE, one uplink | `resolv-file=/run/swirlgate/uplink-resolv.conf` | not read: `no-resolv` and `server=127.0.0.1#5335`. Not refused: the provider offers them, the owner did not set them. The file is still kept, so switching off needs nothing |
| The same with `[multiwan]` | `servers-file=/run/swirlgate/uplink-servers.conf`, each server through its own uplink | not read either |
| `[[dns.policy]]` (`swirlgate-dnsmasq-policy@`) | the main instance's upstream | Unbound, like the main instance. A policy has feeds and names to block and **no upstream key**, so there is nothing to refuse and no exception to allow. If one ever gets such a key, it contradicts `[unbound]` in the way `[dns] upstream` does |
| `/etc/resolv.conf` (the box's own lookups) | PPPoE: the session's servers (`ppp_state.py`); `[multiwan]`: `127.0.0.1`; else untouched | unchanged. Only with `[multiwan]` do the box's own lookups go through Unbound |

dnsmasq's own answers (leases, records, NXDOMAIN names, feeds, policies, `block_doh`, rebind protection, the redirect of
`force_dns`) come before any upstream; `tests/test_unbound.py` checks that no other line of its config changes.
The names that make Firefox and iCloud Private Relay step aside come with DoH and with `block_doh`, not with Unbound.

## Whom Unbound does not ask

A delegation's addresses are the domain owner's choice. Tried with a delegation of our own and dnsmasq in front: with an inside
host as the name server the box sent it the query; with the box's own LAN address dnsmasq sent the query back to Unbound, eleven
times for one question. `do-not-query-address` for the private ranges ended both.

- It holds for forward and stub zones as well. The rendered config has neither, and `[dns]` has no key for one: names of the inside
  are dnsmasq's (`[[dns_record]]`, leases), which answers them before it asks Unbound. If a key for "ask this inside server for
  that zone" ever comes, it belongs into dnsmasq (`server=/zone/address`), where this list does not reach.
- Only the box's own address is listed where a network has public addresses, not the network: an owner's name server may stand
  there. An uplink's address from DHCP or PPPoE is not known when the config is rendered; dnsmasq does not listen on it.

## The root key

- The package's `auto-trust-anchor-file` is `/var/lib/unbound/root.key`; Unbound follows root key changes itself (RFC 5011)
  and rewrites the file by a temporary file beside it, so the **directory** must be writable: `StateDirectory=unbound`.
- The first copy comes from `/usr/share/dns/root.key` (`dns-root-data`, only a Recommends of unbound, so the add-on names it).
  `unbound-anchor` is a separate package and is not used by Debian's unit; nor by ours.
- Debian's unit seeds the file with `/usr/libexec/unbound-helper root_trust_anchor_update`. It calls `setpriv
  --clear-groups`, which needs a capability our unit does not have, so our unit has the same three steps in one line of
  shell, run as `unbound`. It also replaces an empty file, and one that `unbound-checkconf` refuses.
- Tried with a damaged file: with text that is no record, and with only its comment line, Unbound and `unbound-checkconf`
  both end with "error reading auto-trust-anchor-file". A DNSKEY cut short in the middle of its base64 text is still a
  record: both accept it, and no signature matches it. Only the doctor's signed name shows that.
- `unbound-checkconf` fails when the file named does not exist, which is the case before the first start: apply checks a
  copy of the config that names the packaged key.
- `apt remove unbound` deletes `/var/lib/unbound` (its postrm). Nothing of the owner's is in it.

## AppArmor

Debian ships an enforcing profile for `/usr/sbin/unbound`. It reads `/etc/unbound/**`, `/usr/share/dns/root.*` and
`/var/lib/unbound/**`, and **not** `/run/swirlgate`. The unit binds `/run/swirlgate/unbound` onto `/etc/unbound` in its own
mount namespace: the profile stays as Debian has it, no local include to keep, and Debian's own settings cannot be read
by mistake. The profile also allows a control socket only at `/run/unbound.ctl`, where the user `unbound` may not create one.

## Statistics without `unbound-control`

`remote-control` is off. Its socket takes every command (add a forwarder, load local data, stop), so it is a way to change the
resolver without the config; and the console's read-only helper has no `CAP_DAC_OVERRIDE`, so it would have to become the user
`unbound` to use it. What the page shows is in the log anyway:

    info: server stats for thread 0: 5 queries, 1 answers from cache, 4 recursions, 0 prefetch, 0 rejected by ip ratelimiting
    info: validation failure <dnssec-failed.org. A IN>: no keys have a DS with algorithm ECDSAP256SHA256 from 68.87.68.244 …
    error: SERVFAIL <example.org. A IN>: failed to get a delegation (eg. prime failure)

The first line comes at `statistics-interval` (600 s, totals since the start), followed by about ten lines of a histogram, which
`LogFilterPatterns=` keeps out of the journal (it had no effect under a user manager; the bench checks it for the system's).
The price of no control channel: a cache cannot be flushed in part, only by a restart.

## The clock

Measured with `val-override-date` and, for a clock that is corrected while Unbound runs, with libfaketime:

| Clock | signed name | `2.debian.pool.ntp.org` | with `domain-insecure: "pool.ntp.org"` |
|---|---|---|---|
| right | resolves, `ad` | resolves | resolves |
| 400 days or more off, either way | SERVFAIL | **SERVFAIL** | resolves |

`ntp.org` is not signed, but the proof of that is. So without the exception a box with a wrong clock could not look up its time
servers.

- **One uplink:** chrony asks `/etc/resolv.conf`, which does not lead to Unbound. No knot, whatever Unbound does.
- **`[multiwan]`:** `/etc/resolv.conf` is `127.0.0.1`, so chrony's lookups end at Unbound. The exception unties it: Debian's pool
  by default, and the names in `[ntp] servers`. (DoH should have the same knot, since a certificate is dated too, and has no such
  exception; that is read from the code, not measured.)
- **After the correction:** a clock that was behind and is set forward: signed names resolve at once. A clock that was
  **ahead** and is set back: still SERVFAIL 75 s later, for names never asked before too, because "the root key is not valid"
  is remembered until a time that lies as far ahead as the clock was. Hence `swirlgate-unbound-clock.timer`
  (`OnClockChange=yes`), which restarts Unbound at every jump of the clock.

## Several uplinks

Unbound's queries are the box's own traffic: the main table's default with the lowest metric, that is the best healthy uplink
(`swirlgate/multiwan.py`, `main_metrics`); the output chain marks each query with the uplink it leaves by. Weights do not apply.

At a failover the next query leaves by the other line by itself. What Unbound carries over is its memory of servers that did
not answer (longer and longer waits). `Service._sync_main` therefore runs `systemctl try-restart swirlgate-unbound.service` when the
uplink with the lowest metric changes, not when another one comes or goes and not at its own start.

An outage without a change of line (one uplink, or the same one coming back) is what `infra-keep-probing` and
`infra-cache-max-rtt` are for. A name server that was silent for a while and answers again, one query every one to three seconds
all along, until the first answer:

| Silent for | defaults | `infra-keep-probing: yes` | and `infra-cache-max-rtt: 10000` |
|---|---|---|---|
| 90 s | 12 s | 11 s | 10 s |
| 600 s | **302 s** | 85 s | 6 s |

With Unbound's defaults, names stay unresolved for five minutes after a line that was down for ten is back. The price: a server
that is really dead is tried again every 10 s instead of every two minutes, and only while somebody asks for its names.

On a **restricted** uplink the box's own traffic is refused except to resolvers that line learnt. Those are not asked with
Unbound on, so nothing resolves while it is the only line, unless a `[[multiwan.rule]]` without a source names port 53. The
doctor says so.

## The sandbox

`User=unbound`, an empty bounding set, `@system-service` without `@privileged @resources`. Two things were found by leaving them out:

- without `AF_NETLINK` it does not start: `fatal error: could not open ports`;
- `username: ""` is needed: otherwise it tries to become `unbound`, which it already is, with `setresuid`.

`LimitNOFILE=8192` covers `outgoing-range: 4096`, so it never asks to raise the limit itself (that call is filtered).

## Reached and not reached

- `[geoip] direction = "both"` drops the box's own output to those countries, Unbound's queries included.
- A timed action or a block feed that names the address of a name server also drops its answers to Unbound. The servers of a
  name are usually several, the root has thirteen addresses, so they are not on the list of targets a brain may never block.
- First lookups took 84 to 316 ms, one 1.2 s; from the cache under 1 ms. Resident memory 19 MB after a few lookups.

# CrowdSec

The CrowdSec add-on turns this box into a detector and an enforcer. It reads the box's own logs and
CrowdSec's community blocklist, and the bans land in nftables of its own table: dropped at the edge,
on the box and behind its port forwards, and kept across every Apply.

Three parts, from the vendor's packages:

- **crowdsec** — the engine. It reads logs, matches them against scenarios and keeps the decisions.
- **crowdsec-firewall-bouncer** — the bouncer. It pulls the decisions and puts the addresses in the
  nftables sets.
- the hub updater (`crowdsec-hubupdate.timer`) — refreshes the scenarios and parsers it ships with.

swirlgate writes the config for both; you never edit CrowdSec's own files.

![Add-ons → CrowdSec](../images/console/crowdsec.png#gh-light-mode-only)
![Add-ons → CrowdSec](../images/console/crowdsec-dark.png#gh-dark-mode-only)

## What it does with nothing else in your network

1. **The community blocklist** (optional, on by default): CrowdSec's Central API (CAPI) sends the
   addresses other installations saw attacking, and they are dropped at your edge.
2. **Local detection** from this box's logs: failed SSH logins, failed console logins, Suricata alerts
   (when that add-on is on), and port scans against a zone you picked.
3. **Remediation in nftables**, in a table called `inet swirlgate_crowdsec` that a swirlgate Apply never
   deletes — so a ban survives an Apply and a rollback.

Your inside networks (their IPv4 and IPv6 prefixes, and the WireGuard networks), plus your `allow`
list, are never banned and never dropped.
So a device **inside** that brute-forces the box's SSH is never banned here; with a paired
[brain](brain-monitoring.md#the-signals), the firewall hands those failures to the brain's `login.failures` signal instead
(CrowdSec's `ban.local` covers outside addresses only).

## Installing

Add-ons → Install → **CrowdSec**, or:

```
sudo swirlgate priv addon-install crowdsec
```

The Debian 13 archive carries CrowdSec releases years behind, so swirlgate installs from the vendor's own
signed apt repository (`https://packagecloud.io/crowdsec/crowdsec/debian/`, suite `bookworm` — that
repo has no `trixie` suite; the packages are static Go builds, so they run on Debian 13). swirlgate adds
the source with its key pinned by fingerprint, and pins apt so that repository can supply **only**
`crowdsec` and `crowdsec-firewall-bouncer-nftables`: it cannot replace a Debian library. It also tells
the vendor's install script not to register with the Central API — swirlgate registers only when you turn
`community` on.

**Installing changes nothing on the running box.** The vendor's postinst scripts enable their units and
would start them with vendor defaults, so swirlgate ships three drop-ins instead of masking anything:

```
/usr/lib/systemd/system/crowdsec.service.d/50-swirlgate.conf
/usr/lib/systemd/system/crowdsec-firewall-bouncer.service.d/50-swirlgate.conf
/usr/lib/systemd/system/crowdsec-hubupdate.service.d/50-swirlgate.conf
```

each with `ConditionPathExists=/run/swirlgate/crowdsec/on`. That marker file exists only while
`[crowdsec]` is in `swirlgate.toml`, so with no section the units are enabled for boot but every start is
skipped: no engine, no bouncer, no bans, no traffic to CrowdSec. Masking was not an option — the
bouncer ships its unit as a file under `/etc`, and masking it makes its install fail; crowdsec's own
postinst unmasks its unit on every upgrade anyway.

Then add the section (Add-ons → CrowdSec, tick *Ban attackers*, Save, Apply).

## `[crowdsec]`

An absent section is off: nothing is read, nothing is banned, nothing runs. Every key, with its
default:

```toml
[crowdsec]
community = "share"                        # share | receive | off
ban = "4h"                                 # how long a ban this box decides on lasts
sources = ["sshd", "console"]              # "suricata" joins by itself when [suricata] is on
portscan = []                              # zones whose dropped input is logged for the port scan
allow = ["198.51.100.7", "203.0.113.0/28"] # never banned, never dropped
outbound = false                           # also drop inside connections TO a banned address
remote = []                                # networks whose machines may reach the local API
blocklists = true                          # the blocklists you subscribed to in the CrowdSec Console
```

### community — what you send, what you get

Three settings behind one word (CrowdSec's own `online_client` switches: `sharing`, `pull.community`,
see [the Central API intro](https://docs.crowdsec.net/docs/central_api/intro) for what CAPI receives
and [the configuration reference](https://docs.crowdsec.net/docs/configuration/crowdsec_configuration)
for the switches).

| `community` | Sends | Gets |
|---|---|---|
| `share` (default) | this box's attack signals — address, scenario, time | the full community blocklist, and your signals help everyone else |
| `receive` | nothing | a smaller community blocklist |
| `off` | nothing | nothing: only this box's own logs decide |

Not sharing is not "no list": it is a smaller one. CrowdSec says a sharing installation gets between
10,000 and 50,000 community decisions, a non-sharing one a fraction of that
([bouncer/appsec spec](https://docs.crowdsec.net/docs/contributing/specs/bouncer_appsec_specs)). The
console page says the same in one sentence per mode. Registration with the Central API happens by
itself on the first Apply after you pick `share` or `receive`; a box that picks `off` is never
registered.

### ban

How long a decision this box makes lasts, as a Go duration: `30m`, `4h`, `24h`, `1h30m`. At least
`1m` — anything shorter is a self-inflicted outage. Decisions from the community list carry their own
expiry.

### sources

`sshd` (failed SSH logins), `console` (failed and throttled console logins), `suricata` (the Suricata
add-on's `eve.json`). At least one — crowdsec refuses to start with no datasource — no duplicates, and
`suricata` is only accepted when the Suricata add-on is on. When you do not pick `sources` yourself,
swirlgate reads `sshd` and `console`, plus `suricata` whenever Suricata runs.

The console source uses swirlgate's own parser and scenario (`swirlgate/console-logs`, `swirlgate/console-bf`:
five failed or throttled logins from one address in about a minute).

### portscan

A list of zone names. Each listed zone logs the input traffic it is about to drop, rate-limited
(`swirlgate-drop ...` in the kernel log), and CrowdSec's `crowdsecurity/iptables` collection turns that
into a port-scan alert. A zone whose input verdict is `accept` drops nothing, so it adds no log rule.
`[]` (the default) logs nothing, so the scenario has nothing to read.

### Decoy ports towards the internet

[`[canary] wan_tcp_ports`](canary.md#decoy-ports-towards-the-internet) names ports you offer to nobody: one connection
attempt to one of them on an uplink bans its source, through swirlgate's own parsers and scenario
(`swirlgate/wan-canary`). They ship with swirlgate (nothing comes from the hub) and are linked into CrowdSec only
while the key is set, and only once the allowlist is written. Private sources, the uplinks' gateways, the DNS servers and
peers the configuration names by address and your `allow` list are never banned. Unlike the port scan it takes one
packet, and a source address can be forged, so the key is refused together with [`outbound = true`](#outbound).

### allow

Addresses or networks (IPv4 or IPv6, one per line in the form) that are never banned and never
dropped. The default is an empty list: nothing beyond the always-allowed networks below. `0.0.0.0/0` and `::/0` are refused. Alongside them, always allowed: every inside network
(each network's IPv4 and IPv6 prefixes, everywhere except the zone the default route leaves by) and
every WireGuard network.

The list lives in two places: CrowdSec's centralized allowlist named `swirlgate` — which drops local
alerts for those addresses *and* keeps them out of the community decisions
([centralized allowlists](https://docs.crowdsec.net/docs/local_api/centralized_allowlists)) — and the
nft sets `allow_v4`/`allow_v6`, which accept their traffic before any ban rule. swirlgate rewrites both on
every Apply, so an entry you remove from `swirlgate.toml` is gone from both. The CrowdSec-side list is
created by the sync step on the first Apply that starts the engine — not by the add-on's install script:
at install time the engine stays off, so the local API answers nothing and creating it there would just
wait on it.

**The hub's stock private-address whitelist is not used.** CrowdSec's hub ships a parser,
`crowdsecurity/whitelists`, that whitelists every private address (RFC 1918, IPv6 ULA, loopback). With a
WAN on a private network — the box behind an ISP router, double NAT, common in homelabs — that parser
throws away every attack from the WAN side: a port scan from there is logged and parsed, and then all of
it is whitelisted, so nothing is ever banned.

swirlgate does not need it: the list above already keeps
your inside networks out of bans. So swirlgate removes it (`cscli parsers remove --force
crowdsecurity/whitelists`) at install and at every swirlgate upgrade, on an Apply that changes CrowdSec's
settings, after every run of the hub timer, and before every engine start — the hub brings it back whenever it installs or upgrades the collection that carries it
(`crowdsecurity/linux`), so it is taken out again at each of those points rather than once.

Only the
narrow part stays: `127.0.0.0/8` and `::1` are always in the `swirlgate` allowlist (a console login
through an SSH tunnel is logged from 127.0.0.1). Check with `cscli parsers list`: no
`crowdsecurity/whitelists`.

### outbound

`false` (default): a ban stops traffic *coming in*. An inside machine can still open a connection *to*
a banned address. `true` also drops those, for the box itself and for anything behind it. It is refused together with
[`[canary] wan_tcp_ports`](canary.md#decoy-ports-towards-the-internet), where one packet with a forged source bans.

### remote

Networks whose machines may reach CrowdSec's local API (LAPI) on tcp 8080 — a CrowdSec agent or a
bouncer on another box. `[]` (default) means loopback only: this box's bouncer and console talk to it,
nobody else. With a network listed, the LAPI listens on `0.0.0.0:8080` and swirlgate opens 8080 to that
network's devices only. It refuses a network in the uplink zone (the LAPI is never offered to the
internet) and a network without an address of its own (dhcp, pppoe: swirlgate cannot name its prefix to
open the port).

Registering the other machine stays a manual step, done on this box:

```
sudo cscli bouncers add office-bouncer -o raw       # the key; put it in the remote bouncer's config
sudo cscli machines add office-agent -a             # a remote agent: prints its login and password
```

The firewall side is swirlgate's; the machine side is `cscli`'s.

### blocklists

`true` (default): the blocklists you subscribed to in the CrowdSec Console
([app.crowdsec.net](https://app.crowdsec.net)) are pulled into the engine. A blocklist only arrives
when you subscribed to it there, and a box that is not enrolled pulls nothing either way, so the
default is on. `false` turns the pull off (`pull.blocklists: false`) while leaving the community list
alone. Console blocklists come through the Central API, so `blocklists = true` together with
`community = "off"` is refused: set `community` to `share` or `receive`.

### console_management

`false` (default). Whether this box **applies the bans the CrowdSec Console sends**
([app.crowdsec.net](https://app.crowdsec.net)).

The Console sends bans only on a paid CrowdSec plan (SecOps or Enterprise). On the free Community plan
it sends none, and this setting changes nothing you can see. Since CrowdSec 1.8 the plan alone decides:
`cscli console enable console_management` has no effect any more. So swirlgate enforces the setting at
the firewall bouncer:

- **Off**: the bouncer pulls only the decisions whose origin is the box's own engine (`crowdsec`),
  `cscli`, the community list (`CAPI`), the Console blocklists you subscribed to (`lists`) and AppSec
  (`appsec`). A ban from the Console (origin `console`) can be in CrowdSec's database, but it never
  reaches nftables. An origin that a later CrowdSec version adds is not applied either, until swirlgate
  lists it.
- **On**: the bouncer takes every origin. Everything else in swirlgate goes staged config → Apply →
  confirm or roll back; the Console's bans do not. They land in CrowdSec's own database, not in
  `swirlgate.toml`, and an Apply or a rollback does not undo them. Whoever holds the CrowdSec account
  can ban any address here, except:
  - **this box's own networks**, which are never banned: LANs, the management network, WireGuard, the
    OpenVPN pool. swirlgate puts them in nft sets of its own (`own_v4`/`own_v6` in
    `table inet swirlgate_crowdsec`) and accepts them before any ban rule, in both directions. The
    Console cannot change those sets.
- Console bans are shown on the CrowdSec page as *CrowdSec Console (remote)*, with their own count.
- `swirlgate doctor` says `crowdsec-console on: …` or `off: …`. It never warns: either way is your choice.
- Changing the setting empties the bouncer's ban sets and restarts it. Its start pulls every decision
  again, under the new filter, within seconds.

The filter covers bans only. An **allowlist** pushed from the Console (paid plans) works inside
CrowdSec itself, before a decision exists, and the bouncer cannot filter it.

It needs the Central API: `console_management = true` with `community = "off"` is refused.

## Console and blocklists

The Console is CrowdSec's own site: it shows every engine (machine) registered with the Central API,
lets you subscribe to blocklists, and lets you watch what each engine decides. Subscribing there is
the owner's step; swirlgate's part is to enroll the box so the Console can see it and push its lists to it.

1. **Turn the add-on on** and Apply, with `community = "share"` or `"receive"` (`off` uses no Central
   API, so there is nothing to enroll).
2. **Copy the enrollment key** from the Console: Machines → *Enroll a machine* gives a one-line key of
   letters and digits, shown on that page (and in the `cscli console enroll` command it prints). The
   free tier carries three engines and three blocklist subscriptions.
3. **Enroll the box**, as root:

   ```
   sudo swirlgate crowdsec-enroll          # asks for the key; or: printf '%s\n' KEY | sudo swirlgate crowdsec-enroll
   ```

   The key is never a command argument, so it stays out of `ps` and the shell history. swirlgate stores it
   in `/etc/swirlgate/sources/crowdsec/console.secret` (root 0600) and runs the `cscli console enroll`
   itself; the key is not written into `swirlgate.toml`, the config history, a log line or an error
   message, and swirlgate's backup already carries that file.

4. **Accept the instance** in the Console — the Console asks you to confirm the new machine before it
   appears in your list.
5. **Reload the engine** so it fetches what the Console now offers:

   ```
   sudo swirlgate crowdsec-reload
   ```

   (CrowdSec's own hub timer would do this within its interval; the reload is how you do not wait.)

The CrowdSec page then says **Console: enrolled**. The engine learns that from its Central API login, so
while the Central API refuses this box (the *Central API* line shows the error) the page says
**unknown** instead: an enrolled box would otherwise read "not enrolled". The Console itself
(app.crowdsec.net) still shows the box, with the time it last logged in.

With `community = "receive"` the box shares nothing with the community, so enrollment shares nothing
with the Console either: the four kinds of decision you could otherwise push *back* to the box from
the Console (custom, manual, tainted, context) are disabled at enrollment. With `share` they stay
available.

Enrolling passes `--disable console_management` for older CrowdSec versions that still read it.
Whether the Console's own bans are applied is `console_management` above.

**What one reload brings.** After you accept the box, Reload pulls every subscribed blocklist at once,
within seconds. A list you subscribe to *later* arrives with
the engine's next pull: every 2 hours on the free plan, every hour on a paid one.

**Slots, and enrolling again.** Each swirlgate box counts as one engine in the Console, so a network with
several boxes uses one engine slot each; an enrollment you no longer use is removed from the Console's
machine list. On the free plan the number of engines and the number of blocklist subscriptions are
limited by CrowdSec, not by swirlgate — going beyond the free allowance is a CrowdSec plan question, not
a swirlgate one. A box you deleted in the Console enrolls again with the same key: swirlgate passes
`--overwrite`, so freeing a slot and adding the box back costs nothing.


## On the Status page

With `[crowdsec]` in the running config, **Status** has an *Inspection* card for it, after Suricata and
Zeek: how many addresses are banned, how many of those this box decided itself, the alerts of the last
24 hours and the scenario behind most of them, and how many bans came from the community and how many
lists. The card turns red when the engine is not running, and yellow when the engine runs but the
bouncer does not — or has not pulled for five minutes — because then nothing is being dropped. A timer
fills it once a minute with the local `cscli` calls only (never the Central API or the Console), so the
card costs nothing per page load; it shows counts, never addresses. The detail is on the CrowdSec page.

## The console page

![Add-ons → CrowdSec](../images/console/crowdsec.png#gh-light-mode-only)
![Add-ons → CrowdSec](../images/console/crowdsec-dark.png#gh-dark-mode-only)

Add-ons → CrowdSec. The form holds every key above; the *Ban attackers* tick is what creates or removes
the `[crowdsec]` table. A refused save stages nothing and puts each complaint next to the field it
belongs to.

Below it, what is happening now:

- **Central API** — registered, or what went wrong (with `community = "off"` it says the config turns
  it off, rather than complaining), and *checked HH:MM*: when that answer was read. See
  [Central API errors](#central-api-errors) for how often it is asked and the **Check now** button.
- **Community blocklist** — a count, not the list. Tens of thousands of entries do not belong in the
  console. After the first Apply the count shows zero until the engine's first pull from the Central API, which can
  take up to two hours (the engine pulls every 2 hours). Meanwhile `sudo cscli capi status` says whether the box is
  registered with the Central API, and `sudo journalctl -u crowdsec` shows the engine at work.
- **Bans this box decided** — address, scenario, origin, expiry, and an **Unban** button. If there are
  more than 200, the table shows the first 200 and says how many there really are.
- **What it has seen** — alert counts per scenario.
- **Sources** — lines read and lines parsed per source: the way to see a source that stopped feeding.
- **Bouncers** — each bouncer's version and last pull (this box's, plus any you registered).

One part that failed is one error line; the page still renders. A viewer reads and gets no form and no
Unban buttons.

## Command line

```
swirlgate priv crowdsec-status            decisions, alert counts, sources, bouncers, CAPI state (JSON)
swirlgate priv crowdsec-capi-check        the same, asking the Central API again (at most once a minute)
swirlgate priv crowdsec-unban 203.0.113.9 lift every decision for one address
sudo swirlgate crowdsec-enroll            enroll this box in the CrowdSec Console (key asked for, or stdin)
sudo swirlgate crowdsec-reload            reload crowdsec after the Console accepted the instance
```

The `priv` verbs go through the root helper, like everything else the console asks for. `crowdsec-unban` checks the
argument is an address before it reaches `cscli`: `--all` or a scenario name never gets there. The
page's Unban button calls the same verb and records it in the audit log (`crowdsec.unban`). `cscli`
itself is root's, and works as usual on the box.

## Apply, rollback, reboot, removal

- **Apply.** The changes are staged on the Changes page like any other config change. An Apply renders
  CrowdSec's files, loads the nft table, and reconciles the allow list. The engine restarts only when a
  file it reads changed in content — `config.yaml.local`, `profiles.yaml`, a file under `acquis.d/` — or
  when the hub's `crowdsecurity/whitelists` parser had to be taken out again, or when the engine is not
  running at all (one still starting counts as running). The bouncer restarts only when its own file
  changed or its table was missing. An allowlist change is made live with `cscli` and restarts nothing.
  An Apply that changes nothing to do with CrowdSec runs none of this. Each engine restart is a login to
  the Central API, which is why it is kept to these.
- **Bans survive.** The table is swirlgate's own (`inet swirlgate_crowdsec`) and swirlgate's own table never names
  it, so neither an unrelated Apply nor a rollback touches it: the ban and its drop rule stay. The ban
  sets are never flushed by an Apply — re-declaring a set keeps its elements.
- **Reboot.** Boot renders `/run/swirlgate` (the marker included) before the services start, but runs no
  reloads, so swirlgate's bouncer drop-in loads `table.nft` itself before the bouncer starts (the vendor's
  config test needs the table too). The bouncer then loads every decision from CrowdSec's own
  database: the bans are back without an Apply.
- **Removal.** Delete the section (untick *Ban attackers*) and Apply: the marker goes, both units stop,
  the table is deleted, and swirlgate's two files under `/etc/crowdsec/` are removed. Stopping the bouncer
  flushes the sets, so nothing is left blocking. Then *Remove* on **Add-ons → Install**, or
  `sudo swirlgate priv addon-remove crowdsec`, takes the packages and the repository out. CrowdSec's own
  leftovers (its database, hub items, credentials) stay unless you tick *Delete its data* (or add
  `--delete-data` to `sudo swirlgate addon-remove crowdsec`): [Removing an add-on](addons.md#removing-an-add-on)
  lists what goes.

## Central API errors

`cscli capi status`, which the CrowdSec page uses for its *Central API* line, logs in to CrowdSec's
Central API, and so does every engine start. The Central API counts logins per public address and can
refuse an address that logs in too often — every CrowdSec box behind that address counts, not just this
one. So the page holds on to the answer:

- an OK answer is kept for 5 minutes, an error for 10; the line says *checked HH:MM*, the time it was read;
- **Check now** (admins) asks again straight away, at most once a minute — pressing it again within the
  minute shows the answer just read and logs in to nothing;
- an Enroll, a Reload after accepting, and an Apply that restarts the engine forget the kept answer, so the
  page shows the state after the change.

When the error is a **403 Forbidden**, the page adds: *The Central API refused this box. This is usually
temporary when it sees too many logins from one public address — another CrowdSec box behind the same
address counts. The community list already pulled stays in force.* That is what it is: the decisions the
engine already pulled keep banning until they expire, and the engine's own pulls (every 2 hours) succeed
again once the address is let back in — often while the status line still shows the 403 from earlier.

Leave it alone for a while rather than pressing Check now, reloading or re-enrolling: each of those is
another login. `swirlgate doctor` never asks the Central API, so a 403 never shows up as a failed check.
See the last item under [Troubleshooting](#troubleshooting) for telling a refused address from a box
problem.

## Troubleshooting

```
journalctl -u crowdsec                  # the engine: what it read, what it decided
journalctl -u crowdsec-firewall-bouncer # the bouncer: its pulls and its set updates
cscli decisions list                    # every decision, with origin and expiry
cscli explain --type syslog --line "…"  # why a log line was (or was not) matched
```

- **A source reads nothing.** `cscli metrics` and the page's Sources table: 0 lines read means the
  acquisition is wrong (the source is not in `sources`, or the log it reads does not exist); lines read
  but none parsed means a parser problem — `cscli explain` on one of its lines.
- **Banned and locked out.** From the console page, or `sudo swirlgate priv crowdsec-unban <address>`,
  or `sudo cscli decisions delete --ip <address>`. The inside networks and your `allow` entries cannot
  be banned; if a ban came from the community list, add the address to `allow` and Apply, so the next
  pull does not bring it back.
- **The table vanished under a running bouncer** (`nft delete table inet swirlgate_crowdsec`, or an
  accident): the bouncer logs `failed to get current state: ... no such file or directory`, stays
  `active`, and does **not** recover when the table comes back. Apply `[crowdsec]` — swirlgate notices the
  table is new and restarts the bouncer, which reloads every decision. (Same repair by hand:
  `sudo systemctl restart crowdsec-firewall-bouncer`.)
- **The bouncer has no API key.** The bouncer's unit restarts in a loop with `API error: access forbidden`,
  `cscli bouncers list` is empty, and `swirlgate doctor` (check `crowdsec`) warns. The cause is a bouncer
  package configured before the engine had made its database, or an install that stopped half-way (below): the
  vendor's file keeps its placeholder and the local API has no bouncer. swirlgate registers a bouncer named
  `swirlgate-firewall-bouncer` and writes its key into the vendor's file by itself: at the install, at the
  package upgrade, and at every Apply with `[crowdsec]` on, before the bouncer is started. A bouncer with a real
  key is left alone while its unit runs, whatever name it was registered under (the vendor's own package registers one by itself on a
  box whose engine is already set up), and while the API lists it under swirlgate's name or, with `[crowdsec]`
  off, under any name. If the file has no real
  key, or a real one that no registration backs while the unit is not running, the bouncer is registered again
  as `swirlgate-firewall-bouncer`; a registration of that name whose key the file lacks is deleted and made
  again under the same name (the key is shown once, so it cannot be read back). When
  registering fails, the Apply reports it and does not start the bouncer. What is left to do by hand is to
  Apply `[crowdsec]` again once the cause is gone; if that does not help:

    ```
    sudo cscli bouncers add swirlgate-firewall-bouncer -o raw
    # put that key in api_key: of /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
    sudo systemctl restart crowdsec-firewall-bouncer
    ```

- **Central API registration failed** (no network at the moment you turned `community` on): the Apply
  reports it and the rest still works; the community list stays off until the next Apply, which retries.
  `cscli capi status` shows where it stands.
- **CrowdSec is installed but its service is stopped**: the page says "CrowdSec is not running" at once
  instead of waiting for `cscli`, which would retry the Local API for minutes.
- **`cscli` is not here at all** means the add-on is not installed; the page says so rather than
  showing empty tables.
- **`Central API: Error … Forbidden (403)` while nothing changed on the box.** CrowdSec's API can refuse
  a whole public IP — every machine behind it stops being able to register, even a brand-new one. After
  many registrations from one address the most likely cause is that CrowdSec has
  blocked the IP rather than anything on the box. To tell where the refusal is, from any machine behind
  the same public IP (the firewall itself has no `curl` until you install it):

    ```
    curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' \
         https://api.crowdsec.net/v3/watchers
    ```

    `403` means the IP is refused (the box is not the problem); `400` means the API answers at all, so
    look at this box's credentials instead. While the IP is refused there is nothing to fix on the box:
    its bans stay in nftables until they expire, and the engine picks the Console back up by itself once
    the IP is let in again. Do **not** re-register or re-enroll while it is 403 — that only adds
    registrations, and more registrations from a refused IP keep it refused. If it keeps refusing,
    ask CrowdSec; which address and which hosts are involved is yours to keep, not something to post.

- **The install stops, and `doctor` shows `dpkg has not finished: crowdsec … (half-configured)`.**
  CrowdSec's package runs `cscli hub update` while it is configured. The hub's CDN can refuse a line for a
  while: it answers `403` for `https://cdn-hub.crowdsec.net/crowdsecurity/master/.index.json` while the same
  address works from elsewhere. The package then stays half-configured and every later apt run, and
  so every update run, fails until the package is finished. The add-on install's message shows the last lines
  apt and dpkg printed and, when they show the hub's refusal, says so: *CrowdSec's hub refused this line
  (HTTP 403)*, with what to do. This is a known limit: the refusal comes from CrowdSec's side and swirlgate
  cannot get round it. Wait (it has taken more than an hour to clear), then install again or run
  `sudo dpkg --configure -a`; what that command prints is the detail of the failure. System → Security
  and `swirlgate doctor` (checks `packages` and `crowdsec`) show the warning until it has finished.
  If another apt run finishes the package for you, nothing is lost: swirlgate's own step after the install
  did not run, but the next Apply with `[crowdsec]` on registers the bouncer and writes its key (see *The bouncer
  has no API key*), and `doctor` warns until it has.

## The files swirlgate writes

Rendered from `[crowdsec]` on every Apply, under `/run/swirlgate/crowdsec/` (gone on reboot, written
again):

| Path | What |
|---|---|
| `on` | empty marker: while it exists, the three vendor units may run |
| `acquis.d/sshd.yaml`, `console.yaml`, `portscan.yaml`, `suricata.yaml`, `canary.yaml` | what to read, for the sources you picked (`canary.yaml`: the kernel log for the canary's internet-side ports, when `portscan` does not read it already) |
| `profiles.yaml` | one ban profile, with the duration from `ban` |
| `table.nft` | the `inet swirlgate_crowdsec` table: sets and rules, loaded with `nft -f` |
| `state.json` | what the sync step needs to know (the allow set, the community mode, whether Console blocklists are pulled) |

Only two files under `/etc`, because CrowdSec reads its overrides only next to its own files:

- `/etc/crowdsec/config.yaml.local` — points the engine at the files above, sets the ban profiles and
  the LAPI address, and sets the Central API switches.
- `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local` — set-only mode: the bouncer adds and
  removes elements in `ban_v4`/`ban_v6` in swirlgate's table instead of building chains of its own. It
  holds no secret: the bouncer's API key stays in the vendor's conffile.

Both begin with a header line that says swirlgate wrote them. When `[crowdsec]` is removed, an Apply deletes the
two files only if the header is there; a file of your own at the same path stays, and the Apply's journal lines
say it was left alone.

And one secret, written by `swirlgate crowdsec-enroll` rather than by an Apply:

- `/etc/swirlgate/sources/crowdsec/console.secret` — root 0600, the CrowdSec Console enrollment key on one
  line. Nothing reads it back; it is kept so the enrollment can be repeated (`--overwrite`) and so the
  box's backup carries it.

Shipped with the swirlgate package, not rendered: the three `50-swirlgate.conf` drop-ins,
`/usr/lib/swirlgate/crowdsec-setup` (run once at install: hub update, the `crowdsecurity/sshd`,
`crowdsecurity/iptables` and `crowdsecurity/suricata` collections, swirlgate's console parser and scenario,
the bouncer key, the hub's `crowdsecurity/whitelists` parser removed (see [allow](#allow)) — and nothing else. It runs no `cscli` command that talks to the local API: at install time
the engine's start is skipped, so the local API answers nothing and such a call would wait it out. The
`swirlgate` allowlist is created by the sync step (`swirlgate/crowdsec_sync.py`) on the first reload, with
the engine running), and the parser and scenario themselves under
`/usr/share/swirlgate/crowdsec/`, linked into `/etc/crowdsec/parsers/s01-parse/` and
`/etc/crowdsec/scenarios/`.

An apply with `[crowdsec]` on and the add-on not installed puts the firewall configuration in as usual, and its
CrowdSec step answers `the CrowdSec add-on is not installed` with exit status 1, as a reload that failed does;
`swirlgate validate` names the missing add-on beforehand, with the command that installs it.

Nothing else about CrowdSec is edited: the hub's items (except that one parser kept out), its database
and its credentials stay the vendor's. The engine's drop-in also runs `python3 -m swirlgate.crowdsec_sync
--hub --no-reload` before every start, and the hub updater's runs `--hub` after every run (it reloads the
engine when it had to take the parser out again). The hub updater's drop-in also retries a failed run
three times, 15 minutes apart: the hub's CDN now and then refuses one night's download with a 403 that is
gone minutes later, and the vendor's unit runs only once a day.

# CrowdSec — measurements

Measured on the bench host (Debian 13, amd64), vendor repo
`https://packagecloud.io/crowdsec/crowdsec/debian/` suite `bookworm` (no `trixie` suite: 404), key
`6A89E3C2303A901A889971D3376ED5326E93CD0C`. Versions: crowdsec 1.8.2, crowdsec-firewall-bouncer-nftables
0.0.38. Debian's own: crowdsec 1.4.6, bouncer 0.0.25 (too old).

## 1. Packages and their maintainer scripts

**Masking does not work for this add-on.**

- `crowdsec.postinst` ends with `systemctl --quiet is-enabled crowdsec || systemctl unmask crowdsec && systemctl
  enable crowdsec` — shell precedence makes that `(is-enabled || unmask) && enable`: on **every**
  install and upgrade the unit is unmasked if masked, and enabled. It then `systemctl start crowdsec`
  unless the LAPI port (8080) is taken. It also enables and starts `crowdsec-hubupdate.timer`.
- The bouncer ships its unit as a **conffile in `/etc/systemd/system/crowdsec-firewall-bouncer.service`**.
  With that path masked (a `/dev/null` symlink) dpkg fails to unpack:
  `unable to open '/etc/systemd/system/crowdsec-firewall-bouncer.service.dpkg-new'`. Its postinst
  enables and starts the bouncer the same way; when the LAPI is not running the start fails and **the
  postinst exits 1** (package left half-configured).
- ⇒ Instead of masks: swirlgate ships drop-ins `crowdsec.service.d/50-swirlgate.conf`,
  `crowdsec-firewall-bouncer.service.d/50-swirlgate.conf` and `crowdsec-hubupdate.service.d/50-swirlgate.conf`,
  each with `[Unit] ConditionPathExists=/run/swirlgate/crowdsec/on`. A start of a unit whose condition is
  false is skipped and returns 0, so both postinsts succeed and nothing runs with vendor defaults.
  (To verify in the bench suite: install with the drop-ins present → nothing started, dpkg OK.)
- crowdsec postinst, `configure`: creates `local_api_credentials.yaml` (`cscli machines add -a`) and,
  when debconf `crowdsec/capi` is true (the default), **registers with CAPI** (`cscli capi register`,
  writes `online_api_credentials.yaml`, 0600). Preseed `crowdsec/capi boolean false` before install
  (`debconf-set-selections`) so a box with `community = false` never registers; register later with
  `cscli capi register` when the owner turns community on.
- crowdsec postinst also runs `cscli hub update`, `cscli hub upgrade` and `cscli setup unattended`,
  which installs collections it detects (linux, sshd, suricata, whitelist-good-actors, …) and writes
  `/etc/crowdsec/acquis.d/setup.*.yaml` (sshd from the journal; `/var/log/syslog`… files). swirlgate points
  `acquisition_dir` elsewhere (below), so these files are ignored.
- The bouncer postinst creates a bouncer API key with `cscli bouncers add` (works without a running
  LAPI: it writes the database) and puts it into its own conffile
  `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` (0600 root).
- `crowdsec-hubupdate.timer` → `/usr/libexec/crowdsec/hubupdate.sh` (`set -eu`): hub update + upgrade,
  then `systemctl reload crowdsec.service` when something was upgraded. swirlgate keeps the vendor unit
  name for exactly that reason.

## 2. Bouncer set-only mode

`/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local` (merged over the conffile) with:

```yaml
nftables:
  ipv4: { set-only: true, family: inet, table: swirlgate_crowdsec }
  ipv6: { set-only: true, family: inet, table: swirlgate_crowdsec }
blacklists_ipv4: ban_v4
blacklists_ipv6: ban_v6
```

- The table and sets must exist first (`type ipv4_addr; flags timeout;` / `ipv6_addr`); the bouncer adds
  elements with the decision's remaining time as timeout. v4 and v6 in one inet table work.
- At start it **flushes both sets and loads every decision** again (full resync). At stop it
  **flushes both sets** (table left in place) — no bouncer, no bans.
- A decision deleted with `cscli decisions delete` leaves the set within `update_frequency` (10 s).
- **Table deleted under a running bouncer:** next update logs `unable to commit add decisions failed to
  get current state: receiveAckAware: netlink receive: no such file or directory`, the unit stays
  `active`, and it does **not** recover when the table comes back — only a restart re-fills it.
  ⇒ the module restarts the bouncer whenever it creates the table (table absent before the load).
- **Reboot:** without the drop-in's fix, boot renders `/run/swirlgate` but runs no reloads, so the
  table was never loaded and the bouncer died in its vendor `ExecStartPre` config test (`nftables: could
  not find table 'swirlgate_crowdsec'`) — no bans after any reboot. The bouncer drop-in therefore resets
  `ExecStartPre=` and loads `table.nft` first, then runs the vendor's `-t`. After a reboot: both units active, a
  2 h decision back in `ban_v4`, the drop rule loaded, no fatal.
- Re-loading the table file (declare sets + chains, `flush chain …`, `flush set … allow_*`, `add rule …`)
  twice keeps the ban elements and does not duplicate rules. `ct direction original ip saddr @ban_v4
  drop` and `… ip daddr @ban_v4 drop` load fine.
- The API key never leaves the vendor conffile; swirlgate's `.local` has no secret.

## 3. crowdsec `config.yaml.local`

Read and merged over `/etc/crowdsec/config.yaml` by both `crowdsec` and `cscli` (log: *"Loading yaml file:
'/etc/crowdsec/config.yaml' with additional values from '/etc/crowdsec/config.yaml.local'"*). Checked with
`cscli config show`: `crowdsec_service.acquisition_dir: /run/swirlgate/crowdsec/acquis.d`,
`acquisition_path: ""`, `api.server.profiles_path: /run/swirlgate/crowdsec/profiles.yaml` and the
`online_client` flags all take effect. So under /etc only: `config.yaml.local` and the bouncer's
`.yaml.local`; everything else under `/run/swirlgate/crowdsec/`. `cscli` needs no `-c`.

- **No datasource = fatal:** `FATAL crowdsec init: while loading acquisition config: no datasource
  enabled`. `sources` must not be empty (validation: at least one).

## 4. Allow list

Use **centralized allowlists** (LAPI, in crowdsec's database; `cscli allowlists create|add|remove|inspect`)
rather than a parser whitelist file. Per <https://docs.crowdsec.net/docs/local_api/centralized_allowlists>:
local alerts for an allowed IP are dropped, and *"Blocklists: IP is removed before database insertion"* —
so they also keep community-list entries out, which a parser whitelist does not. swirlgate keeps one
allowlist named `swirlgate` and reconciles its items on apply (add missing, remove extra): the internal
networks, the box's own addresses, `allow`. The nft `allow_*` sets stay as the second layer. No file under
`/etc/crowdsec/parsers/`.

The list is **created by the sync step, not by `crowdsec-setup`**: with no `[crowdsec]` section the engine's start is skipped (the
drop-ins' `ConditionPathExists=/run/swirlgate/crowdsec/on`), so the local API answers nothing and
`cscli allowlists inspect swirlgate` in the install script sat ~2.5 min waiting for it — `addon-install
crowdsec` looked hung. `crowdsec_sync.sync` already inspects the list after the engine is (re)started and
creates it when that fails, so the script line is not needed. Same for `cscli decisions`: any cscli call
that needs the LAPI belongs in the sync step, never in the install script.

## 5. Sharing vs the community blocklist

<https://docs.crowdsec.net/docs/configuration/crowdsec_configuration> (`online_client`): three separate
switches — `sharing` (send signals), `pull.community` (receive the community blocklist), `pull.blocklists`
(Console blocklists). <https://docs.crowdsec.net/docs/contributing/specs/bouncer_appsec_specs>: *"If you are in
a situation where your crowdsec shares signal you'll get between 10 and 50k decisions from the community
blocklist (decisions origin will be CAPI), if not you'll receive a fraction of that."* So no sharing ≠ no
list: it is a smaller list. What CAPI receives: <https://docs.crowdsec.net/docs/central_api/intro> (link it
from the console page). The `community` boolean is therefore a three-way choice.

## 6. Sources

- sshd: journal, `journalctl_filter: [_SYSTEMD_UNIT=ssh.service]`, `labels.type: syslog`
  (what `cscli setup` itself wrote); collection `crowdsecurity/sshd` (installed by postinst).
- Port scan: `crowdsecurity/iptables` (not installed by default) parses nftables `log` lines: `cscli
  explain --type syslog` on `… kernel: swirlgate-drop IN=… SRC=203.0.113.9 … PROTO=TCP SPT=40000 DPT=23 …`
  → `crowdsecurity/iptables-logs` 🟢 → scenario `crowdsecurity/iptables-scan-multi_ports`. Acquire with
  `journalctl_filter: [_TRANSPORT=kernel]` (bench suite confirms end to end).
- Suricata: `crowdsecurity/suricata` (postinst already pulled it in when Suricata was installed);
  acquisition = swirlgate's eve.json path, `labels.type: suricata-evelogs`.
- Default enrichers installed by postinst: `crowdsecurity/whitelists` (private ranges),
  `public-dns-allowlist`, `cdn-whitelist`, `seo-bots-whitelist`, `rdns`.

## 7. Listeners

LAPI `127.0.0.1:8080`, Prometheus `127.0.0.1:6060` (crowdsec); bouncer metrics off by default (60601).
No clash with swirlgate (console 8443).

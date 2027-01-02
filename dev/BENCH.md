# Bench — swirlgate on the bench host

The bench is where a change meets real systemd-networkd, nftables, dnsmasq, chrony and pppd. Unit
tests do not. A change's bench part is accepted only from a run here.

## Access

- `ssh $SWIRLGATE_BENCH` (Debian 13, full kernel). This host only.
- The bench host is a VM on a hypervisor that may be on demand. The run does not start or stop it: whoever
  started the session decides who may, and a run that was given no access to the hypervisor stops when the
  bench host does not answer and says so, so that the host can be started.
- A base snapshot should exist, taken by whoever has the hypervisor. Have a new one taken before the
  reboot/pin suites and before installing a different swirlgate version on the bench (the run cannot take or
  restore it without that access); apply/rollback runs (`all` and the feature suites) roll themselves back and
  do not need one. If a run leaves the bench host unreachable (lost SSH after an apply that did not roll
  back), stop and report: do not try to repair it from another host.
- Nothing from the bench goes anywhere else: not a development box, not a production router, not a
  NAS. Production installs are done by the reviewer, after review.

## Building the bench host

Debian 13 genericcloud image (cloud-init: a sudo user,
passwordless sudo, the developers' and the coding agent's keys), then `linux-image-amd64`
(the cloud kernel has no PPP) with the cloud kernel purged, then the tools the suites call that the cloud
image lacks: `busybox` (udhcpc), `bind9-dnsutils` (dig), `iperf3`, `pppoe` (pppoe-server), `ndisc6`
(rdisc6), `kea-dhcp6-server` + `radvd` (the fake IPv6 ISP of `v6`; their own units disabled), `dpkg-dev`
(`updates` builds a local repo), `rsync`, `jq`, `systemd-journal-remote`, and `python3-venv` + `python3-pip`
(the .deb build runs `make docs-box`, which makes its own venvs; without them the venv has no pip and the
build stops at `import tomli_w`). Without them `all` fails 17 of 27
(no DHCP lease in the namespaces), `v6` 11 and `updates` skips. The suites install the rest themselves (tcpdump, dnscrypt-proxy, avahi, snapper).

## One run

With the commit you want to test checked out:

```sh
# 1. source to the bench host — always through the script, never a bare `rsync ./`
<repo>/tools/bench-sync.sh

# 2. on the bench host: build and install the .deb, and refresh the repo copy the bench reads
ssh $SWIRLGATE_BENCH '
  cd /tmp/swirlgate-src && rm -f dist/*.deb && packaging/build-deb.sh && packaging/build-agent-deb.sh &&
  sudo DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -q ./dist/swirlgate_*_all.deb &&
  sudo rsync -a --delete /tmp/swirlgate-src/ /opt/swirlgate/'

# 3. a suite
ssh $SWIRLGATE_BENCH 'sudo bash /opt/swirlgate/tests/vm/bench.sh <suite>'
```

- **Both** the installed .deb and `/opt/swirlgate` must be current. The bench script imports from
  `/opt/swirlgate`, but confirm, rollback, the systemd units and `swirlgate-priv` run the installed package.
  A stale .deb gives you results for old code.
- `bench.sh` exports `PYTHONPATH=/opt/swirlgate`. A package's maintainer scripts must run the package's own code:
  inside the script `apt-get`, `apt` and `dpkg` drop the variable (a package's maintainer scripts must not see it); from a shell of your own that has
  it (one that sourced `bench.sh`), run apt as `env -u PYTHONPATH apt-get …`.
- `build-deb.sh` takes the version from `pyproject.toml`. Do not bump it for bench runs; reinstall the same
  version with **`--reinstall`**: without it apt sees the version already installed and does nothing,
  so units, `swirlgate-priv` and postinst stay those of the previous build (a bench run
  can look current and still test the previous build). Clear `dist/` first so the globs match one file each.
- `dist/` is not committed.
- **Never rsync by hand.** `tools/bench-sync.sh` sends the repo it lives in, whatever the current
  directory is, and refuses anything that is not the swirlgate repo. A bare `rsync ./` from the wrong
  directory sends whatever that directory holds, credentials included, to the bench host.

## Suites

The header comment of `tests/vm/bench.sh` lists them; `bench.sh` with no argument runs `all`.

- `all`: setup, apply, check, rollback test. Run it after anything that touches the firewall, network
  or apply path.
- The feature suites: `hostname`, `builtins`, `vlan`, `records`, `blocklist`, `doh`, `ntp`, `pppoe`, `sqm`,
  `suricata`, `zeek`, `unbound` (the others, `openvpn`, `metrics`, `mac`, `wg`, `policy`, `mdns`, `counters`, …, are listed in the header of `tests/vm/bench.sh`).
- `pppoe-sandbox`: the part of `pppoe` that acts as a taken-over pppd (files, systemd, sockets), alone and in a minute. On a
  package whose pppd is root it fails, which shows that it looks. What it tries runs with pppd's user, groups, capabilities and
  namespaces and without its system call filters, so it is allowed more than a taken-over pppd would be. `pppoe-line` needs `kea-dhcp6-server` and `radvd`, as `v6`.
- `multiwan-purge`: purges the package while several uplinks are in use, twice, and installs it again from `/opt/swirlgate/dist`, so
  the `.deb` of the installed version has to be there.
- `actions`: timed actions, one closed path (a pair), lengthening one and the release of a device that a change protects
  included; see its line in the header of `tests/vm/bench.sh`. It needs nothing beyond the .deb of the tree: no agent and no
  model. That a lengthened action is back after a reboot is `pin-arm` / `pin-check`'s part, because `actions` never reboots.
- The brain suites, `brain` (and its parts), `brain-agent`, `brain-drill`, `brain-caps`, `brain-watchdog` and `brain-addon`,
  run on the bench host alone, as the product does: the agent is installed and switched on here. They need the .deb
  installed, the console running, the spare port (`lan6`: the scripted model's machine, `c_spare`), and **both** `.deb`s of
  the installed version in `/opt/swirlgate/dist`, where the run above puts them (an agent's `.deb` of an earlier build is
  one of old code). They make a package source of their own from those two under `/run/swirlgate-bench`, switch the brain on
  through the root helper and off again at the end, with its data. `teardown` does that too after a run that was cut off.
  `brain-agent`, `brain-drill` and `brain-score` install the Suricata add-on from Debian's archive when it is missing,
  `brain-host-view` that and Zeek from the Zeek project's (the internet on eth0). In minutes: `brain-drill` about 45 by the
  length of its waits, `brain-agent` 20, `brain-addon` 15, `brain-watchdog` 10, `brain-caps` 3; `brain` 25 for its first
  three parts; `brain-host-view` and `brain-score` have not been timed yet.
- An agent whose model has a private address measures it by itself within a minute or so of its start: about a hundred
  triage questions more than the suite's own reach every scripted model (`[brain.model] powers` does not stop them). A
  script that counts or orders its questions has to tell them apart by the packet, and one that gives every packet the same
  answer gets the level that follows from it.
- `brain` has five parts, each a suite of its own too: `brain-pair`, `brain-act`, `brain-model`, `brain-host-view` and
  `brain-score`.
- `brain-act` includes the agent's version: it sends heartbeats in the agent's place that name 0.0.66 and the installed
  version, and looks which act tools are listed and taken. The installed version has to be 0.0.67 or newer.
- `brain-score` measures scripted models at `full` and at `judges` and holds one to `explains` by hand, and checks what each
  level does with a path, the address a protected host calls, a false alarm and a rule's hold. Its model reads the measured set from the tree in
  `/opt/swirlgate`, so that tree and the installed agent must be of one build. The agent makes two measurements for one
  reason six hours apart; the suite starts it afresh without its `score.json` instead of waiting. No real model is asked and
  nothing leaves the VM. `brain-host-view` asks for `host_view` on live Suricata and Zeek logs, with `[brain]
  incident_reads` off and on. It installs the two add-ons when they are missing and removes them again, and for a moment it
  puts its own rule in `/etc/swirlgate/suricata.local.rules` and a one-minute log rotation in Zeek's `zeekctl.cfg`; it puts
  both back. A run cut off in between leaves them.
- `brain-drill` prints the **time to action** of its attack: the seconds from the first evidence to the start of the isolation,
  from the incident's line in the agent's `incidents.jsonl`. It fails above `DRILL_ACTION_TARGET`, one variable at the top of
  `brain_drill_test`, set to 15 seconds. That is an estimate, not a measured figure: set it by what the runs
  print. The time is printed in any case, and so is every other time of the drill; report them with the result.
- `brain-addon` installs a second version of `swirlagent` alone and of `swirlgate` alone, and puts the installed version of
  `swirlgate` back. Its `swirlgate upgrade` runs apt for the whole box, as in production.
- `agent-sandbox`: the agent taken for hostile; what its unit, the ruleset and the console leave it.
- `acme`: the console's certificate from Let's Encrypt **staging** by DNS-01. Needs a zone and a DNS token of the
  operator's (`SWIRLGATE_BENCH_ACME_ZONE`, `SWIRLGATE_BENCH_ACME_TOKEN_FILE`; neither is in the repository) and skips with one
  line without them. Not yet run against a real zone.
- `console-names`: the self-signed console certificate follows the box's addresses and keeps its key. Needs the .deb and the
  console running.
- `dns-flood`: one client floods the resolver with questions the bench's upstream never answers; another client still
  has its answers. The upstream is the suite's own (`tests/vm/dns_flood.py`), in the bench's namespace: nothing leaves the VM.
- `backup`: `[backup]` with a directory, a loop device as the USB disk, and an NFS 4 server (one round with 4.0 only) in the `up` netns. Needs the .deb
  of the tree. The NFS part needs `nfs-kernel-server` on the host (its own unit disabled) and is one SKIP line without it. For
  a moment it adds a line to `/etc/fstab`, holds `nfs-common` and `rpcbind` in apt and stops the VM's own `rpcbind`; it puts all three back.
- `notify`: a `[[notify]]` webhook channel against a POST-recording listener the suite
  writes and starts itself (python3; `python3 -m http.server` does not take POST) on the box's own inside
  address `192.168.40.1:18080` — **not** `127.0.0.1`: a webhook's `http://` is allowed only to a private
  address that is not the loopback, so a loopback URL is refused by the apply. Needs the .deb installed
  (`swirlgate-notify.service`, `swirlgate-priv` and its `notify-secret` / `notify-test` / `notify-status`
  verbs). 27 checks: the secret file 0640 root:swirlgate, the delivered body's keys
  (title, text, severity, event, source, at, host) with severity info / event system and the
  `Authorization: Bearer …` header, the spool holding a message through a listener outage with a
  `last_error` in the state (and no token in that error text), delivery within 120 s once the listener
  is back (the minute timer retries), and the secret file gone with the channel. It clears only the
  contents of `/var/lib/swirlgate/notify` and `/etc/swirlgate/notify`, never the directories: the sender
  runs as `swirlgate` and needs the spool's `2770 root:swirlgate`, which it checks.
- `crowdsec`: 9 checks more with `SWIRLGATE_BENCH_CAPI=1`, and 6 more again when a
  Console key is set too (2 more on a box that lacks the add-on package, where its install is tested).
  It turns the add-on on, attacks it
  from the upstream netns, then checks the Console side: `pull.blocklists` rendered for
  `community = "share"` / `blocklists = false` / `off` with no key, `crowdsec-status`'s `lists` array
  and `capi.enrolled` (so `jq` is installed if the image lacks it), and the two enrollment refusals.
  The last part runs only with `SWIRLGATE_BENCH_CS_KEY` set to a real CrowdSec Console enrollment key
  (Machines → *Enroll a machine*): 6 more checks — the enrollment accepted, the secret file 0600 root,
  the key absent from the verb's answer and the engine's journal, `console_management` still disabled.
  Without the key it prints one skip line and counts nothing. The key is never echoed; the suite
  deletes `/etc/swirlgate/sources/crowdsec/console.secret` it wrote (the owner's own secret, moved aside
  for the run and put back at the end, is left where it was).
- **Crowdsec and the Central API.** Everything that reaches CrowdSec's Central API — the
  `community = "share"` applies, the status lists, a real enrollment — runs only with
  `SWIRLGATE_BENCH_CAPI=1`; without it each part prints one skip line and the suite never applies
  `share`, so no CAPI registration happens. A bench host registers **at most once, ever**: its CAPI
  credentials live between runs in `/var/lib/swirlgate-bench/capi-credentials.yaml` (dir 0700, file 0600
  root), go back into `/etc/crowdsec/online_api_credentials.yaml` before the first share apply (so
  `crowdsec_sync` sees a registered box) and are restored at the end. **Never empty that file by hand** —
  the next run would register a new machine. With CAPI on, one request first asks whether the API
  answers this IP: `400` means it does, `403` means it refuses the IP and every CAPI part skips with
  "CrowdSec's Central API refuses this IP (403)" (most likely after too many registrations from one address). The run prints
  `CAPI registrations this run: 0|1` and checks "registered at most once".
- `snapshots` / `snapshots-check`: the btrfs root and the rollback by rename. The first half
  ends by staging a rollback and rebooting the bench host; the second half checks the box that came back.
  Needs a host whose `/` is btrfs — the default bench host is ext4 and the suite skips there with one line.
- `pppoe-reboot-arm` or `multiwan-reboot-arm`, then `pppoe-reboot-check`, reboot the bench host too (a cold boot with one PPPoE
  session, or with two and `[multiwan]`).
- `module-lock`: `[system] module_lock`. It locks the bench host's kernel, which only a reboot opens: run it last and reboot the
  host after it. Suites that take modules out (`pppoe`) or need one that is not on swirlgate's list fail until then.
- `reboot-arm` / `reboot-check` and `pin-arm` / `pin-check` reboot the bench host. Run them only when asked; after `*-arm`, wait for SSH to come back, then run `*-check`.
  `pin-arm` leaves two isolations of made-up MACs running over the reboot, one of them lengthened; `pin-check` looks for both and
  releases them.
- `teardown` at the end of a session, so the next run starts clean. It also empties `/var/log/suricata/eve.json`
  (replayed alerts of an interrupted run read as a live incident by the next pairing), stops the scripted models
  (`bench-model*` units) and switches a brain that is still on off, with its data.

Each check prints `PASS  <what>` or `FAIL  <what> (…)`, and a total at the end.

## Writing bench checks

- Add a suite as a function in `tests/vm/bench.sh` and a line in the `case` at the bottom, using the
  helpers there (`ok`, `no`, `eq`, `in_`).
- Do not trust leftovers from an earlier run:
  - start from fresh files (for Suricata, a fresh eve.json; wait for "Engine started")
  - read sockets (`ss`), not the journal, to see what is listening.
- The fake upstream netns routes only 192.168.0.0/16 back. Add routes for any other test subnet.
- The bench host keeps its real default route on eth0 (internet through the host's own network). The fake upstream is
  not a default route. A check that needs the real internet (DoH, add-on downloads) uses eth0.
- Forwarders keep state, so DoH checks must not trust a warm one: dnsmasq marks a silent server dead
  for a while (its first query after a restart eats a 10 s timeout), and dnscrypt-proxy remembers
  servers it found unreachable until it is restarted. Restart the unit you just unblocked, and
  restart dnsmasq when you change what it forwards to.
- Leave the box as the suite found it (remove what the suite configured), or say in the suite's
  header that `teardown` is needed after it.

## Reporting

Paste the suite's full PASS / FAIL output in your report, with the commit hash you tested. A FAIL you
could not fix is reported as it is, not left out.

## Open bench work

- `acme` against a real zone: it needs a test zone and a DNS token.
- `brain-drill`: set `DRILL_ACTION_TARGET` from real runs.
- `brain-host-view` and `brain-score`: how long they take.

# swirlgate — hardening

Swirlgate is a product: other people install it on a box that routes their traffic. The base stays
Debian stable (security updates, signed kernel, Secure Boot) — no slimmed-down or self-built
distribution. What a fresh install has is a fixed set: the netinst base, `ssh-server`, and swirlgate's
dependencies. Hardening is shipped by the package and checked by `swirlgate doctor`.

## In place: system, SSH and firewall defaults

| What | Where | Notes |
|---|---|---|
| Kernel/network sysctls | `/usr/lib/sysctl.d/90-swirlgate.conf` | network and kernel sysctls; forwarding is networkd's, per interface |
| SSH: keys only, no root, no forwarding, no package version in the banner | `/etc/ssh/sshd_config.d/10-swirlgate.conf` | placed only when every account that can become root has a key, or the box came from the installer |
| Daily security updates, never an automatic reboot | `unattended-upgrades` + `/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades` | Debian's default origins (security + point releases) |
| Firewall input policy drop, management zone only | Swirlgate's own nftables | the installer's factory config makes the LAN port (`nic1`) the only reachable one |
| Anti-spoofing on every network | Swirlgate's own nftables, `antispoof` per network (default on) | strict reverse path, IPv4 and IPv6: [Anti-spoofing](../guides/firewall.md#anti-spoofing) |
| Check | `sudo swirlgate doctor [--json]` | sysctl, ssh (sshd -T), updates, pending reboot, Secure Boot, AppArmor, passwordless sudo, unexpected listeners; exit 1 on fail |

**Kernel/network sysctls.** The file sets no redirects and no source routing, a loose rp_filter, martians logged, and kptr, dmesg, BPF, kexec and ptrace locked. Forwarding is networkd's, per interface.

**SSH.** The postinst places the file only when every account that can become root (a member of the group `sudo`, `admin` or `wheel`, other than `root`) has an SSH key, in its own `~/.ssh/authorized_keys` or among the keys the console writes for it, or when the box came from the installer (`/etc/swirlgate/appliance`), or when the file is already there. One administrator's key is not enough: a second one who still signs in with a password would be locked out at the next login. A box with no such account is left alone, and the postinst says which accounts lack a key. That way nobody gets locked out. `DebianBanner no` keeps the package version out of the greeting every client sees on port 22: it says `SSH-2.0-OpenSSH_10.0p2` and no more.

## In place: root helper and sandboxes

| What | Where | Notes |
|---|---|---|
| Root helper over a socket, no sudo | `swirlgate-priv.socket` → `swirlgate-priv@.service` → `swirlgate-priv serve` | every request is checked again; each one is its own root unit; sudo is not a dependency |
| Read-only verbs in a sandbox | `swirlgate-priv-ro.socket` → `swirlgate-priv-ro@.service` → `swirlgate-priv serve-ro` | status pages, logs and counters; root, but with the filesystem read-only |
| The configuration is not for every user | `swirlgate.private_files` | `/etc/swirlgate/swirlgate.toml`, its history, `state.json` and the DNS feeds' record are `root:swirlgate` 0640, the feeds' caches, the block feeds' record and the login screen's text (the setup code) root's alone: an address in the configuration may carry a token. The check `private-files` names one that went wide. The rendered files under `/run/swirlgate` carry no such address, but for `dnscrypt-proxy.toml`: it holds the path of each DoH server, and stays readable because the proxy reads it as a user made at each start |
| Console sandbox | `swirlgate-web.service` | `systemd-analyze security`: 1.4 (measured on a test box) |
| Console connections per address | firewall input chain, `swirlgate-web.service` | at most 64 open connections to port 8443 from one address, the rest are reset; `LimitNOFILE=16384` |
| DNS over TCP per address | firewall input chain, `swirlgate-dnsmasq.service` | at most 16 open TCP connections to the resolver from one address, the rest are reset; dnsmasq answers 128 at a time (`max-tcp-connections`), so one device cannot hold them all with questions it never finishes. Questions over UDP have their own limit, below |
| DNS questions per address | firewall input chain, `swirlgate-dnsmasq.service` | one address may ask 150 questions a second over UDP after a burst of 600, the rest are dropped; an IPv6 /64 counts as one address. dnsmasq keeps room for 3000 questions it has passed on and not yet had answered (`dns-forward-max`; 150 out of the box), so one device asking for names that nobody answers cannot use it up and have every other device refused. `nft list chain inet swirlgate input` shows how many were dropped |
| A request has to arrive | `swirlgate.web.serve` (how the unit starts uvicorn) | no request head within 20 s, or a body that stops for 30 s: the connection is closed |
| Memory after a crowd | `swirlgate.web.serve` | every 30 s: a console that grew by 32 MiB runs a full collection and returns its free pages to the system (`malloc_trim`) |
| A ceiling on the console's memory | `swirlgate-web.service` | `MemoryMax=512M`: an open connection costs about 55 kB, so several thousand held at once (more than a hundred addresses with 64 each) reach it. On a box with swap (an ISO install has it) the console's memory above the ceiling goes to swap and the console keeps answering (measured with 9,536 held connections); with no swap the kernel ends the console alone, the held connections go with it, and it is started again 5 s later (measured). Firewall, DNS and DHCP are not touched either way |
| Check | `swirlgate doctor` | the `sudo` check flags a leftover `/etc/sudoers.d/swirlgate` |

**Root helper over a socket, no sudo.** The code is in `swirlgate/privsock.py`, and every verb is one row of `swirlgate/verbs.py`. The socket is root:swirlgate 0660. For each request the helper checks:

- the caller again (`SO_PEERCRED`: root or `swirlgate`);
- the verb (the verbs table's `console` rows; the others, such as `boot`, `addon-keys` and `ai-upgrade`, stay root-only. `serve` and `serve-ro` are the sockets' own entry points, not verbs);
- the shape (one NAME for add-on verbs; `journal`, the Status → Logs read, takes exactly three words each from a closed list; `suricata-source-secret NAME` is root-only and never a console verb);
- the size.

Then it runs `swirlgate-priv <verb>` as sudo did. Each request is its own root unit, not a child of the console.

`/etc/sudoers.d/swirlgate` is removed on upgrade (`dpkg-maintscript-helper rm_conffile`), and sudo is not a dependency. `swirlgate priv VERB [NAME]` is the same path for admins and the tests. A verb that takes a secret reads it from standard input (`printf '%s\n' VALUE | sudo swirlgate priv notify-secret NAME`), never from the arguments. No input at all is refused and changes nothing; an empty line removes a stored secret only for the verbs that say they do (the notification channel's secret, the ACME token and the brain's model key), and is refused by the others. A secret verb stores for a record that is in the running configuration or in the console's staged copy, so that the form which adds a record can carry its secret; `secrets-sweep` (no argument) removes what was stored for a record that then never reached the running configuration ([A secret typed with its record](how-it-works.md#a-secret-typed-with-its-record)).

**Read-only verbs in a sandbox.** These are the status pages, logs and counters (`read_only` in `swirlgate/verbs.py`). They parse data an attacker on the wire can shape: Suricata's alerts, Zeek's and dnsmasq's logs, CrowdSec's decisions. They run as root, since they read root's and the add-ons' files and list nftables, WireGuard and btrfs. The filesystem is read-only (`ProtectSystem=strict`), and only these places are writable:

- `/run/swirlgate`, for CrowdSec's CAPI cache and the index of severe Suricata alerts;
- zeekctl's spool, for `zeekctl` as Zeek's own user;
- apt's package cache;
- CrowdSec's database.

There are no new privileges, and kernel tunables, modules, logs and clock are protected. Root's capabilities are cut to
the few these reads use; `CAP_DAC_OVERRIDE` is not among them, so root cannot write a file or directory that is closed
to it. Each verb has one way in: the full helper refuses a read-only verb and this one refuses the rest.

**Console sandbox.** `swirlgate-web.service` runs with:

- no new privileges, no capabilities;
- `ProtectSystem=strict` + `/run` read-only, writable only `/var/lib/swirlgate/console` and the notifications' spool, `/var/lib/swirlgate/notify`;
- private /tmp and devices;
- kernel and cgroup protection;
- AF_INET/AF_INET6/AF_UNIX only;
- `@system-service` syscalls minus `@privileged @resources`;
- `MemoryDenyWriteExecute`.

`systemd-analyze security`: 1.4 (measured on a test box).

**What runs as the `swirlgate` user, and what that user can do.** The console, the notification sender (`swirlgate-notify.service`), the brain watcher (`swirlgate-brain-watch.service`) and the brain wake request (`swirlgate-brain-wake.service`) run as `swirlgate`. Code that runs as that user, whether a bug in the console, a hostile page the console renders wrongly or anything else that gets there, can do what an administrator of the console can do, and more than the console's own pages offer:

- it can write the staged configuration (`/var/lib/swirlgate/console/staged.toml`, which the console owns) and ask the root helper to `apply` it. The helper checks the file like any config, but whatever passes the checks is applied: a firewall rule, a quarantine, a port forward, an SSH key for a login (`[[ssh_key]]`). The confirm window is the only brake, and a person can let it run out;
- it can ask for every other console verb: confirm and roll back, the backup download (every secret on the box, see below), the reboot, the add-on installs, the secrets of the notification channels and the brain's model key, timed actions (`action-add`, `action-extend`, `action-release`) and the brain's pairing;
- it can read what its group may read: `swirlgate.toml`, the console's database (accounts' password hashes, sessions, the audit log) and `/etc/swirlgate/notify`.

It cannot ask the helper for a verb that is not a `console` row of `swirlgate/verbs.py` (`boot`, `addon-keys`, `ai-upgrade`, `wg-psk`, `suricata-source-secret` and the rest stay root-only), and it cannot pass `force` to a timed action: the socket takes `force` only from root, so the owner's protected list (`[actions] protected`) holds against it. The helper cannot tell a request that a person made in the console from one a program made as the same user, so nothing else in the table above is limited by *who* asked, only by *which user* asked.

The sandboxes bound the damage of a bug, not the user: the console unit has no capabilities, a read-only file system but for its own state directory and the notifications' spool, and only network sockets, so an exploited console cannot write `/etc` or load a module directly, and the way to root is the helper's verbs. The notification sender, the brain watcher and the brain wake request have a read-only file system too, each with its own writable paths, the canary reader (`swirlgate-canary.service`, which runs as root, once a minute, over the kernel's log lines for a touch of a decoy; it keeps only fields it parses and rebuilds, with a read-only file system, no network and writable only under `/var/lib/swirlgate`), and the add-on summary unit (which runs as root, once a minute, over logs an attacker on the wire can shape) has the read-only file system of the helper's read-only requests, writable only under `/var/lib/swirlgate`, `/run/swirlgate` and CrowdSec's database. What none of them prevents is the use of the socket: the helper is how the console changes the box.

**What root does in that user's directory.** `/var/lib/swirlgate/console` belongs to the `swirlgate` user, so whatever root finds there is input from that user: a link to a root-only file, a hard link, a file swapped in between two steps. Every root step that reads or writes there follows these rules (`swirlgate/safefs.py`):

- a directory is opened once without following links and checked on the open descriptor; the files in it are opened without following links and accepted only as plain files with one name, owned by root or by that user;
- a new file is made exclusively in the directory it ends in (a name nobody else can have made, no link followed), written, flushed and renamed over its name inside that one directory, which replaces a link standing at the name instead of following it;
- what root restores from, the install-time certificate pair, is kept in `/var/lib/swirlgate/console-keys` (root only), not in the console's directory;
- the staged configuration is the one file root is meant to read there: it is read as text from a plain file of that user's own, and a link in its place is refused, so a parse error can never quote a line of another file;
- the console's database is read (by `swirlgate doctor`, the backup and the quarantine check) only when it is a plain file.

Treat the `swirlgate` user like the administrator account of the console: do not run anything else as it, do not give it a shell or a key, and keep the console on a management network only.

The VM test suite checks this (`tests/vm/bench.sh priv`: who may connect, refused verbs and arguments, no sudo, read-only /etc and /run
in the console's namespace, no caps, exposure under 3.0, apply/rollback through the socket with the
console killed in between, `web_e2e.py`).

## In place: the services that read the network

| Service | Runs as | May hold | Left open, and why |
|---|---|---|---|
| PPPoE (`swirlgate-pppoe.service`, `swirlgate-pppoe@.service`) | `swirlgate-ppp` | `CAP_NET_ADMIN`, `CAP_NET_RAW` | the network (below) |
| DNS and DHCP (`swirlgate-dnsmasq.service`, the policy instances) | `dnsmasq` | net bind, net admin, net raw; set uid and gid to drop from root | |
| Flow export (`swirlgate-netflow.service`) | a user made at each start | `CAP_NET_RAW` | |
| mDNS reflector (`swirlgate-mdns.service`) | `avahi` | chroot, set uid and gid, chown, all given up once started | |
| CrowdSec (drop-in on `crowdsec.service`) | root | `CAP_DAC_READ_SEARCH`, to read logs other users own | writes `/etc/crowdsec`, `/var/lib/crowdsec`, `/var/log` |
| CrowdSec firewall bouncer (drop-in) | root | `CAP_NET_ADMIN` | writes `/var/log` |
| Suricata (`swirlgate-suricata.service`) | `suricata` | `CAP_NET_ADMIN`, `CAP_NET_RAW` | [its own section](#in-place-suricata-runs-without-root) |
| Zeek (`swirlgate-zeek.service`) | `swirlgate-zeek` | `CAP_NET_RAW` | [its own section](#in-place-zeek-without-root) |
| Unbound (`swirlgate-unbound.service`) | `unbound` | nothing | writes `/var/lib/unbound`, where it keeps the root key current. Debian's AppArmor profile confines it as well. It has no control socket, and asks no name server at a private address or at the box's own |
| Node exporter (`swirlgate-node-exporter.service`) | a user made at each start | nothing | IPv4 sockets, and reading what every user may read of `/proc` and `/sys` |
| Swirlgate's exporter (`swirlgate-metrics.service`) | a user made at each start | nothing | IPv4 sockets; writes the time of the last scrape |
| Severe alerts for the brain (`swirlgate-alert-stamp.service`) | `swirlgate-alert-stamp`, in the group `suricata` to read its log | nothing | no network of any kind; writes two numbers in `/run/swirlgate-alert-stamp` ([below](#in-place-root-in-the-add-ons-log-directories)) |

Each also has no new privileges, a system call filter and a read-only system, with the directories it writes to listed in
the unit. The CrowdSec units stay root, and root is trusted by systemd: its private socket and the
system bus do not exist for them, so they cannot ask it for a process without these limits. `swirlgate doctor`
(`sandbox`) reads the running processes and warns when one holds more. A package upgrade restarts these services except
PPPoE, whose restart would drop the uplink: it takes a changed sandbox at the next boot or `systemctl restart`.

Of Zeek, which has no main process, `swirlgate doctor` reads every process. The short root jobs that read the services'
logs are over before it could look; it reads their limits from systemd instead. An upgrade restarts Zeek only when it
still ran as root; otherwise a changed sandbox takes effect at Zeek's next start.

**The Prometheus exporters.** They answer without a password, so what matters is who can ask and what there is to take.
They bind the addresses of the networks in `[metrics]` and no other, and the firewall drops their two ports for
everybody else ahead of every zone. The process that answers for the firewall reads one file of numbers that a root job
(`swirlgate-metrics-snapshot.service`: no capability, no way to reach systemd or the network) writes every 30 seconds, and a
scrape starts nothing on the box.
Neither exporter can read the lease file, the rendered configuration, the doctor's results or the uplinks' state: `/etc/swirlgate`,
`/var/lib/swirlgate` and `/run/swirlgate` do not exist for them, but for the directory with their own addresses and ports. What
the kernel tells every program, its table of neighbours (addresses and MACs, no names) included, is not closed to one that was
taken over.
One address may have eight connections open to the two ports, and swirlgate's exporter reads no more than 16 KB of a request, so
one address cannot fill the 128 MB each of them may use; `allow` keeps out a device that takes many addresses.
[Metrics](../guides/metrics.md) says what is in it.

**PPPoE, what it can reach.** pppd reads what the far end of the line sends, before any firewall. It runs as a
user of its own, `swirlgate-ppp`, not as root. It has a `/run` of its own, empty but for the session's options, the socket
for the log and one directory for notes, and it sees no process but its own. The session's password reaches it as a copy
systemd makes for it; the file itself stays root's. It may write the network switches under `/proc/sys/net`, that directory, and `/var/log/ppp-ipupdown.log` if you
made that file; nothing in `/etc`, `/usr`, `/var` or `/dev`. Of the devices it can open `/dev/ppp` and five harmless ones such as
`/dev/null`: no terminal, so not that of somebody signed in, and no disk.

**PPPoE, what follows a session.** A hook in pppd's sandbox only notes that the session is up, with the DNS servers the
provider gave, or takes the note away. `swirlgate-uplink-dns.service`, outside the sandbox, reads the notes and does the
rest: the servers for the box's DNS and for `/etc/resolv.conf` (put back when the session ends), the restart of the UPnP
engine, and telling chrony. It treats a note as hostile: only a small plain file named after a configured session is
read, and only up to two addresses are taken from it. The hooks of Debian's `ppp` package that wrote `/etc/resolv.conf`
stand aside while swirlgate is installed and come back when it is removed. Debian's chrony hooks stay; inside the sandbox
they find no chrony and end.

**PPPoE, what a compromised pppd can still do.** It has the network and nothing else. It is an ordinary user to the rest of
the box, so root's files are closed to it, a program that trusts root does not take it for root, and systemd does not
listen to the device events it can send. With `CAP_NET_ADMIN` and `CAP_NET_RAW`:

- it can rewrite the firewall and the routes, and sniff and spoof on the networks behind the box;
- it knows its own session's name and password, which it needs to dial. The stored password of another session is closed to it, but
  not what goes over the wire: on another PPPoE uplink of the box it can cut the session and listen to the next login, and a
  provider that asks for PAP is sent the password in the clear. The unit cannot forbid that: PPPoE itself is spoken over
  packet sockets, which see every port;
- it can read what every user of the box can read: `/etc/passwd`, the programs, the settings that are nobody's secret;
- it can lie about its session: say that it is up or down, and name DNS servers of its choice for the box. With several
  sessions it can do so for each of them, as they leave their notes in one directory;
- it can fill the memory `/run` is allowed to use, and write to the log.

Whoever rewrites the firewall can open the box's own services to the internet, and whoever sits on the line sees what passes
unencrypted. A taken-over pppd is still a serious matter; it is not root.

pppd itself insists on being root. Swirlgate starts it with a small filter that answers `0` when pppd or one of its hooks
asks for its user number. That is for pppd's own check only: the kernel and every other program go by the real user.

An upgrade does not restart pppd, so a session started by an older version keeps that version's limits, a pppd that is root
among them, until the session's service is restarted or the box reboots. A redial after a dropped line is made by the same
pppd and changes nothing about that. `swirlgate doctor` (`sandbox`) names such a session.

The package also masks systemd's `debug-shell.service`, a root shell without a password on the ninth console for whoever stands
at the machine: a pppd that ran as root could have started it. That is done once: after
`sudo systemctl unmask debug-shell.service` upgrades leave it alone, and a purge undoes the package's own mask only.

## In place: the UPS services

NUT, the programs behind the [UPS add-on](../guides/ups.md), is made to run its monitor partly as root, so that it can shut
the box down. Swirlgate gives none of its programs root. That includes NUT's client, `upsc`, which reads what another
machine's server sends: when the status pages or `swirlgate doctor` ask the UPS, root runs it as `nut`, with no
capabilities, no new privileges and no input, for four seconds at most, and takes no more than 64 KB of its answer.

| Unit | Runs as | May hold | May reach |
|---|---|---|---|
| `swirlgate-ups-driver.service` | `nut` | nothing | USB devices whose file the package's udev rules give to the group `nut`; no other device, no network |
| `swirlgate-upsd.service` | `nut` | nothing | 127.0.0.1 only |
| `swirlgate-upsmon.service` | `nut` | nothing | the network, for another machine's NUT server |
| `swirlgate-ups-event.service` | `swirlgate`, with the group `nut` | nothing | the events' directory, the notification spool and the network, to ask the UPS; not the root helper's sockets, and no other process |
| `swirlgate-ups-shutdown.service` | root | `CAP_DAC_OVERRIDE`, `CAP_SYS_BOOT` | runs one fixed command, `systemctl poweroff -i`, and reads no input |

- **The shutdown.** The monitor makes a file in its own directory; a path unit sees it and starts the poweroff. That
  the file exists is the whole request.
- **The messages.** The monitor cannot write to the notification spool. It leaves empty files whose names are a time and
  one of a few words, and a program running as the notification sender's user turns the words into fixed messages, with a
  limit an hour for each kind that together leaves the other messages of the box room.
- **The passwords** are files only root can read; systemd copies them into the units' credentials.

**What somebody who has taken over the monitor can do:** switch the box off, send you those messages, and stop
watching the UPS. That is less than what NUT's own root process would hand them, and shutting down is what the monitor
is for. A UPS, or a server that pretends to have one, can also end in a shutdown, after every start of the box if it wants
to: use a NUT server you trust, and see [the way out](../guides/ups.md#a-server-that-keeps-saying-shut-down). A server that
merely keeps its last "shut down" after a power cut does not do that; the monitor is not started on such an answer.

`swirlgate doctor` (`sandbox`) checks all five units.

## In place: the agent on the box

The brain's agent (`swirlagent`, its own package, on the box only while the brain is switched on) runs on the firewall
itself. It is the one program of the box that reads text an attacker chooses (log lines, host names, DNS names, alert
fields), hands it to a model the owner chose, and acts on the answer. Everything it may do to the network is still
decided by the firewall ([below](#what-the-firewall-decides-whatever-the-agent-sends)). This section is about the other
question: **what can the agent's process read, reach, change, use up or pretend to be when it has been taken over, and
what stops each.**

| What | Where | How |
|---|---|---|
| Own user, no capability | `swirlagent.service` | the user `swirlagent`, in no other group; no capabilities, no new privileges, a system call filter, no user namespaces |
| What it sees of the box | the same unit | of `/run` the console's socket for it and systemd's notify socket; of `/var` its own state directory; no `/etc/swirlgate`, `/var/lib/swirlgate`, `/run/swirlgate`, logs, home directories, `/sys`, `/proc` |
| Who it can talk to on the box | the console, `swirlgate/web/serve.py` | one Unix socket, `/run/swirlgate-console/agent.sock`. No TCP to the box at all: not the console's port, not the resolver, not any service on the loopback |
| Who the console takes for the agent | the console | the kernel's word for who connected to that socket (`SO_PEERCRED`: the user `swirlagent`), and the pairing's token. Never an address, never a header |
| Where it may connect | the unit, and `table inet swirlgate` | one address and port: the model's. Written by the box from the running configuration at every apply, in two layers the agent cannot change |
| Its secrets | systemd credentials | the pairing's token and the model's key are files only root reads; systemd hands them to the unit. Neither is in a file of the agent's, a page, a log line or an answer of the console |
| What it may use | the unit | memory, CPU, tasks, open files and the size of a file are capped; it is the first process the kernel ends when memory runs out; its state lives on a file system of its own, 64 MiB |
| Check | `swirlgate doctor` | `sandbox` reads the running agent like the other services; `brain-agent` says whether it runs, is paired and is heard; `brain-model` says what holds the agent to the model's endpoint and what does not |

### Who is calling the console

The console listens on a second socket for the agent alone: a Unix socket in `/run/swirlgate-console`, a directory only
the console's user and root can write. It serves the same `/mcp` and nothing else (every other path is answered 404
there), without TLS: there is no wire.

- **The peer is the kernel's.** When a connection arrives on that socket the console asks the kernel which user opened
  it. Anyone but the user `swirlagent` is disconnected before a byte is read, so no other local user or service can
  hold a connection there, send a token or make the console work.
- **The token is still asked.** A connection from the right user without the pairing's token, or with a wrong one, is
  refused like any bad token. The token ties the caller to the pairing: switching the brain off ends it at once,
  whatever is still running as that user, and a user id handed to another account after a removal opens nothing.
- **A brain token works nowhere else.** On the console's TCP port it is refused from every address, the loopback
  included, so a token that leaked is of no use to another local service or to a device on the network.
- **The address the console sees is the connection's.** The console does not read `X-Forwarded-For` or any other
  header for the caller's address, from any source. (Its web server would otherwise take that header from connections
  that come from the box itself.) This also holds for the sign-in's wait: a local program cannot give itself a new
  address for every try.
- **Nothing from outside is the loopback.** The kernel drops a packet from the network that claims a loopback source
  or destination (`route_localnet` is off, and `swirlgate doctor` checks it; IPv6 has no such switch and always drops
  it), and the ruleset drops it once more ahead of every accept a packet from the network can match.
- **The agent knows the console by the socket's place.** It checks no key and no certificate, because only root and the
  console's user can put a socket in that directory. The console's certificate may change without the agent noticing.

At rest the token is `/etc/swirlgate/brain-agent/token`, root's, mode 0600, in a directory only root enters; the
console's database holds its hash. The agent reads its copy from the unit's credentials, which no other user can read
and which is never written to disk. A member of the group `swirlagent` (for `swirlagent status` without `sudo`) does
not get it. The unit writes no core file, and the agent's processes cannot be read through `/proc` by another
unprivileged user.

### What the agent sees of the box

The firewall holds much that the agent has no business with: every secret under `/etc/swirlgate`, the console's
database and TLS key, the configuration and its history, the root helper's sockets, the journal, the other services'
state. The unit gives the agent a file system in which most of that does not exist:

| Tree | What is there for the agent |
|---|---|
| `/run` | an empty directory with `/run/swirlgate-console` (the socket above, and a counter of failed sign-ins with the time of the last one), systemd's notify socket and the unit's own credentials. No root helper socket, no system bus, no journal socket, no `/run/swirlgate` |
| `/var` | an empty directory with `/var/lib/swirlagent`, the one place it can write |
| `/etc` | read-only, as every local user sees it, without `/etc/swirlgate` and the directories of the add-ons and the VPNs (`crowdsec`, `suricata`, `nut`, `wireguard`, `ppp`, `openvpn`, `swanctl`, `ipsec.d`, `ssh`, `sudoers.d`). The secret files there are closed by their own modes as well; the directories are hidden so that one wrong mode is not readable |
| `/usr`, `/opt` | `/usr` read-only (its own code, Python, the CA certificates); `/opt` not there |
| `/home`, `/root`, `/boot`, `/srv`, `/mnt`, `/media`, `/sys` | not there |
| `/proc` | not there: no process, no kernel table. Even a view of its own processes alone would show the box's neighbours, routes and connections (`/proc/self/net`), because the agent shares the box's network |
| `/tmp`, `/var/tmp`, `/dev/shm` | empty and read-only. These are the places every user of a box can write, in memory or on the system's disk, where a file outlives the process that wrote it; the agent keeps no temporary file |
| `/dev` | only the harmless devices; message queues and shared memory of its own, gone when the unit stops |

It has `AF_INET`, `AF_INET6` and `AF_UNIX` sockets and no netlink, so it cannot list the box's interfaces, routes or
neighbours either. It has no user namespace and no network namespace of its own: it needs the box's network to reach
the model, and what it may reach there is the next part.

This is about what the process can open. What the console **shows** it is another matter: the answers of the tools its
mode's permissions allow. With the permission `config` that is the text of the running configuration and of earlier ones,
with your networks, device names, MAC addresses and user names in it. The passwords, private keys and tokens are in files of their own and in no
answer, and every address in the text is cut to its scheme, host and port, because the rest of one can carry a token
([the groups](../guides/brain-permissions.md#the-groups)).

What this leaves: a Unix socket with an abstract name is not a file, so the file view does not hide it. Nothing
swirlgate ships listens on one; `swirlgate doctor` (`listen`) lists a service that does.

### Where the agent may connect

To the console through the socket above, and to the model. The box knows the model's address from its own
configuration, so the agent asks for nothing and writes nothing that root reads: at every apply the box writes the
agent's way out itself, twice.

| Layer | Where | What it allows |
|---|---|---|
| The unit | `IPAddressDeny=any`, and a drop-in the box writes with the model's address | the model's address. Loopback and the box's other addresses never |
| The ruleset | first rules of `output` in `table inet swirlgate`, on the agent's user | TCP to the model's address and port. Everything else that user sends is rejected, loopback included, whatever the unit file says |

Either one alone holds the agent; the second is there for the day somebody edits the unit. Neither is something the
agent's user can change.

- **A model on the box itself is refused.** `http://127.0.0.1:…`, `localhost` and any address of the box's own are
  the firewall's own services: the console, the resolver, CrowdSec's API, the exporters. A new configuration
  that names one is refused with that reason. One already in effect still loads at boot, at a rollback and at a
  reactivation, so the box comes up; the agent then has no way out, and `swirlgate doctor` (`brain-model`) fails.
  The product ships no model server and the model does not run on the firewall.
- **A model by address** (on your network, or outside it after the warning) is allowed exactly: that address, that
  port.
- **A model by name.** The agent has no DNS: not the box's resolver, not anyone's, so it cannot carry anything out in
  questions for names. The box resolves the one name of the configuration itself, every few minutes, puts the answers
  in a set of the ruleset that only this name feeds, and tells the agent the addresses with the model's settings. The
  agent connects to one of them and checks the certificate against the name. An answer that is a loopback address,
  one of the box's own or not a unicast address is dropped. The unit's layer cannot follow a name's changing
  addresses, so for such a model it allows every address but loopback and link-local; the ruleset is the layer that
  holds it to the answers.
- **A hosted model.** The warning and the confirmation stay. The box can hold the agent to the addresses the model's
  name answers with and to its port. It cannot hold it to *your account* there: behind those addresses a provider or
  a content network serves many customers, and a taken-over agent that holds your key can talk to the same service as
  somebody else, or to another service on the same addresses. `swirlgate doctor` (`brain-model`) and the page Brain → Model
  say so in these words.
- **Nothing the model says is fetched.** The agent opens two kinds of connections, both to places from the
  configuration. No tool result, model answer or redirect becomes an address it opens: redirects are not followed,
  and no proxy from the environment is used.

### The model's key

The key is `/etc/swirlgate/brain-model.secret`, root's, mode 0600. systemd copies it into the agent unit's credentials
when the unit starts; storing or removing a key restarts a running agent. `brain_config` carries the model's settings
without it, so the key is in no answer of the console at all, and the console's user cannot read the file. It is in the
[backup](../guides/backup.md) with the rest of `/etc/swirlgate`; the pairing's token is not.

### What the agent may use

| Limit | Value | Why |
|---|---|---|
| Memory | soft 192 MiB, hard 256 MiB, no swap | its code loaded is about 40 MiB; the largest things it holds are a model's answer (8 MiB at most) and its incident book. Measured on a test machine through attacks, defense and reports with a scripted model: at most 37 MiB, so the limits are there for an agent gone wrong or an unusually large answer |
| When memory runs out | the agent first | its processes carry the highest score for the kernel's choice of what to end; the packet path, the IPS, DNS and the console come after it |
| CPU | half a core, at a fifth of a service's weight, niced | a looping agent cannot starve the IPS, which stands in the packet path |
| Tasks, open files | 64, 256 | it runs a handful of threads and opens a few connections |
| Disk | a file system of its own, 64 MiB, 2048 files | `/var/lib/swirlagent` is a file of fixed size mounted there, and its 64 MiB are taken from the disk when it is made. Full means the agent's own writes fail; the disk the firewall logs to is not touched. One file can be 16 MiB at most. It is mounted after the box's own file systems are there, so no step of the boot waits for it |
| I/O | a fifth of a service's weight | |

### What still runs as root for the agent

No unit and no timer of the box reads a file the agent's user can write: the box writes the agent's way out from its own
configuration, and nothing the agent asks for. What remains is a person's own `sudo swirlagent status` or `checkup`: those
commands give up root for the agent's user before they open anything in its directory.

### How the package gets on the box

Switching the brain on makes the root helper install `swirlagent` and nothing the console names: the package's name is
fixed in the add-on's manifest, and it comes from the source the box already takes `swirlgate` from, at the version
that source has, checked against the same archive key as an update. A box with no such source is refused, and so is one
where any source that does not offer `swirlgate` offers a package of that name: apt could take that one. Later versions
arrive with the box's updates like those of any package. The firewall and the agent need not have the same version, and
no limit of the firewall depends on the agent's.
The package's install scripts make the user, when the firewall's package has not, and the state directory. They add no
package source, no key and no sudo rule, and enable nothing. The state file system is made when the agent first starts.

### The machine the model runs on

It is a device like any other. The brain can isolate it, and nothing spares it: if it could not, whoever took that
machine over would be safe from the brain while feeding it answers. An isolated or blocked device is cut off from the
box as well, so the agent's own connection to the model ends with the isolation, and the agent goes on by its rules
without a model, as `fallback` says. A model's answer is a claim like a host name is: it can talk the agent out of an
action only where the rules leave the choice to it, and it cannot widen any limit below.

### What the firewall decides, whatever the agent sends

None of this replaces the firewall's own limits, which are checked in the engine for every call: the tools that exist
for the brain's mode, the bounds of every argument, the protected devices, the count of actions an hour, the lifetime
of each. The agent cannot change the configuration, the management access or its own grants.

**Compared with an agent on a machine of its own**, said plainly:

- *Weaker.* A break-out of the agent's sandbox lands on the firewall, not on another machine. The sandbox, the
  kernel's hardening under the services and the firewall's updates are what stand between a taken-over agent and the
  box; a kernel flaw that an unprivileged local process can use is now enough. The agent also shares the box's memory,
  CPU and disk, within the limits above.
- *Stronger.* The agent's way out is written by the firewall from its own configuration and enforced on the firewall,
  for a model by name too. There is no link whose address can be spoofed and no pairing code to intercept. The agent
  has no operating system of its own to keep patched and no SSH to guard. The model's key and the token never cross a
  network.

What this does not cover:

- A flaw in the kernel or in systemd that lets an unprivileged process out of its sandbox.
- A hosted model's provider, and what the agent can send there (above).
- The agent's own state: a taken-over agent can forge or delete its incident book and its reports' drafts, and can stop
  reporting. The firewall notices silence, not lies.
- Snapshots: on btrfs a snapshot of the system keeps the state file's old blocks, so each one can come to hold up to
  64 MiB more of the disk as the agent writes on.
- Time and memory inside its limits: it can use all of its half core and its 256 MiB for as long as it runs.

The VM test suite checks this from inside the agent's own unit (`tests/vm/bench.sh agent-sandbox`): each secret by
name, the root helper's sockets, every loopback port, an address that is not the model's over IPv4 and IPv6, writing
outside the state directory, another local user with the agent's token, a memory and a CPU hog, and a full state
directory.

## In place: the system under the services

What a process that breaks into one of the services above looks for next is a way to root through the kernel or the
system around it. These settings close the usual ones. They cost nothing while the box runs.

### User namespaces only for root

`kernel.unprivileged_userns_clone = 0`. Inside a user namespace of its own, an unprivileged process holds every
capability, and so reaches kernel code (nftables, traffic control, mounts) that otherwise takes root. Root keeps the
ability: systemd builds sandboxes with it. On a kernel without this Debian setting, `swirlgate doctor` (`sysctl`) says
"not available on this kernel".

**An upgrade turns them off on a running box, at once.** Rootless Podman or Docker, Flatpak and browsers that sandbox
themselves this way stop working for ordinary users until you override the setting. To do that, put
`kernel.unprivileged_userns_clone = 1` in `/etc/sysctl.d/99-local.conf` and run `sudo sysctl --system`; later upgrades
keep your value. `swirlgate doctor` (`sysctl`) then warns and names the setting. Accept that warning
(`sudo swirlgate doctor accept sysctl`, or the console's Health page) and it stays on the list, marked as accepted. The
same goes for io_uring, below. The other settings in the file are different: one that is overridden is a failure and
cannot be accepted.

### No io_uring

`kernel.io_uring_disabled = 2`: the system calls of io_uring fail for every process, root's too. It is a second way into
much of the kernel, with a long list of privilege escalations, and what is asked through it is not seen by a unit's
system call filter. Nothing swirlgate or its add-ons run needs it. Programs built on libuv ask for it when they start
and go on without it when they are refused: the console's web server, `dig`, Node.js. A kernel older than 6.6 does not
have the setting, and the doctor says so.

**An upgrade turns it off on a running box, at once.** A program that already has a ring keeps it until it is restarted.
If a database or a virtual machine of your own needs io_uring, put `kernel.io_uring_disabled = 0` in
`/etc/sysctl.d/99-local.conf` and run `sudo sysctl --system`; the doctor's warning can be accepted as above.

### Data directories nothing runs from

| Mount | Options | Set by |
|---|---|---|
| `/var/log`, `/var/lib/swirlgate` (the installer's btrfs subvolumes) | `nosuid,nodev,noexec` | `/etc/fstab`: the installer, or an upgrade on an older box |
| `/dev/shm` | the same | `swirlgate-shm.service`, at each boot |
| the add-ons' log directories in memory (`[system] logs`) | the same | Swirlgate, when it mounts them |

An upgrade changes `/etc/fstab` once, and only the lines that are still exactly what the installer wrote; the file as it
was is kept in `/etc/fstab.before-swirlgate`. `/etc/fstab.swirlgate-done` says that it was done: put your old lines back
and later upgrades leave them alone. An upgrade that could not finish (a full disk, a power cut) is repeated by the next
one. A line you edited stays as it is, and so does a `/var/log` that is not the
installer's subvolume. `swirlgate doctor` (`mounts`) says which option is missing where. Purging the
package leaves the options, the copy and the marker in place: they do no harm without it.

Two places are left as Debian has them:

- **`/tmp` may run programs.** An install script of a package may write a helper there and run it. Where that is
  refused the package stays half-configured, and every later update run fails, the nightly security updates too. Swirlgate
  cannot know which packages an owner adds. The sandboxed services each have a private `/tmp`.
- **`/.snapshots`** can be entered by root only, so the options would keep nobody out.

### Kernel modules that are refused

The kernel loads a protocol or a filesystem when any user asks for it. `/usr/lib/modprobe.d/swirlgate.conf` makes that
request fail for families a router has no use for and that have a history of privilege escalations:

- protocols: DCCP, SCTP, RDS, TIPC, AX.25, NET/ROM, ROSE, AppleTalk (with its SNAP and 802.2 helpers), CAN,
  IEEE 802.15.4 sockets, the HDLC line discipline;
- filesystems: freevxfs, jffs2, HFS, HFS+, UDF;
- ATM only when a user's socket asks for it: DSL modems on USB or a PCI card need the module and still load it.

Not refused, because a box may need them: USB storage, Bluetooth, Thunderbolt (network adapters), FireWire, squashfs and
ISO 9660 (rescue media), FAT (the EFI partition). The firewall's rules are not affected: what nftables knows of SCTP and
DCCP packets does not use the refused modules.

To have one back, copy the file to `/etc/modprobe.d/swirlgate.conf` and take its line out there: a file of the same name
in `/etc` replaces the packaged one. `swirlgate doctor` (`modules`) warns when a refused module is loaded.

### No new kernel module after boot

Off by default: **System → General → Lock the kernel's modules once the box is up**, or `[system] module_lock = true`.

With it on, the kernel loads no further module until the next reboot (`kernel.modules_disabled=1`), whoever asks. An
intruder who became root cannot hide in the kernel with a module of their own, and a bug in a module that was never loaded
cannot be reached. Switch it on when the hardware has its final shape.

`swirlgate-module-lock.service` closes the lock, at each boot after the network and the add-ons are up, and at an apply
that switches the setting on. First it loads every module swirlgate can ask for, whatever your configuration uses today
(`/run/swirlgate/module-lock` lists them): a VLAN, a tunnel, PPPoE, SQM, an add-on or a backup disk that you set up
later works without a reboot. A module this kernel does not have is skipped; the unit's journal names it. If the modules of the running
kernel are gone from the disk, the lock stays open and the unit fails.

What stops working:

- **a device of a new kind that is plugged in later**: a network card, a USB adapter or a modem whose driver was not
  loaded at boot;
- **software of your own that asks for another module**, if it starts for the first time after the lock has closed: a container
  engine, another filesystem, another VPN.

To add a card: switch the lock off, apply, shut the box down, put the card in, start, and switch the lock on again when it
works. **Switching it off does not open it**: the kernel stays locked until the next reboot. The same holds for a change
that switched the lock on and was rolled back. The General page and `swirlgate doctor` (`module-lock`) say what the
kernel does now.

The lock does not stop someone who is root from restarting the box with the setting off.

### No cron on a new install

The installer removes `cron`. Swirlgate's jobs are systemd timers, and so are Debian's: what is left in
`/etc/cron.d` and `/etc/cron.daily` (apt, dpkg, e2scrub, logrotate, man-db) does nothing where systemd runs. If you want cron,
`sudo apt install cron` brings it back and swirlgate leaves it alone. An upgrade does not remove or stop it on an older
box; `swirlgate doctor` (`cron`) says when it runs, which is no warning. Where it does not run, the doctor warns about any
job file in `/etc/cron.d` and the like that has no systemd timer: such a job would never run and nothing else would say so.

### What the installer takes off

On a new install only; an upgrade removes nothing from a running box.

- Packages nothing on the box uses: `os-prober` (it mounts every filesystem it finds, as root, whenever the boot menu is
  written), the installer's own helpers, `ifupdown` and `dhcpcd-base` (systemd-networkd runs the ports).
- The setuid bit of `chfn`, `chsh`, `newgrp`, `gpasswd`, `ssh-keysign` and `pppd`: a bug in a setuid program is a way
  from any account to root. The box dials PPPoE without it, because systemd gives `pppd` the two capabilities it needs. `su`, `sudo`,
  `passwd`, `mount` and `umount` keep theirs. The change is a `dpkg-statoverride`, so package upgrades keep it. To undo
  one: `sudo dpkg-statoverride --remove <file>`, then `sudo apt reinstall <package>`.

## In place: backup download

| What | Where | Notes |
|---|---|---|
| Backup download from the console | System → Maintenance → Backup, `POST /backup/download` | the one console answer that carries every secret on the box; admins only, password asked again |

**Backup download from the console.** The page is `swirlgate/web/pages_backup.py`. The root verb is `backup-download` (`swirlgate/verbs.py`, `swirlgate/backup.py`). It is the one console answer that carries every secret on the box: WireGuard private keys, the PPPoE password, the console's accounts, notification tokens, the brain's model key.

A request must pass these checks:

- admins only; POST only;
- the CSRF token and the origin check;
- the admin's own password asked again, with its own wrong-password counter (per address, the same growing wait as the sign-in, [below](#in-place-the-sign-ins-growing-wait); a slot is taken before the check so parallel requests cannot get past it; a wrong one also writes the `login failed` journal line CrowdSec reads).

A signed-in request that is refused leaves an audit row (`backup.download`, `backup.download.refused`: the file name and size or the reason, never the bytes or the password). A request without a session is redirected to the sign-in and leaves none, and a `GET` is answered 405 without a row. The answer carries `Cache-Control: no-store` and the console's usual security headers.

The verb takes no argument, so nothing the caller sends picks a path. The full helper builds the archive in memory (no temporary file: nothing to clean up if the browser aborts or the run fails), at most 5 MiB, in the one JSON line the socket allows. The read-only socket refuses it (it is not a read verb) and no MCP tool offers it.

**What the password does not do:** it protects against a stolen session cookie and a cross-site request. It does not protect against code running as the `swirlgate` user: the console, the notification sender and the brain-watch service run as that user and can ask the helper for the archive. That user can also read `/etc/swirlgate/notify` (mode 750, group `swirlgate`), `swirlgate.toml` (0640, group `swirlgate`) and the feeds' credentials under `/etc/swirlgate/sources` (0640, the same group), but not the other secret files (the DNS API tokens of ACME and of dynamic DNS are root-only, mode 0600; the updater gets its token from systemd as a unit credential).

The unit tests check each of these (`tests/test_backup_download.py`).

## In place: backup targets

With `[backup] target` the box mounts a USB disk or an NFS share itself. The disk is somebody else's filesystem and the share
somebody else's server, and root writes there.

| What | Where | How |
|---|---|---|
| Only for the backup | `swirlgate-backup.service` | the target is mounted in the unit's own mount namespace: no other process sees it, and it goes with the unit, also after a crash |
| Sandbox | the same unit | a read-only file system, no network, no devices, three capabilities. The place in use adds what it needs and no more: one directory; or `CAP_SYS_ADMIN` and the mount calls, with the block devices (USB) or the network (NFS) |
| Three filesystems | `swirlgate/backup_target.py` | ext4, vfat, exfat, named to the kernel and never guessed. Nothing is mounted because it was plugged in |
| Mount options | the same file | `nosuid,nodev,noexec`; USB also `nosymfollow`, and an error makes the disk read-only (a disk can ask for a kernel panic instead); NFS gives up after about a minute |
| Writing and deleting | the same file, `swirlgate/safefs.py` | through the open directory, no link followed. The archive is flushed under a random name and then renamed. Only regular files with this box's own archive name are deleted, the newest never |
| The NFS client | the `nfs-client` add-on | version 4.1 only, one connection that the box makes: 4.0 would open a port on the box for the server's calls; rpcbind and statd, which would listen, are masked before the install. An rpcbind of the owner's that is enabled or running is not masked: the install is refused, and the doctor names it |
| Check | `swirlgate doctor` | `backup`, and `sandbox` for the unit |

What this does not cover:

- **A filesystem made to attack the kernel.** The kernel's drivers read the disk's structures before anything here can look
  at them, and they are not written to withstand a hostile image. Whoever can swap the backup disk for a prepared one with the same
  UUID can try. The UUID is a name, not a proof. A malicious NFS server is in the same position towards the kernel's NFS client.
- **What an NFS server can start or make the box reach.** When the server gives a file's owner as a name and not as a
  number, the kernel starts `nfsidmap` as root with that text: the kernel starts it, so none of the unit's limits apply to it.
  And a server can answer that a folder is on another server; the kernel then connects to that one before
  swirlgate sees that the folder is a mount of its own and refuses it. Choose a server you would trust with both.
- **Who reads the archive.** It is not encrypted, on the disk or on the way to the server.
- **The archives themselves.** Whoever has the disk or the server can delete or replace them. Restore only an archive you
  trust: it is unpacked as root.
- **Code running in the unit.** `CAP_SYS_ADMIN` can undo the read-only file system. The sandbox bounds mistakes and
  leaves an attacker inside this unit close to root. The unit runs for seconds a night and reads nothing from the target but names.

## In place: Health page and SSH keys

| What | Where | Notes |
|---|---|---|
| Health page | console, Status → Health | `swirlgate doctor`'s checks through the read-only root verb `doctor`; viewers see it too |
| SSH keys from the console (System → SSH keys) | `[[ssh_key]] user/key` → `/run/swirlgate/ssh/<user>.keys` | staged and applied like any section, with a confirm window |
| Check | `swirlgate doctor` | `ssh-keys`: sshd really reads swirlgate's files (`sshd -T`), and the keys' users exist |

**Health page.** The page is `swirlgate/web/pages_health.py`. `doctor` is a read-only verb the console may ask for. The page runs it each time it is opened. The Overview's line at the top uses a kept answer, renewed in the background when it is a minute old, so its reload every ten seconds does not start a root unit each time.

**SSH keys from the console.** The code is `swirlgate/modules/ssh_keys.py`. sshd reads the keys through `/etc/ssh/sshd_config.d/09-swirlgate-keys.conf`, next to `~/.ssh/authorized_keys`. The section is staged and applied like any section (confirm window: removing the key you use is undone unless confirmed).

`swirlgate/sshkeys.py` checks each key: one line, no options, ed25519 / ECDSA / FIDO / RSA ≥ 3072, blob type must match, no root. Users offered are people's accounts (uid 1000-59999 with a shell). A console admin who adds a key gives it a shell: the page says so, and it is in the audit log and the history.

The VM test suite checks this (`tests/vm/bench.sh sshkeys`: a key applied logs in as a real user, doctor and the console's verb agree,
removing the section locks it out again).

## In place: accepted warnings

A warning that is a known state of this box (a passwordless sudo rule on a development machine, a port left open on
purpose) can be accepted, so that neither the console nor `swirlgate doctor` presents it as something to act on, and it
is not hidden.

| What | Where | Notes |
|---|---|---|
| The list | `/var/lib/swirlgate/accepted-warnings.json` | root's, 0640; not the configuration. Check, finding key, who, when, why, and the text accepted |
| In the console | Status → Health | **Accept** (with a reason) on a warning, **Withdraw** on an accepted one; admins only; the root verbs `doctor-accept` and `doctor-withdraw` |
| On the box | `sudo swirlgate doctor accept CHECK [--reason TEXT]`, `sudo swirlgate doctor withdraw CHECK` | the same refusals and audit rows as the console |
| Audit | `doctor.accept`, `doctor.withdraw`, `doctor.accept.lapsed` | the check's name and the reason; the actor is the signed-in name, or `root` |

**Text from the console.** The root helper cuts the names and reasons it takes from the console (the actor of an audit row, the person who accepted a warning) to printable characters and a fixed length, so a compromised console cannot put escape sequences into the audit log or onto the terminal of whoever runs `swirlgate doctor`; the doctor prints stored names through the cleaner the brain's reports use. An acceptance must name the finding it accepts: the console and `swirlgate doctor accept` send the key of the warning they just read, and a request without one is refused.

**The same warning.** A warning is the same warning when its check and its *finding key* are the same. The key is what
the check found, not how it says so: the sudoers entries of `sudo`, the unexpected sockets of `listen`; a check that
does not state one is identified by a digest of its detail line. The advice (the fix) is never part of it. When the
finding changes (another rule, another port), the key changes and the warning is a warning again, with nothing to
undo. The hourly watch drops an acceptance whose finding is gone (the check is ok, or finds something else), so a
finding that returns later has to be accepted again; a check that was skipped says nothing and keeps its acceptance.

**What can be accepted.** Only a warning that is on screen now. A failing check never can: the root verb and the
command refuse it, and a list that names one is read as if it did not. A check that is ok or skipped has nothing to
accept.

**What it changes.** `swirlgate doctor` prints `ACCEPT` instead of `WARN`, with who accepted it and when, and without
the advice; the Health page says *Accepted* in grey with the same. The check's **level stays `warn`** in
`swirlgate doctor --json` and in the answer of the `doctor` MCP tool, which gain two fields, `key` and `accepted`
(`null`, or `by`, `at` and `reason`): everything that reads levels, the brain included, sees the same warning it saw
before and can read the acceptance next to it. The exit code of `swirlgate doctor` is 1 when a check fails and 0
otherwise, whether or not a warning is accepted. Nothing here changes what the hourly watch tells: it tells failures,
and no failure can be accepted.

Nothing changes on an upgrade: there is no list until the first acceptance, and `doctor` prints what it
printed, with the two new JSON fields.

## In place: the sign-in's growing wait

| What | Where | Value |
|---|---|---|
| Wrong passwords from one address | console: `/login`, own password change, backup download | five tries, then a wait that grows: 1, 2, 5, 15 and then 30 minutes for every round after that |

**The wait.** An address may make five wrong tries (the sign-in form, the own-password form and the backup download each count apart). The fifth starts a wait: the address is refused with `429 Too Many Requests` and a `Retry-After` header, and nothing it sends is checked, not even the right password. When the wait ends it has five more tries, and the next round waits longer: 1 minute after the first round, then 2, 5, 15 and 30; the last step repeats. The page says the wait in whole minutes and nothing else. The ladder starts again after two hours without a wrong try from that address, or when a correct password follows wrong tries made for that same account name (a correct password for another account does not count: a valid low-privilege account must not reset the guesses made at the administrator's).

**What it buys.** Five tries a minute were about 7,200 guesses a day from one address. The ladder allows about 260 in the first day and 240 a day after that, from each address, which is about thirty times fewer. A person who mistypes a password a few times never meets it.

**No account is ever locked.** The count belongs to the source address and the form, never to the account name: a guesser at another address cannot make the administrator wait, and the administrator signing in from their own address is not affected by what happens elsewhere. The cost is the other way round: an address that sits in a wait is refused for everyone behind it. An IPv6 address counts as its /64, because one host can use any address of its prefix.

**Behind a reverse proxy.** The console counts the address of the connection it sees. A proxy in front of it makes every visitor share one address, so one person's five wrong tries make the whole proxy wait, up to 30 minutes. Keep the console off a shared address, or clear the wait from a shell (below).

**Getting back in from a shell.** The waits are kept in the console's database, so a restart does not clear them. On the box:

```
sudo swirlgate signin-wait                 # the addresses that are waiting, their round and the seconds left
sudo swirlgate signin-wait clear           # let every address in again
sudo swirlgate signin-wait clear 192.0.2.7 # one address (an IPv6 address stands for its /64)
```

The change is in effect at once. `sudo swirlgate reset-password <user>` is the way back when the password itself is lost.

**How it is kept.** The tries of the running minute are in memory, for at most 4096 addresses (the one longest without a try goes first). The waits are one row per address and form in the console's database (`signin_wait`), at most 512 rows: rows quiet for two hours go, and when addresses are rotated to fill the table the rows nearest to their end go first, never the row of the address that has just filled its burst. While the box has not rebooted the wait is counted on the monotonic clock, so a wall clock stepped in either direction changes nothing; after a reboot the wall clock is all there is, and the wait it gives is held between zero and the wait's own length. The journal line CrowdSec reads (`login failed|throttled src=... user=...`) is unchanged: every refused try still writes `login throttled`. A wrong password writes `login failed` there each time as well; in the audit trail at most 60 a minute have a row of their own (`login.fail`), all sources together, the last 30 of them kept for sources without a row in that minute, and the rest are counted in one `login.fail.more` row, so that many sources cannot fill the table.

## In place: what a client learns before it signs in

| What | Where | How |
|---|---|---|
| The documentation needs a sign-in | console, `/docs/...` | any signed-in user, a viewer too; anyone else is sent to the sign-in and, after it, to the page they asked for. `[console] docs_public = true` takes the sign-in away again |
| No version on the sign-in and setup pages | console footer | the version shows only to a signed-in user |
| `/healthz` says `{"ok":true}` | console | no version; the console's upgrade page does not read it |
| No `server: uvicorn` header | `swirlgate-web.service` | `--no-server-header` |
| No package version in the SSH greeting | `10-swirlgate.conf` | `DebianBanner no`; `swirlgate doctor` checks it |
| One address cannot fill sshd's waiting room | `10-swirlgate.conf` | `PerSourceMaxStartups 5`: sshd drops new connections from everyone at ten that have not signed in, so one address gets five. Many addresses together can still fill it (`MaxStartups 10:30:100`, sshd's default): with twenty LAN addresses holding five connections each, most new SSH sign-ins are refused for as long as they hold them, 30 s a time (`LoginGraceTime 30`). Sessions that are signed in and the console are not affected |

**The documentation.** The pages under `/docs` are the same text as [swirlgate.org/docs](https://swirlgate.org/docs/), but the release notes among them name the exact version, so a stranger who can reach the console could look up the known problems of that version. A request without a session is answered with a redirect to `/login` and nothing from the documentation; the sign-in then lands on the page that was asked for (only a path under `/docs` is accepted there, never another address). A session is the only key: an MCP token and the brain's token open their own routes and nothing here. Before the first account exists nobody can sign in, so the setup and sign-in pages link to the public copy. The pages' own scripts and styles keep their hash-based policy (`tools/docs_csp.py`). An owner who wants the manual readable from any machine that reaches the console sets `docs_public = true` under `[console]` ([Configuration](../reference/configuration.md)).

## In place: the request-body guard

| What | Where | How |
|---|---|---|
| Request-body guard | console, in front of every route (`swirlgate/web/bodyguard.py`) | refuses bodies and paths the console never sends; covers four python-multipart CVEs |

**Request-body guard.** The console parses forms before anyone signs in (`/login`), with Debian's python-multipart, which has open CVEs in trixie. The guard refuses what the console never sends:

- a `multipart/*` body (no page uploads a file) → 415;
- a raw `;` in a form body (a browser writes `%3B`; the parser takes `;` for a separator and, without `&`, searches the rest of the body for every field) → 400;
- a body over 1 MiB or a Content-Length that is not a number → 413 / 400;
- a Content-Type that is not `type/subtype`, alone or followed by `;` and parameters, in printable ASCII, or that comes twice → 400. The parser reads the header its own way (a Latin-1 space such as `0xA0` in front of the type, or `type=; x=y`, is still that type to it), so the guard lets through only the one shape in which the two agree;
- a NUL in the path (`%00`) on any method → 400, before the route or the `/static` and `/docs` file mounts see it (they would answer 500 and log a traceback).

The routes keep their own smaller limits (`/mcp` 64 KiB, `/brain/*` 4 KiB). The guard covers CVE-2026-40347, CVE-2026-42561, CVE-2026-53538 and CVE-2026-53539 whatever the installed python-multipart.

The VM test suite checks this (`tests/vm/bench.sh priv`: the guard against the running console: 415, 400, 413, and a normal sign-in form).

## In place: several uplinks (Multi-WAN)

With `[multiwan]` one more service runs, `swirlgate-multiwan.service`, and it is the one place that changes routes, rules and
a table of its own. It is off without the section (its condition is the rendered settings file). What it is allowed, and
what bounds it:

| What it does | The bound |
|---|---|
| Changes routes, `ip rule` entries and its own nft table | `CAP_NET_ADMIN` and `CAP_NET_RAW` only (the second for the probe's ICMP socket); no other capability, `NoNewPrivileges`, a read-only file system but for `/run/swirlgate` and the notification spool, IPv4, netlink and local sockets as its only address families |
| Touches the firewall | It never edits `table inet swirlgate`; its own `table ip swirlgate_multiwan` carries marks and counters and takes no packet in or out of the box. The reverse-path check in the firewall's table looks the route back up with the connection's mark |
| Sends packets of its own | One ICMP echo to each configured target per uplink per interval (a TCP handshake to port 443 for a target that does not answer the echo, inside the same 1.5 s round); nothing else, bound to one uplink's device, never forwarded |
| Trusts what it reads | Its settings come from the one rendered file; a probe's answer is checked for the target's address, the identifier and the sequence number before it counts, and a failure of any kind counts as no answer |
| Ends connections | Only those marked with the uplink that went down, with `conntrack -D --mark`, once per transition |
| Leaves state behind | A restart for an apply keeps the kernel's marks and routes until it has rewritten them; removing the section removes its table, its rules (priorities 100 to 399) and the main-table defaults it wrote (`proto 250`) |

What stays open: a provider that answers the probe's targets while carrying nothing else (a captive line) looks healthy; the
probe says the line is reachable, not that it is fast.

## In place: port mapping (UPnP, NAT-PMP, PCP)

With `[upnp]` on, any device on a listed network can open a port to itself from the internet without anyone
confirming it. It is off unless the section exists: the engine (`miniupnpd-nftables`) is installed with swirlgate,
but Debian's own `miniupnpd.service` is masked and swirlgate's unit stays down until `[upnp]` is applied, so a box
that never uses it has nothing listening for it. This is what the section lets a device do, and what bounds it.

| What a device can do | The bound |
|---|---|
| Open a port to itself | Only its own address (secure mode); only the external ports in `ports`, nothing below 1024; never a port the box serves (denied ahead of the range), and a range that overlaps a forward, a rule, a VPN port of yours is refused when the config is checked |
| Ask from another network, or from the internet | Not answered: the engine listens on the listed networks' addresses only, and the firewall refuses its ports (TCP 5000, UDP 1900 and 5351) on every other interface before any zone is asked |
| Reach the box through the engine | The engine's ports open to the listed networks only; the engine runs with the capabilities for nftables and multicast and no others, a read-only file system but for `/run/swirlgate` and its own lease directory (root only), and IPv4, netlink and the log socket as its only sockets |
| Change the rule set | Only the three chains made for the engine; the rule set's own rules and sets are not reachable from it, and its accept rules are reached only by connections that came in on the uplink and were translated |
| Keep a mapping for ever | A UPnP mapping lasts at most seven days, a PCP mapping at most `max_lifetime`; NAT-PMP has no limit in the engine, and the console lists the time left. The engine's lease file survives a reboot, so a mapping comes back with the time it had left, and only if the running config still allows it; a backup does not carry it |
| Write text into the console | The description it sends is cut to a short printable line and escaped, wherever it is shown |

What stays open: the program behind a mapped port is the device's own and nothing here inspects it, a device on a listed
network can map any allowed port, and the mappings are rules in the firewall that no one at the console approved. The
`upnp` check of `swirlgate doctor` is a warning for as long as the section is on, and counts the mappings; the
`upnp-engine` check says when the engine is down or the uplink's address is not a public one.

## In place: Suricata runs without root

Suricata reads every packet that crosses the box, and in ips mode it stands on the forwarding path. A bug in one of
its parsers therefore should not hand out root.

| What | Where | How |
|---|---|---|
| Own user | `swirlgate-suricata.service` | runs as `suricata` with `CAP_NET_RAW` (the capture sockets) and `CAP_NET_ADMIN` (the queues, the interfaces' offloading) and no way to gain more. Both are in both modes; ips alone would need only the second |
| Sandbox | the same unit | the file system is read-only except `/var/log/suricata` and the command socket's directory; no `/home`, devices, kernel settings or modules; only the socket families capture needs; a system call filter |
| Rule updater | `swirlgate-suricata-update.service` | the same user with no capability; writes `/var/lib/suricata` only. One line runs as root: asking systemd to reload the engine |
| Source codes | `/var/lib/suricata/update` | where `suricata-update` keeps a paid source's code: 0750, and not visible inside the engine's sandbox |
| Preparation | `swirlgate-suricata-prep.service` | root, before each start: makes the user and gives it its files. `/var/log/suricata` and `/var/lib/suricata` may themselves be links (another disk). A link below them is not followed, and an `update` that is a link is left as it is: its target then has to be given to `suricata`, and to the updater with a `ReadWritePaths=` drop-in |

`apply` tests the configuration with `suricata -T` as the same user, with no capability and a log directory of its own: a
rule can make the test write a file, and that user's updater writes the rules. A pipe or a device in place of the
ruleset is refused at once, with the command that puts a new ruleset there.

What this does not cover:

- A taken-over Suricata holds `CAP_NET_ADMIN` and `CAP_NET_RAW`: it can change the firewall, the routes and the
  interfaces, and capture and inject packets. In ips mode it also decides which packets pass.
- It can forge or delete its own logs ([below](#in-place-root-in-the-add-ons-log-directories)).
- The engine and the updater share one user, so a taken-over engine could reach the updater's files through `/proc`
  while an update is running.
- Whoever controls a rule source, or the updater, controls the rules: they can blind Suricata, and in ips mode block
  traffic. A rule that names a pipe as a data file keeps the test waiting; an apply then ends at its time limit (two
  minutes from the console, about six from a shell) and changes nothing.
- `MemoryDenyWriteExecute` is off for the engine, because the regex compiler of Suricata needs memory that is both
  writable and executable.

## In place: Zeek without root

Zeek reads every packet of the watched networks and runs its protocol analyzers on it, so a flaw in one of them is
reached by anyone who can send traffic there. Every process of the cluster (logger, manager, proxy, workers and the
shell wrappers around them) runs as the user `swirlgate-zeek`.

| What | How | Notes |
|---|---|---|
| No root | `swirlgate-zeek.service`: `User=swirlgate-zeek`, `CAP_NET_RAW` as the only capability, `NoNewPrivileges` | capture needs nothing else. The capability belongs to the unit, so logger, manager and proxy hold it as the workers do |
| Sandbox | the same unit | filesystem read-only but for `/opt/zeek/spool` and `/opt/zeek/logs`, private /tmp and devices, kernel, cgroup, clock and host name protected, `@system-service` system calls without `@privileged`, no writable-and-executable memory, only packet, IP, Unix and netlink sockets. `systemd-analyze security`: 1.9 (9.6 without it), measured on a test box |
| Nothing of its own to rewrite | ownership | `bin`, `lib`, `share` and `etc` stay root's. The user is deliberately not in the group `zeek` that the Zeek packages give write access to `etc` and the site scripts |
| The directories it writes | `swirlgate-zeek-prepare.service`, before every start | makes the user and hands `spool` and `logs` to it: after an upgrade of swirlgate or of Zeek's packages, and on a fresh RAM-backed mount. When it fails and Zeek cannot write there, Zeek's start fails too; systemd tries both again every 30 seconds, until three starts have failed. After that `swirlgate doctor` names the command that starts it. Where the user and the directories are already right, Zeek starts all the same |
| zeekctl runs as Zeek's user | the unit, `swirlgate-priv zeek-status`, `swirlgate doctor` | its shell helpers source a file in the spool, which that user writes. The status read also gets no capabilities, no new privileges, no input and no terminal. Only while the user does not exist (Zeek installed by an earlier release and not started since, the spool still root's) does it run as root |
| The vendor's postinst as root | the prepare script, before every start and before every apt package run | Zeek's packages change the mode of `spool/tmp` by name; a link put there is replaced by a directory first |

What this does not cover:

- A taken-over Zeek can still capture and inject packets on the box's interfaces (that is what `CAP_NET_RAW`
  is), and can forge or delete Zeek's own logs ([below](#in-place-root-in-the-add-ons-log-directories)).
- The status read runs what the spool holds as `swirlgate-zeek` outside the Zeek unit's sandbox: without
  capabilities, but without that unit's system-call filter and, from a shell, without its read-only filesystem.
- A link planted at `spool/tmp` while a package run is already under way, or before a `dpkg -i` by hand, is
  followed by the vendor's postinst. It changes a directory's group and mode and gives nobody new rights.

## In place: root in the add-ons' log directories

`/var/log/suricata`, `/opt/zeek/logs` and `/opt/zeek/spool` belong to the users Suricata and Zeek run as. An engine that
has been taken over can put anything there: a link to another file, a pipe that never answers, a directory that turns
into a link while root is deleting in it. Root still reads those logs for the console and deletes old ones, so it treats
the directories as hostile.

| What | Where | How |
|---|---|---|
| Opening and deleting | `swirlgate/safefs.py` | no link is followed below the directory, only a regular file is read, no other filesystem is entered; a delete or a rename goes through the open directory and only while the file is still the one that was listed |
| Reading | the console's alerts, the counters, `zeek-status` | each read has a size limit; a record of any shape is accepted or skipped; one sensor's bad log costs that sensor's figures only |
| Log trim | `swirlgate-logtrim.service` | can write the three directories and nothing else; two capabilities, to work in directories closed to others and to see which files are held open |
| Counters | `swirlgate-addon-summary.service` | two capabilities, reading and changing a file's group; stopped after 200 s |
| Read-only helper | `swirlgate-priv-ro@.service` | eight capabilities, listed with their reasons in the unit; none lets root write what is closed to it, `zeekctl` runs as Zeek's user and `upsc` as `nut` |

One reader is not root. While the brain is online and Suricata is on, `swirlgate-alert-stamp.service` follows `eve.json`
every second, so that the brain hears of a severe alert in seconds. When an alert of the highest severity names an inside
address, it adds one to a counter in a file; the console sees the counter move and the brain asks its ordinary questions.
The file holds that counter and a time: no address, no rule, no text. Taken over, the process can read Suricata's logs and
what every user may read, and it can wake the brain for nothing, which then looks at most every five seconds. It has no
network, no capability, no configuration, no socket of the box, and one directory it can write.

What this does not cover:

- **CrowdSec's engine** is a root daemon from its own package and opens `eve.json` by name. A link there makes it read
  another file as Suricata's events, a pipe stops that one source, and a line that never ends grows in its memory. Its
  limits ([above](#in-place-the-services-that-read-the-network)) leave it one capability, reading files closed to
  others, and no way to write outside its own directories and `/var/log`.
- **Forged logs.** A taken-over engine can write alerts that never happened, which can have CrowdSec ban an address, and
  can hide, fill or delete its own logs.
- **Memory and time.** The readers' limits are generous (64 MiB of a log held at once, 16 MiB for one line, 512 MiB read
  through for the index of severe alerts), so a hostile log can still cost the box that much at a time.

## DNS answers: what the box filters, and what it does not

The box's resolver (dnsmasq, with `stop-dns-rebind`) drops an answer from the internet that points a public
name at a private address, so a web page cannot turn its own name into a device on your network (DNS
rebinding). The client gets an empty answer marked "Blocked" (EDE 15).

| An answer from upstream with | The box |
|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | drops it |
| `169.254.0.0/16`, `fe80::/10` (link-local) | drops it |
| `fd00::/8` (the private IPv6 range in use), the documentation ranges, `255.255.255.255` | drops it |
| `127.0.0.0/8` and `0.0.0.0` | **lets it through** (`rebind-localhost-ok`; `[dns] rebind_localhost_ok = false` drops it, [DNS](../guides/dns.md#rebind-protection-and-loopback-answers)): filtering resolvers answer a blocked name this way |
| `100.64.0.0/10` (carrier NAT, some VPNs), `198.18.0.0/15`, multicast, `fc00::/8` | **lets it through**: dnsmasq's list is fixed and does not hold them |

What this means: a name that answers `127.0.0.1` points a browser at the computer it runs on, not at the box
or at another device. A service on a computer that trusts everything coming from itself is not protected by
this filter. The filter is one layer; a service that asks for a sign-in does not depend on it.

A name of yours that must answer a private address (a certificate's name for the console, a split-horizon
domain) goes in `[dns] rebind_domains`.

The resolver also tells its version to whoever asks from a network it serves (`version.bind`). The box runs
Debian's dnsmasq at Debian's version, which is public, so this is left as it is.

## The `Host` header

A web page on the internet can make a browser ask your console under the page's own name, once that name
points at the box's address (DNS rebinding); the browser then takes the console for part of the page's site. The
resolver's rebinding filter ([above](#dns-answers-what-the-box-filters-and-what-it-does-not)) is the first layer
against it. The second is in the console itself: a request whose `Host` is not one of the box's own
names is refused with `421 Misdirected Request` before any page, the sign-in, the documentation, the static
files, `/healthz`, `/mcp` and the brain's routes see it. The refusal names nothing about the box.

The console answers to:

| `Host` | Why |
|---|---|
| any IP address, IPv6 in brackets (`192.0.2.1:8443`, `[2001:db8::1]:8443`) | A browser sends an address only when that is what was typed, and a rebinding page can only reach the box under a name. Taking every address also means that a changed address, a second interface, a VPN address or a change on trial never locks you out |
| `localhost` and `*.localhost` | The box itself |
| the box's host name, and the same with `.local` | `[system] hostname` (running or staged) and the name the kernel has |
| `[console] name` | The certificate's name |
| a `[[dns_record]]` name, and everything below it when `subdomains = true` | Names you gave the box's own DNS |
| a domain in `[dns] rebind_domains`, and everything below it | The domains you told the resolver may answer a private address |
| a name in `[console] allowed_hosts` | A reverse proxy's name or an alias, for a name that is none of the above |

The names come from the running config and the staged one, so a name you are adding works before you apply it and
a name you are removing keeps working until the change is confirmed (a rollback returns to the running config). A
config that cannot be read keeps the last names it could. A request with no `Host` at all (HTTP/1.0) is answered;
one with a malformed `Host` is refused.

What the check does not do: it is no sign-in and no replacement for one, and it does not tell a name you chose
from a name someone else chose for an address of yours. It stops a name of an attacker's making.

**If you are locked out by name.** Open the console by its address (`https://192.0.2.1:8443`), which is always
answered, or add the name to `allowed_hosts` and apply from a shell (`swirlgate apply`). A refused name is written
to the journal once (`journalctl -u swirlgate-web | grep refused`). For a box you cannot reach by address either,
root can turn the check off: `sudo systemctl edit swirlgate-web`, add `[Service]` and
`Environment=SWIRLGATE_CONSOLE_ANY_HOST=1`, then `sudo systemctl restart swirlgate-web`; remove the drop-in to
turn it back on.

## Testing

These are the maintainer's own tests, not an independent audit. Language models ran the attacks from a device on the
box's list of testers, so nothing blocked it while it worked. Every round attacked the LAN, the side of the box that
trusts most; the WAN side was checked once on its own. The brain's link and the installer were not attacked, and the
second and third rounds had no console account; the fourth had an administrator's and a viewer's. Each round has a page of its own, a record that
is not rewritten later.

| Build tested | Side | How it was run | Findings | What happened |
|---|---|---|---|---|
| A release candidate of 0.0.60 | LAN, and the WAN side on its own | Three language models in parallel for about two hours under one planner; every TCP port of the WAN address tried | 3 | One fixed in 0.0.60, one in 0.0.61, one left as it is, with the reasons. [The round](security-tests/lan-0.0.60.md) |
| A development build of 0.0.61 | LAN | Five language-model endpoints, three at work at a time, for three hours under one planner | 4, and one limit | The four fixed in 0.0.61; the limit left as it is. [The round](security-tests/lan-0.0.61.md) |
| 0.0.63 as released | LAN | Four language-model endpoints at work together for six hours under one planner, with the source and the documentation to read | 11, none rated high | Seven led to a fix in 0.0.64, four left as they are, with the reasons. [The round](security-tests/lan-0.0.63.md) |
| A development build of 0.0.64 | LAN, with an administrator and a viewer account | Language-model endpoints under one planner for three hours, with the source, the documentation and the list of the console's paths | 13, none of them a way in | Eight led to a fix in 0.0.64, five left as they are, with the reasons. A pass over the UDP services by hand afterwards added three, all fixed. [The round](security-tests/lan-0.0.64-dev.md) |

**Fuzzing.** The code that reads what the network or an administrator sends is also run on generated and mutated input,
with [Atheris](https://github.com/google/atheris), which looks for input that reaches new code: the console's request
guard and its `Host` check, the configuration file and its checks of addresses, URLs and host names, the DNS query log,
the DHCP leases with the names the devices chose, Suricata's events, the notes of a PPPoE session and the answer of the
DNS-over-HTTPS proxy. It runs for a few minutes on every pull request and for about an hour every week, on Debian 13 with
Debian's builds of the web libraries, which are the ones a box runs. A finding is an error the reader does not document, an
answer that breaks what the reader promises (a form the guard should have refused that reaches the parser), or a hang. It covers these readers, not the programs swirlgate runs (dnsmasq, Suricata, pppd).

A problem you find goes through the private report described in the repository's `SECURITY.md`, not to a
public issue.

## Next

- An AppArmor profile for the console.

## Not doing

- Shaving packages off Debian: the attack surface is what listens, and `doctor` watches that.
- Automatic reboots: a firewall reboots in a window its owner picks.

# swirlgate — hardening

swirlgate is a product: other people install it on a box that routes their traffic. The base stays
Debian stable (security updates, signed kernel, Secure Boot) — no slimmed-down or self-built
distribution. What a fresh install has is a fixed set: the netinst base, `ssh-server`, and swirlgate's
dependencies. Hardening is shipped by the package and checked by `swirlgate doctor`.

## In place: system, SSH and firewall defaults

| What | Where | Notes |
|---|---|---|
| Kernel/network sysctls | `/usr/lib/sysctl.d/90-swirlgate.conf` | network and kernel sysctls; forwarding is networkd's, per interface |
| SSH: keys only, no root, no forwarding | `/etc/ssh/sshd_config.d/10-swirlgate.conf` | placed only when an admin has a key or the box came from the installer |
| Daily security updates, never an automatic reboot | `unattended-upgrades` + `/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades` | Debian's default origins (security + point releases) |
| Firewall input policy drop, management zone only | swirlgate's own nftables | the installer's factory config makes the LAN port (`nic1`) the only reachable one |
| Anti-spoofing on every network | swirlgate's own nftables, `antispoof` per network (default on) | strict reverse path, IPv4 and IPv6: [Anti-spoofing](../guides/firewall.md#anti-spoofing) |
| Check | `sudo swirlgate doctor [--json]` | sysctl, ssh (sshd -T), updates, pending reboot, Secure Boot, AppArmor, passwordless sudo, unexpected listeners; exit 1 on fail |

**Kernel/network sysctls.** The file sets no redirects and no source routing, a loose rp_filter, martians logged, and kptr, dmesg, BPF, kexec and ptrace locked. Forwarding is networkd's, per interface.

**SSH.** The postinst places the file only when an admin has a key or the box came from the installer (`/etc/swirlgate/appliance`). That way nobody gets locked out.

## In place: root helper and sandboxes

| What | Where | Notes |
|---|---|---|
| Root helper over a socket, no sudo | `swirlgate-priv.socket` → `swirlgate-priv@.service` → `swirlgate-priv serve` | every request is checked again; each one is its own root unit; sudo is not a dependency |
| Read-only verbs in a sandbox | `swirlgate-priv-ro.socket` → `swirlgate-priv-ro@.service` → `swirlgate-priv serve-ro` | status pages, logs and counters; root, but with the filesystem read-only |
| Console sandbox | `swirlgate-web.service` | `systemd-analyze security`: 1.4 (measured on a test box) |
| Check | `swirlgate doctor` | the `sudo` check flags a leftover `/etc/sudoers.d/swirlgate` |

**Root helper over a socket, no sudo.** The code is in `swirlgate/privsock.py`, and every verb is one row of `swirlgate/verbs.py`. The socket is root:swirlgate 0660. For each request the helper checks:

- the caller again (`SO_PEERCRED`: root or `swirlgate`);
- the verb (the verbs table's `console` rows: `boot`, `addon-keys`, `ai-upgrade`, `serve` stay root-only);
- the shape (one NAME for add-on verbs; `journal`, the Status → Logs read, takes exactly three words each from a closed list; `suricata-source-secret NAME` is root-only and never a console verb);
- the size.

Then it runs `swirlgate-priv <verb>` as sudo did. Each request is its own root unit, not a child of the console.

`/etc/sudoers.d/swirlgate` is removed on upgrade (`dpkg-maintscript-helper rm_conffile`), and sudo is not a dependency. `swirlgate priv VERB [NAME]` is the same path for admins and the tests.

**Read-only verbs in a sandbox.** These are the status pages, logs and counters (`read_only` in `swirlgate/verbs.py`). They parse data an attacker on the wire can shape: Suricata's alerts, Zeek's and dnsmasq's logs, CrowdSec's decisions. They run as root, since they read root's and the add-ons' files and list nftables, WireGuard and btrfs. The filesystem is read-only (`ProtectSystem=strict`), and only these places are writable:

- the CrowdSec CAPI cache under `/run/swirlgate`;
- chronyc's reply socket in `/run/chrony`;
- zeekctl's spool;
- apt's package cache;
- CrowdSec's database.

There are no new privileges, and kernel tunables, modules, logs and clock are protected. Each verb has one way in: the full helper refuses a read-only verb and this one refuses the rest.

**Console sandbox.** `swirlgate-web.service` runs with:

- no new privileges, no capabilities;
- `ProtectSystem=strict` + `/run` read-only, writable only `/var/lib/swirlgate/console`;
- private /tmp and devices;
- kernel and cgroup protection;
- AF_INET/AF_INET6/AF_UNIX only;
- `@system-service` syscalls minus `@privileged @resources`;
- `MemoryDenyWriteExecute`.

`systemd-analyze security`: 1.4 (measured on a test box).

The VM test suite checks this (`tests/vm/bench.sh priv`: who may connect, refused verbs and arguments, no sudo, read-only /etc and /run
in the console's namespace, no caps, exposure under 3.0, apply/rollback through the socket with the
console killed in between, `web_e2e.py`).

## In place: backup download

| What | Where | Notes |
|---|---|---|
| Backup download from the console | System → Backup, `POST /backup/download` | the one console answer that carries every secret on the box; admins only, password asked again |

**Backup download from the console.** The page is `swirlgate/web/pages_backup.py`. The root verb is `backup-download` (`swirlgate/verbs.py`, `swirlgate/backup.py`). It is the one console answer that carries every secret on the box: WireGuard private keys, the PPPoE password, the console's accounts, notification tokens, the brain's model key.

A request must pass these checks:

- admins only; POST only;
- the CSRF token and the origin check;
- the admin's own password asked again, with its own wrong-password counter (per address, 5 a minute, taken before the check so parallel requests cannot get past it; a wrong one also writes the `login failed` journal line CrowdSec reads).

A signed-in request that is refused leaves an audit row (`backup.download`, `backup.download.refused`: the file name and size or the reason, never the bytes or the password). A request without a session is redirected to the sign-in and leaves none, and a `GET` is answered 405 without a row. The answer carries `Cache-Control: no-store` and the console's usual security headers.

The verb takes no argument, so nothing the caller sends picks a path. The full helper builds the archive in memory (no temporary file: nothing to clean up if the browser aborts or the run fails), at most 5 MiB, in the one JSON line the socket allows. The read-only socket refuses it (it is not a read verb) and no MCP tool offers it.

**What the password does not do:** it protects against a stolen session cookie and a cross-site request. It does not protect against code running as the `swirlgate` user: the console, the notification sender and the brain-watch service run as that user and can ask the helper for the archive. That user can also read `/etc/swirlgate/notify` (mode 750, group `swirlgate`) and `swirlgate.toml` (644), but not the other secret files.

The unit tests check each of these (`tests/test_backup_download.py`).

## In place: Security page and SSH keys

| What | Where | Notes |
|---|---|---|
| Security page | console, System → Security | `swirlgate doctor`'s checks through the read-only root verb `doctor`; viewers see it too |
| SSH keys from the console | `[[ssh_key]] user/key` → `/run/swirlgate/ssh/<user>.keys` | staged and applied like any section, with a confirm window |
| Check | `swirlgate doctor` | `ssh-keys`: sshd really reads swirlgate's files (`sshd -T`), and the keys' users exist |

**Security page.** The page is `swirlgate/web/pages_security.py`. `doctor` is a read-only verb the console may ask for.

**SSH keys from the console.** The code is `swirlgate/modules/ssh_keys.py`. sshd reads the keys through `/etc/ssh/sshd_config.d/09-swirlgate-keys.conf`, next to `~/.ssh/authorized_keys`. The section is staged and applied like any section (confirm window: removing the key you use is undone unless confirmed).

`swirlgate/sshkeys.py` checks each key: one line, no options, ed25519 / ECDSA / FIDO / RSA ≥ 3072, blob type must match, no root. Users offered are people's accounts (uid 1000-59999 with a shell). A console admin who adds a key gives it a shell: the page says so, and it is in the audit log and the history.

The VM test suite checks this (`tests/vm/bench.sh sshkeys`: a key applied logs in as a real user, doctor and the console's verb agree,
removing the section locks it out again).

## In place: the request-body guard

| What | Where | How |
|---|---|---|
| Request-body guard | console, in front of every route (`swirlgate/web/bodyguard.py`) | refuses bodies and paths the console never sends; covers four python-multipart CVEs |

**Request-body guard.** The console parses forms before anyone signs in (`/login`), with Debian's python-multipart, which has open CVEs in trixie. The guard refuses what the console never sends:

- a `multipart/*` body (no page uploads a file) → 415;
- a raw `;` in a form body (a browser writes `%3B`; the parser takes `;` for a separator and, without `&`, searches the rest of the body for every field) → 400;
- a body over 1 MiB or a Content-Length that is not a number → 413 / 400;
- a NUL in the path (`%00`) on any method → 400, before the route or the `/static` and `/docs` file mounts see it (they would answer 500 and log a traceback).

The routes keep their own smaller limits (`/mcp` 64 KiB, `/brain/*` 4 KiB). The guard covers CVE-2026-40347, CVE-2026-42561, CVE-2026-53538 and CVE-2026-53539 whatever the installed python-multipart.

The VM test suite checks this (`tests/vm/bench.sh priv`: the guard against the running console: 415, 400, 413, and a normal sign-in form).

## DNS answers: what the box filters, and what it does not

The box's resolver (dnsmasq, with `stop-dns-rebind`) drops an answer from the internet that points a public
name at a private address, so a web page cannot turn its own name into a device on your network (DNS
rebinding). The client gets an empty answer marked "Blocked" (EDE 15).

| An answer from upstream with | The box |
|---|---|
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | drops it |
| `169.254.0.0/16`, `fe80::/10` (link-local) | drops it |
| `fd00::/8` (the private IPv6 range in use), the documentation ranges, `255.255.255.255` | drops it |
| `127.0.0.0/8` and `0.0.0.0` | **lets it through** (`rebind-localhost-ok`): filtering resolvers answer a blocked name this way |
| `100.64.0.0/10` (carrier NAT, some VPNs), `198.18.0.0/15`, multicast, `fc00::/8` | **lets it through**: dnsmasq's list is fixed and does not hold them |

What this means: a name that answers `127.0.0.1` points a browser at the computer it runs on, not at the box
or at another device. A service on a computer that trusts everything coming from itself is not protected by
this filter. The filter is one layer; a service that asks for a sign-in does not depend on it.

A name of yours that must answer a private address (a certificate's name for the console, a split-horizon
domain) goes in `[dns] rebind_domains`.

The resolver also tells its version to whoever asks from a network it serves (`version.bind`). The box runs
Debian's dnsmasq at Debian's version, which is public, so this is left as it is.

## Testing

Before 0.0.60 a release candidate was attacked from inside its own LAN, the side of the box that trusts most.
The attacking device was on the box's list of testers (`[actions] testers`), so nothing blocked or isolated it
while it worked. Three language models ran the attack in parallel for about two hours, each with its own tools
and its own plan. This was the maintainer's own test, not an independent audit, and it covered the LAN side
only. The brain's link and the installer were not attacked.

The WAN side was checked on its own: a connection attempt to each of the 65,535 TCP ports of a release
candidate's WAN address found none open and none refused (the input policy drops), and CrowdSec banned the
scanning address. A running box on a PPPoE line was then scanned from a host on the internet: all 65,535 TCP
ports filtered, and none of the 200 most common UDP ports answered, not even with "port unreachable", so a
scan does not show which UDP port WireGuard listens on.

Three findings came out:

| Finding | What was done |
|---|---|
| A NUL in a request path (`%00`) made the console answer 500 and log a traceback | Fixed in 0.0.60: the request-body guard answers 400 before any route sees the path (above) |
| The resolver lets upstream answers in `127.0.0.0/8` and `0.0.0.0` through, and tells its version | Left as it is, with the reasons, in [DNS answers](#dns-answers-what-the-box-filters-and-what-it-does-not) |
| The console does not check the `Host` header of a request | Open. The resolver's rebinding filter is the layer in front of it |

**The `Host` header.** A request under a foreign name carries no session, and every changing request needs the CSRF token and a matching `Origin`. A check of `Host` itself is planned for a later version.

A problem you find goes through the private report described in the repository's `SECURITY.md`, not to a
public issue.

## Next

- An AppArmor profile for the console.

## Not doing

- Shaving packages off Debian: the attack surface is what listens, and `doctor` watches that.
- Automatic reboots: a firewall reboots in a window its owner picks.

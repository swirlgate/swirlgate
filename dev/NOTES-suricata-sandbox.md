# Suricata without root: what was measured

Measured on the test host (Debian 13, 2 cores) with `suricata` 1:7.0.10-1+deb13u4 (amd64, `LIBCAP_NG`, `PCRE_JIT`,
hyperscan) and swirlgate 0.0.62, by hand, with drop-ins under `swirlgate-suricata.service.d/`, before any change.

## Before

`systemd-analyze security`: 9.6 UNSAFE for both units. Main process: uid 0, `CapEff`/`CapBnd` `000001ffffffffff`,
`NoNewPrivs` 0, `Seccomp` 0. Debian's package creates no user; `/var/log/suricata` and `/var/lib/suricata` are root's.

## The shape: systemd `User=` + `AmbientCapabilities=` works in both modes

Suricata's own `run-as` is not needed.

| mode | capabilities | result |
|---|---|---|
| ids | RAW + ADMIN | engine up, alert, live reload in the same process |
| ids | RAW only | up, but `ioctl: lan2: failed to set SIOCETHTOOL ioctl: Operation not permitted` (offloading stays on) |
| ids | ADMIN only | fails: `af-packet: lan2: failed to create AF_PACKET socket: Operation not permitted` |
| ips | ADMIN only | up, drop rule cuts the connection; also with 4 queues (`-q 0..3`) |
| ips | RAW only | fails: `nfq: nfq_unbind_pf() for AF_INET failed: Operation not permitted` |

`CAP_SYS_NICE` was never asked for. One unit serves both modes, so it carries both capabilities.

## What it writes

- `/var/log/suricata` (`eve.json`, `suricata.log`).
- The command socket, `/var/run/suricata-command.socket` by Debian's config. A non-root engine cannot bind there
  (`unix-manager: Unix socket: UNIX socket bind(/var/run/suricata-command.socket) error: Address already in use`
  on the file root left) and goes on without it. Moved to `/run/suricata/` with `--set`.
- `ExecStartPre=touch /etc/swirlgate/suricata.local.rules` needs root; it moved to the preparation step.
- `suricata-update`: `/var/lib/suricata` (rules, update/cache, update/sources).

## Sandbox

Every candidate was on together in ids and in ips, with the syscall filter in its default (kill) action: no seccomp
record in the kernel log, alert, reload and drop all worked. The one exception:

- `MemoryDenyWriteExecute=yes`: nothing fails and nothing is logged, but `pcre2_jit_compile` returns -48 under it
  (0 without), so every regex rule would run in the interpreter. Off.

## Reload

SIGUSR2 as the unprivileged user re-reads rules written by the same user: `detect: rule reload complete`, a rule
added to the local file alerts, same main PID.

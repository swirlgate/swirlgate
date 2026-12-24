# Zeek without root: notes

Measured with `zeek-lts-core` / `zeekctl-lts` 9.0.1 and 9.0.2 on Debian 13 (systemd 257).

## Conclusions

1. The whole unit runs unprivileged, zeekctl included; no root `ExecStartPre` is needed for it. Every
   process has `Uid` non-zero, `CapEff` = `CapBnd` = `0x2000` (`CAP_NET_RAW`), `NoNewPrivs` 1,
   `Seccomp` 2. `CAP_NET_ADMIN` is not needed: the interfaces go promiscuous without it.
2. Ambient capabilities are the unit's and `node.cfg` has no per-node command, so logger, manager and
   proxy hold `CAP_NET_RAW` too.
3. zeekctl writes only under `spool/` and `logs/`. The package ships the link
   `share/zeekctl/scripts/zeekctl-config.sh` into the spool.
4. zeekctl rewrites `spool/zeekctl-config.sh` and its shell helpers source it: with the spool owned by
   the Zeek user, root must never run zeekctl.
5. The vendor package makes a group `zeek` and gives it write access to `etc/`, `zeekctl.cfg` and the
   site scripts, at every upgrade; it also sets `spool/`, `spool/tmp` and `logs/` to group `zeek`, 2770.
   So the user is `swirlgate-zeek`, outside that group.
6. systemd resolves `User=` for every command of a unit, `+` ones included (`src/core/exec-invoke.c`),
   so the user is made by a separate root unit, `swirlgate-zeek-prepare.service`.
7. Log storage in RAM mounts root-owned tmpfs on `logs/` and `spool/`; the prepare unit hands them over
   again at each start.
8. All candidate sandbox directives are on; none had to be left off. `SystemCallFilter` does not remove
   `@resources` because `run-zeek` sets ulimits. Exposure 9.6 before, 1.9 after.
9. A `kill -9` of a worker or of the manager leaves the unit `active` (`Type=forking`, no main PID);
   `systemctl restart` brings the cluster back.
10. A cluster started by an earlier unit stays root across a package upgrade until restarted: postinst
    stops it and starts it again. Upgrading a box whose Zeek ran as root (no `swirlgate-zeek` user, the
    previous package installed, then this one, nothing done by hand): the user was made by the prepare
    unit inside its sandbox, the root processes ended, the new cluster ran unprivileged. systemd had been
    reloaded before the stop, so the new `ExecStop` failed on the missing user (one journal error,
    ignored); Zeek still rotated and archived its logs as it was ended.

## Log storage in RAM at boot

`swirlgate-boot-state.service` mounts a tmpfs over `logs/` and `spool/` and stops and starts Zeek around
it when Zeek is `active` or still starting.

- `After=swirlgate-boot-state.service` is not on the Zeek unit: with that ordering a oneshot doing `systemctl restart
  swirlgate-zeek.service` hung until its 45 s timeout. Suricata's preparation has the ordering. boot-state therefore
  only queues the start after a mount (`systemctl start --no-block`), and the config it activates itself holds no
  add-on (`FALLBACK_FIRST` in `swirlgate/apply.py`); the add-ons follow in a unit of their own.
- A tmpfs mounted 1 s and 4 s into Zeek's start (state `activating`, mode 0755, root): that start failed
  (`attempt to write a readonly database`), `Restart=on-failure` ran the prepare unit again and the
  cluster was up on the tmpfs within the 30 s restart delay. Mounted at 7 s the unit was already
  `active` and was stopped and started around the mount.
- By reasoning, not reproduced: a mount that lands after the nodes have opened their directories but
  before the unit is `active` would leave them writing under the mount with the unit green. The mount
  step therefore treats `activating` like `active`. Left open: a start that begins between that look and the mount.

## The vendor's maintainer scripts (9.0.2)

Run as root at every install, upgrade and reinstall:

- `zeekctl-lts.postinst`: `chgrp zeek` and `chmod 2770` on `spool/`, `spool/tmp` and `logs/`; `chgrp zeek`
  and `chmod 2775` on `etc/`; `chgrp zeek` and `chmod 0664` on `zeekctl.cfg`, `networks.cfg`, `node.cfg`.
  All by name, without `-h`: links are followed.
- `zeek-lts-core.postinst`: the same kind of change on `share/zeek/site` and `local*.zeek`.

No `chown`: the owner stays `swirlgate-zeek`, so a running Zeek keeps write access after an upgrade of
`zeekctl-lts` alone (whose files are not running programs, so `restart-stale` does not restart it).

`spool/` and `logs/` sit in a root-owned directory. `spool/tmp` sits in the Zeek user's: a link planted
there would have root set group `zeek`, mode 2770 on whatever it points to (breaking it; the group has no
members). The prepare script replaces a link with a directory before every start, and apt runs it before
every dpkg run (`DPkg::Pre-Invoke`). Left open: a link planted while dpkg is running, and a `dpkg -i` by
hand. zeekctl empties `tmp/` by removing it, so it cannot be made a mount point without moving zeekctl's
`TmpDir`.

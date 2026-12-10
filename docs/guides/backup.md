# Backup and restore

A swirlgate backup is one archive of the box's configuration and of what the console keeps, made on demand or, when `[backup]` is
configured, every night.

## What a backup holds

One `tar.gz` with owners and modes kept:

| Path | What |
|---|---|
| `etc/swirlgate/` | `swirlgate.toml` and the secrets: WireGuard private keys, the PPPoE password, the Suricata source codes (`sources/suricata/`), the notification tokens (`notify/`), the brain's model key (`brain-model.secret`) |
| `var/lib/swirlgate/history/` | every confirmed config (System → History) |
| `var/lib/swirlgate/console/swirlgate.db` | console accounts, MCP tokens, the audit log (copied with SQLite's backup API) |
| `swirlgate-backup.json` | when and on which host it was made |

Not in it: anything under `/run` (rendered from `swirlgate.toml` again), blocklist caches (downloaded
again), DHCP leases. **The archive holds secrets** — it is written `0600`; protect where it goes.

## Making one

- Now: `sudo swirlgate backup` (into the current directory) or `sudo swirlgate backup --out FILE`.
- Now, from the console: System → Backup → **Download a backup** (admins only). Type your own password again and
  your browser receives the archive: the same content and the same file name as `sudo swirlgate backup`, so the
  [restore](#restore) below works on it unchanged. It is made at that moment and nothing of it stays on the box.

    Every download, and every refused attempt from a signed-in user (wrong password, no admin, a bad token), is
  written to the audit log (System → Audit), never the file or the password. A request without a session is sent
  to the sign-in and leaves no row. A wrong password has its own counter, per address: five in a minute,
  then a minute's wait. The archive has to fit in 5 MiB; with a large archive the console says so, and
  `sudo swirlgate backup` still works.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>The file holds every secret on the box</strong></p>

The WireGuard private keys, the PPPoE password, the console's accounts, the notification tokens and the
brain's model key are all in it. Anyone who has the file has them. Keep it where only you can read it, never in
a mail or a shared folder, and delete it when you no longer need it. If it gets out, treat the keys as lost:
set new ones.

The password you type again protects against a stolen session and a cross-site request. It is not a barrier
against code running as the console's own user (`swirlgate`): the console, the notification sender and the brain
watch run as it and can ask the root helper for the archive.

</div>

- Every night: System → Backup, or in `swirlgate.toml`

  ```toml
  [backup]
  dir = "/srv/backup/swirlgate"   # a mounted USB disk or network share — swirlgate never mounts anything
  keep = 14                   # newest archives of this box kept, older ones deleted
  ```

  Several boxes can share the directory: each prunes only its own archives (matched by host name and time
  stamp, so `box` never touches `box-2`). Hosts whose names differ only in characters outside letters, digits,
  `.` and `-` (`my_host`, `my-host`) get the same file name and so share one set of archives.

  `swirlgate-backup.timer` runs at about 03:10. When `dir` does not exist (the disk is not mounted) the
  run fails rather than writing to the box's own disk: `journalctl -u swirlgate-backup`.

## Restore

On a fresh install of the same or a newer swirlgate:

```
sudo tar --numeric-owner -xpzf swirlgate-<host>-<time>.tar.gz -C /
sudo systemctl restart swirlgate-priv.socket swirlgate-priv-ro.socket swirlgate-web.service
sudo swirlgate validate /etc/swirlgate/swirlgate.toml
```

A configuration that uses add-ons does not validate until they are installed on the new box. `validate` names only
the first one missing (for example "brain: needs the AI add-on: install it on the Add-ons page first"), so check
the configuration for the others. Install them on the console's Add-ons page, or with
`sudo swirlgate priv addon-install NAME` (`ai`, `suricata`, `zeek`, `crowdsec`, `ipsec`, `openvpn`); the brain's
update proxy with `sudo swirlgate brain proxy-install`. When `validate` is quiet:

```
sudo swirlgate apply /etc/swirlgate/swirlgate.toml && sudo swirlgate confirm
```

The console's accounts come from the backup and replace the account made on the new box. The backup does not
hold the console's TLS key, so the new box has a new certificate: browsers and a pinned fingerprint see a new
one. A paired brain refuses it (its agent logs "the console's key is not the one this box paired with") and must
be paired again: `sudo swirlagent unpair` on the brain, **Unpair** on Add-ons → Brain, then pair as in the
[brain guide](brain.md).

Port names are pinned by MAC: on different hardware, fix the `[[port]]` MACs (`ip -br link` lists the machine's NICs; `swirlgate ports` says `missing` for a port whose NIC is not there)
before applying.

Two different rollbacks share one word: `sudo swirlgate rollback` (no argument) puts the running
**config** back the way it was before the last apply that is not confirmed yet — it undoes a bad apply in seconds, no
reboot (a confirmed one stays: apply the earlier config from History). `sudo swirlgate rollback <n>` rolls the whole **operating system** back to a btrfs
snapshot, and a reboot finishes it; that is [Snapshots](snapshots.md), not a backup restore.

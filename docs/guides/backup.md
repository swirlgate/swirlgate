# Backup and restore

A swirlgate backup is one archive of the box's configuration and of what the console keeps, made on demand or, when `[backup]` is
configured, every night.

## What a backup holds

One `tar.gz` with owners and modes kept:

| Path | What |
|---|---|
| `etc/swirlgate/` | `swirlgate.toml` and the secrets: WireGuard private keys, the PPPoE password, the Suricata source codes (`sources/suricata/`), the notification tokens (`notify/`), the brain's model key (`brain-model.secret`); also `port-drivers.json` (the driver each port's network card showed, kept so the early boot names ports before `/var/lib` is mounted), `initramfs-links` (the stamp of the port-naming files in the initramfs) and `appliance` (the marker of a box the installer made) |
| `var/lib/swirlgate/history/` | every confirmed config (System → History) |
| `var/lib/swirlgate/confirmed.toml` | the last confirmed config, the copy a rollback goes back to |
| `var/lib/swirlgate/console/swirlgate.db` | console accounts, MCP tokens, the audit log, the brain's pairing (copied with SQLite's backup API) |
| `var/lib/swirlgate/console/tls.crt`, `tls.key`, `var/lib/swirlgate/console-keys/selfsigned.crt`, `selfsigned.key` | the console's certificate and its private key (and the first, self-signed pair, when another has replaced it) |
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
  to the sign-in and leaves no row. A wrong password has its own counter, per address: five tries, then a wait that
  grows (1, 2, 5, 15, 30 minutes; [details](../explanation/hardening.md#in-place-the-sign-ins-growing-wait)). The archive has to fit in 5 MiB; with a large archive the console says so, and
  `sudo swirlgate backup` still works.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>The file holds every secret on the box</strong></p>

The WireGuard private keys, the PPPoE password, the console's accounts and its TLS private key, the
notification tokens and the brain's model key are all in it. Anyone who has the file has them. Keep it where only you can read it, never in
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
  run fails rather than writing to the box's own disk: `journalctl -u swirlgate-backup`. `swirlgate doctor` has a `backup` check that warns when `dir` is missing or not writable, when the newest archive is more than three days old, and when the last run failed.

## Restore

On a fresh install of the same or a newer swirlgate:

```
sudo tar --numeric-owner -xpzf swirlgate-<host>-<time>.tar.gz -C /
sudo swirlgate backup --after-restore swirlgate-<host>-<time>.tar.gz
sudo systemctl restart swirlgate-priv.socket swirlgate-priv-ro.socket swirlgate-web.service
sudo swirlgate validate /etc/swirlgate/swirlgate.toml
```

`--after-restore` matters for an archive made by a version that kept no confirmed copy: the box's own copy (of the config it
ran before the restore) is removed, so that a rollback returns to the restored file, not to what the box ran before. An
archive that has its own copy needs nothing, and the command says so.

A configuration that uses add-ons does not validate until they are installed on the new box. `validate` lists every
one that is missing, in one run, each with the command that installs it (for example
`brain: needs the AI add-on, which is not installed: …` and `suricata: needs the Suricata add-on …`; Zeek and
CrowdSec are named too when their sections are on, also though the restored file is the one the box runs). Install them on
the console's Add-ons page, or with `sudo swirlgate priv addon-install NAME` (`ai`, `suricata`, `zeek`, `crowdsec`,
`ipsec`, `openvpn`); the brain's
update proxy with `sudo swirlgate brain proxy-install`. When `validate` is quiet:

```
sudo swirlgate apply /etc/swirlgate/swirlgate.toml && sudo swirlgate confirm
```

The console's accounts come from the backup and replace the account made on the new box. So do the console's
certificate and key: the restored box serves the same key, so a paired brain (which pins that key) and a browser that
trusted the certificate carry on, and the brain's pairing is in the restored database. Restart the console, as in the
commands above, before you look: it reads the pair when it starts. A backup made by an older version has no
certificate in it: the new box then has a new key, a paired brain refuses it (its agent logs "the console's key is not
the one this box paired with") and must be paired again: `sudo swirlagent unpair` on the brain,
`sudo swirlgate brain unpair` (or **Unpair** on Add-ons → Brain) on the firewall, then pair as in the [brain guide](brain-install.md#pair). Restoring onto a box with another address or name keeps
the certificate's old names; the key, and so the pairing, is unaffected.

Port names are pinned by MAC: on different hardware, fix the `[[port]]` MACs (`ip -br link` and `swirlgate ports` list the machine's NICs; `swirlgate ports` says `missing` for a port whose NIC is not there)
before applying. The restore itself copies files and does not map MACs, and a boot renders the restored config
whatever NICs the machine has. `swirlgate apply` does look: when no port of the config is a wired NIC of this machine
it refuses and lists both sides, so a backup of another box is not applied by accident (`--allow-unmatched-ports`
overrides it); when only some are missing it warns for each and applies.

Two different rollbacks share one word: `sudo swirlgate rollback` (no argument) puts the running
**config** back to the last confirmed one — it undoes a bad apply that is not confirmed yet in seconds, no
reboot (a confirmed one stays: apply the earlier config from History). The backup carries that confirmed copy
(`/var/lib/swirlgate/confirmed.toml`) beside the file in `/etc`. `sudo swirlgate rollback <n>` rolls the whole **operating system** back to a btrfs
snapshot, and a reboot finishes it; that is [Snapshots](snapshots.md), not a backup restore.

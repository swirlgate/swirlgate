# Apply and rollback

swirlgate has one source of truth: `/etc/swirlgate/swirlgate.toml`. Everything the box does as a
router — the network units, the nftables ruleset, dnsmasq, the VPNs, the add-ons' settings — is
**rendered** from that file. Nobody edits the rendered files; the next apply would overwrite them.

![Changes: what is staged, before Apply](../images/console/changes.png#gh-light-mode-only)
![Changes: what is staged, before Apply](../images/console/changes-dark.png#gh-dark-mode-only)

## From a change to a running box

1. **Stage.** The console's pages edit a staged copy of the config, never the running one. The
   **Changes** page shows the difference, key by key. Leaving a change staged does nothing to the box.
2. **Check.** Apply first validates the whole config: the file's own rules (names, addresses, zones
   that exist) and every module's (a Suricata network that exists, an OpenVPN pool that overlaps
   nothing). Then the tools check what was rendered: `nft -c` reads the ruleset, `suricata -T` the IPS
   config. A config that fails here is refused, and **nothing on the box has changed**. `suricata -T`
   loads every rule and can take half a minute, so it is skipped when nothing it reads has changed
   since it last passed: the rendered file, the rules, Suricata's own config and the binary.
3. **Try.** The rendered files are installed and the services that read them are reloaded. The new
   config is now running, but it is only `pending`: `/etc/swirlgate/swirlgate.toml` still holds the
   old one.
   While this runs, the console shows the step it is on (checking, installing, restarting a service):
   starting Suricata or Zeek can take half a minute.
4. **Confirm — or not.** A rollback timer is armed for the confirm window (90 seconds), and started
   again once the services are back, so the whole window is yours to check the change. Press
   **Confirm** in the console, or run `sudo swirlgate confirm`, and the pending config becomes the
   running config and is added to the history. If nobody confirms, the timer puts the old config back.

A change on trial destroys nothing that a rollback could not bring back. What only a confirmed change
may take away waits for the confirm, with an audit row each: the API key of a model that left
`[brain.model]`, a notification channel's secret, and the certificate of an
[OpenVPN client](../guides/openvpn.md#a-change-on-trial) that left `[openvpn] clients` (on trial the
client is only shut out). A rollback brings each of them back as it was.

## Why a bad change cannot lock you out

The rollback timer is a systemd timer started outside the console. If a change takes down the
network the console is on, the console cannot confirm — and does not need to: the timer still fires.

A reboot during the window is safe too. Only `confirm` writes `/etc/swirlgate/swirlgate.toml`, so at
boot the box renders the config from there — the old one — and the pending change is gone.

Port names and cloned MACs also live in the early boot (the initramfs), and it is rebuilt only at
confirm. A cloned MAC is on the wire as soon as the change is applied; a reboot before the confirm
brings back the previous names and MACs. A renamed port takes its new name at the first boot after
the confirm.

A power cut right after the confirm is safe as well: the config is written to a new file, flushed to
disk and only then renamed over the old one, so the next boot finds either the old config or the new
one, never an empty file.

One change at a time. While an apply runs, a second apply — from another admin, or the CLI — is
refused, and so is **Confirm** until the apply has finished restarting services; press it again a
moment later. The rollback timer waits for a running apply instead of being refused; if that
apply started the countdown again, the timer leaves the change alone until the new deadline.

## History

Every confirmed config is kept under `/var/lib/swirlgate/history/`. **System → History** shows them,
with the difference to the one before, and can stage any of them again. The last 50 are kept, plus
the first config of each earlier month; older ones are removed after a confirm.

## Secrets are not in the config

The config is kept in the history, shown in the console and copied into backups, so secrets live in
their own root-only files under `/etc/swirlgate/`: the PPPoE password, WireGuard private and preshared
keys, IPsec pre-shared keys, the OpenVPN certificate authority, paid rule-source codes. Each is set by
its own command (`swirlgate pppoe-password`, `swirlgate ipsec-psk`, …), read from the keyboard or
stdin, never from an argument, so it is not in `ps` or the sudo log either.

## The OS itself

The config rollback covers swirlgate's own files. For the operating system — a package upgrade gone
wrong — the root filesystem is btrfs with snapshots, and `swirlgate rollback <n>` boots an earlier one
([Snapshots](../guides/snapshots.md)).

## Who does what

The console runs as an unprivileged user, sandboxed by systemd. Everything that needs root — apply,
confirm, reading a key's presence, installing an add-on — goes through one helper, `swirlgate-priv`,
behind a socket, with a fixed list of verbs and checked arguments. [Hardening](hardening.md) lists
what else the package locks down and how `swirlgate doctor` checks it.

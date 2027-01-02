# Apply and rollback

Swirlgate has one source of truth: `/etc/swirlgate/swirlgate.toml`. Everything the box does as a
router — the network units, the nftables ruleset, dnsmasq, the VPNs, the add-ons' settings — is
**rendered** from that file. Nobody edits the rendered files; the next apply would overwrite them.

![Changes: what is staged, before Apply](../images/console/changes.png#gh-light-mode-only)
![Changes: what is staged, before Apply](../images/console/changes-dark.png#gh-dark-mode-only)

## From a change to a running box

1. **Stage.** The console's pages edit a staged copy of the config, never the running one. The
   **Changes** page shows the difference, key by key. Leaving a change staged does nothing to the box.
   The staged copy remembers the running config it was started from. If the running config changes
   before you apply (a `swirlgate apply` from a shell, another admin), Apply would put the old text back, so
   the console refuses it and says what changed in between. **Carry over my change** then makes your change again on
   top of the running config as it is now, and shows the result; it is refused, with nothing changed, when your change
   and the other one touch the same lines, and **Discard** drops your copy (`changes.rebase` and `changes.discard` are
   rows in the audit log). A change staged by the previous release has no such record and is applied as before.
2. **Check.** Apply first validates the whole config: the file's own rules (names, addresses, zones
   that exist) and every module's (a Suricata network that exists, an OpenVPN pool that overlaps
   nothing). Then the tools check what was rendered: `nft -c` reads the ruleset, `suricata -T` the IPS
   config. A config that fails here is refused, and **nothing on the box has changed**. `suricata -T`
   loads every rule and can take half a minute, so it is skipped when nothing it reads has changed
   since it last passed: the rendered file, the rules, Suricata's own config and the binary.
3. **Try.** The rendered files are installed and the services that read them are reloaded. The new
   config is now running, but it is only `pending`: `/etc/swirlgate/swirlgate.toml` still holds the
   last confirmed one (unless you edited that file yourself, see [below](#what-a-rollback-goes-back-to)). Before anything is installed, `apply` also compares the config's `[[port]]` MACs with the machine's wired
   NICs: a config none of whose ports is a NIC here is refused (it was made for another machine), and one with some
   ports missing is applied with a warning per port. The console's Apply and `swirlgate apply` share this check; a
   boot, `reactivate` and a rollback do not ask: a box must come up with whatever NICs it has.
   While this runs, the console shows the step it is on (checking, installing, restarting a service):
   starting Suricata or Zeek can take half a minute.
4. **Confirm — or not.** A rollback timer is armed for the confirm window (90 seconds), and started
   again once the services are back, so the whole window is yours to check the change. Press
   **Confirm** in the console, or run `sudo swirlgate confirm`, and the pending config becomes the
   running config and is added to the history. A confirm pressed while the apply is still restarting services is
   refused, not queued: the console stays on the pending page, says "The change is still being applied. Wait until
   this page says it is applied, then confirm.", offers no Confirm button until the apply has finished, and the
   confirm window keeps running; `sudo swirlgate confirm` refuses the same way, and a second try a moment later
   works. While the apply is still restarting services the page shows no countdown: the seconds that count start
   when the apply has finished. If nobody confirms, the timer puts the last confirmed config back. While a rollback
   runs (the timer's, or one started with **Roll back now**), the page and the banner above every page say that the
   change is being rolled back and offer neither button; the page says "Rolled back" when the previous config is back.
   If that rollback itself fails (a full disk, a service that will not restart), the change stays on trial and the
   timer is armed again a minute later under a unit of its own, up to five times. When the last try fails, or the
   timer cannot be armed at all, the failure is written to the journal and sent as an urgent notification that says
   to run `sudo swirlgate rollback` or `sudo swirlgate confirm`.

   Edits made in the console while a change is on trial are staged as usual and are not part of the trial. A confirm
   removes the staged copy only when it is the config that was on trial; a copy edited after the apply stays, and the
   Changes page then lists only those later edits as pending, against the config you just confirmed. A rollback leaves
   the staged copy as it is, so the rolled-back change and the later edits are pending together again.

Apply, confirm and rollback are rows in **Status → Audit** (`changes.apply`, `changes.confirm`,
`changes.rollback`), whether they come from the console or from `sudo swirlgate apply`, `confirm` and `rollback` at
a shell, or `sudo swirlgate priv apply`, `confirm` and `rollback`, which ask the root helper the way the console
does; the actor of a shell is `root` (the account that ran `swirlgate priv`, for that path).
The detail of an apply row is `pending` once the rollback timer is armed (also when a step of it failed),
`refused: <reason>` when the box turned the change down, `timeout: <reason>` when the helper did not answer in time
and `failed: <reason>` when it could not be reached or died before arming the timer.

A change on trial destroys nothing that a rollback could not bring back. What only a confirmed change
may take away waits for the confirm, with an audit row each: the API key of a model that left
`[brain.model]`, a notification channel's secret, and the certificate of an
[OpenVPN client](../guides/openvpn.md#a-change-on-trial) that left `[openvpn] clients` (on trial the
client is only shut out). A rollback brings each of them back as it was.

### A secret typed with its record

Some records have a secret that is never in the config: a notification channel's token, an IPsec tunnel's pre-shared
key, the PPPoE password, the DNS API token of the console's certificate and the brain's model API key. The form that
adds or edits such a record has a field for it, and one press does two things that do not wait for each other:

- the record is **staged**, like any change, and waits for Apply and Confirm;
- the secret is **stored at once**, in its usual file, through the root helper's standard input. It is not in the
  staged config, the history, the audit log, a page, an error message or the browser's history: the
  form is a POST, the field is a password field the browser is told not to fill or keep, and the audit row
  (`notify.secret`, `ipsec.psk`, `pppoe.password`, `cert.token`, `brain.model.key`) says that a secret was set and for
  which record, never what it was. A backup of the box does hold it, as a restore needs it
  ([Backup](../guides/backup.md)).

If the secret is refused, the record is not staged either, and the form says why without repeating the secret: nothing
is left half-made. A secret the shape rule refuses (too short, a space) is refused before anything is staged.

A secret that is stored for a record the running configuration does not have yet waits on that record's fate. The helper
lists it (`/var/lib/swirlgate/pending-secrets.json`, root only, kinds and names, never a value) and settles the list
when the situation changes: **Confirm** keeps the file and drops the entry; **Discard** or deleting the staged
record again removes the file, with the audit row `secret.pending.removed`. While the change is on trial, or while a
staged copy still has the record, the secret stays. That includes a **rollback** from the console: it puts the running
configuration back, but the change you applied is still staged, so the record, its stored secret and its entry in the
list all stay until you press **Discard** (or delete the record) or apply the change again. A secret for a record the
running configuration already has is not listed: editing the record with a new secret replaces the stored one at
once, an empty field keeps it, and neither Discard nor a rollback brings the old one back. A secret you stored from a
shell, ahead of any staged record, is never swept.

A PPPoE password is in one file on a box with one PPPoE uplink and in one file per network on a box with several. An
Apply that takes the box from one form to the other, or renames a network, copies the stored password to the file
the new session reads, once the rollback timer is armed and before any session is restarted. Both files are on the list
while the change is on trial: Confirm removes the one no session reads any more, a rollback leaves the one from before
as it was, with its time.

One rule decides whether a stored secret may go, whoever asks: it stays while the running configuration, the change on
trial or the staged copy has its record, or the list names it. So a confirm of some other change, a CLI apply or the
re-render after a package upgrade does not delete the secret of a record that is only staged; and when one of those
files cannot be read, nothing is removed. A discard, and a confirm that leaves nothing staged, settle the list
afterwards; if that cleaning fails the console says so and the audit log has the reason.

Nothing changes on an upgrade: secrets stored by an earlier version stay where they are, there is no list until a
secret is stored this way, and the standalone buttons (**Set secret**, **Set key**, **Set token**, **Replace
password**) work as before, now for a record that is only staged too.

## Why a bad change cannot lock you out

The rollback timer is a systemd timer started outside the console. If a change takes down the
network the console is on, the console cannot confirm — and does not need to: the timer still fires.

A reboot during the window is safe too. A change on trial is never written to `/etc/swirlgate/swirlgate.toml` by the
apply, so at boot the box renders the config from there, and the pending change is gone. A file you edited in place and
applied from where it is the exception: the boot rendered your edit, and the boot then does what a rollback would (see
below). On a box that has never confirmed a config and has no file, the boot renders nothing and the rollback after an
unconfirmed first apply removes everything the apply wrote and stops what it started.

### What a rollback goes back to

The file `/etc/swirlgate/swirlgate.toml` is the confirmed config unless a change on trial says otherwise. To tell the two
apart when someone has edited the file, `confirm` keeps a root-only copy of what it confirmed
(`/var/lib/swirlgate/confirmed.toml`), and a rollback goes back to that text, not to whatever the file holds when it
runs: the timer's, `sudo swirlgate rollback`, the console's **Roll back now**, the one after an apply whose activation
failed.

Editing the file in place (`sudoedit /etc/swirlgate/swirlgate.toml`, then `sudo swirlgate apply
/etc/swirlgate/swirlgate.toml`) works and is a change like any other: it is applied on trial and, unless you confirm,
rolled back to the last confirmed config. The text you edited is not lost: the rollback keeps it in
`/var/lib/swirlgate/set-aside/<time>.toml` (the newest 20 are kept, by the order they were written; a text identical to the newest one is not written again, so a
retried rollback pushes no older text out), says so in its
output, in the notification of the timer's rollback and in `state.json` (`set_aside`), and puts the confirmed text back
into `/etc`, so the next boot does not render something nobody confirmed. Apply that file again, or copy it back, to try
it once more. An edit that nobody applied is reported by `swirlgate doctor` (`boot-config`: *edited and not applied*, for
root only); `sudo swirlgate apply /etc/swirlgate/swirlgate.toml` tries it. `sudo swirlgate rollback` with nothing on trial
puts the confirmed text over it: it asks first (`--yes` answers for a script), keeps your text in the set-aside
directory, says "the file in /etc was not applied" and exits with 3 (a rolled-back change exits with 0). The console's
button does nothing when no change is on trial.

**Which text is "the last confirmed config"** is the private copy. On a box that has none, it is the file in `/etc` or the newest
history entry this version loads. When the box cannot tell, it changes nothing: the change stays on trial and an urgent
notification, *A rollback could not tell what to go back to*, says what could not be read.

**A reboot is not a confirm.** If a change was on trial when the box went down, the boot first puts the confirmed config back as
a rollback would. A file in `/etc` that nothing was on trial against is different: the boot renders it, so it runs, and it
becomes the last confirmed config.

**A power cut in the middle of a confirm** leaves the old config or the new one: the next boot finishes the confirm, or undoes
the trial.

If one of these cannot be finished, the change stays *pending*, `swirlgate doctor` fails (`boot-config`) and a notification says
so; `sudo swirlgate rollback` settles it. Every case is in
[What a rollback, a boot and a power cut go back to](rollback-cases.md).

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

The countdown is judged by the monotonic clock the timer itself runs on, not by the wall clock, so a clock that is
set back inside the window (a box with no battery clock, a time-sync step) does not keep the change on for ever. A
rollback that cannot finish (the running config cannot be read, a module fails) asks the timer again a minute later
and the change stays *pending* until one succeeds; a **Confirm** stops the timer only after the config is recorded,
so a power cut in the middle of it leaves the change pending with its timer, not without one. A reboot before the
confirm drops the change on trial, as before.

## History

Every confirmed config is kept under `/var/lib/swirlgate/history/`. **System → Maintenance → History** shows them,
with the difference to the one before, and can stage any of them again. The last 50 are kept, plus
the first config of each earlier month; older ones are removed after a confirm.

## Secrets are not in the config

The config is kept in the history, shown in the console and copied into backups, so secrets live in
files of their own under `/etc/swirlgate/`: keys, passwords and tokens
([the list](../guides/backup.md#the-secrets-in-it)). Root alone reads them, but for the few that the console's user or a
network service needs. The ones you give the box are each set by
a command (`swirlgate pppoe-password`, `swirlgate ipsec-psk`, …), read from the keyboard or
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

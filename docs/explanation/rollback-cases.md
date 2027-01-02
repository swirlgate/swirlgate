# What a rollback, a boot and a power cut go back to

Every case in one place. How a change is applied, confirmed and rolled back is in
[Apply and rollback](how-it-works.md).

## Which text is the last confirmed config

**Which text is "the last confirmed config"** is decided in one place, for the upgrade, `apply`, a rollback and the
boot alike. In this order, the first that holds:

| State of the box | The confirmed config is | What follows |
|---|---|---|
| the copy reads and loads | the copy | a rollback puts it back into `/etc` (the edit is set aside) |
| no copy, nothing on trial, `/etc` loads | the file in `/etc` | it becomes the copy (a box upgraded from an earlier version, a file placed or edited by hand and booted, a plain Debian with a hand-written file, the installer's factory config) |
| no copy, nothing on trial, `/etc` missing or does not load | the newest history entry this version loads | it becomes the copy |
| no copy, a change on trial, `/etc` loads and is not the trial's own text | the file in `/etc` (a trial writes nothing to it, so a hand edit that was booted is what the box confirmed) | it becomes the copy |
| no copy, a change on trial, `/etc` missing, not loading or the trial's own text | the newest history entry this version loads; else nothing | the trial's text is never taken for a confirmed one |
| no copy, an empty history that lists without error, and `/etc` missing, not loading, or the very text on trial | nothing was ever confirmed | the apply is undone completely, the file (if any) is set aside and the owner is told; the box has no config |
| the box runs a boot fallback or its config was refused after an upgrade | not asked: a rollback of a change on trial returns to what the box ran before it (the fallback's history entry, the newest one this version renders, the management network) | `/etc` is left alone: its owner is mending it, and the copy is not consulted |

## When the box cannot tell

"Never confirmed" is concluded only from that positive evidence. A copy that cannot be read (an I/O error, a missing
permission) or does not load (a downgrade), a history that cannot be listed or holds nothing this version loads, a
`/etc` that cannot be read: none of these is "nothing", and none of them empties the box. For a change on trial the
rollback then climbs down this ladder and stops at the first rung it can prove:

1. the copy, when it reads and loads;
2. `/etc`, when it loads and is not the text on trial: the box keeps running what the file holds, nothing is written;
3. the newest history entry this version loads: it is put into `/etc` (what was there is set aside) and activated;
4. nothing can be proven: nothing is changed, the trial stays with its timer (a retry every minute, five times), the
   notification says *A rollback could not tell what to go back to* (urgent) with what could not be read, and
   `sudo swirlgate rollback` settles it once the reading works again (`confirm` too, when the change was begun in this
   boot and nothing recorded it as unsettled).

## When the file in /etc cannot be put right

The rollback activates the confirmed config first and only then puts `/etc` right, so a file that cannot be read or
written does not keep the box on the change it is rolling back. If that repair fails (a full or failing disk, a
set-aside directory that cannot be written), the box already runs the confirmed config; the change stays *pending*,
`state.json` has `unsettled` with `repair`, `swirlgate doctor` fails (`boot-config`) and an urgent notification says
so once.

The timer then tries the repair again, without activating a second time, a minute later, five times, and says when it
gives up. A restart before then renders the text of the change on trial, which the boot takes out of `/etc` again.

Such a change is not confirmable either (the box no longer runs it): the refusal says the rollback ran but could not
put the file back.

When no timer is left (the retries ran out), `state.json` has `no_timer`, an urgent notification says so once,
`swirlgate doctor` fails and the console's Confirm page shows only **Roll back now**; `sudo swirlgate rollback`
settles it.

## A reboot while a change is on trial

A reboot is not a confirm. If a change was on trial when the box went down, the boot first puts the confirmed config
back as a rollback would (keeping the edited text the same way and sending a notification), and only then forgets the
trial: what it still has to do survives a power cut in the middle of it.

The modules that bring the box back (network, firewall, DNS, DHCP, the clock, SSH keys, the console's certificate) are
activated in the boot unit, the rest (the add-ons) by the unit that follows it, as for a boot fallback.

The activation comes first, then `/etc` is put right; if the activation fails, `/etc` is still put back to the
confirmed text, so the next boot runs it, and until then the box says that it runs something else: `state.json` has
`unsettled`, `swirlgate doctor` fails on it (`boot-config`), the login screen has a line and a notification goes out.

A file in `/etc` that nothing was on trial against is different: the boot renders it, so it runs, and it becomes the
last confirmed config. When that file differs from what the box had confirmed (it was edited outside `apply`), the
boot also writes it into the history, so that a later boot fallback never lands on something older than what last ran,
and sends a notification: the box booted with a config file edited outside apply and treats it as confirmed; the
confirmed text it replaces stays in the history, and the message names the entry.

A box with no copy adopts its file without a notification (with an older history it gets the entry too; with none, as
after the installer's factory config, no entry). The same history entry is written when an upgrade ends a boot
fallback.

A private copy that cannot be read or that this version does not accept, at a boot with nothing on trial and a file in
`/etc` that loads, is treated the same way: the copy is set aside (when it can be read), `/etc`'s text replaces it,
and a notification says so; until then `swirlgate doctor` fails on it.

If the boot cannot settle a change on trial at all (it cannot tell what was confirmed, or cannot put the confirmed
text back), the change stays *pending* with `unsettled` in `state.json`, and the box asks for the rollback again the
way a rollback that failed does (a try a minute later, five times, then an urgent notification that nothing will).

That change **cannot be confirmed**: this boot never ran it, and a confirm would write text into `/etc`, the copy and
the history that nothing on the box activated. `sudo swirlgate confirm` and the console's **Confirm** refuse and say
so; roll the change back (`sudo swirlgate rollback`, **Roll back now**) and apply it again.

A confirm cut short whose last writes fail at the boot is not retried by a timer: it is recorded as having none, with
the same notification and doctor failure.

`unsettled` describes the one trial or boot it was written for. A change applied later starts without it (the apply
activates every module, so the add-ons a settled boot had left to start are started by it), and a boot that fell back
drops it, so a change applied after the owner mended the file can be confirmed.

## A power cut during a confirm

A confirm writes, in this order: the state (a digest of the text being confirmed), `/etc`, the private copy, the
history entry, then it forgets the pending file and sets the state idle. `/etc` is the commit. Where a power cut
leaves the box:

| Cut after | `/etc` | Copy | History | The next boot | A rollback instead |
|---|---|---|---|---|---|
| nothing yet, or the state only | old | old | old | the trial is undone: old | old |
| `/etc` | new | old | old | the state names the digest of `/etc`: the boot finishes the confirm (copy, history): new | the old copy goes back into `/etc`, the new text is set aside: old |
| the copy | new | new | old | the boot adds the history entry: new | the copy is the new text: new |
| the history entry, or the pending file | new | new | new | the boot finishes the rest: new | new |

Only that state, never the equality of `/etc` with a history entry, says that a confirm was under way. A write that
fails without a power cut (a full disk) is taken back as far as it got: the confirm reports the error, the change
stays on trial and the timer rolls it back to the old copy. A text nobody confirmed never enters the history.

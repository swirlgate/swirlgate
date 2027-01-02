# Your config after an upgrade

What does an upgrade do with the config you have, what does the box run when it cannot read it, and how do you get back to
your own config? For upgrades in general see [OS updates](updates.md).

## A config from an earlier release

A release can check a config more strictly than the one before it. A box that was running a config the older release
accepted must not lose its network because of that, so swirlgate reads a few forms of a value as the plain value
they stand for, and says so:

| What the file holds | Read as |
|---|---|
| a line break, tab or carriage return before or after any text value, list element or table name (an SSH key pasted into the console with its line break, a name with a trailing newline) | the value without it |
| a tab inside `quarantine.note` | a space |
| a whole number written with a decimal point (`netflow.version = 9.0`) | the whole number (`9`) |
| `0` or `1` where a key takes true or false (`console.staging = 0`) | `false` or `true` |
| `true` or `false` in `start` or `limit` of a `[dhcp.<network>]` | `1` or `0`, what the earlier release made of them |
| a `[dns] doh_fallback` other than `none` or `plain` while no `[[dns.doh]]` server is set | removed: the key was never read |

The file in `/etc/swirlgate` is rewritten in the plain form by the upgrade (the old file stays in the history, and
`swirlgate config repair` does the same by hand), or at the next confirm. Everything else the stricter checks refuse
stays refused: a line break or a tab in the middle of a value, a NUL or any other control character, a number or
`true` where an address is expected, a fraction where a whole number is expected. What you see when a running config
holds one is below.

### What the upgrade does with your config

After the new files are unpacked and before anything can reboot into them, the package reads the config in
`/etc/swirlgate/swirlgate.toml` with the new code and prints what it found:

1. **It loads, in its plain form already.** Nothing changes.
2. **It loads after the forms above were read as their plain value.** The upgrade prints one line for each, keeps the
   file as it was in the history (the console's **History** page), writes the plain form as the running config and as
   the newest history entry, and goes on. Comments in the file do not survive the rewrite; the copy in the history
   has them. A change that waits for confirmation is left alone: the rewrite happens at the next confirm or with
   `sudo swirlgate config repair`. The lines the upgrade prints about the rewritten values are also part of the
   record of the run that installed the new version: the **Updates** page shows *The configuration was rewritten in
   its plain form: …* with the name of the history entry that keeps the file as it was, and `swirlgate updates` prints
   the same sentence. That includes an upgrade whose running upgrade script is older than the line and does not write it
   into the record: the page and `swirlgate updates` then read it from the config check's note when the note was
   written during that run. The sentence stays until the next run of **Install now** replaces the record.
3. **It does not load.** The upgrade finishes, and then: it prints each refused key with its **line in the file** and
   the value found there, and the way out; it sends an urgent notification; `swirlgate doctor` fails its `boot-config`
   check with the same text; and every console page shows a banner. The running network is untouched until the next
   boot, which then runs the newest confirmed config of the history that does load (the banner and the doctor say
   which), and when none does, a **management network** alone. [What the box runs instead](#what-the-box-runs-instead)
   has the order and the details, [the way out](#the-way-out) is below.

### The way out

The way out of case 3 is the same each time: correct the value at the line named (`sudoedit
/etc/swirlgate/swirlgate.toml`), then `sudo swirlgate config repair`. It writes the plain form of what can be
rewritten, names what is left (nothing is guessed, and `--check` writes nothing), ends the fallback and the banner
once the file loads, and activates the confirmed config at once: the network cards get their port names and the
addresses come up without a reboot. There is no confirm window, because it is the config you confirmed before, in its
plain form, and a rollback would only go back to the fallback being left; if you are connected through the management
network of the fallback, that address goes away, so reconnect at the address of your usual network. The old version is
always the other way: installing it ends the fallback too.

Both steps (the repair and the package's own) check every file the config renders first (the ruleset, the DNS and DHCP
servers, the add-ons' configs) and only then rename a network card or write a file. If a check refuses, nothing has
changed: the network cards keep their names, the box still runs its fallback, the banner and the doctor still say so,
the command names the refusal and exits with 2, and the next run does the whole of it again. If the activation fails
after the cards were renamed, they are given back the names of the boot and the fallback keeps running.

## What the boot does with a config it cannot read

This is how 0.0.61 and every later version behaves; 0.0.60 has no such fallback.

The early boot step renders nothing, because it cannot tell which config is right before `/var/lib/swirlgate` is
mounted. The choice is made once it is. The box says so three ways: the `swirlgate-boot-state` unit ends red in the
journal with the reason and the file it used (it is the only unit that fails for this: `swirlgate-render` ends
normally and notes the reason, so `systemctl --failed` lists one unit that names the problem, not two; it goes away
from the list when the fallback ends, or after a rollback or a confirm that leaves the box on its confirmed config
with nothing unsettled), a notification goes out on the channels you set up, and every console page carries a banner.
`swirlgate doctor` has a `boot-config` check that names the key that is refused and what a reboot runs.

### What the box runs instead

The order is fixed: the newest confirmed config of the history that renders, but only if the checks of its files
accept it (`nft -c` on the ruleset, `dnsmasq --test`, `dnscrypt-proxy -check`, the PPPoE module, the packages the
console's certificate needs) before anything is changed on the box; a config they refuse gives way to the next older
one, **at most five** are tried (a few short processes each, seconds in all, inside the boot unit's five minutes);
then the management network, checked the same way; and when that is refused as well, nothing else: the box stays on
the locked ruleset, which the box's own screen, `swirlgate doctor` and the notification say in so many words
(`locked`), with each refusal and its reason in `boot_fallback.refused` of `/var/lib/swirlgate/state.json`.

The record never says a config runs that does not. That last case needs the keyboard and screen: nothing answers on
the network, and the screen shows no console address in that state, only that you sign in there (or on the serial
console).

From the moment the boot knows it cannot render the config, a ruleset that drops everything except the loopback is
loaded before the network comes up; the ruleset of the config that runs instead replaces it, and when none does it
stays. A boot that runs an earlier config instead renames the network cards to that config's port names before it
brings the network up.

**The management network** is the network of the config's documents that sits in a zone letting the console in (a
fixed address and no gateway, or a DHCP client), with its ports, one zone that accepts input and forwards nothing, no
routing, no DHCP or DNS service, no add-on. The console and SSH answer there.

Where that network comes from, in this order: the documents; the record the last confirm kept of the management
network (its address and ports), for when the value that cannot be read is the address itself; a DHCP client on the
port of a network the documents still describe as the management network, when only its address is unreadable (a
client never serves addresses, so it is safe on any network).

The ports are named for what the network cards carry now (a card is found by the address it was made with, so one that
kept a cloned address across a warm reboot is found too), so the network is up on the first boot, not the second; the
box's own screen and the journal say which source was used. When nothing names such a network, the box comes up with
no network and the doctor, the screen and the notification say so; the way back is `swirlgate factory-config` from its
console.

The management network as a DHCP client takes an address and no router from the server (no default route, so the box
has no way out it would not otherwise have). A boot that runs a management network only, or none, has no uplink by
design and does not wait for one (`systemd-networkd-wait-online` is turned into a no-op for that boot), so the boot
does not sit at "starting" for minutes.

Each of the three boots (an earlier config, a management network only, none) sends one **urgent** notification. The
boot starts the sender once it has handed the network to `systemd-networkd`, and the sender tries again a few times
over about 20 seconds while the address is still coming up, so the message goes out within seconds of the address when
the channel is reachable from that network. A management network often has no route to the internet (and a DHCP last
resort takes no default route on purpose): then the message stays queued and is tried again every minute, and it goes
out only once the configuration is repaired and the box can reach the channel. The failed tries leave one line in the
journal and do not mark the sender's unit as failed.

### How the boot does it

The history is ordered by the order in which entries were written (an index next to them), not by their names, which
are the clock at the confirm: a confirm made while the clock was behind is still the newest. The fallback is bounded
so that it fits the boot: the record is written first, then the ports, the firewall, DNS and DHCP, the clock, the SSH
keys and the console's certificate are brought up inside the `swirlgate-boot-state` unit, and the rest of that config
(Suricata, Zeek, CrowdSec, OpenVPN, IPsec and the other add-ons, the log tuning) is started by a unit of its own,
`swirlgate-boot-fallback-rest`, which no start timeout of the boot reaches. The same unit rebuilds the initramfs when
the fallback changed the port-naming files (a rebuild takes several seconds), so the console and the login screen do
not wait for it.

### What it does not do

- It never changes `/etc/swirlgate/swirlgate.toml` or the history. The file you wrote stays, so installing the
  version that reads it brings it back; the install's own step renders it again and ends the fallback. When that step is refused (a check of a file
  fails, or the file still cannot be read), the install prints the reason and writes it to the journal, the box stays
  on its fallback, and `swirlgate doctor` repeats the last reason.
- It is for the boot only. A change you apply and confirm from the console ends it (the confirmed file replaces the
  one in `/etc`); until then a change on trial starts from the earlier config, and a roll back goes back to the last confirmed config (the earlier one, as the file in `/etc` is left alone while the fallback lasts).
- It does not fall back when you staged or applied a change on purpose and did not confirm it: such a change is
  gone after a reboot, as always, and `/etc` is read as before.
- It does not guess. When nothing in the history renders, the box comes up with the management network alone, and with no
  network at all when nothing names one. In that last case, from the box's own screen, `swirlgate factory-config --mgmt <port> > /etc/swirlgate/swirlgate.toml` writes a
  first config (restore yours from a [backup](backup.md) afterwards), or install the version that wrote the
  file.

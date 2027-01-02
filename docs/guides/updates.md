# OS updates

## What runs at night, and what does not

`unattended-upgrades` runs every day (Debian's own timer) with swirlgate's settings in
`/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades`: Debian's default origins — the security
archive and point releases — get installed while nobody watches. What it never does:

- **no automatic reboot.** A firewall reboots when its owner says so. When a kernel or a driver
  needs one, the console shows it (Status → Health, and System → Maintenance → Updates with the packages that
  asked), and `swirlgate doctor` says so too.
- **no `dist-upgrade`/`full-upgrade`, and no removals.** The nightly run and swirlgate's own run both
  use `upgrade`; with `--with-new-pkgs` a new dependency can come in, but a package is never
  removed to make the set fit. Something that would need a removal is *kept back* and the page
  says which.

### Zeek, CrowdSec and the nightly run

The nightly run takes Debian's origins only. The packages of the add-ons that come from their project's own
repository (Zeek, CrowdSec) are **not** in it: they are upgraded when someone presses **Install now** or runs
`swirlgate upgrade`, which take every source the box has. Debian's own add-on packages (Suricata, OpenVPN,
IPsec, UPS, Unbound, the Prometheus node exporter, the NFS client) are in the nightly run like any other. The cost of leaving a vendor package out of the night is that a fix in Zeek or
CrowdSec waits for a person; the benefit is that nothing restarts a detector at night on the word of a vendor
repository, and a vendor's server being down (or refusing this country, as a CDN once did) cannot touch the
nightly run. The manual run therefore keeps the two apart as far as apt allows, see
[When one package cannot be installed](#when-one-package-cannot-be-installed).

## Where swirlgate itself comes from

The project publishes its packages in a signed apt repository, `apt.swirlgate.org`, with two suites:
**`stable`** (releases) and **`testing`** (releases plus release candidates such as `0.1.0~rc1`). A box
gets new swirlgate versions from it through this source file (opened in a browser, the address shows a short page
with the same steps and the key's fingerprint):

```
# /etc/apt/sources.list.d/swirlgate.sources
Types: deb
URIs: http://apt.swirlgate.org
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/swirlgate.gpg
```

The nightly run above does **not** install swirlgate from it: Debian's default origins name Debian's own
archives only, and this repository's origin is `Swirlgate`. A new swirlgate shows up on System → Maintenance → Updates
as a pending package (after "Check now", or the next nightly list refresh), and "Install now" or
`sudo swirlgate upgrade` installs it with the rest of the set — the owner decides when, because upgrading
the package restarts the console.

A box installed from an ISO that carries the repository's key has both files from the start (the
installer writes them, with `Suites: stable`; no network needed).

**The key comes with the package.** `swirlgate` carries the repository's public key (in
`/usr/share/swirlgate/keyring/`) and its installation puts it at `/usr/share/keyrings/swirlgate.gpg` when that file is missing or differs, replacing it in
one step.

So a key that is rotated or extended reaches a box with an ordinary upgrade, signed by the key the box
already trusts. The package writes **only the key, never the source file**: a box installed from a `.deb` or
using another source does not gain a repository, and a key lying next to no source changes nothing for apt.

`/usr/share/keyrings/swirlgate.gpg` is the project's file: a key of your own belongs in a file of its own with its
own source. Removing or purging the package leaves the key in place (your source may use it).

**Adding the source by hand** (a box installed with apt on an existing Debian 13, or from an older ISO that did
not write it). A box that has a current `swirlgate` already holds the key file, put there
by the package, and needs only the source file (the last command below; check the key first with the
`gpg --show-keys` line); packages from older versions did not carry the key.

A plain Debian 13 has neither `curl` nor `gpg`, so install them first:

```
sudo apt install curl gnupg
sudo curl -fsSLo /usr/share/keyrings/swirlgate.gpg https://apt.swirlgate.org/swirlgate.gpg
gpg --show-keys /usr/share/keyrings/swirlgate.gpg
```

**Check the fingerprint before you go on.** The one `gpg` prints (as 40 digits without spaces) must be:

```
EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D
```

The project publishes the same fingerprint in `SECURITY.md`, on the [install page](../install.md) and in every
release's notes from the first release served by the repository. If `gpg` prints another one, delete the file
and stop. Then write the source file and refresh the lists:

```
printf 'Types: deb\nURIs: http://apt.swirlgate.org\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/swirlgate.gpg\n' \
  | sudo tee /etc/apt/sources.list.d/swirlgate.sources
sudo apt update
```

`apt-cache policy swirlgate` then shows `apt.swirlgate.org` as a source.

The signing subkey expires on 2028-12-05 and the key itself on 2029-12-05. The project ships the extended or
replaced key in a package well before that date (maintainer notes: [`dev/APT-REPOSITORY.md`](https://github.com/swirlgate/swirlgate/blob/main/dev/APT-REPOSITORY.md)); a box that upgrades
in between needs nothing. A box that did not, and whose `apt update` says `Missing key`, `NO_PUBKEY` or
`The following signatures couldn't be verified`, takes the key by hand (see Troubleshooting).

**Release candidates:** `Suites: testing` in the same file. Testing always holds the newest release
too, so a box on testing never falls behind stable. Going back to stable: write `stable` again; apt does
not downgrade by itself (`sudo apt install swirlgate=<version>` does, on purpose).

The source uses plain `http://` on purpose: every index is signed and apt checks every package against
it, so HTTPS would add nothing apt relies on. What plain HTTP does let someone on the path do: see which
files a box fetches, and hold back updates by serving an older, still-valid index. apt never goes back
to an older index once it has a newer one, and each index carries a `Valid-Until` 30 days after its
signing: a box that has been fed nothing newer for that long refuses this source with
"Release file … is expired" (`apt-get update` fails, and the console's "Check now" shows it).

If `apt update` cannot reach apt.swirlgate.org, install the `.deb` from the release page instead:
<https://github.com/swirlgate/swirlgate/releases/latest> (`sudo apt install ./swirlgate_<version>_all.deb`). The
release's signed `SHA256SUMS` lists the `.deb`: [how to check a download](../install-quick.md#what-you-need).

## <a id="the-page-system-updates"></a>The page (System → Maintenance → Updates)

The top line is what is pending and how old the package lists are (since the last refresh that worked: "Check
now" or Debian's daily apt run; apt dates each list by its server, so the files alone can look hours old right
after a refresh that found nothing new); "Check now" refreshes the
lists (`apt-get update`), "Install now" starts the upgrade — and refreshes the lists itself first, so it
installs what is current even when nobody pressed "Check now" (a refresh that fails is noted in the run's log and
the upgrade goes on with the lists the box has). When another apt holds the lists at that moment (a "Check now" still
running, Debian's daily run), the upgrade waits for it, up to about two minutes, and refreshes then.

One package source that fails while the others answer
(a third-party repository down, or its Release file expired: apt then exits with an error although it fetched
the rest) does not make "Check now" fail: the lists are refreshed and the page names the source that failed.
While that is the last refresh's result, the top line does not call the lists fresh: it says they are incomplete,
names the failed source in one line and counts the pending updates as "at least N", because the failed source's
packages are not in the count. `swirlgate updates` says the same, and `swirlgate doctor` warns on its `updates`
check. The next "Check now" or Debian's daily run in which every source answers clears it.
Only swirlgate's own refresh records or clears the failed source: an `apt-get update` you run by hand neither adds
it when it fails nor removes it when it succeeds, so the page and doctor keep showing the earlier state until the next
"Check now" or the product's scheduled check, or until Debian's daily run has refreshed the lists.

When no source answers at all, "Check now" fails and the lists keep their old age, also when apt itself exits
without an error (it reports connection failures only as warnings).

A **wrong clock** is the other way a refresh does nothing: apt ignores a signed list that is dated after the
box's own clock ("Not live until …", "… is not valid yet") and exits without an error. "Check now" then says that
the lists may not be refreshed, quotes apt's line and points at `timedatectl` and `chronyc tracking`; it does not
count the run as a refresh, so the age of the lists stays what it was.

The same clock shows in the age line. Package lists dated after the box's clock (by more than a few minutes) are
neither "fresh" nor "0.0 days old": the page and `swirlgate updates` say that the box's clock is behind its package
lists and that their age cannot be told. The seconds are in `lists_clock_behind` of
the root helper's `updates-status` answer.

A unit that ran while the clock was wrong (the add-on keys refresh failing with "certificate has expired", say) stays
failed until its next run; `sudo systemctl reset-failed <unit>` clears it once the clock is right.

Debian's own nightly units behave the same way, so such a source never stops the security updates. Adding an
add-on runs `apt-get update` too, with the same rule. Both are refused — with the reason —
while apt is busy: Debian's daily units (the nightly run is one of them), an upgrade started here, or
another process holding dpkg's lock.

![System → Maintenance → Updates](../images/console/updates.png#gh-light-mode-only)
![System → Maintenance → Updates](../images/console/updates-dark.png#gh-dark-mode-only)

"Install now" runs the whole set in its own transient service, `swirlgate-upgrade.service`. That is
deliberate: upgrading the swirlgate package restarts the console, and a child process of the console
would be killed halfway through dpkg. A unit belongs to systemd, so the run outlives the process
that started it.

While it runs, the page follows it: a small script (`/static/updates-watch.js`, the console's only
one, served from the console itself) asks every few seconds whether the run is still going and reloads the page when it
is over, so the outcome appears by itself. The question is a small answer (`/updates/state`) that costs one
`systemctl` call, shared by every open tab within a few seconds; it does not render the page. The package stops the console before it replaces the console's files and starts it again when the package is set up, so for those seconds (up to half a minute with
several sessions open) the address refuses connections instead of answering with an error page, and the console never shows a page made from files of two versions; the script keeps trying until the console answers (the page says so meanwhile), in every
open session that was loaded while the run was going. If the package is never set up (the unpack fails or is killed), a
timer starts the console again five minutes after the stop, and, when dpkg is still running then (a long unpack), waits for it to end, 30 minutes at most. "stop following" turns it off. A tab that was loaded
**before** the run started, an idle page, does not ask: it does not know about a run started later (from a shell, from
another session or by the box's own timer) and keeps showing what it showed. An idle page does not poll on purpose, so
that a page left open for days costs the console nothing; reload it to see a run that began since. Without script the page falls back to reloading itself every 5
seconds, which can land in the restart and leave the browser on its error page: reload by hand then.

A run that was killed (or a box that went down mid-run) leaves no outcome; the page says
**interrupted** with its start time. After a power cut the record of the run may be empty: the page then says
**interrupted** without a time, because an empty or unreadable `current.json` counts as an interrupted run too.
The script writes both records whole to a side file, flushes it to the disk and renames it, so a cut leaves the old
file or the new one, not a file with no bytes in it.

How a killed run ended is in the journal, not in `systemctl`: the run is a transient unit that systemd unloads
when it ends, failed or not, so a later `systemctl show swirlgate-upgrade` answers `Result=success` as it does for any
unit it no longer has. Read `journalctl -u swirlgate-upgrade` (it names the signal that ended the run); the page and
`swirlgate updates` read the record, and an interrupted run has none.

### What the last manual run says

The page and `swirlgate updates` say what the run did, in one of these shapes (times are the box's local time):

| Shape | Meaning |
|---|---|
| **N packages upgraded** | the packages, each *from → to* (a new package has no *from*); the time the run ended |
| **nothing to do** | no package was upgraded, the lists were refreshed, and nothing that has an update is held or kept back (a hold on a package with no update does not count) |
| **held back: nothing was upgraded** | nothing was upgraded; `apt-mark hold` (named) or packages apt would have had to remove something to touch (kept back, named) stood in the way |
| **nothing was upgraded: the package lists could not be refreshed** | nothing was upgraded and `apt-get update` reported a failure; apt's first error lines are quoted (they usually name the URL and the reason), cut at 300 characters |
| **failed: …** | apt or a hook failed; the outcome names which, and apt's last `E:` line is quoted. The packages dpkg could not finish and those apt could not download are named, and what was upgraded before the failure stays listed ([When one package cannot be installed](#when-one-package-cannot-be-installed)) |

Packages upgraded while others were held, or upgraded from the old lists after a failed refresh, show both: the
table and the held or warning line under it.

The record has two words for the same run. `result` (`upgraded`,
`nothing`, `held`, `refresh_failed`, `failed`) is what `swirlgate upgrade` takes its exit status from: **0** for
`upgraded` (also when something was held, or a source failed: the warning is printed), `nothing` and `held` (the hold
is yours); **1** for `refresh_failed` (nothing upgraded and a source failed: the run cannot tell Debian's source from
swirlgate's, so any failing source counts) and for `failed` (a result a later version adds, which this one does not know, counts as success when its `outcome` is `ok`).

`outcome` is the older, shorter word: `ok` only when
the lists were refreshed and nothing was left behind, otherwise `held back`, `lists not refreshed` or
`failed: …`, so that an older reader never calls an unfinished run ok.

If dpkg's package list could not be read
before or after the run, no versions are compared: the page names the packages apt set up and says their versions
are not known.

The upgrade runs apt, apt-mark and dpkg-query with `LC_ALL=C.UTF-8` (built into glibc on Debian 13), whatever locale the
system has, because the record is made from their English output (apt's messages, and those of the maintainer
scripts it runs, are then English; the character type stays UTF-8).

A record
written by an older version names the packages set up but not their versions, and a run it called ok
with no package may have failed to refresh the lists: the page says so instead of "nothing to do".

While a run goes, the page does not list pending updates (the simulation would run against a dpkg that is
changing, and it is by far the dearest part of the status). The page without script, which reloads itself, still asks
for the whole status each time.

The page also shows what the nightly run did last, what is held back by
`apt-mark hold`, and the pending table: package, from → to, and a security mark (the origin
says so). A viewer reads; an admin acts.

### When one package cannot be installed

Two things can go wrong with a single package while the others are fine, and the run handles both so that the rest
of the system is still updated:

- **apt cannot download a package** (a vendor repository is down, or answers 403 to this box). apt is asked
  for `--fix-missing`: it upgrades everything it did fetch and ends with an error for the one it did not. A
  source that fails to refresh was already tolerated (the run goes on with the lists the box has); without
  `--fix-missing` the stale list of that source would still have named a package apt then failed to
  download, and apt would have stopped before upgrading anything, Debian's security updates included. The
  page shows **Not downloaded: …** and the next run tries again.
- **a package's own install step fails** (CrowdSec's calls its vendor's hub when it is upgraded). dpkg goes on with
  the packages that do not depend on it, and ends with an error. The page names the package under **dpkg could not
  finish: …** with `sudo dpkg --configure -a` (taken from apt's "Errors were encountered while processing" lines),
  and the packages that were upgraded in the same run stay listed under the failure.

A package's install step usually stops the package's service first and starts it last, so a failing step leaves
the service stopped. After every run, good or failed, swirlgate starts again the add-on services that were running
before it and are not now, and the page says which (**Add-on services started again or restarted by the run**).
A vendor that is still unreachable does not stop that: starting a service needs no network.

A service that is swirlgate's own unit for an add-on (`swirlgate-zeek`, `swirlgate-suricata`, `swirlgate-openvpn`, `swirlgate-upsd`, `swirlgate-unbound`) is
not the package's, so the package's scripts never restart it, and it would go on running the replaced program. After
**every** dpkg run (this page's, unattended upgrades, a hand-run apt) a hook restarts an add-on service whose
processes still run a program file that was replaced: the same check `needrestart` makes. A service whose
*libraries* were replaced is not restarted by it; a reboot or a restart does that. A restart the hook did during
this page's run is named in the run's record too: swirlgate notes when each service became active before the run and
lists the ones that started over.

### What the nightly run did last

The page and `swirlgate updates` show the last automatic run that has an outcome, read from
`/var/log/unattended-upgrades/unattended-upgrades.log`: its start time, then what it installed, that it found nothing
to do, or the error it logged. The log has no time zone, so the start time is the box's local time. The file is read
from its last 256 KiB. When it holds no run with an outcome (just after logrotate moved it, once a month), the rotated
files, `unattended-upgrades.log.1.gz` and the older ones, are read the same way, the newest first. Debian's two daily
apt services write the log in English whatever the language of the box: swirlgate sets that for them (a run you start by
hand in a shell of another language is not recognised).

A run that has no outcome line is skipped. The script may be running right now, may have been stopped, or may have
ended early before it looked for packages (the log then stops after "Initial whitelist"). The page shows the newest
run that does have an outcome, and its date tells you how old it is. When no run has one, the page says that no run
was found.

### A package dpkg has not finished

When a package's install step fails, dpkg leaves the package half-configured. From then on every apt run fails, the
nightly one too, and a pending list of "0 updates" would be misleading. So the page, before anything else, names
every package that dpkg has not finished, with its version, and says that every update run fails until it is
finished. `swirlgate updates` prints the same line first, with the state dpkg records (`half-configured`, `unpacked`,
`triggers-awaited`, `triggers-pending` or `half-installed`). The list comes from `dpkg-query` and is read without
changing anything. It is not read while apt or dpkg is busy, because a run in progress passes through these states.
A package that was removed but kept its configuration files (`rc`) is not a problem and is not listed.

Finish them with:

```
sudo dpkg --configure -a
```

Fix the cause first when you know it (a service the package could not reach, a full disk). A package listed as
`half-installed` may need `sudo apt install --reinstall <package>` instead.

`swirlgate doctor` has a `packages` check for the same thing (Status → Health shows it). It is OK when dpkg has
finished every package. It is a warning, never a failure, and names each package with its version and state and the
command above. It is skipped while apt or dpkg is busy.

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
3. **It does not load.** The upgrade finishes, and then: it prints each refused key with its **line in the file**
   and the value found there, and the way out; it sends an urgent notification; `swirlgate doctor` fails its
   `boot-config` check with the same text; and every console page shows a banner. The running network is untouched
   until the next boot, which then runs the newest confirmed config of the history that does load (the banner and
   the doctor say which), and when none does, a **management network** alone: the network of the config's documents
   that sits in a zone letting the console in (a fixed address and no gateway, or a DHCP client), with its ports,
   one zone that accepts input and forwards nothing, no routing, no DHCP or DNS service, no add-on. The console and
   SSH answer there. Where that network comes from, in this order: the documents; the record the last confirm kept of
   the management network (its address and ports), for when the value that cannot be read is the address itself; a
   DHCP client on the port of a network the documents still describe as the management network, when only its address
   is unreadable (a client never serves addresses, so it is safe on any network). The ports are named for what the
   network cards carry now (a card is found by the address it was made with, so one that kept a cloned address across a
   warm reboot is found too), so the network is up on the first boot, not the second; the box's own screen and the
   journal say which source was used. When nothing names such a network, the box comes up with no network and the
   doctor, the screen and the notification say so; the way back is `swirlgate factory-config` from its console.
   From the moment the boot knows it cannot render the config, a ruleset that drops everything except the loopback is
   loaded before the network comes up; the ruleset of the config that runs instead replaces it, and when none does it
   stays. The order is fixed: the newest confirmed config of the history that renders, but only if the checks of its
   files accept it (`nft -c` on the ruleset, `dnsmasq --test`, `dnscrypt-proxy -check`, the PPPoE module, the packages
   the console's certificate needs) before anything is changed on the box; a config they refuse gives way to the next
   older one, **at most five** are tried (a few short processes each, seconds in all, inside the boot unit's five
   minutes); then the management network, checked the same way; and when that is refused as well, nothing else: the
   box stays on the locked ruleset, which the box's own screen, `swirlgate doctor` and the notification say in so many
   words (`locked`), with each refusal and its reason in `boot_fallback.refused` of
   `/var/lib/swirlgate/state.json`. The record never says a config runs that does not. That last case needs the
   keyboard and screen: nothing answers on the network, and the screen shows no console address in that state, only
   that you sign in there (or on the serial console). A boot that runs an earlier config instead renames the network cards to that config's port names before it
   brings the network up. The management network as a DHCP client takes an address and no router from the server (no
   default route, so the box has no way out it would not otherwise have). A boot that runs a management network only,
   or none, has no uplink by design and does not wait for one (`systemd-networkd-wait-online` is turned into a no-op
   for that boot), so the boot does not sit at "starting" for minutes. Each of the three boots (an earlier config, a
   management network only, none) sends one **urgent** notification. The boot starts the sender once it has handed the
   network to `systemd-networkd`, and the sender tries again a few times over about 20 seconds while the address is
   still coming up, so the message goes out within seconds of the address when the channel is reachable from that
   network. A management network often has no route to the internet (and a DHCP last resort takes no default route on
   purpose): then the message stays queued and is tried again every minute, and it goes out only once the
   configuration is repaired and the box can reach the channel. The failed tries leave one line in the journal and
   do not mark the sender's unit as failed.

The way out of case 3 is the same each time: correct the value at the line named (`sudoedit
/etc/swirlgate/swirlgate.toml`), then `sudo swirlgate config repair`. It writes the plain form of what can be
rewritten, names what is left (nothing is guessed, and `--check` writes nothing), ends the fallback and the banner
once the file loads, and activates the confirmed config at once: the network cards get their port names and the
addresses come up without a reboot. There is no confirm window, because it is the config you confirmed before, in
its plain form, and a rollback would only go back to the fallback being left; if you are connected through the
management network of the fallback, that address goes away, so reconnect at the address of your usual network. The old version is always the other way: installing it
ends the fallback too.

Both steps (the repair and the package's own) check every file the config renders first (the ruleset, the DNS and DHCP
servers, the add-ons' configs) and only then rename a network card or write a file. If a check refuses, nothing has
changed: the network cards keep their names, the box still runs its fallback, the banner and the doctor still say so,
the command names the refusal and exits with 2, and the next run does the whole of it again. If the activation fails
after the cards were renamed, they are given back the names of the boot and the fallback keeps running.

## Going back to an older version

The supported way back is the snapshot ([Snapshots](snapshots.md)): it takes the package and `/etc`, the config
included, back together. Installing an older package by hand (`sudo apt install swirlgate=<version>`) leaves the
config as it is, and a config that was confirmed under a newer version can carry settings the older one does not
know. Such a file is refused, as every change that names an unknown setting is.

**The older version says that the console's database is newer.** After such an install, its commands and the
console's log print *the console database is at schema version N, newer than the M this version knows … reinstall
that version or newer*. It is a warning and nothing is broken: a newer version only adds to the database, so the
older one opens it and works with the part it knows, and your accounts, history and actions are there. Something
only the newer version knows can still be listed without the older one being able to act on it; the release note
of the version you left says which. The line stops when that version, or a newer one, is installed again.

**With a PPPoE uplink,** restart the session after installing 0.0.62 or a lower version: `sudo systemctl restart
swirlgate-pppoe.service` (`swirlgate-pppoe@<network>.service` for each with several). The session that is up keeps the
limits it was started with, and the older version's hooks cannot work inside them. Until the restart, a redial
does not change `/etc/resolv.conf`, does not restart the port-mapping engine and does not tell chrony; traffic passes as before.
The same command is needed after installing any older version that runs `pppd` as root, and the package says so while the
older version is installed: that version believes only root's notes, so after the next redial of the session that is up the
box would not know the provider's DNS servers.

**Going back to 0.0.60 needs one step first.** 0.0.60 has no fallback: it refuses a config that names a setting it does
not know, renders nothing at the boot, and the box comes up **without a network** (reachable only from its own console).
These settings are new in 0.0.61, so take them out of the config **before** installing 0.0.60, apply the change and
confirm it:

- `[dns]`: `rebind_localhost_ok`
- `[console]`: `docs_public`, `allowed_hosts`
- `[brain.model]`: `temperature`
- the whole `[brain.thresholds]` table (`scan_hosts`, `scan_ports`, `scan_unanswered_percent`, `login_failures`,
  `login_probes`, `login_window_minutes`, `alert_rules`, `alert_targets`, `brain_refusals`,
  `dns_queries_per_round`)

`sudo grep -nE 'rebind_localhost_ok|docs_public|allowed_hosts|temperature|brain.thresholds' /etc/swirlgate/swirlgate.toml`
shows which of them the file has; the console writes none of them while they hold their defaults. A box that was
already installed with 0.0.60 over such a config and has no network is repaired from its own console: remove the lines
from `/etc/swirlgate/swirlgate.toml` and reboot, or write a first config with `swirlgate factory-config`.

After going back to 0.0.60, `swirlgate action list` of 0.0.60 can show an action as running with an absurd time left:
its row is dated in the future, made while the clock was set ahead. It is not in force (the kernel's set does not hold
it), and `swirlgate action release <id>` clears the line.

The package takes its timer that looks at timed actions out of the way when 0.0.60 replaces it. A box that was taken
back by a version without that step shows `swirlgate-actions-look.timer` as failed;
`sudo systemctl disable swirlgate-actions-look.timer && sudo systemctl reset-failed swirlgate-actions-look.timer`
clears it.

## What the boot does with a config it cannot read

This is how 0.0.61 and every later version behaves; 0.0.60 has no such fallback. What the box runs instead, and in which
order it tries (an earlier confirmed config, then a management network alone), is under
[What the upgrade does with your config](#what-the-upgrade-does-with-your-config), case 3. This section adds how the boot
does it and what it leaves alone.

The early boot step renders nothing, because it cannot tell which config
is right before `/var/lib/swirlgate` is mounted. The choice is made once it is. The box says so three ways: the
`swirlgate-boot-state` unit ends red in the journal with the reason and the file it used (it is the only unit that
fails for this: `swirlgate-render` ends normally and notes the reason, so `systemctl --failed` lists one unit that names
the problem, not two; it goes away from the list when the fallback ends, or after a rollback or a confirm that leaves the box on its confirmed config with nothing unsettled), a notification goes out
on the channels you set up, and every console page carries a banner. `swirlgate doctor` has a `boot-config` check
that names the key that is refused and what a reboot runs.

The history is ordered by the order in which entries were written (an index next to them), not by their names, which
are the clock at the confirm: a confirm made while the clock was behind is still the newest. The fallback is bounded
so that it fits the boot: the record is written first, then the ports, the firewall, DNS and DHCP, the clock, the SSH
keys and the console's certificate are brought up inside the `swirlgate-boot-state` unit, and the rest of that config
(Suricata, Zeek, CrowdSec, OpenVPN, IPsec and the other add-ons, the log tuning) is started by a unit of its own,
`swirlgate-boot-fallback-rest`, which no start timeout of the boot reaches. The same unit rebuilds the initramfs
when the fallback changed the port-naming files (a rebuild takes several seconds), so the console and the login screen
do not wait for it.

The console's own database (users, sessions, the audit log) is not rolled back by a package downgrade. One written by
a newer version still opens, so that you can sign in, and the journal (`journalctl -u swirlgate-web`) carries a
warning that its schema is newer than the installed version knows. Install the newer version again if a page misbehaves.

What it does **not** do:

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

## From a shell

```
sudo swirlgate updates    # the same status as text
sudo swirlgate upgrade    # start it, wait, print the outcome (never package names)
```

`swirlgate upgrade` prints apt's last lines, the outcome (`ok`, `held back`, `lists not refreshed`,
`failed: …`), the same description as the page (what was upgraded, from → to, what was held and why) and whether a
reboot is needed now. It reports the run it started: if the run was killed (it left its in-progress record behind, or
the only record is an older run's) it prints the *interrupted* sentence and exits **1**, never the previous run's
outcome. There are no verbs that install or remove one named package: an upgrade is always
the whole set. The reboot is the owner's choice: the console asks twice (its second page says
what will happen — the network is down for about a minute), and refuses while anything apt-related
is running.

## The hook directories

`/usr/lib/swirlgate/upgrade.d/pre/` and `/usr/lib/swirlgate/upgrade.d/post/` run before and after apt,
every executable in sorted order. **A hook that exits non-zero stops the upgrade** with its name
as the outcome — a pre hook that fails means nothing was installed; a post hook that fails means
apt succeeded and the check after it did not. The package ships both directories empty; they are
yours: a check before the upgrade, a test after it. The btrfs root's snapshot around every upgrade does not
use them; snapper's apt hook takes it.

A hook finds where it runs in its environment: `SWIRLGATE_UPGRADE_PHASE` is `pre` or `post`; a post hook also gets
`SWIRLGATE_UPGRADE_APT_EXIT` (apt's exit status, `0` when it succeeded) and `SWIRLGATE_UPGRADE_CHANGED` (`yes`). **The
post hooks run whenever packages changed**, also when apt ended with an error after upgrading what it could fetch (see
[When one package cannot be installed](#when-one-package-cannot-be-installed)): exactly then the check after the
upgrade is wanted. They do not run when a failed run changed nothing.

After a run that changed packages the script asks `dpkg --audit` what is left unpacked or half-configured, runs
`dpkg --configure -a` once for it, and names what is still not configured in the record (`left_unconfigured`;
`configure_tried` says it was attempted). The `packages` check of `swirlgate doctor` reads the same state.

## Where the records live

| Path | What |
|---|---|
| `/var/lib/swirlgate/upgrade/current.json` | only while an upgrade runs (start time); one that is left behind, empty or not, is an interrupted run |
| `/var/lib/swirlgate/upgrade/last.json` | the last run: started, finished (epoch seconds), outcome, packages, reboot_required, apt_exit; and result, upgraded (name, from, to), held, kept_back, refresh_ok, refresh_error, error, versions_known, failed_packages, not_fetched, restarted, left_unconfigured, configure_tried, config_rewritten, run (the run's id). Readers must treat the fields after the first six as optional: a version before the extension did not write them. |
| `/var/lib/swirlgate/upgrade/last.log` | apt's last 200 lines, without the "Reading database … 45%" progress counters (root only, 0600) |

## Troubleshooting

- **"apt is busy"** — one of `apt-daily`, `apt-daily-upgrade` (the nightly run) or `swirlgate-upgrade`
  is running, or something holds `/var/lib/dpkg/lock-frontend`. The status names
  which. Wait for it; do not kill dpkg.
- **`interrupted`** — a run died without writing its record (with a start time, or without one when the
  record was left empty by a power cut). Read `journalctl -u swirlgate-upgrade`,
  check `dpkg --audit`, then run `swirlgate upgrade` again (apt resumes where it stopped).
- **The upgrade was cut in the middle** (a power cut, a killed `apt`). What `sudo dpkg --configure -a` repairs
  depends on where it was cut. Cut while a package was being **configured** (its `postinst`, the triggers):
  the package is `half-configured` or `triggers-pending`, and `dpkg --configure -a` finishes it. Cut while a package was
  being **unpacked**: dpkg lists it as `half-installed` (or `unpacked` with files missing), and `dpkg --configure -a`
  has nothing it can do with it. The package has to be installed again: `sudo apt install --reinstall <package>`,
  or "Install now" once more on this page (`sudo swirlgate upgrade`), which unpacks the packages that are
  not at their new version again. [A package dpkg has not finished](#a-package-dpkg-has-not-finished) names the
  states; the Updates page and `swirlgate doctor` (`packages`) show them.
- **A plain `apt upgrade` over SSH stopped at a question, or without a terminal, and swirlgate is `unpacked`.**
  Six files of the package are configuration files in dpkg's sense (the apt settings of unattended upgrades, the add-on
  service restart, the sshd key snippet and three PPP hooks). When you changed one of them and a new version
  changes it too, dpkg asks which one to keep. With no terminal to ask on (`apt -y` from a script or a cron job) it ends
  the package half-way: unpacked, not configured, and every later apt run fails. Answer it on a terminal with
  `sudo dpkg --configure -a`, or keep your version without a question with
  `sudo apt-get -o Dpkg::Options::=--force-confold upgrade`. The Updates page and `swirlgate upgrade` always keep
  your version and never ask; `swirlgate doctor` (`packages`) names the package while it is unfinished.
- **The disk is full (btrfs root) and deleting files does not help.** A snapshot keeps every file it was taken
  with, so space that was freed does not come back while a snapshot that still holds the files exists. The apt
  hook takes a pair around every run, including the one that failed for lack of space. Free the space where it is held:
  `sudo swirlgate snapshots` shows the pairs, the space and the old roots a rollback left; **Delete old root** on
  System → Maintenance → Snapshots (or `sudo swirlgate priv snapshots-drop-old-root NAME`) is the biggest single gain, and snapper's own
  `sudo snapper -c root delete <number>` removes a pair you no longer need. Then `sudo dpkg --configure -a` and
  the run again. [Snapshots](snapshots.md#when-it-goes-wrong) has the rest.
- **The run itself**: `journalctl -u swirlgate-upgrade` while it runs; after it, `last.log` holds the
  last 200 lines of apt. The unit has a one-hour ceiling of its own (`TimeoutStartSec=3600`).
- **`apt update` says `Missing key`, `NO_PUBKEY` or "signatures couldn't be verified" for apt.swirlgate.org**:
  the box holds a key older than the one the repository signs with, and could not receive the new one from a
  package. Debian's own sources keep working meanwhile; only the swirlgate source is refused. Install the key by
  hand and check the fingerprint (the one in `SECURITY.md`):
  ```
  sudo apt install curl                     # if it is missing
  sudo curl -fsSLo /usr/share/keyrings/swirlgate.gpg https://apt.swirlgate.org/swirlgate.gpg
  gpg --show-keys /usr/share/keyrings/swirlgate.gpg
  sudo apt update
  ```
  Or, with no network to the repository, `sudo apt install ./swirlgate_<version>_all.deb` from the release page:
  the package carries the key and puts it in place.
- **`Missing key` again after a reinstall or a reconfigure.** The package puts its own copy of the key in place
  whenever it is installed or reconfigured and the file differs. After a key was rotated, reinstalling an *older*
  `swirlgate` (`apt install ./old.deb`, `apt install swirlgate=<old version>`, `dpkg-reconfigure` of
  one that was downgraded) therefore puts the older key back, and `apt update` refuses the repository again.
  Fix: install the newest version (`sudo apt install --reinstall swirlgate` from a source that still works, or the
  `.deb` of the newest release from the release page), or fetch the key by hand as above. Nothing merges two keys.
- **The run failed and names a package** (`dpkg could not finish: crowdsec`). The package's own install step failed,
  most often because something it fetches was out of reach that evening. Read the step's own message in
  `/var/lib/swirlgate/upgrade/last.log`, then `sudo dpkg --configure -a` once the cause is gone. The service was started
  again by the run (the page lists it), and swirlgate itself is installed even when this run ended in an error.
- **Held packages** (`apt-mark hold`) are listed on the page and stay out of every run — nightly
  and manual alike. A manual run that finds one with an update says **held back**, not ok.

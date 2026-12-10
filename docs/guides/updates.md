# OS updates

## What runs at night, and what does not

`unattended-upgrades` runs every day (Debian's own timer) with swirlgate's settings in
`/etc/apt/apt.conf.d/52swirlgate-unattended-upgrades`: Debian's default origins — the security
archive and point releases — get installed while nobody watches. What it never does:

- **no automatic reboot.** A firewall reboots when its owner says so. When a kernel or a driver
  needs one, the console shows it (Security page, and System → Updates with the packages that
  asked), and `swirlgate doctor` says so too.
- **no `dist-upgrade`/`full-upgrade`, and no removals.** The nightly run and swirlgate's own run both
  use `upgrade`; with `--with-new-pkgs` a new dependency can come in, but a package is never
  removed to make the set fit. Something that would need a removal is *kept back* and the page
  says which.

## Where swirlgate itself comes from

The project publishes its packages in a signed apt repository, `apt.swirlgate.org`, with two suites:
**`stable`** (releases) and **`testing`** (releases plus release candidates such as `0.1.0~rc1`). A box
gets new swirlgate versions from it through this source file:

```
# /etc/apt/sources.list.d/swirlgate.sources
Types: deb
URIs: http://apt.swirlgate.org
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/swirlgate.gpg
```

The nightly run above does **not** install swirlgate from it: Debian's default origins name Debian's own
archives only, and this repository's origin is `Swirlgate`. A new swirlgate shows up on System → Updates
as a pending package (after "Check now", or the next nightly list refresh), and "Install now" or
`sudo swirlgate upgrade` installs it with the rest of the set — the owner decides when, because upgrading
the package restarts the console.

A box installed from an ISO that carries the repository's key has both files from the start (the
installer writes them, with `Suites: stable`; no network needed).

**The key comes with the packages.** `swirlgate` and `swirlagent` each carry the repository's public key (in a
directory of their own, `/usr/share/swirlgate/keyring/` and `/usr/share/swirlagent/keyring/`) and their
installation puts it at `/usr/share/keyrings/swirlgate.gpg` when that file is missing or differs, replacing it in
one step.

So a key that is rotated or extended reaches a box with an ordinary upgrade, signed by the key the box
already trusts. The package writes **only the key, never the source file**: a box installed from a `.deb` or
using another source does not gain a repository, and a key lying next to no source changes nothing for apt.

`/usr/share/keyrings/swirlgate.gpg` is the project's file: a key of your own belongs in a file of its own with its
own source. Removing or purging a package leaves the key in place (the other package, or your source, may use it).

**Adding the source by hand** (a box installed with apt on an existing Debian 13, or from an older ISO that did
not write it). A box that has a current `swirlgate` or `swirlagent` already holds the key file, put there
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
replaced key in a package well before that date (maintainer notes: `dev/APT-REPOSITORY.md`); a box that upgrades
in between needs nothing. A box that did not, and whose `apt update` says `Missing key`, `NO_PUBKEY` or
`The following signatures couldn't be verified`, takes the key by hand (see Troubleshooting).

**Release candidates:** `Suites: testing` in the same file. Testing always holds the newest release
too, so a box on testing never falls behind stable. Going back to stable: write `stable` again; apt does
not downgrade by itself (`sudo apt install swirlgate=<version>` does, on purpose).

The source uses plain `http://` on purpose: every index is signed and apt checks every package against
it, so HTTPS would add nothing apt relies on, and a direct-link brain can then fetch through the
firewall's update proxy without a tunnel. What plain HTTP does let someone on the path do: see which
files a box fetches, and hold back updates by serving an older, still-valid index. apt never goes back
to an older index once it has a newer one, and each index carries a `Valid-Until` 30 days after its
signing: a box that has been fed nothing newer for that long refuses this source with
"Release file … is expired" (`apt-get update` fails, and the console's "Check now" shows it).

If `apt update` cannot reach apt.swirlgate.org, install the `.deb` from the release page instead:
<https://github.com/swirlgate/swirlgate/releases/latest> (`sudo apt install ./swirlgate_<version>_all.deb`).

A direct-link brain's update proxy ([brain guide](brain.md#how-a-direct-link-brain-gets-its-updates)) is for the
brain only: the firewall's own updates are unchanged.

## The page (System → Updates)

The top line is what is pending and how old the package lists are (since the last refresh that worked: "Check
now" or Debian's daily apt run; apt dates each list by its server, so the files alone can look hours old right
after a refresh that found nothing new); "Check now" refreshes the
lists (`apt-get update`), "Install now" starts the upgrade — and refreshes the lists itself first, so it
installs what is current even when nobody pressed "Check now" (a refresh that fails is noted in the run's log and
the upgrade goes on with the lists the box has).

One package source that fails while the others answer
(a third-party repository down, or its Release file expired: apt then exits with an error although it fetched
the rest) does not make "Check now" fail: the lists are refreshed and the page names the source that failed.

When no source answers at all, "Check now" fails and the lists keep their old age, also when apt itself exits
without an error (it reports connection failures only as warnings).

Debian's own nightly units behave the same way, so such a source never stops the security updates. Adding an
add-on runs `apt-get update` too, with the same rule. Both are refused — with the reason —
while apt is busy: Debian's daily units (the nightly run is one of them), an upgrade started here, or
another process holding dpkg's lock.

![System → Updates](../images/console/updates.png#gh-light-mode-only)
![System → Updates](../images/console/updates-dark.png#gh-dark-mode-only)

"Install now" runs the whole set in its own transient service, `swirlgate-upgrade.service`. That is
deliberate: upgrading the swirlgate package restarts the console, and a child process of the console
would be killed halfway through dpkg. A unit belongs to systemd, so the run outlives the process
that started it.

While it runs, the page follows it: a small script (`/static/updates-watch.js`, the console's only
one, served from the console itself) asks for the page every few seconds and reloads it when the run is over, so
the outcome appears by itself. The upgrade restarts the console for a few seconds, up to half a minute with
several sessions open; the script keeps trying until the console answers (the page says so meanwhile), in every
open session. "stop following" turns it off. Without script the page falls back to reloading itself every 5
seconds, which can land in the restart and leave the browser on its error page: reload by hand then.

A run that was killed (or a box that went down mid-run) leaves no outcome; the page says
**interrupted** with its start time.

### What the last manual run says

The page and `swirlgate updates` say what the run did, in one of these shapes (times are the box's local time):

| Shape | Meaning |
|---|---|
| **N packages upgraded** | the packages, each *from → to* (a new package has no *from*); the time the run ended |
| **nothing to do** | no package was upgraded, the lists were refreshed, and nothing that has an update is held or kept back (a hold on a package with no update does not count) |
| **held back: nothing was upgraded** | nothing was upgraded; `apt-mark hold` (named) or packages apt would have had to remove something to touch (kept back, named) stood in the way |
| **nothing was upgraded: the package lists could not be refreshed** | nothing was upgraded and `apt-get update` reported a failure; apt's first error lines are quoted (they usually name the URL and the reason), cut at 300 characters |
| **failed: …** | apt or a hook failed; the outcome names which, and apt's last `E:` line is quoted |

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

While a run goes, the page follows it and does not list pending updates (the simulation would run against a dpkg
that is changing, and it is by far the dearest part of the status): the console then answers each follow-up request
from the unit's state and a few small files, in tens of milliseconds instead of seconds.

The page also shows what the nightly run did last, what is held back by
`apt-mark hold`, and the pending table: package, from → to, and a security mark (the origin
says so). A viewer reads; an admin acts.

### What the nightly run did last

The page and `swirlgate updates` show the last automatic run that has an outcome, read from
`/var/log/unattended-upgrades/unattended-upgrades.log`: its start time, then what it installed, that it found nothing
to do, or the error it logged. The log has no time zone, so the start time is the box's local time. The file is read
from its last 256 KiB. When it holds no run with an outcome (just after logrotate moved it, once a month), the newest
rotated file, `unattended-upgrades.log.1.gz`, is read the same way.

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

`swirlgate doctor` has a `packages` check for the same thing (System → Security shows it). It is OK when dpkg has
finished every package. It is a warning, never a failure, and names each package with its version and state and the
command above. It is skipped while apt or dpkg is busy.

## From a shell

```
sudo swirlgate updates    # the same status as text
sudo swirlgate upgrade    # start it, wait, print the outcome (never package names)
```

`swirlgate upgrade` prints apt's last lines, the outcome (`ok`, `held back`, `lists not refreshed`,
`failed: …`), the same description as the page (what was upgraded, from → to, what was held and why) and whether a
reboot is needed now. There are no verbs that install or remove one named package: an upgrade is always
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

## Where the records live

| Path | What |
|---|---|
| `/var/lib/swirlgate/upgrade/current.json` | only while an upgrade runs (start time) |
| `/var/lib/swirlgate/upgrade/last.json` | the last run: started, finished (epoch seconds), outcome, packages, reboot_required, apt_exit; and result, upgraded (name, from, to), held, kept_back, refresh_ok, refresh_error, error. Readers must treat the fields after the first six as optional: a version before the extension did not write them. |
| `/var/lib/swirlgate/upgrade/last.log` | apt's last 200 lines, without the "Reading database … 45%" progress counters (root only, 0600) |

## Troubleshooting

- **"apt is busy"** — one of `apt-daily`, `apt-daily-upgrade` (the nightly run) or `swirlgate-upgrade`
  is running, or something holds `/var/lib/dpkg/lock-frontend`. The status names
  which. Wait for it; do not kill dpkg.
- **`interrupted`** — a run died without writing its record. Read `journalctl -u swirlgate-upgrade`,
  check `dpkg --audit`, then run `swirlgate upgrade` again (apt resumes where it stopped).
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
  `swirlgate` or `swirlagent` (`apt install ./old.deb`, `apt install swirlgate=<old version>`, `dpkg-reconfigure` of
  one that was downgraded) therefore puts the older key back, and `apt update` refuses the repository again. The two
  packages of one release carry the same key, but a swirlgate of one release next to a swirlagent of another can
  take turns with the file. Fix: install the newest version of both (`sudo apt install --reinstall swirlgate
  swirlagent` from a source that still works, or the `.deb`s of the newest release from the release page), or fetch
  the key by hand as above. Nothing merges two keys.
- **Held packages** (`apt-mark hold`) are listed on the page and stay out of every run — nightly
  and manual alike. A manual run that finds one with an update says **held back**, not ok.

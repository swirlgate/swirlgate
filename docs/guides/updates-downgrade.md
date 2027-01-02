# Going back to an older version

The supported way back is the snapshot ([Snapshots](snapshots.md)): it takes the package and `/etc`, the config
included, back together. Installing an older package by hand (`sudo apt install swirlgate=<version>`) leaves the
config as it is, and a config that was confirmed under a newer version can carry settings the older one does not know.
Such a file is refused, as every change that names an unknown setting is.
What a box runs at the next boot when its version cannot read the config is in
[Your config after an upgrade](updates-config.md#what-the-boot-does-with-a-config-it-cannot-read).

## The older version says that the console's database is newer

After such an install, its commands and the console's log print *the console database is at schema version N, newer
than the M this version knows … reinstall that version or newer*. It is a warning and nothing is broken: a newer
version only adds to the database, so the older one opens it and works with the part it knows, and your accounts,
history and actions are there. Something only the newer version knows can still be listed without the older one being
able to act on it; the release note of the version you left says which. The line stops when that version, or a newer
one, is installed again.

The console's own database (users, sessions, the audit log) is not rolled back by a package downgrade. One written by
a newer version still opens, so that you can sign in, and the journal (`journalctl -u swirlgate-web`) carries a
warning that its schema is newer than the installed version knows. Install the newer version again if a page
misbehaves.

## With a PPPoE uplink

Restart the session after installing 0.0.62 or a lower version: `sudo systemctl restart
swirlgate-pppoe.service` (`swirlgate-pppoe@<network>.service` for each with several). The session that is up keeps the
limits it was started with, and the older version's hooks cannot work inside them. Until the restart, a redial
does not change `/etc/resolv.conf`, does not restart the port-mapping engine and does not tell chrony; traffic passes as before.
The same command is needed after installing any older version that runs `pppd` as root, and the package says so while the
older version is installed: that version believes only root's notes, so after the next redial of the session that is up the
box would not know the provider's DNS servers.

## Going back to 0.0.60

**This needs one step first.** 0.0.60 has no fallback: it refuses a config that names a setting it does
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

# The UPS add-on (NUT): notes

Read from Debian 13's `nut` 2.8.1-5+deb13u1 (packages and source). Marked *run*: seen with the arm64 build of the same
packages, unpacked in a directory and started by hand as an ordinary user with the files `swirlgate/modules/ups.py`
renders and `dummy-ups`; no systemd, no sandbox, no USB. Everything about units, sandboxes, udev and a real UPS is
reasoned until the bench suite `ups` (units, sandboxes) and a real UPS (USB, switching the outlets off) have said so.

## Packages

`nut-server` holds the drivers, `upsd`, `upsdrvctl` and the udev rules, and depends on `nut-client` (`upsmon`,
`upssched`, `upsc`). The metapackage `nut` is the same two. A client needs `nut-client` alone, but one add-on is one
package list, so both shapes get both (about 13 MB installed). Both are named in the registry, so a removal takes both.
Drivers in packages of their own (`nut-snmp`, `nut-modbus`, `nut-ipmi`, `nut-xml`, `nut-i2c`) are not installed.

Cost at rest was not measured; three small C programs that poll every two to five seconds.

## Debian's side, and what is done about it

- Six units are enabled and started by the postinsts: `nut-server`, `nut-monitor`, `nut-driver-enumerator.service` and
  `.path`, `nut-driver.target`, `nut.target`. All six are masked before the install. The init scripts next to them stand
  back for the native units (`invoke-rc.d --skip-systemd-native`).
- `/usr/sbin/upsd` and `/usr/sbin/upsmon` are shell scripts that read `MODE` in `/etc/nut/nut.conf` and do nothing
  (exit 0) while it is `none`, the shipped value. The units start `/usr/lib/nut/upsd` and `/usr/lib/nut/upsmon`.
  `upsdrvctl` and `upssched` are the programs themselves.
- `/usr/lib/systemd/system-shutdown/nutshutdown` runs at every shutdown and cannot be masked. It asks the script
  `/usr/sbin/upsmon -K`, takes its exit 0 for "yes" while `MODE=none`, and calls `upsdrvctl shutdown` on
  `/etc/nut/ups.conf`, which defines no UPS: an error message and nothing else. **On a box where somebody defined a UPS
  in `/etc/nut/ups.conf` and left `MODE=none`, Debian's script would switch that UPS off at every shutdown.** That is the
  package's behaviour without swirlgate too.
- The package puts `nut.service` into `/etc/avahi/services`: an avahi on the box (the `[mdns]` reflector) announces a NUT
  server on port 3493 although `upsd` listens on loopback only. Left as it is: the announcement gives away that NUT is
  installed, the port answers nobody.
- The udev rules (`62-nut-usbups.rules`) set `GROUP="nut"`, mode 0664, for the USB ids NUT knows. They do not depend on
  any unit, so the masks do not touch them. The postinst's `udevadm trigger` runs only where `/etc/init.d/udev`
  exists, which Debian 13 no longer has; the add-on's install triggers the USB devices itself, or a UPS that was plugged in before
  would stay root's until it is plugged in again.

## Files

NUT reads its directory from `NUT_CONFPATH`, so `/etc/nut` is not used. It has no way to take a password from another
file. So the two files with one are rendered with a placeholder, and `swirlgate/ups_files.py` puts the service's own copy
together in `ExecStartPre=`, as `nut`, from the unit's credentials.

`upsmon`'s pid file is compiled in (`/run/nut/upsmon.pid`), and `upssched`'s `upsmon -c fsd` finds the monitor by it.
That is why the state directory stays `/run/nut` and is shared by the three units (`RuntimeDirectoryPreserve=yes`).

## The sandboxes

All three services start as `nut` (`User=`), with an empty bounding set. None needs a step as root:

- **Driver:** `DevicePolicy=closed` with `DeviceAllow=char-usb_device rw`. Which of the USB devices it may open for
  writing is then the udev rules' matter. `PrivateDevices=yes` would hide them. `AF_NETLINK` is for libusb, which listens
  for devices that come and go. `upsdrvctl -F start ups` with one UPS execs the driver (*run* for the driver itself), so
  it is the unit's main process.
- **upsd:** loopback by `LISTEN` and again by `IPAddressAllow=`.
- **upsmon:** `-p` switches off its split into a root parent and an unprivileged child. The classic parent keeps root and
  waits on a pipe for one byte, then runs `SHUTDOWNCMD`: small, but a root process with the unit's file system and
  capabilities, forked from the one that has read the configuration. Without it the command runs as `nut` and makes a
  file (*run*); `swirlgate-ups-shutdown.path` starts the poweroff. upsmon then logs "running as one big root process by
  request" and "Not root, shutdown may fail": both are fixed texts and wrong here.
- **The poweroff** is `systemctl poweroff -i`. Without `-i` systemd 257 refuses while a program holds a `block`
  inhibitor for shutdown. An apt run cut off by it is mended by `dpkg --configure -a`; one cut off by an empty battery
  may not be.

Checked without a box: `systemd-analyze verify` and `security --offline` (1.2 to 1.6); and in a user's own systemd (257),
`dummy-ups`, `upsd` and `upsmon` ran and answered under the units' system call filter, address families,
`MemoryDenyWriteExecute=` and `NoNewPrivileges=`, and a directory given to `LoadCredential=` appears as `ups_<file>`, in
`ExecStartPre=` too. Not checked there: the user `nut`, the file system's limits, the device rules, the capabilities.

## What NUT does that is easy to get wrong

- **A UPS that is lost while on battery is a shutdown at once** (*run*: 15 s from killing the driver, 10 of them
  `FINALDELAY`), not after `DEADTIME`. So an upgrade of the `nut` packages during a power cut, whose dpkg hook restarts
  the driver under a running monitor, ends in a shutdown. An apply does not: it stops the monitor first. On mains
  power the same restart can send "does not answer" and "answers again".
- **A wrong password is logged once per connection and then ignored** (*run*): upsmon goes on polling without being signed
  in, and still shuts down. That is why the status reader looks for the refusal in the journal of the running
  invocation. The refusal counts only while no lost connection was logged after it, because upsmon signs in
  again on a new connection and says nothing when that works.
- **`upsd` keeps the forced-shutdown flag until it is restarted** (*run*): a client that starts while the flag is set shuts
  down again. On this box that does not matter, `upsd` goes down with it. With another machine's server, a box that comes back
  before that machine has restarted its NUT server would switch itself off again: `ups_files.py` does not start the monitor on
  such an answer while the UPS is on mains power, nor on none, since the first answer could then be that one.
- **The first failed look counts as a loss.** `ups_files.py` waits up to 30 s for the UPS before the monitor starts, or
  every boot would send "does not answer" and "answers again".
- **A UPS on mains power at the monitor's first look is no news to it.** After a power cut that switched the box off NUT
  therefore never says that the power is back. `ups_files.py` leaves the two good events at every start of the monitor,
  and `ups_events.py` tells them only when it has told the problem (`/var/lib/swirlgate/notify/ups-open.json`).
- **`upssched`'s timer lives in the monitor's control group.** A restart of the monitor ends it; the new monitor sees
  "on battery" as news and starts the minutes again.
- `POLLFAIL_LOG_THROTTLE_MAX` keeps a UPS that is away from writing a line every five seconds.

## Left out

- **This box as the NUT server for the LAN.** It would take: a `LISTEN` on the addresses of chosen networks, an accept rule
  for tcp 3493 from those zones only (`modules/firewall.py`), `check_listen` told of it, an account per client in
  `upsd.users` with a stored password each (a table like `[[wireguard_peer]]`, `pending_secrets`), TLS (upsd here is
  built with NSS: a certificate database and a password for it) or a clear word that passwords cross the LAN readable,
  `IPAddressAllow=` of `upsd` widened, and `HOSTSYNC` thought through: the box then waits for its clients before it
  goes, and as the router it should go last.
- Serial and network-card (SNMP) UPSes, two UPSes, and picking one of two alike by serial number (`vendorid`, `serial` in
  `ups.conf`).
- Actions other than a shutdown at a battery level of one's own (`override.battery.charge.low` with `ignorelb`).

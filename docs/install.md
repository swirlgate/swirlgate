# Installing swirlgate

## From the installer ISO (the normal way)

The swirlgate ISO is Debian's own netinst image, checked against Debian's signed checksums, with an
answer file, swirlgate's boot menus and the swirlgate package added. Debian's signed shim, GRUB and kernel
are untouched, so it boots with **Secure Boot on**. It also installs and boots on a legacy-BIOS machine
(tested in a virtual machine, not on real hardware), but there is no Secure Boot there. Where the machine
offers both, use UEFI with Secure Boot.

Download the ISO from the [latest release](https://github.com/swirlgate/swirlgate/releases/latest) and check it
against the release's signed `SHA256SUMS` ([how](install-quick.md#what-you-need)), or build it
yourself (any architecture, needs `xorriso`): `installer/build-iso.sh [swirlgate.deb]` →
`dist/swirlgate-installer-<version>-amd64.iso` and its `.sha256`. Write it to a USB stick.

The install asks three things: the keyboard layout — answer it before the password, so the password
means what you typed; the password of `swirlgateadmin`, the box's Linux account; and whether it
may erase the disk. That last question is the installer's *Write the changes to disks?* screen, which lists the
partitions about to be formatted. **It is preset to No**: Enter on it writes nothing. Move to **Yes** (the Left arrow or
Tab) and press Enter to go on. Then:

1. **Network:** the first port with a link, by DHCP — plug the WAN port (`nic0`, below) into a network
   with internet; the install downloads Debian's packages.
2. **Disk:** the largest disk that is neither removable nor the install medium: EFI, swap and one btrfs
   root (on a legacy-BIOS machine an MBR table, swap and the btrfs root, with no EFI partition), with the system in its own subvolume beside the snapshots, so an upgrade can be rolled back
   (`swirlgate snapshots`, `swirlgate rollback`).
3. **Linux account:** `swirlgateadmin` (sudo, the password you gave); no root password. It logs in on
   the box's screen and, once it has a key, over SSH. It may read the system journal without sudo
   (`journalctl -b`; group `systemd-journal`). On a box installed from an older ISO:
   `sudo usermod -aG systemd-journal swirlgateadmin`, then log in again.
4. **Swirlgate:** installed, with a factory config — every wired NIC a port pinned by MAC and named by
   bus order: `nic0` the WAN (DHCP client), `nic1` the LAN (`192.168.2.1/24`, DHCP for its devices),
   every other port down ([First setup](first-setup.md) has the table) — and `[system] keymap` set to
   the layout you chose, so the box's own screen uses the same keyboard the password was typed on.
5. **First boot:** the screen shows the console address (`https://192.168.2.1:8443`, from the LAN), the
   certificate's fingerprint, the console key and the setup code. The *console key* is the fingerprint of the
   console certificate's public key, which stays the same when the certificate is renewed with the same key; it is not an SSH
   key.

    The setup code creates the first **web console** account — a separate account, with its own
   password, that does not log in on the box. SSH takes keys only and there are none yet, so until you add
   one, `swirlgateadmin` logs in on the box's own screen only, and the console is the way in.

    Add the public
   half of your SSH key for `swirlgateadmin` in the setup wizard's *SSH key* step, or later under
   **System → SSH keys**; it takes effect when you apply and confirm it.

6. **The setup wizard:** the first sign-in goes straight to it, one page per question: this box's
   name, time zone and keyboard; an SSH key for `swirlgateadmin`; which port faces your provider and
   how it gets its address (DHCP, PPPoE or a fixed one); the ports your own devices go on, with the
   address this box takes there and whether it hands out addresses; and, on a box installed with a
   management port, whether the console stays there or moves onto that LAN.

    The last page shows everything as the **Changes**
   page shows it (including the DHCP/DNS rule and the `[ntp]` entry the first-LAN step adds), and only *its* Apply — with the usual confirm countdown — makes it real: every step
   only stages its answer, so leaving halfway keeps what was done and nothing reaches the box until
   you apply it.

    Skip is always safe: it changes nothing and closes the wizard, and the normal pages
   do the same work. To run the wizard again later — after a skip, or to re-check an answer — use
   System → General → "Run the setup wizard again".

7. **Host name:** `swirlgate`, from `[system] hostname` in the config. Change it there (or on the
   console's config) and apply: swirlgate sets the OS host name and Debian's `127.0.1.1` line in
   `/etc/hosts`. A box installed with apt and no `hostname` key keeps its own name.

When the installation is done, the installer restarts the box by itself and asks nothing at that point. It cannot eject
a USB stick: take the stick out as the box restarts, so the firmware boots the disk. If the installer's first
screen (the keyboard question) comes up again, the box booted the medium again: take it out and restart the box.
The disk was written once and nothing is erased again unless you go through the questions and answer **Yes** to the
disk question again.

## On an existing Debian 13

Add the project's apt repository and install from it — the key, its fingerprint check and the source file
are in [OS updates](guides/updates.md#where-swirlgate-itself-comes-from) (the key's fingerprint is
`EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D`) — then `sudo DEBIAN_FRONTEND=noninteractive apt install swirlgate`;
new versions then appear on System → Maintenance → Updates. `DEBIAN_FRONTEND=noninteractive` keeps the packages swirlgate depends on
from stopping the install with questions of their own (the port-mapping engine asks three, and swirlgate configures it
itself); without it, the default answer to each is fine.

Without the repository, install the `.deb` from the
[release page](https://github.com/swirlgate/swirlgate/releases/latest)
(`sudo DEBIAN_FRONTEND=noninteractive apt install ./swirlgate_<version>_all.deb`; the release's signed
`SHA256SUMS` lists the `.deb`, [how to check](install-quick.md#what-you-need)); that box then gets no new swirlgate
until the source is added.

`systemd-networkd` must be enabled first; the package says so when it is not. On a cloud image, where cloud-init
writes the NIC's network, take the NIC away from cloud-init first (before the apply in step 4): the two commands are in
the [tested steps](guides/proxmox.md#installing-swirlgate-in-it) (the other steps there are for a Proxmox guest and a
PPPoE uplink).

<div class="admonition warning" markdown>

<p class="admonition-title"><strong>The console listens on every address from the moment of the install</strong></p>

The package starts the web console on port 8443 on every address of the box, and until a config is applied the box has
no firewall: anyone who can reach the box can open the page that creates the first console account (it asks for the
setup code, which `sudo swirlgate setup-code` prints). On a network you do not trust, hold it
back until the config below is applied: `sudo systemctl stop swirlgate-web.service`. The service is enabled, so it
starts again at the next boot (the reboot below), or at once with `sudo systemctl start swirlgate-web.service`.

</div>

On a plain Debian, an SSH session that is already open keeps working through the apply and the confirm and ends at the
reboot; new SSH logins fail from about a second after the first apply until then, because the rules name the ports
(`nic0`, ...) and a NIC is given that name only at the next boot. After the reboot SSH answers only at the address
the config gives the LAN port, not at the address the machine had before. Work from the box's own screen or the
hypervisor's console; that is the safe way.

The first config, step by step:

1. **See the NICs.** `swirlgate ports` needs no config and no root. It lists the machine's wired NICs: the name the
   kernel gives each now (`eth0`, `enp1s0`), its permanent MAC (what a `[[port]] mac` carries), link and speed, the
   driver and the name `swirlgate factory-config` will give it (`nic0`, `nic1`, ...). Wi-Fi, bridges, VLANs and VPN
   devices are not listed.
2. **Write the config.** `swirlgate factory-config` prints the config the installer would have written, and
   `--mgmt` takes the NIC you are logged in through, as a safety check that it is a wired NIC of this box: its
   current name, its MAC, or its `nicN` name (the order is the NICs' PCI addresses, lowest first, USB NICs after every
   PCI one, so the same box always gets the same names; a name that is one NIC's current name and another's `nicN`
   place is refused, and so is one that matches no NIC; both messages list the NICs). `--mgmt` does not choose a role:
   with two or more NICs `nic0` is the WAN and `nic1` the LAN (the console and SSH answer there, at
   `https://192.168.2.1:8443`), with one NIC it is a DHCP client and the console answers there. Keep the box's
   name with `--hostname "$(hostname)"`; the default is `swirlgate`.

   ```
   swirlgate factory-config --mgmt eth0 --hostname "$(hostname)" > swirlgate.toml
   ```

   Or copy the example, `cp /usr/share/doc/swirlgate/example.toml swirlgate.toml` (the same file as
   `examples/example.toml` in the source tree), and put the MACs from step 1 in its `[[port]]` sections.

   A port's name is yours to choose: `nic0`, `lan1`, `wan`. What finds the NIC is its `mac` in a `[[port]]` section,
   the NIC's own permanent address in lower case (see [`[[port]]`](reference/configuration.md#port)). Networks refer
   to ports by name, so to map a NIC, put its MAC in a `[[port]]` and its name in a `[[network]]`'s `ports`. A port
   that is in no network is taken down. The NIC takes its name **at the next boot** (a `.link` file keyed on the MAC),
   not at the apply.
3. **Check it.** `sudo swirlgate validate swirlgate.toml` judges the file (a file that is not valid TOML gets one line
   with its line and column, and exit status 2). On the box, it also warns, with exit status 0, for each port whose
   MAC no NIC of the machine has: a typo, or a config written for another machine. Checked on another machine, every
   port gets that warning; it is not an error.
4. **Apply it.** `sudo swirlgate apply swirlgate.toml`, then `sudo swirlgate confirm` from a second session
   (the box's own screen, or the hypervisor's console) within 90 s or it rolls back; if the 90 seconds pass before you
   confirm, apply again and confirm in time. `apply` compares the file's ports with the machine's wired NICs. When none of them matches (the file was made for
   another machine) it refuses, prints the file's ports and the NICs it found, and changes nothing; `--allow-unmatched-ports`
   goes on anyway. When some match and some do not, it prints one warning per missing port and applies (a spare for a NIC
   that is not fitted yet is fine). A NIC that no port names gets no address from swirlgate. Run both from the box's own screen or the hypervisor's console: the rules and the
   network files name the ports (`nic0`, ...), a NIC gets its name only at the next boot, so the session you applied
   from is cut in the case that was tested ([Proxmox guide](guides/proxmox.md#installing-swirlgate-in-it)).

   Apply from a copy outside `/etc/swirlgate`, as here: the confirm writes the config into
   `/etc/swirlgate/swirlgate.toml`. Editing that file in place and applying it works too, and is a change like any
   other: a rollback goes back to the last confirmed config and keeps your edit in `/var/lib/swirlgate/set-aside`
   ([Apply and rollback](explanation/how-it-works.md)).
5. **Reboot once, after `confirm` has returned.** `confirm` writes the naming `.link` files into the initramfs; the
   reboot after it gives each NIC its port name and starts the network of the config. One reboot is all it takes; a
   reboot before the confirm rolls the change back. After it, `ip -br link` shows the new names and
   `sudo swirlgate ports` shows each port with its network, its zone and its link; a port that says `missing` has a
   wrong MAC. Then `sudo swirlgate doctor`.
6. **Open the console.** From a computer plugged into the LAN NIC (`nic1`; the only NIC on a one-NIC box),
   open `https://192.168.2.1:8443` (the box's own screen shows the address and the certificate's fingerprint to compare),
   and enter the setup code from `sudo swirlgate setup-code`: [First setup](first-setup.md) goes on from there.

**What the doctor says on a plain Debian.** `sudo swirlgate doctor` there may show warnings that belong to the
machine, not to swirlgate, depending on the image: `reboot` (an update waits for a reboot), `secure-boot` (the machine
booted in legacy BIOS mode), `sudo` (a cloud image's passwordless sudo), `listen` (systemd-resolved answers LLMNR on
port 5355) and `timezone` (UTC until you set a zone). Each names its fix, and none stops swirlgate from working.


## After the install

- `sudo swirlgate doctor` (or **Status → Health**) — no check should say FAIL. On a fresh box, checks for
  features you have not set up say SKIP, and two warnings are expected before the wizard has run (three on a legacy-BIOS machine, see below): `timezone` (*UTC*, until the wizard or
  System → General sets the zone; the wizard's first step requires one) and `snapshots` (*no snapshots yet*, until the first apt run takes one).

    On a legacy-BIOS machine the third is `secure-boot` (*booted in legacy BIOS mode*), and `boot-entries` says SKIP. Every
  other warning names its fix ([Health checks](reference/doctor.md), [Hardening](explanation/hardening.md)).

- System → Maintenance → Backup — point the nightly backup at a disk or share ([Backup](guides/backup.md)).
- `sudo swirlgate rollback` puts the running **config** back to the last confirmed one: it undoes an apply that is
  still waiting for its confirmation (exit code 0), and with nothing waiting it puts the confirmed text over
  `/etc/swirlgate/swirlgate.toml` if you edited that file and did not apply it: it asks first (`--yes` answers for a
  script), keeps the edit in `/var/lib/swirlgate/set-aside` and exits with 3; with nothing to undo it says so and changes
  nothing, exit code 2;
  `sudo swirlgate rollback <n>` rolls the whole **operating system** back to a snapshot (a reboot
  finishes it). An install from the ISO puts `/` on btrfs so those snapshots exist — see
  [Snapshots](guides/snapshots.md).
- The boot menu waits **2 seconds** (Debian's default is 5): enough to pick another entry with a
  keyboard on the box, short after a power cut. The installer sets it in
  `/etc/default/grub.d/50-swirlgate.cfg`; on a box installed otherwise, the same file and
  `sudo update-grub` do it.
- Logs stay on disk on an SSD and in RAM on flash; see [Logs and disk writes](guides/logs.md).

## Removing swirlgate

`sudo apt remove swirlgate` keeps the network up. It disables the console (`swirlgate-web`) with its root helper
and the brain's agent, so the brain stops, and a provider's DNS servers that change are no longer taken over. The rest keeps
running until the next reboot: the ruleset and forwarding, the DHCP and DNS server, the PPPoE session, the timers (they fail
from then on, the code they run is gone). The
config, its history and the console's accounts stay; installing the package again brings the console back and
starts every enabled timer of the package again, an add-on's too (Suricata's rule update).

`sudo apt purge swirlgate` is the command that stops everything. **It takes the network behind the box down at
once.** In this order (steps 1, 2 and 4 only when swirlgate had a ruleset loaded: a host it never made a router, one
that forwards for containers or VMs, keeps its forwarding and its networkd files):

1. IP forwarding goes off on every interface, IPv4 and IPv6 (each interface's own `forwarding` switch, `all`
   and `default`, and `net.ipv4.ip_forward`): networkd turns forwarding on per interface, so the global switch
   alone would change nothing. From here the box routes nothing, while its rules are still loaded.
2. The bridges swirlgate made (a network with more than one port; named by swirlgate's own `.netdev` files, a
   bridge of your own is not touched) go down: a bridge that is down forwards nothing, so a device isolated on a
   bridged network stays cut off from its neighbours there too.
3. Every unit the package installed stops: timers, paths and sockets first, then the DHCP and DNS server, the
   uplink, the helpers. Units of other packages are not touched.
4. The networkd files swirlgate rendered go (`/run/systemd/network/*-swirlgate-*` and
   `/run/systemd/networkd.conf.d/swirlgate.conf`, the ones that turn forwarding on) and networkd is reloaded
   without them, so neither a reload nor a restart of networkd turns forwarding on again; files of your own
   there stay. The bridges of step 2 are deleted, and the switches of step 1 are written once more.
5. With several uplinks ([Multi-WAN](guides/multiwan.md)), its policy rules (`ip rule`, priorities 100 to 399), the uplinks'
   routing tables, its routes in the main table and its copies of the PPPoE addresses on `lo` go, and `/etc/resolv.conf`,
   which named the box's own resolver, is again the file from before.
6. Only then are swirlgate's nft tables deleted (CrowdSec's too): the box never routes without its rules.
7. The config, the history, the accounts and the port-naming `.link` files are deleted. On a box installed from the
   ISO, `/var/lib/swirlgate` is a btrfs subvolume of its own (mounted by `/etc/fstab`): a mount point cannot be
   removed, so the purge empties it, dotfiles too, and leaves the empty directory mounted. Nothing is unmounted,
   `/etc/fstab` and the subvolume stay.
8. The packages of the add-ons stay installed: the purge removes no package but its own. An add-on that brought a
   package source of its own (Zeek, CrowdSec) keeps that source, its pin and its key while its packages are
   installed, so that they still get updates, and the purge names each one that stays. A source whose packages are
   gone is removed, and so is Zeek's user once Zeek is not installed. To be rid of an add-on entirely, take it off
   on **Add-ons** before the purge.

Run it from the box's own screen, or over a port whose address does not come from the box: **the ports lose the
addresses swirlgate gave them** at step 4 (networkd lets go of them), so an SSH session through an inside port is
cut in the middle of the purge.

The purge does not stop with it: it ignores the hangup and runs to the end, so the
box is left without forwarding and without its rules either way.

If the session that ran it was cut, log in at the
box and look at `dpkg -l swirlgate`: *no packages found* means the purge finished; `pc` means apt or dpkg was killed
on the way (the network part of the purge had already run).

dpkg then refuses a second `apt purge` (*dpkg was interrupted, you must manually run 'sudo dpkg
--configure -a'*): run `sudo dpkg --configure -a`, then `sudo apt purge swirlgate` again; that finishes it (every
step of the purge can run again).

To keep a log of a purge run remotely, start it in a unit of its own:
`sudo systemd-run --unit=purge-swirlgate --setenv=DEBIAN_FRONTEND=noninteractive apt-get -y purge swirlgate`, then
read `journalctl -u purge-swirlgate` from the box's screen.

VLANs networkd created stay until a reboot (networkd
does not delete a device whose file went away); none of them routes. Swirlgate ships no sysctl file that turns
forwarding on, so after a reboot it stays off unless something else on the box turns it on.

An upgrade stops
nothing: the firewall stays up while the new version is unpacked. `sudo apt remove swirlgate` touches neither
forwarding nor the networkd files.

**After a purge, installing the package again does not bring the box back.** The purge deleted the config, so the
box has none: the ports stay without addresses and nothing is forwarded or served until a config exists. The old
accounts, history and console certificate are gone too: the console shows a new certificate fingerprint and a new
setup code. The network is down, so put the `.deb` on the box first (a USB stick, or the release page from another
machine). On the box's own screen:

```
sudo DEBIAN_FRONTEND=noninteractive apt install ./swirlgate_<version>_all.deb
swirlgate factory-config --mgmt nic0 --keymap us | sudo tee /etc/swirlgate/swirlgate.toml >/dev/null
sudo swirlgate validate
sudo reboot
```

`swirlgate factory-config` only prints the config the installer would have written (the `nic0` WAN and `nic1` LAN of
[First setup](first-setup.md); put your own keyboard layout instead of `us`), so the `tee` is what writes it.

**Reboot
twice**: after the first one the config is rendered and the port-naming `.link` files are in place, but the ports still carry
the kernel's names (`ens18`, ...) with no address; after the second one they are `nic0` and `nic1`, the WAN asks for an address,
the LAN is `192.168.2.1/24`, and the console answers there (`swirlgate setup-code` prints the code for the first
account).

`sudo swirlgate doctor` then says FAIL for `ssh` (*hardening not installed*) until SSH is hardened again:
the purge deleted the marker that tells the package this box came from the installer, so the drop-in that turns
passwords off is placed only once every account that can become root has an SSH key. Add the key (the setup wizard, or System → SSH keys) and run
`sudo apt install --reinstall swirlgate`.

On a box that was not installed from the ISO, write the config as in
[On an existing Debian 13](#on-an-existing-debian-13).

Two limits:

- **The purge is the installed version's.** A box still on an older version gets
  that version's purge: it deletes the config, the history and the accounts, and stops nothing, so the box keeps
  routing on the rules it had until the next reboot. Upgrade first, or reboot after the purge. The same holds
  for a package that was unpacked and never configured: the list of units the purge stops
  (`/var/lib/swirlgate/package-units`) is written when the package is configured.
- **A removal that is aborted** (another package in the same apt run fails) leaves the console and its helper
  disabled, as the remove had started to do; everything else runs on. `sudo apt install --reinstall swirlgate`
  brings them back.

## Secure Boot: "Invalid signature" at power-on

Debian boots through **shim**, signed by Microsoft's UEFI CA; shim then starts GRUB, which Debian signs.
Some firmware (for example AMI) adds a boot entry of its own that starts
`\EFI\debian\grubx64.efi` directly. With Secure Boot on, that entry stops at "Invalid signature" — the
install is fine. Turn Secure Boot off once to boot, then delete the direct entry
(`sudo efibootmgr` lists them; `sudo efibootmgr -b XXXX -B` removes one) and keep the `shimx64.efi`
entry first. `swirlgate doctor` checks this (`boot-entries`, see
[Health checks](reference/doctor.md)).

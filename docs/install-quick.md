# Install: quick start

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

Write the ISO to a USB stick, boot the box from it, answer **three questions**, and a few minutes later
the box is a working router: internet on `nic0`, your devices on `nic1`, the console at
`https://192.168.2.1:8443`. **The install erases the box's disk.**

</div>

This page is the short version. The [full guide](install.md) has every detail: an install on an existing
Debian, removing swirlgate, and a Secure Boot fault some firmware shows.

## What you need

- An x86-64 box with **two wired network ports** or more (one port works, but it is not a router yet).
  [Hardware](explanation/hardware.md) says what a box has to carry for your line's speed and add-ons.
- A USB stick, and a screen and keyboard on the box for the install.
- A network with internet and DHCP for the box's first port during the install: the installer downloads
  Debian's packages.

The ISO and its `.sha256` are attached to each [release](https://github.com/swirlgate/swirlgate/releases/latest). Check the file against the `.sha256` before
you write it.

## Install

1. **Write the ISO** to the USB stick and boot the box from it. Secure Boot can stay on. A legacy-BIOS machine also works, without Secure Boot; use UEFI where you can.
2. **Plug the first port** (`nic0`, the WAN) into your modem or upstream network.
3. **Answer three questions:** the keyboard layout, the password of `swirlgateadmin` (the box's Linux
   account), and whether it may erase the disk. The last one is a *Write the changes to disks?* screen that
   lists what will be formatted: **it is preset to No.** Move to **Yes** (the Left arrow or Tab) and press
   Enter; Enter on No writes nothing.
4. **Wait.** The installer downloads Debian's packages and installs them, then restarts the box by itself,
   without asking anything at the end. A USB stick is not ejected by software: take it out when the box
   restarts. If the installer's first screen (the keyboard question) comes up again, the box booted the stick
   again: take the stick out and restart the box. The disk was written once; nothing is erased again unless
   you answer the questions again, **Yes** included.
5. **Read the box's screen.** It shows the console's address, the certificate's fingerprint and the
   **setup code**.
6. **Plug your computer into the second port** (`nic1`, the LAN), open the address, compare the fingerprint
   with the one on the screen, and enter the setup code. That creates your console account and opens the
   setup wizard.

Next: [First setup](first-setup.md) walks through the wizard.

## What the box looks like after the install

| What | After the install |
|---|---|
| `nic0` | **WAN**: gets its address by DHCP from the network it is plugged into |
| `nic1` | **LAN**: `192.168.2.1/24`, hands out addresses to your devices |
| other ports | down until you put them in a network |
| Console | `https://192.168.2.1:8443`, from the LAN only |
| Disk | btrfs, with snapshots: an operating system upgrade can be rolled back |
| Software | Debian stable plus the `swirlgate` package; no [add-on](guides/addons.md) is installed |

## Two accounts, not one

| Account | Made by | Used for |
|---|---|---|
| `swirlgateadmin` | the installer (the password you gave) | the box's own screen and, once you add a key, SSH |
| your console account | the setup code | the web console |

**SSH takes keys only**, and a new box has none: a password login is refused, and the box's own screen and the
console are the ways in. To make the first SSH login possible, paste your public key (the line from
`cat ~/.ssh/id_ed25519.pub` on your computer) into the wizard's **SSH key** step, or later under
**System → Security**; it takes effect when you apply and confirm, and then
`ssh swirlgateadmin@192.168.2.1` works from the LAN.

## Right after the install

- Run `sudo swirlgate doctor` (it asks for the password you gave the installer) or open **System → Security**: no check should say FAIL. Two warnings are
  expected on a new box, `timezone` and `snapshots`. On a legacy-BIOS machine there is a third, `secure-boot`.
- Point the nightly backup at a disk or share under **System → Backup** ([Backup](guides/backup.md)).
- Putting this box in place of the router you have now? Read [Replace a router](replace-a-router.md) first.

## When something is not as described

| You see | Read |
|---|---|
| "Invalid signature" at power-on | [Secure Boot](install.md#secure-boot-invalid-signature-at-power-on) |
| You want swirlgate on a Debian 13 you already run | [On an existing Debian 13](install.md#on-an-existing-debian-13): add the apt repository `apt.swirlgate.org` and check the key's fingerprint |
| A change cut you off from the box | It rolls back by itself after 90 seconds without a confirm ([how it works](explanation/how-it-works.md)) |
| An upgrade went wrong | [Snapshots and the OS rollback](guides/snapshots.md) |
| You want to take swirlgate off the box | [Removing swirlgate](install.md#removing-swirlgate): **a purge takes the network behind the box down at once** |

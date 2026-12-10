# First setup

After the [install](install.md) the box comes up as a router, the way most routers do out of
the box:

| Port | Role | Address |
|---|---|---|
| `nic0` — the NIC with the lowest PCI address | **WAN**: plug it into your modem or upstream network | DHCP client; it takes the address, gateway and DNS servers the upstream hands out |
| `nic1` — the next one | **LAN**: plug your computer in here | `192.168.2.1/24`; hands out `192.168.2.100`–`.250` for 12 h, with the box as gateway and DNS server |
| `nic2` … | not assigned | down until you put them in a network |

USB NICs are numbered after every PCI one. The console and SSH answer only on the LAN; the WAN drops
everything that was not asked for from the inside. A box with a single NIC is not a router yet: its
`nic0` takes an address by DHCP and the console answers there.

The box's own screen shows where the console is:

```
swirlgate <version>
  console      https://192.168.2.1:8443   (on nic1)
  certificate  AB:CD:…:EF
  console key  12:34:…:56
  setup code   …   (creates the first web console account)
  this screen  log in as swirlgateadmin, with the password set during the install (sudo)
               the web console has its own accounts; they do not log in here
```

The certificate line is the console certificate's SHA-256 fingerprint. The console key line is the SHA-256
pin of the certificate's public key: it stays the same when the certificate is renewed with the same key, and
it is what a [brain](guides/brain.md) shows when it pairs. Neither is an SSH key. The setup code line goes
away once the first console account exists.

## 1. The first console account

Open the address in a browser on the same network. The certificate is the box's own, so the browser
warns: compare the fingerprint it shows with the one on the screen, then continue. Enter the setup
code and choose a user name and password. This is a **console** account, separate from
`swirlgateadmin`, the Linux account you set during the install.

A wrong password five times within a minute from one address makes the console answer *Too many failed attempts.
Wait a minute and try again.* (HTTP 429) until the oldest of those five is a minute old: the limit is per address and kept in memory.
Each failure is in the audit trail (`login.fail`, with the address); the throttled tries are not.

## 2. The setup wizard

The first sign-in opens the wizard. Each page asks one thing and only **stages** the answer; nothing
reaches the box until the last page.

![The setup wizard's Internet link step](images/console/wizard.png#gh-light-mode-only)
![The setup wizard's Internet link step](images/console/wizard-dark.png#gh-dark-mode-only)

1. **This box** — the box's name, time zone and keyboard.
2. **SSH key** — the public half of a key you already have (`cat ~/.ssh/id_ed25519.pub`) for
   `swirlgateadmin`. Leave it empty and you can still log in as `swirlgateadmin` on the box's own
   screen; on a box from the swirlgate installer SSH takes keys only, so the console is then the only way
   in over the network. This step is how the first SSH login becomes possible: once you have applied and
   confirmed, `ssh swirlgateadmin@192.168.2.1` works from the LAN with that key. SSH answers only on networks
   whose zone accepts input (on a new box: the LAN, not the uplink). You can add a key later on
   **System → Security** (*SSH keys*).
3. **Internet link** — which port faces your provider, and how it gets an address: DHCP, PPPoE (user name
   and password) or a fixed address. See [Internet uplink](guides/uplink.md).
4. **First LAN** — the ports your own devices go on, the address the box takes there, and whether
   it hands out addresses (DHCP).
5. **Management** — on a box installed with a management port (and on one-NIC boxes): whether
   the console stays on it or moves onto your network. On the router-shaped default there is nothing to move.
6. **Review and apply** — every change, as the Changes page shows it. **Apply** here makes it real.

    The Review shows more than you typed. The *First LAN* step also stages a firewall rule named `dns-dhcp-lan`
    (the LAN's DHCP and DNS requests reach the box, UDP ports 53 and 67) and adds the LAN to `[ntp] serve`
    (its devices get the time from the box). A LAN whose zone rejects input by default needs both to work at
    all; leave them in.

**Skip** is always safe: it changes nothing. To run the wizard again later, use System → General →
"Run the setup wizard again".

## 3. Confirm

After Apply, the console shows what it is doing until the services are back, then counts down (90 seconds). If you can still reach the console, press
**Confirm**. If the change cut you off — a wrong port, a wrong address — do nothing: when the window
runs out the box puts the previous config back. [Apply and rollback](explanation/how-it-works.md)
explains how.

<div class="admonition tip" markdown>
<p class="admonition-title"><strong>Moving the console</strong></p>

When step 5 moves the console onto your new network, the browser loses the old address. Open
the new one (the address you gave the box in step 4) and confirm from there, before the window
ends.

</div>

## 4. Check the box

- **System → Security** shows what `swirlgate doctor` says. No line should say *Fail*. Lines for features
  you have not set up say *Skipped*, and on a fresh box `snapshots` warns *no snapshots yet* until the first
  apt run takes one (and `timezone` warns *UTC* while no zone is set). Each warning names its fix.
- **System → Backup**: point the nightly backup at a disk or a share ([Backup](guides/backup.md)).
- **Firewall**: check the zones the wizard made, then add what your network needs
  ([Firewall](guides/firewall.md)).

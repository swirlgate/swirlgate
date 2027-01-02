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
fingerprint of the certificate's public key: it stays the same when the certificate is renewed with the same key.
Neither is an SSH key. The setup code line goes
away once the first console account exists.

## 1. The first console account

Open the address in a browser on the same network. The certificate is the box's own, so the browser
warns: compare the fingerprint it shows with the one on the screen, then continue; a browser that does not show it on the warning page does in the certificate's details (*View certificate* or *Certificate details*), as the SHA-256 fingerprint. Enter the setup
code and choose a user name and password. This is a **console** account, separate from
`swirlgateadmin`, the Linux account you set during the install. A console password has at least 10 characters, at least 4
of them different; nothing else is asked of it, so choose a long one that is used nowhere else.

A wrong password five times within a minute from one address makes the console answer *Too many failed attempts.
Wait a minute and try again.* (HTTP 429) until the oldest of those five is a minute old: the limit is per address and kept in memory. **The address is locked out for everybody**: while it lasts, a correct sign-in from the same address is refused too, whoever makes it (two people behind one address share the limit). A successful sign-in forgets only the failures made for its own account name, so a signed-in viewer cannot reset the count of guesses at an administrator's password.
Each failure is in the audit trail (`login.fail`, with the address; at most 60 a minute from all addresses together, and one row, `login.fail.more`, says how many more there were and from how many addresses), and so is a try the limit refused (`login.limited`, at most five a minute from one address, an IPv6 /64 counting as one, and at most 60 a minute from all addresses together). Nobody is signed in then, so the row's actor is the fixed *(not signed in)* and the name that was typed is only part of the detail (`<address> name: <typed>`, cut to 64 characters, control characters removed): a typed `root` or `brain:x` is never shown as who did something.

## 2. The setup wizard

The first sign-in opens the wizard. Each page asks one thing and only **stages** the answer; nothing
reaches the box until the last page.

![The setup wizard's Internet link step](images/console/wizard.png#gh-light-mode-only)
![The setup wizard's Internet link step](images/console/wizard-dark.png#gh-dark-mode-only)

1. **This box** — the box's name, time zone and keyboard. The time zone is the one answer the wizard insists
   on: it starts empty, and **Next** stays on the page, with *Pick a time zone*, until you choose one. Name and
   keyboard may stay as they are. Do not want to choose now? **Skip the rest** leaves the clock on UTC.
2. **SSH key** — the public half of a key you already have (`cat ~/.ssh/id_ed25519.pub`) for
   `swirlgateadmin`. Leave it empty and you can still log in as `swirlgateadmin` on the box's own
   screen; on a box from the swirlgate installer SSH takes keys only, so the console is then the only way
   in over the network. This step is how the first SSH login becomes possible: once you have applied and
   confirmed, `ssh swirlgateadmin@192.168.2.1` works from the LAN with that key. SSH answers only on networks
   whose zone accepts input (on a new box: the LAN, not the uplink). You can add a key later on
   **System → SSH keys**.
3. **Internet link** — which port faces your provider, and how it gets an address: DHCP, PPPoE (user name
   and password) or a fixed address. See [Internet uplink](guides/uplink.md).
4. **First LAN** — the ports your own devices go on, the address the box takes there, and whether
   it hands out addresses (DHCP).
5. **Management** — on a box installed with a management port (and on one-NIC boxes): whether
   the console stays on it or moves onto your network. When there is nothing to move (the management port is already part of the LAN, or the box has no separate
   management network, as on the router-shaped default), the step says so and shows no checkbox and no warning.
6. **Review and apply** — every change, as the Changes page shows it. **Apply** here makes it real.

    The Review shows more than you typed. The *First LAN* step also stages a firewall rule named `dns-dhcp-lan`
    (the LAN's DHCP and DNS requests reach the box, UDP ports 53 and 67) and adds the LAN to `[ntp] serve`
    (its devices get the time from the box). A LAN whose zone rejects input by default needs both to work at
    all; leave them in.

**Skip** is always safe: it changes nothing (and so sets no time zone). To run the wizard again later, use System → General →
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

- **Status → Health** shows what `swirlgate doctor` says; the top of **Status → Overview** has it in one line. No line should say *Fail*. Lines for features
  you have not set up say *Skipped*, and on a fresh box `snapshots` warns *no snapshots yet* until the first
  apt run takes one (and `timezone` warns *UTC* only if you skipped the wizard or never chose a zone: the
  wizard's first step sets it); a legacy-BIOS machine has a third, `secure-boot`
  (*booted in legacy BIOS mode*). Each warning names its fix.
- **System → Maintenance → Backup**: point the nightly backup at a disk or a share ([Backup](guides/backup.md)).
- **Firewall**: check the zones the wizard made, then add what your network needs
  ([Firewall](guides/firewall.md)).

## 5. Your own view of the console

A page says in a line what it is for, and what each section is for, and it always shows what warns: what a setting
switches off, what cannot be undone, what is refused. The rest is behind the **?** beside a heading or a field: how it
works, formats, examples and that a change waits for Apply, in a box over the page. Esc, the box's **×** or a click outside closes it. **Read in the guide** in the box
opens the part of this documentation that covers it, in a new tab.

**System → Users** has three settings that belong to your account, not to the box: your password, the
console's **language** and its **appearance**. Each signed-in user, admin or viewer, sets their own; none
of them is a config change, so nothing waits on the Changes page.

The appearance is two choices, a **theme** and a **mode**:

| Theme | What you see |
|---|---|
| Swirlgate | The console's own look. The start value. |
| Terminal | Every word in a fixed-width typeface, square corners: green on black in the dark, dark green on pale paper in the light. |
| Graphite | Neutral greys: the only colours on a page are the ones that report a state, the cards of a section sit in one strip, and a link is underlined. It uses IBM Plex Sans or Inter where your machine has one of them, and the system's typeface otherwise. |

| Mode | What you see |
|---|---|
| Auto | The theme's light or dark colours, as your browser asks. The start value. |
| Light | The theme's light colours, whatever the browser asks. |
| Dark | The theme's dark colours, whatever the browser asks. |

The sun and moon button in the header switches between Light and Dark with one click, inside your theme.
The theme and Auto are chosen on **System → Users**.

The sign-in page has no user to ask, so it shows the look the last person who signed in from this browser
had; the browser keeps that in a cookie that names the theme, the mode and the language and nothing else. A browser
that has not signed in yet gets Swirlgate in Auto.

## 6. Finding a page

The top row of the console has the menus, the row under it the pages of the menu you are in. Some entries stand for several
pages that belong together; those show as a strip of tabs under the menu:

| Entry | Its tabs |
|---|---|
| **Firewall → Blocking** | Quarantine, Block feeds, Block countries, Canary |
| **Network → Names** | DNS, Adblock, DHCP, mDNS, Dynamic DNS |
| **Network → VPN** | WireGuard, and OpenVPN and IPsec once their [add-ons](guides/addons.md) are installed |
| **System → Maintenance** | Updates, Snapshots, History, Backup, Export |

The **Search** field in the header finds a page by its name, by what it is for, by a label on it or by a key of the
[configuration file](reference/configuration.md) (`masquerade`, `lease`), in the console's language of your account. A
page's exact name goes straight to that page; an empty search lists every page. It looks for pages and settings, not in your
data: a device's name or an address finds nothing.

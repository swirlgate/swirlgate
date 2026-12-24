# UPS

An uninterruptible power supply carries the box through a short power cut. In a long one its battery runs out, and a box
that loses power in the middle of a write is what a UPS was bought to avoid. With the UPS add-on the box watches the UPS:
it tells you when the power goes and when it returns, and shuts itself down cleanly before the battery is empty.

The work is done by [NUT](https://networkupstools.org/) (Network UPS Tools), from Debian. Swirlgate writes all of its
settings from one table, `[ups]`; nothing in `/etc/nut` is read.

## Two ways to connect

| | The UPS is plugged into | `[ups]` has |
|---|---|---|
| **On this box** | this box, by USB | `driver` |
| **Another machine's** | a NAS, a server or another machine that runs a NUT server | `server`, `name`, `user` |

It is one or the other: a configuration with both, or switched on with neither, is refused and names both.

Not covered: a UPS on a serial port or a network card of its own (SNMP), two UPSes on one box, and this box as the NUT
server for other machines. NUT's server on this box answers this box only.

## Set it up: a UPS on this box

1. Install **UPS** on **Add-ons → Install**.
2. Plug the UPS into a USB port of the box.
3. On **Add-ons → UPS** choose *this box, by USB* and the driver, save, and apply the change on the **Changes** page.
4. Look at the page again: within half a minute it says *on mains power* and the battery's charge.
5. Set up a channel on **System → Notifications** if you have none, with the `system` events. Without one the box still
   shuts down in time, but nobody is told.
6. Pull the UPS's plug out of the wall for a minute. The page and the Status card say *on battery*, and the message
   arrives. Put it back in.

Or in the config:

```toml
[ups]
enabled = true
driver = "usbhid-ups"
```

### Which driver

`usbhid-ups` fits most UPSes with a USB port, and is what to try first. For anything else look your model up in NUT's
[hardware list](https://networkupstools.org/stable-hcl.html), which names its driver. Swirlgate takes the USB drivers of
Debian's package: `usbhid-ups`, `nutdrv_qx`, `blazer_usb`, `bcmxcp_usb`, `riello_usb`, `richcomm_usb`, `tripplite_usb`
and `nutdrv_atcl_usb`.

When the page says that the driver has not found the UPS, ask NUT which driver would fit what is plugged in:

```
sudo nut-scanner -U
```

## Set it up: another machine's NUT server

Many NAS systems can share their UPS this way; it is called *network UPS server* or similar. On that machine, allow
this box's address and make (or look up) an account with the role `secondary` (`slave` in older versions). Then, on
**Add-ons → UPS**, choose *another machine with a NUT server*, fill in its address, the name it gives the UPS (often
`ups`) and the user, save, and type the password in the form below. Or in the config:

```toml
[ups]
enabled = true
server = "192.0.2.10"
name = "ups"
user = "monitor"
```

The password is not in the config. From a shell it goes in on standard input, never as an argument; paste it and press
Enter (an empty line removes it):

```
sudo swirlgate-priv ups-secret
```

It is kept in `/etc/swirlgate/ups/server.secret`, which only root can read, and is never shown again. NUT cannot carry
a password with a space, `"`, `\`, `#` or `=`. NUT sends it over the LAN unencrypted unless the server offers
encryption, so use one that opens nothing else.

**With a wrong password, or none, the box is still protected.** NUT lets anybody read a UPS's state, so the box still
sees the power go and still shuts down. What is lost: the server does not know about the box, and does not wait for it
before it tells the UPS to switch off. The page and `swirlgate doctor` say so.

The box must be able to reach that machine during a power cut: the switch between them needs the UPS too.

## When the box shuts down

- **By default when the UPS says that its battery is low.** Most UPSes say so with a few minutes left.
- **After a number of minutes on battery**, if you set it: `shutdown_after = 10`. A low battery still comes first if it
  comes earlier. This leaves charge for a second power cut soon after the first, and is the safer choice for an old
  battery, which can drop from half full to empty in seconds. The count starts again when the power returns.
- **When the UPS stops answering while it is on battery**, at once: nobody can tell any longer how much is left. Do not
  pull its USB cable, or switch the NUT server off, during a power cut.
- **When another machine's server says so** (it tells its clients to shut down first).

<a id="a-server-that-keeps-saying-shut-down"></a>
### A server that keeps saying "shut down"

A NUT server that was not restarted after a power cut goes on telling its clients to shut down, with the power long back.
A box that starts then does not follow it: while the server says so and the UPS is on mains power, the box stays on, does
not start its monitor, and sends *The NUT server still tells the box to shut down*. Restart the NUT server on that machine;
the box watches the UPS again within a minute. If the power goes while the server still says so, the box shuts down.

Once the monitor runs, the server's word counts. A server that somebody has taken over, or a machine on your network that
answers in its place, can switch the box off after every start. The way out, when the box does not stay on long enough
to sign in: unplug that machine (or the box's cable to it), start the box, set **Add-ons → UPS** to *no UPS (off)* and
apply.

The shutdown is an ordinary one, as from **System → General**, except that it does not wait for a program that asked
for a shutdown to be held back, such as a package upgrade: the battery does not wait either.

<a id="after-the-shutdown"></a>
## What happens afterwards

A UPS on this box is told, as the very last step, to switch its outlets off. When the power is back it switches them on
again, and to the box that looks like a power cut that has ended. So:

**The box starts again by itself only when its BIOS is set to power on after a power loss.** The setting is called
*Restore on AC Power Loss*, *AC Back*, *After Power Failure* or similar, and has to be *Power On* (or *Always On*). Set
it, then try it: pull the box's own plug and put it back.

Not every UPS can switch its outlets off, and some switch off but not on again. With such a UPS a box that has shut down
stays off if the power returns before the battery is empty; press its power button.

With another machine's NUT server, that machine switches the UPS off, not this box.

## What the messages mean

They go to the channels with the `system` events ([Notifications](notifications.md)), from the source `ups`.

| Message | Severity | What it means |
|---|---|---|
| The power is out: the box runs on the UPS | warn | Mains power is gone. The text says how full the battery is and how long it should last, as far as the UPS tells. |
| The power is back | info | Mains power has returned. After a power cut that switched the box off it is sent when the box is up again. |
| The UPS battery is low | urgent | The battery is almost empty and the power is out: the shutdown follows at once. |
| The UPS battery is low, with the power on | warn | Usual in the hours after a long power cut, while the battery charges. The box is not shut down. At any other time the battery is worn out. |
| The box is shutting down: the UPS cannot carry it any longer | urgent | The last message before the box goes. Ten seconds are left for sending it. |
| The UPS does not answer | warn | The box cannot read the UPS: a pulled cable, a driver that stopped, a NUT server that is off. Until it answers again a power cut is not noticed. |
| The NUT server still tells the box to shut down | warn | Only with another machine's server: the box stays on, and [the server has to be restarted](#a-server-that-keeps-saying-shut-down). |
| The UPS answers again | info | It can be read, and is watched, again. |
| The UPS asks for a new battery | warn | The UPS tested its battery and found it worn. Repeated every twelve hours until it is replaced. |

The two `info` messages go to every channel that was sent the problem they end, also one that takes only `warn` or
`urgent` ([how](notifications.md)): with the default settings you hear that the power is out and that it is back.

A message about a power cut needs a way out: when the modem or the provider's equipment has no power, it waits in
the box and is sent when the line is back, marked as late.

<a id="a-ups-that-keeps-switching"></a>
**A UPS that keeps switching** back and forth, or is lost and found again and again, sends at most 10 power cuts and 10
losses an hour, each with its end. The next one says *The UPS keeps switching between mains and battery* or *The box keeps
losing the UPS*, and there are no more messages of that kind in this hour: look at **Add-ons → UPS** instead. When the next
hour begins you are told how it stands. A low battery and a shutdown are told all the same.

## Look at it

- **Status** shows a card while a UPS is watched: mains or battery, charge, time left, load.
- **Add-ons → UPS** shows the same with the services behind it and, in words, what is wrong.
- `sudo swirlgate doctor` (check `ups`) warns when a service is not running, the UPS cannot be read or its data is stale,
  the battery has to be replaced, the NUT server refused the password, or it still tells the box to shut down.
- `upsc ups@127.0.0.1` on the box prints everything the UPS says; for another machine's, `upsc <name>@<server>`.
- The logs: `journalctl -u swirlgate-upsmon -u swirlgate-upsd -u swirlgate-ups-driver`.

## Rehearse it without pulling the plug

NUT has a simulated UPS that reads its state from a file. **While it is set, a real power cut is not noticed**, and the
page says so.

```
printf 'ups.status: OL\nbattery.charge: 100\nbattery.runtime: 1800\n' | sudo tee /etc/swirlgate/rehearsal.dev
```

```toml
[ups]
enabled = true
driver = "dummy-ups"
port = "/etc/swirlgate/rehearsal.dev"
```

Once it is applied, change `OL` in the file to `OB` (on battery), and back. `OB LB` is a low battery: the box
**really shuts down**. Set your own driver again afterwards.

## How it is kept apart

The driver, NUT's server and its monitor run as the user `nut` with no root rights at all, each in a
[sandbox](../explanation/hardening.md#in-place-the-ups-services). Debian's own NUT services stay masked while the add-on
is installed.

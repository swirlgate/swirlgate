# The brain: the link, the clock and the updates

How is the brain connected to the firewall, and what does that link let through? This page covers the two kinds of link, setting one up, moving between them, how a direct-link brain keeps its clock and how it gets its updates. The other pages are listed in [the map of the guide](brain.md#the-pages).

## Two ways to connect

| Link | What it is | Doctor |
|---|---|---|
| `direct` (recommended) | A port of the firewall reserved for the brain, one cable (a spare port or a USB network adapter is enough). The wire carries nothing else. | `brain-link` ok |
| `lan` | The brain is a host on an inside network you already have, under that zone's own rules. **Any device on that network can cut the brain off or pose as it** (see [What a `lan` link cannot protect](#what-a-lan-link-cannot-protect)). | `brain-link` warn |

The direct link is the safer one because the firewall can say **no** to everything else on it. It is
a network of two addresses (a /30 or /31) in a zone of its own, with no DHCP and no IPv6. The rules
the firewall renders for it are:

- In the input chain, before any zone: traffic from the brain's address, to **this box's own
  address on the link**, may reach the console's port (`tcp 8443`) and ping it. Both addresses are
  matched, so the brain cannot reach another address of the box, and no other address can use
  that rule.
- When `[ntp] serve` names the link's network, the same two addresses may also use NTP
  (`udp 123`): the brain takes its time from this box (see
  [How a direct-link brain keeps its clock](#how-a-direct-link-brain-keeps-its-clock)). Without it,
  no.
- With `[brain] updates = true` (the default), the same two addresses may also reach this box's update
  proxy (`tcp 3128`): the brain's apt fetches its OS security updates and new `swirlagent` versions
  through it: plain HTTP to the host names in `[brain] update_hosts`, HTTPS only to those in
  `[brain] update_https_hosts` (empty by default), and nothing else (see
  [How a direct-link brain gets its updates](#how-a-direct-link-brain-gets-its-updates)).
- Everything else arriving on the link is dropped.
- The link's own address answers **only on the link**: the console's port, ping, NTP and the update proxy
  there are dropped for every other zone, even one whose input policy accepts. You reach the console by the
  box's other addresses; the box's own connections to the link address are not affected.
- Nothing is forwarded to or from the link, except the one connection to the brain's model when it is
  not on the brain itself (see [Choosing a model](brain-model.md#choosing-a-model)).
- The firewall box itself may open connections to the brain (its output toward the link is not
  limited, unless the brain's own MAC is isolated or quarantined: then the link's egress chain drops
  everything the box sends it but DHCP and ARP, as for any isolated device, see
  [the firewall guide](firewall.md)). That is why the firewall never lets anyone isolate, quarantine or
  feed-block the brain's own host (see [The limits](brain-permissions.md#the-limits)).

    That is the management path: you reach a direct-link brain's SSH by jumping through the
  firewall, `ssh -J <you>@<firewall> <you>@198.18.0.2`. Nothing else on your network can reach the
  brain. Keep the brain's own listeners few all the same (the doctor's `listen` check): whatever runs
  on the firewall can reach them.

On a `lan` link the firewall adds nothing: the brain's zone must already let it reach the console's
port, and doctor's `brain-link` fails (with the rule to add) when it does not.

### What a `lan` link cannot protect

On a `lan` link the brain shares its network with every other device there, and that network trusts ARP: **any
inside device can answer for the brain's address or for the firewall's**, with no password and no special tool. In a test,
one laptop with `arpspoof` was enough. Two things follow, and the product cannot prevent either:

- **Silencing.** A device that tells the firewall it is the brain, and the brain that it is the firewall, without
  passing the traffic on, cuts the two apart. Measured: the brain was *silent* 88 seconds after the poisoning began.
  **While the brain is silent nothing defends**: an attack in that time is not answered until the brain is back (in
  that test, 5 minutes 12 seconds after the attack, 58 seconds after the poisoning stopped).
- **Impersonation.** A device can take the brain's address and send from it: scans and alerts then seem to come
  from the brain's own host, which the brain never acts against.

What the product does about it:

- **The key pin holds.** The agent talks only to the console key it paired with. A device posing as the firewall
  gets one TLS handshake and nothing else: the agent refuses before it sends its token or a request (logged
  `refused kind=pin`), and it keeps trying the real console, so it is back by itself when the poisoning ends.
- **You are told it is silent.** No heartbeat for 90 seconds: one urgent notification, *The brain is silent since
  …* (see [The heartbeat and "silent"](brain-running.md#the-heartbeat-and-silent)).
- **You are told it is framed.** When the brain's address answers from a MAC that is not the brain's, `swirlgate
  doctor` (`brain-host`) warns, and attack signals from the brain's own address bring one urgent message per
  incident, *the brain's own address is the source: impersonated or framed?*, naming the MAC behind the address. The
  brain does nothing against its own host.
- **Isolating the impersonator works** on a network that bridges several of the box's ports (below).

What it cannot do: stop ARP on a shared network, keep the brain reachable while a device keeps poisoning it, or
defend while the brain is cut off. Client isolation on a Wi-Fi access point, or a port of its own on the box, narrows
who can try; only a cable that carries nothing else removes it.

**That is why the direct link exists**: on it the
firewall drops everything that is not the brain, so no device on your networks can reach the wire. Use `lan` to try
models, and move to `direct` before you rely on the brain (see
[Moving the brain between link types](#moving-the-brain-between-link-types)).

### The brain on a `lan` link

**Isolating an impersonator.** When the doctor's `brain-host` or the brain's *impersonated or framed?* message
names a device that answers for the brain's address, isolating that device is the right move. When the isolation
starts, the box forgets every neighbour entry that points at the device's MAC (the brain's address among them) and
asks again; on a network that bridges two or more of the box's ports the device's ARP to the box is dropped from
then on, so the next answer is the brain's own and the brain stays reachable.

On a **single-port** network (the
brain and the impersonator behind one switch) the box still hears the impersonator's ARP: while it keeps answering
for the brain's address, the box's replies to the brain can go to the isolated MAC, where they are dropped, and the
brain goes *silent* until the impersonator stops or is unplugged.

## Set up the link

**Add-ons → Brain**, with no `[brain]` configured, explains what a brain is and offers one form.

- **Direct:** pick a free port (one no network uses; add a new adapter under Ports first). The page
  proposes an address pair — the first /30 of `198.18.0.0/15` that overlaps none of your networks —
  and you can change it. The form stages a `[[network]]`, a `[[zone]]` and `[brain]` together. While
  the update proxy (Debian's squid) is not installed, the form also ticks *Install the update proxy*
  and installs it first: a direct link with `updates = true` is refused until it is there.
- **LAN:** pick an existing inside network and give the brain's address.

Then **Changes → Apply** like any edit. By hand, the same thing is:

```toml
[[zone]]
name = "brain"
input = "reject"
forward = "reject"                # what the form stages too: the link forwards nothing

[[network]]
name = "brain"
ports = ["usb0"]
address = "198.18.0.1/30"        # this box
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "198.18.0.2"           # the brain
```

Every key is in the [configuration reference](../reference/configuration.md#brain).

**Save the Permissions before you pair.** The link is staged without grants (absent grants grant nothing). Set the
mode groups on the Brain page (or `[brain.grants]`) and apply them first; a brain paired before that reads nothing
at its first checkup. Such a checkup is not counted as done and is asked again five minutes later, and a
change of grants or model reaches the agent at its next heartbeat after the apply (about 15 seconds).

**The brain box's own address on a direct link.** The firewall serves no DHCP on the link: give the brain box the
other address of the pair on the cable, statically, and its default route through the firewall's address when the
brain should get its updates and time through the firewall (the update proxy and `[ntp] serve`). With netplan
(the cable's port is `enp4s0` here; use yours):

```yaml
network:
  version: 2
  ethernets:
    enp4s0:
      addresses: [198.18.0.2/30]
      routes:
        - to: default
          via: 198.18.0.1
```

Keep only one default route on the brain box (take the old one away when it also has a LAN port), then
`sudo netplan apply` and `ping 198.18.0.1`.

### Where to start: a `lan` link first

Whoever wants to try models starts with the brain on a `lan` link: the box has its own way out, so
trying models, tuning the inference server and testing local models on it is ordinary work on a
networked machine (and separate work from the firewall). Settle on one model, then move to the direct
link: on `lan` any device on that network can silence or impersonate the brain (see
[What a `lan` link cannot protect](#what-a-lan-link-cannot-protect)).

Moving the brain to the direct link later is described step by step in
[Moving the brain between link types](#moving-the-brain-between-link-types).

### Moving the brain between link types

The console has no form for it (the Brain page's *Direct / LAN* form exists only before any `[brain]`), so a move
is an unpair, a hand edit in **five places** of the configuration, the brain's own network, and a new pairing. The
agent refuses to pair again while it is paired, and its unit's address allow-list and `pairing.json` name the
firewall's old address, so the unpair comes first. Grants, model, schedule and limits stay as they are.

**From `direct` to `lan`:**

1. Unpair: **Add-ons → Brain → Unpair** on the console, then on the brain `sudo swirlagent unpair` (it stops the
   agent and removes its token, its address allow-list and the apt proxy file).
2. Edit the configuration (Changes, or the TOML by hand), five places:
    1. remove the link's `[[network]]` (the two-address one, `brain` if the console made it);
    2. remove its `[[zone]]`;
    3. give the freed port to the inside network the brain joins (its `ports`), if the brain's cable moves there;
    4. `[brain]`: `link = "lan"`, `network = "<that network>"`, `address = "<the brain's address there>"`;
    5. `[ntp] serve`: replace the link's network with the brain's new network, or the brain loses its time source
       (with the old `[[network]]` left in place nothing else complains: `swirlgate doctor`'s `brain-link` does).

    Also think of `protected`: put the brain's new address (and MAC) there if you protect your own hosts. The update
    keys (`update_hosts`, `update_https_hosts`) may stay: on a `lan` link they render nothing.

3. Apply and confirm. The update proxy stops by itself (its address is gone). An apply that moves a port into a
   bridge (or out of one) takes about 45 seconds before it asks for the confirmation (44 to 48 s measured):
   it has not hung.
4. On the brain: give its network card its address on the new network, its default route via the firewall's address
   there, and point its NTP source (chrony: `server <firewall address>`) there, **persistently**.

    **A brain host with
   a second network card that has a default route of its own** (its LAN card, kept for SSH) gets two defaults:
   `netplan generate` says *Conflicting default route declarations for IPv4*, and after `netplan apply` the
   kernel holds both, so the brain may leave through the other card, past the firewall. Keep exactly one: remove
   the other card's default (`dhcp4-overrides: {use-routes: false}` for a DHCP card, or drop its `routes:` entry),
   or give that card no default at all; `ip route show default` must list only the firewall's address.
    The agent doctor says when it happens: `routes` warns or fails, and the `model` line is no longer OK when the
    model would be reached over the other card (*over wlan0, round the firewall: see routes*); when the way is right it
    names the interface (*reached via enp1s0*).

5. Make a pairing code on the console and run `sudo swirlagent pair https://<firewall address on that network>:8443`
   (`--name` keeps the old name; without it the brain is named after its host name). The fingerprint is unchanged.
6. Check: firewall doctor `brain-link` warn (*shares … with other hosts*, and nothing about `[ntp] serve`),
   `brain-host` ok with the MAC, `brain-updates` skip; on the brain `routes` skip, `unit` names the new address.
   Read [What a `lan` link cannot protect](#what-a-lan-link-cannot-protect) before relying on it.

**From `lan` to `direct`:**

1. Unpair, as above.
2. Edit the configuration, the same five places the other way: add the link's `[[zone]]` (`input = "reject"`) and
   its `[[network]]` (a free port, a /30 or /31), take that port out of any other network's `ports`, set `[brain]`
   `link = "direct"`, `network` and `address` to the link's, and name the link's network in `[ntp] serve` (see
   [How a direct-link brain keeps its clock](#how-a-direct-link-brain-keeps-its-clock)). Install the update proxy
   first (Add-ons → Brain, or `sudo swirlgate brain proxy-install`): a direct link with `updates = true` is refused
   without it. Apply and confirm.
3. Cable the brain to that port, give it the link address, its default route via the firewall's link address and
   chrony's `server` there, and take its LAN address away, **persistently** (with netplan:
   `routes: [{to: default, via: <link address>}]` on the link's interface). A route added only with `ip route`
   goes away when the link drops, which happens at every reboot of the firewall; the agent doctor's `routes`
   then warns *no default route at all*.
4. Pair again: `sudo swirlagent pair https://<firewall link address>:8443`. The pairing answer also writes the apt
   proxy file.

**The agent's incident book does not move with it.** `sudo swirlagent unpair` deletes the book (and the ledger of
written reports): the next pairing starts with none, and incident ids go on from what the firewall's reports hold.

The firewall forgets the mode at the unpair and the new pairing starts in `management`. An attack still inside the
firewall's 10-minute alert window right after the pairing is seen again by the new agent, but its evidence is older
than the pairing, so it raises nothing (see *Old evidence does not overrule a mode change* under
[Who changes the mode](brain-permissions.md#who-changes-the-mode)); if its device is still free you get one *NOT isolated …* message.

The doctor lines that change: on the firewall, `brain-link` warn → ok and `brain-updates` skip → ok;
`brain-model` stays ok (a model on a LAN host becomes `private` and gets its forward rule). On the brain,
`routes` → ok, `clock` ok with `serve`, `updates` ok after the next daily apt run (or `sudo apt update`),
`agent-updates` unchanged.

### How a direct-link brain keeps its clock

On a direct link the firewall is the brain's only way out, and it forwards nothing but the model's
connection, so the brain reaches no time server on the internet. A box that is already running drifts
slowly, but one that boots cold starts from its hardware clock with nothing to correct it, and the
doctor's `clock` check warns once it is a minute off. The firewall keeps good time itself, so let the
brain ask it: name the link's network in `[ntp] serve`.

```toml
[ntp]
serve = ["brain"]                # the brain's network; add your other networks here too
```

After **Apply**, this box answers NTP on its link address, to the brain's address only. On the brain,
point whichever time client it runs at that address (the link has no DHCP, so nothing tells it):

```
# chrony: /etc/chrony/sources.d/firewall.sources
server 198.18.0.1 iburst
# then: sudo chronyc reload sources

# or systemd-timesyncd: /etc/systemd/timesyncd.conf.d/firewall.conf
[Time]
NTP=198.18.0.1
# then: sudo systemctl restart systemd-timesyncd
```

`chronyc sources` (or `timedatectl timesync-status`) on the brain then shows the firewall's address.

**When the two clocks disagree anyway** (a brain without a battery-backed clock after a power cut, before its time
client caught up): the agent does not need them to agree. It compares the firewall's times with
the firewall's times, as the firewall gave them (an alert's or a scan's time and its per-minute counts, a mode
change's, a release's): "is this evidence newer than your decision?" never depends on the brain's clock.

What the
agent stamps itself and compares with them (the poll that read a signal, the round that saw a host leave the testers
list or learnt your decision, the round before an incident opened) is put on the firewall's clock when it is stamped,
with the difference the firewall tells: at every heartbeat (`time`, and `clock` with its fraction) and in
every `mode_get` answer (`now`, `clock`), measured against the middle of the brain's call, smoothed over the last
seven measures, and changed at most once per poll round and only when it moved by more than a second and a half; a
difference under two seconds counts as none, and from none the brain takes a difference only once it reaches two and
a half seconds, so a constant difference of one to two seconds does not flip between none and two seconds under a
busy firewall.

A firewall clock stepped by up to 2.5 s is not followed; a person's decision made within
2.5 s of an attack's evidence may be overridden by it. Keep NTP on the firewall. What stays on the brain's own clock: an incident's life (open, closed,
its last signal), the actions' lifetimes, the defense clock and the retries.

A time more than five minutes ahead of the
firewall's own clock is not believed: evidence with such a time counts as having none, and a decision with such a
time (the firewall's clock was ahead when you clicked) counts from the moment the brain saw it; and a decision is
never dated before the brain's last look at the mode that did not show it yet (a clock that was behind).

A step of the
firewall's clock (an NTP correction, a reboot with a wrong hardware clock) is followed once three measures in a row
agree on it (usually two rounds later). The brain never rewrites a time it keeps: the firewall writes each stamp once
and every later read brings the same one back.

Instead it notes the step, and the stretch of the firewall's times
around it where stamps from before and after the step overlap (the step's size, from the old clock's reading at the
step to the new one's, widened by the rounds it took to notice): its **band**. A firewall time inside a band cannot be
put in order against another one there, so it counts as having no time, and the rule for evidence without a time
applies: your decision (a mode change, a release, a host taken off a list) stands against such evidence it already
held, while an incident the brain first saw more than two minutes after your decision reached it is new (evidence
read a round late, as Zeek writes an unanswered connection after its timeout, does not count as first seen after your
decision; a new attacker first seen within those two minutes is acted on once its stamps pass the band, at most the
band's width later); two decisions are put in order by
when the brain learnt them (the moment it read them, not the start of its round).

Evidence whose time is past the band
is compared as usual, so an attack that goes on after a step is acted on once its stamps leave the band: at once after
a forward step, after about the step's size plus 30-60 s after a backward one; a new attacker is acted on at once.

**A band is at most 15 minutes wide.** A larger step means the clock was badly wrong (a hardware clock kept
in local time can be hours off): there is no band, and a decision from before the step holds only the evidence
the brain had already read when the decision reached it. The same alert read again brings back the same stamp and
stays held; any stamp the brain first reads after your decision counts as new, whatever its number, so a held
attacker who attacks again is acted on within two rounds.

The
brain remembers, per incident, which stamps it read when, for 70 minutes after each first read: a stamp can only come back while the
firewall still has it in a read window, and the longest is the alerts window of the slowest poll the brain's settings
allow (an hour); a safety bound of 4096 per kind of evidence is far above what that time holds. A new stamp that is
exactly a remembered old one counts as that one (for one read; the next is another second).

A decision after such a
step compares as usual with the stamps read after it, and the stamps read before the step stay older than it. Evidence
without a time of its own (failed logins, refusals) is compared with a decision by when the brain read each, on the
brain's own clock, which never steps.

What these rules leave, all only around a step of the firewall's clock:

- **Inside a band** an attacker your decision already held who attacks again right after the step waits until its
  stamps pass the band: the step's size plus about 30-60 s (the brain notices a step at the third agreeing measure,
  and its rounds add up to one more), so at most about 16 minutes. Measured at 30 s rounds: a step back
  of 2, 10 and about 14 minutes was acted on after about 160 s, 630-660 s and 880 s; a step forward: at once. A newly
  seen attacker is acted on at once.
- A read between the moment the clock stepped and the round that notices it counts as before the step: a one-shot
  attack in that window can be missed; a continuing attack is caught at its next new stamp.
- A decision whose time is too far ahead and is dated by the round, while a large forward step is not followed yet,
  is dated on the old offset: for a round or two evidence just before it can read newer.
- A brain whose state directory is wiped right after a step loses the step's record and compares the old stamps
  still in the window as they are.
- A released incident renews defense once on its evidence from before the release (about 15 minutes after the
  release) and then lowers on quiet as usual; it acts on nothing.

On a step that is followed (three agreeing measures, not one stray measure) the brain forgets the newest scan and alert
times it remembers per host, so an attack that goes on stays new evidence.

Evidence dated after the firewall's own clock is never new. A firewall whose clock was set back still holds the alerts and
scan minutes of the hours before, stamped by the clock that was right; the firewall no longer hands them out as the last
minutes (the alert window, its severe index, the alert tool and the scan summary all stop at its own now), and the brain,
once two measures agree on where the firewall's clock is, drops a signal stamped more than two minutes after it (the log
says `evidence_from_the_future`). Before 0.0.61 a step back of a year opened an incident for every earlier severe
source within seconds and filled the notification, report and triage limits of the hour. A signal with no time, and
the rounds while the clock is still moving, are left as they were; so a one-shot attack in the first measure after a step
can still be taken for old and an old alert for new, as above.

The brain keeps the offset it uses and its
steps (a band until two hours after it, a larger step for a day; two steps are one band only when they are closer
than their two bands' widths together, so their stamps can overlap; a merged band stays within the 15 minutes, so a measure that wobbles
back and forth never adds up; the brain keeps at most eight bands, dropping the narrowest first, so a run of small
ones never pushes out a real step's) in its book: a restart is no step, and the first difference measured after a start (a book of an older
agent) is none either.

While a forward step is not followed yet, a host the brain sees leave the testers or protected
list is dated later by the step's size (at most five minutes), and exactly once the step is followed (by comparison: the stored time is not changed).

### How a direct-link brain gets its updates

Swirlgate keeps two things on a direct-link brain current, automatically, over the link: **the OS's
security updates and `swirlagent` itself**, both by apt. Everything about the inference stack — model
files, the inference server (Ollama, Strata, llama.cpp, …), GPU drivers, third-party repositories — is
the owner's own work, outside the product, now and later.

Three facts about the link, and nothing more:

- The firewall's update proxy lets through only the host names you list: by plain HTTP those in
  `[brain] update_hosts` (by default the distributions' mirrors, Raspberry Pi OS's archive `archive.raspberrypi.com`, and the
  project's own repository, `apt.swirlgate.org`, where `swirlagent` comes from), by HTTPS only those in `[brain] update_https_hosts`
  (empty by default: a registry of your own that serves only `https://`). Nothing else is reachable over
  the link.
- The firewall can reach the brain: SSH to it through the firewall, `ssh -J <you>@<firewall> <you>@198.18.0.2`.
- Switch the brain offline while you work on the box.

**squid is installed for it, not with swirlgate.** A firewall upgraded with a direct link already applied
keeps working, but its brain gets no updates until squid is there: the upgrade prints one line saying so,
the Brain page shows it with an *Install the update proxy* button, and the doctor's `brain-updates` fails.
The two ways out: `sudo swirlgate brain proxy-install` (or the button), or `[brain] updates = false`.

**What goes through.** The proxy is Debian's squid, run by swirlgate on the link's own address
(`198.18.0.1:3128` in the example above), from the brain's address only: plain `http://` GET and HEAD on
port 80 to a name in `update_hosts`, and an HTTPS `CONNECT` tunnel to port 443 only to a name in
`update_https_hosts`. It caches nothing, and it logs each request
to the firewall's journal (`journalctl -u swirlgate-brain-proxy`, under the tag `(squid-1)`): the names the
brain fetched. Of squid's own messages only its errors are kept there.

When the
brain pairs, and every 10 minutes after, the firewall tells the agent whether it runs the proxy; the agent
then points apt (and only apt) at it in `/etc/apt/apt.conf.d/80swirlagent-proxy`. The proxy's address is
always the firewall's address the brain paired with.

So the brain follows an apply that turns `updates` on or
off up to 10 minutes late, in both directions (measured 9 m 22 s and 9 m 32 s): turned on, it has no proxy yet;
turned off, its apt points at a port that no longer answers and every source times out. `sudo systemctl
restart swirlagent` on the brain asks the firewall at once. A change to the lists reloads the proxy (squid's
reconfigure), so a download in flight is not cut.

```toml
[brain]
updates = true                   # the default
update_hosts = ["deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com",
                "ports.ubuntu.com", "apt.swirlgate.org", "archive.raspberrypi.com"]   # the default: plain HTTP, GET and HEAD
update_https_hosts = ["apt.example.org"]   # default empty; here a registry of your own, served by https://
```

**Why HTTPS is a list of its own, and starts empty.** The distributions' mirrors need only plain HTTP: their
packages and indexes are signed, and apt checks every signature, so HTTPS adds nothing to what arrives. Over
HTTP the proxy sees every URL, decides by the URL's host and connects to that host only, whatever `Host:`
header the brain wrote (seen in a test with squid 6.13: a request for a Debian mirror with another
site's `Host:` header got the mirror's own file back, so the CDN answered for the URL's host; the request
squid sent on was not captured).

An HTTPS
tunnel is opaque to the firewall: it sees the name the brain asked for, never what goes through. A name behind
a CDN (Debian's and Ubuntu's are) then admits that CDN's other tenants too (domain fronting), since the brain can ask the CDN
for any of them inside the tunnel.

So with the default no tunnel exists at all, and `update_https_hosts`
should hold only a package registry you trust that serves `https://` and is not shared with others. A name
may be in both lists (a registry that serves both).

**Adding a name.** Write each host exactly as the brain's package sources name it, in lower case — no
address, no wildcard. The default `update_hosts` holds the distributions' own archives (Raspberry Pi OS's `archive.raspberrypi.com` included) and the project's
own repository (`apt.swirlgate.org`, by plain HTTP as [Installing the agent](brain-install.md#installing-the-agent) writes
its source line), so a brain on the documented sources needs nothing added.

Add any other mirror the brain's
sources use, e.g. a country mirror (`ftp.de.debian.org`), and the host of any registry of your own you
publish `swirlagent` to: in `update_hosts` when its source line says `http://`, in `update_https_hosts`
when it says `https://` (`https://apt.swirlgate.org` too, if you write the project's source that way).

`sudo apt update` on the brain shows a source the proxy
refuses as a `403`, an `https://` source whose host is not in `update_https_hosts` included. A `403` on a
`CONNECT` for a host you listed in `update_hosts` means that mirror redirects `http://` to `https://`: list
the redirect's target in `update_https_hosts`, or pick a mirror that answers plain HTTP. A brain whose
sources say `https://` (some cloud images ship them) gets no updates until its hosts are listed there, or
its sources say `http://`. Up to 32 names in each list.

**Ubuntu Pro.** An Ubuntu brain attached to Ubuntu Pro also has ESM sources (`https://esm.ubuntu.com/…`). They are
not in the defaults, so `sudo apt update` shows them refused (`403`) and the brain gets no ESM updates through the
proxy. Either add `esm.ubuntu.com` to `update_https_hosts` (an HTTPS tunnel to that host, with the CDN caveat
above) or detach Pro on the brain (`sudo pro detach`): the standard archives come by plain HTTP as before.

**Nothing inside your network, unless you say so.** The proxy refuses a destination inside your networks,
whatever name the brain asks for: every private and special-purpose IPv4 range (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `100.64.0.0/10`, `198.18.0.0/15`, loopback, link-local, …), every network of this
configuration that is not an uplink (VPN networks included), and this box's own addresses.

It decides by the
address the name resolves to when the brain asks, so a public name pointed at an inside address is refused too,
and a name with one inside answer among public ones is refused whole. A private network behind your upstream
router counts as inside as well: from the brain it is the same hole. The proxy uses IPv4 only (it is given no
IPv6 socket). A package registry of your own on your LAN needs its name in a third list:

```toml
[brain]
update_https_hosts = ["apt.example.org"]
update_inside_hosts = ["apt.example.org"]   # default empty: may resolve inside your network
```

Each name there must also be in `update_hosts` or `update_https_hosts` (they say how the brain reaches it, this
list says where it may be), and the allowance is for that name only: any other name that resolves to the same
address is still refused, and this box itself, loopback and link-local are refused even for a listed name.

**Never list a name behind a reverse proxy shared with other services** (a home lab's usual Traefik, Caddy or
nginx in front of many sites): the brain could ask that proxy for any of its sites, inside the tunnel, and the
request arrives from this box's own address — so any "LAN only" allow-list in front of those sites lets it in. Give
the registry an address or a name of its own, or leave the brain on the distributions' mirrors and install
`swirlagent` by hand.

The doctor's `brain-updates` names every listed host that resolves inside: a warning when
the proxy refuses it, and in its OK line when you opted it in. Only names you added are named by the upgrade; a
distribution's own name pointed at your LAN (an apt cache behind local DNS, say) shows in the doctor alone.

**When you upgrade a box that ran an older version** (its proxy did not yet have this rule): a
registry on your LAN named in `update_hosts` or `update_https_hosts` is refused from the upgrade on, until its name
is in `update_inside_hosts`. If that registry is where `swirlagent` comes from, the brain gets no new agent until
then. The upgrade prints a line for each such name, the firewall doctor's `brain-updates` warns and names
`[brain] update_inside_hosts`, and on the brain the agent doctor's `agent-updates` warns that the proxy refuses
its own source (it asks the proxy as apt would).

Before you opt the name in, check what answers on that address:
**if the registry sits behind a reverse proxy shared with other services, do not list it** (see above); give it
an address of its own or move the brain to the project's `http://apt.swirlgate.org`.

**The box's own addresses.** This box's
own firewall also resets any connection squid makes to one of the box's own addresses on port 80 or 443 (a DHCP
or PPPoE address included), and without an opt-in to any inside address there, so
even an answer that changes between squid's check and its connection (DNS rebinding) reaches nothing. With an
opt-in that kernel rule cannot tell names apart and is left out: squid's own check stands alone. squid resolves a
name once for its check and keeps the answer at least a minute, and the connection uses the same answer, so the
gap is an answer that expires in the instant between the two; an opted-in name is trusted with its own DNS.

**What confines the proxy.** Its systemd unit, not AppArmor. Debian ships squid's AppArmor profile
disabled, and for a path the program does not run under (`/usr/sbin/squid` is a link to `squid-gnutls`), so
squid runs unconfined by AppArmor. `swirlgate-brain-proxy.service` runs it as the `proxy` user with no
capabilities at all, `NoNewPrivileges`, a read-only system (`ProtectSystem=strict`, `ProtectHome`,
`PrivateTmp`), the kernel's tunables, modules and control groups out of reach, only network and local sockets
(`RestrictAddressFamilies`), no SUID/SGID, no new namespaces, a fixed personality and the native system call
set only. `systemd-analyze security swirlgate-brain-proxy` shows it.

**swirlagent upgrades itself.** The agent package reads which source offers it (`apt-cache policy
swirlagent`: of the sources that offer any swirlagent version, the one with the highest pin priority) and
writes that one origin into `/etc/apt/apt.conf.d/52swirlagent-unattended-upgrades`, so the daily
unattended-upgrades run installs new versions from there as it installs the OS's security fixes (and the new
versions of any other package you installed from that same source).

It reads it again after every
`apt update` (also one where another source failed), so a source you add later, or one that catches up with a version you installed from a file, is
picked up without a step of yours. The agent may then be newer than the firewall for a while: the channel works
both ways.

With no source offering swirlagent at all, new versions need a hand install; a version installed from
a file that is newer than the source stays until the source has a newer one. The agent doctor's
`agent-updates` says which.

**Upgrade both packages**, the firewall's `swirlgate` and the brain's `swirlagent`. The two
talk to each other across versions, but each fix lives where the code is: an older agent on a newer firewall
keeps the agent-side behaviour of its own version, and a newer agent on an older firewall works, without
what needs the firewall (the protected hosts by MAC in every mode, the neighbour probe, the alerts' times).
Where the brain gets swirlagent from a package source it upgrades itself (above); otherwise install the new
package on the brain by hand.

`updates = false` turns the proxy off: the unit stops, the agent removes its apt file within 10 minutes (at
once after `sudo systemctl restart swirlagent` on the brain),
and the brain gets no updates over the link: the firewall's `brain-updates` and the agent's `updates` both
warn about it while it is so.

On a `lan` link none of this exists: the brain has its own
way out. The firewall's doctor checks the proxy (`brain-updates`), the agent's checks apt (`updates`,
`agent-updates`); the `updates` check warns when no package source has answered for more than two weeks, and
`agent-updates` warns when the firewall's proxy refuses swirlagent's own source.

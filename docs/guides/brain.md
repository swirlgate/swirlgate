# The brain

**Install the AI add-on first.** The brain is part of the **AI** add-on, which is off on a new box.
Install it on **Add-ons** (see [Add-ons](addons.md#ai)); until then there is no Brain page,
`POST /brain/pair` answers 404, the `swirlgate brain` commands refuse and a configuration with `[brain]`
is refused.

A **brain** is a second box that runs swirlgate's agent. It looks this firewall over, watches it
through the box's MCP endpoint, tells you what it sees and — inside limits you set — helps defend the
network.

This page follows a brain from start to end: what it is, the link between the two boxes,
installing and pairing it, what it may see and do, the model it thinks with, the checkup, monitoring
and defense, hardening the brain box itself, what is kept where, and removing it.

![Add-ons → Brain: a paired brain, online, in monitoring](../images/console/brain.png#gh-light-mode-only)
![Add-ons → Brain: a paired brain, online, in monitoring](../images/console/brain-dark.png#gh-dark-mode-only)

## What the brain is, and is not

- **The firewall is complete without it.** Nothing in the packet path, the console, doctor or the
  [notifications](notifications.md) needs a brain. With the AI add-on off nothing mentions one; with it on and no brain paired,
  **Add-ons → Brain** is the only page that does.
- **The agent is an untrusted client.** Every limit is enforced here, by the firewall: which tools
  exist for it, what arguments they take, which addresses it may never touch. Nothing depends on
  what the agent is told to do.
- **It uses the door that already exists.** The brain talks to `/mcp` like any
  [MCP client](mcp.md), with a credential of its own kind. There is no second API.
- It does not hold your notification secrets, does not change the configuration, and has no shell
  on this box.
- **It sees and cuts only what passes through the firewall.** On a flat network (one switch or access point
  behind one port of the box) an infected device can scan and reach its neighbours without the brain seeing
  it, and an isolation does not stop that: split the network into separate networks or VLANs, or use the box's
  own ports, if you want the box between your devices ([What isolation can and cannot
  cut](firewall.md#what-isolation-can-and-cannot-cut)). It sees network behaviour, not what is on a device's
  disk.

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
  not on the brain itself (see [Choosing a model](#choosing-a-model)).
- The firewall box itself may open connections to the brain (its output toward the link is not
  limited, unless the brain's own MAC is isolated or quarantined: then the link's egress chain drops
  everything the box sends it but DHCP and ARP, as for any isolated device, see
  [the firewall guide](firewall.md)). That is why the firewall never lets anyone isolate, quarantine or
  feed-block the brain's own host (see [The limits](#the-limits)).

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
  …* (see [The heartbeat and "silent"](#the-heartbeat-and-silent)).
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
[Who changes the mode](#who-changes-the-mode)); if its device is still free you get one *NOT isolated …* message.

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
a CDN (Debian's and Ubuntu's are) then admits that CDN's other tenants too, since the brain can ask the CDN
for any of them inside the tunnel.

So with the default no tunnel exists at all, and `update_https_hosts`
should hold only a package registry you trust that serves `https://` and is not shared with others. A name
may be in both lists (a registry that serves both).

**Adding a name.** Write each host exactly as the brain's package sources name it, in lower case — no
address, no wildcard. The default `update_hosts` holds the distributions' own archives (Raspberry Pi OS's `archive.raspberrypi.com` included) and the project's
own repository (`apt.swirlgate.org`, by plain HTTP as [Installing the agent](#installing-the-agent) writes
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

## Installing the agent

The agent is its own package, `swirlagent`, built from the same source and the same version as
swirlgate. It is plain standard-library Python (3.10 or newer) and ships no model and no model server.
It opens connections and accepts none: **no port is listening on the brain**, and the systemd unit
may reach only the firewall (the pairing writes that one address into the unit's allow-list).

<a id="where-the-agent-runs"></a>

### Where the agent runs

| System | Architecture | Tested on |
|---|---|---|
| Debian 13 | x86-64 | a virtual machine, for weeks |
| Ubuntu 26.04 | x86-64 | a machine that ran the agent as a brain |
| Raspberry Pi OS 13 | arm64 (Raspberry Pi 4 or newer) | a Raspberry Pi 4: one night, about 40 MB of memory, a heartbeat every 15 s, the model on another host |

These three are the supported systems. The `swirlagent` package is the same file for every architecture
(`Architecture: all`). The model may be on the brain's own machine, on an inference server on your network,
or hosted ([Choosing a model](#choosing-a-model)). The firewall itself is x86-64 only; this table is about the
brain.

A Raspberry Pi has no clock battery, so its clock is set from the network right after boot: the agent
logs one clock step, which is harmless ([How a direct-link brain keeps its clock](#how-a-direct-link-brain-keeps-its-clock)).
Another Debian or Ubuntu machine with Python 3.10 or newer should work, since the package is pure Python, but
it is not tested.

Copy `swirlagent_<version>_all.deb` to the brain box and install it:

```
sudo apt install ./swirlagent_<version>_all.deb
```

The package is `Architecture: all` and pure Python, so **the same `.deb` installs on every supported
release**, and the project's repository files it under one suite that says nothing about the box it runs
on: `stable` (release candidates go to `testing`). A release of swirlgate publishes `swirlagent` there at
the firewall's version. To install it from there, and get every later version by itself, the brain needs the
repository's key and its source. Two ways to get the key; the second is the one for a brain whose only way out is
the firewall's update proxy (a direct link, see [below](#how-a-direct-link-brain-gets-its-updates)).

**With a network of its own** (the brain can reach `https://apt.swirlgate.org` itself): fetch the key and add
the source. A plain Debian 13 has neither `curl` nor `gpg` (the fingerprint check below needs it), so install
them first, then run the commands on the brain box:

```
sudo apt install curl gnupg
sudo curl -fsSLo /usr/share/keyrings/swirlgate.gpg https://apt.swirlgate.org/swirlgate.gpg
gpg --show-keys /usr/share/keyrings/swirlgate.gpg
```

**Check the fingerprint before you write the source.** `gpg --show-keys /usr/share/keyrings/swirlgate.gpg` must print the fingerprint
`EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D` (as 40 digits without spaces; the same one is in `SECURITY.md` and on
[OS updates](updates.md#where-swirlgate-itself-comes-from)); if it does not, delete the file and stop. Then write the source file:

```
printf 'Types: deb\nURIs: http://apt.swirlgate.org\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/swirlgate.gpg\n' \
  | sudo tee /etc/apt/sources.list.d/swirlgate.sources
```

From this version of `swirlagent` on, the package carries the same key and its
installation and upgrades keep that file current; it never writes the source file. An older `swirlagent` does not.

**On a direct link** the key cannot be fetched this way: the update proxy lets through plain HTTP only, and
the key comes by HTTPS (the proxy opens no HTTPS tunnel unless you list the host in `update_https_hosts`).
`curl` does not use the proxy setting that apt does. Install the first package from the `.deb` instead
(`sudo apt install ./swirlagent_<version>_all.deb`, from the release page): it puts the key at
`/usr/share/keyrings/swirlgate.gpg` itself. Then only the source file is missing:

```
printf 'Types: deb\nURIs: http://apt.swirlgate.org\nSuites: stable\nComponents: main\nSigned-By: /usr/share/keyrings/swirlgate.gpg\n' \
  | sudo tee /etc/apt/sources.list.d/swirlgate.sources
```

Check the key with the `gpg --show-keys` line above (`sudo apt install gnupg` first on a plain Debian 13). Every later version then comes through the proxy by plain HTTP.

The source file is `/etc/apt/sources.list.d/swirlgate.sources`:

```
Types: deb
URIs: http://apt.swirlgate.org
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/swirlgate.gpg
```

then `sudo apt update && sudo apt install swirlagent`. The key comes by HTTPS; the packages by plain HTTP on
purpose: apt checks every package and index against that key, so HTTPS adds nothing to what arrives, and a
brain on a direct link then reaches the repository through the firewall's update proxy with the default
`update_hosts`, no tunnel ([below](#how-a-direct-link-brain-gets-its-updates)). Debian 12 and Ubuntu 22.04
name the same suite: apt does not need it to match the box's own release. A registry of your own instead
needs its host in `update_hosts` for an `http://` source, or in `update_https_hosts` for an `https://` one.

**What you will see before pairing.** `sudo swirlagent status` says *this box is not paired*, and
`sudo swirlagent doctor` shows two FAILs, `pairing` (*this box is not paired*) and `unit` (*the agent is
inactive*). Both are expected and go once the pairing below is done. On a plain Debian the doctor also warns about
the machine itself, for example `listen` (systemd-resolved answers LLMNR on port 5355), `sudo` (a cloud image's
passwordless sudo) and `disk` (not encrypted); each warning names its fix.

The package creates a system user `swirlagent` and the directories `/etc/swirlagent` and
`/var/lib/swirlagent`, and starts nothing: the agent runs only once the box is paired. Then pair it
(next section, from the brain box):

```
sudo swirlagent pair https://<the firewall's address on the link>:8443
```

Use the address, not a name: the agent's sandbox allows no DNS. Without a port, `8443` (the console's)
is assumed. The command

1. connects to the console **without trusting it** and prints the SHA-256 **fingerprint of its public
   key** (the key of the certificate it got);
2. asks you to compare it with the one on **Add-ons → Brain** (it is also the *console key* line on the
   firewall's own text screen, above its login prompt — not on the web console's login page; that
   screen is written again after every apply; by hand, `openssl x509 -in tls.crt -noout -pubkey | openssl pkey -pubin
   -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1 | tr a-f A-F | sed 's/../&:/g; s/:$//'`
   prints it in the same `AA:BB:…` form); answer `y` only when they are
   identical. If someone sits between the two boxes, this is where you see it;
3. asks for the **pairing code** on the terminal (never on the command line, so it is not in the
   shell history or the process list);
4. sends the code to the firewall and writes the answer in two files: the brain's **token** to
   `/etc/swirlagent/token` (owner `swirlagent`, group `swirlagent`, mode `0400`: only the agent's own
   user can read it, not even the other members of the group), and the rest of the pairing (the
   firewall's address, the pinned fingerprint, the brain's name) to `/etc/swirlagent/pairing.json`
   (owner root, group `swirlagent`, mode `0640`).

    It then writes the allow-list
   `/etc/systemd/system/swirlagent.service.d/10-addresses.conf` (the firewall's address; the model's is added
   when the agent has read the model's settings and asked for it) and runs `systemctl enable --now swirlagent`.

    At every start the agent checks that the allow-list holds its model's address and asks for it again if not,
   so a stale or lost entry mends itself (one `model_allow_reasserted` line in the log).

For an unattended install give both facts up front: `--fingerprint <hex>` (the question is skipped
when it matches, and refused when it does not) and `--code-file <path>` (a file of mode `0600`
holding the code). `--name` sets the name the brain has on the firewall (default: the box's host
name, which on a machine that is also something else may not be the name you want on the Brain page).

A box that
is already paired is refused: `sudo swirlagent unpair` first. When the model runs behind a gateway that asks for a
key (an OpenAI-compatible gateway's), store it on the firewall after pairing (**Add-ons → Brain → Model**, or
`swirlgate-priv brain-model-key` reading it on stdin): without it the model answers 401 and the agent says the
model is down.

From then on, every connection checks the console's **public key** against the pin **before** the token is
sent. The pin is the key, not the certificate, so the console can renew its certificate (a
[Let's Encrypt one](certificate.md), every two months) with the same key and nothing has to be paired
again.

If the console is given a different key, the agent sends nothing more (not its token, not a request: the
connection ends after the handshake) and **pauses**: no job runs, and it tries again 15, 30, then every 60
seconds, with one log line when it begins (`refused kind=pin`, the remedy in it) and one when it ends, not one per
try. It does not exit, so a key put back heals by itself without a visit to the brain; a key replaced on purpose
needs a new pairing (`sudo swirlagent unpair`, then `sudo swirlagent pair`). Nothing but the pinned key is ever
accepted (no CA is consulted).

A token the firewall refuses, or a token file the agent cannot read, pauses the
agent the same way (`refused kind=token`, the line says which). A refused token means either `[brain]` left the firewall's running configuration (apply it again and this pairing works again) or the
brain was unpaired there (unpair here and pair again); the firewall does not say which, so the message names
both.

A brain paired by an older version holds the
certificate's fingerprint instead: it keeps working while the console's certificate is that one, and
at the agent's first connection swaps in the key's pin (kept in `/var/lib/swirlagent/pin.json`, one
`pin_upgraded` line in the log). After that only the key counts. Only the running agent makes that swap:
`swirlagent doctor` and `swirlagent checkup` check the old pin without changing it, and the doctor says *paired
before key pins* until the agent has.

```
swirlagent status
```

shows, with `sudo` or as a member of the group `swirlagent` (`sudo adduser <you> swirlagent`, effective at your
next login; it reads `pairing.json`, never the token file): who the box is paired with, the console key's
fingerprint, the unit's state, when the last heartbeat was answered, the firewall's mode and online state from
that heartbeat (marked *as of HH:MM, not connected* when the heartbeats since have failed) and the last problem,
in full. It never prints the token.

The agent's log is in the journal
(`journalctl -u swirlagent`): one line per event, never a secret. If the firewall cannot be reached the agent keeps trying, waiting
15, 30, then 60 seconds between tries. Every command is in the [command line reference](../reference/cli.md#the-agents-command-line).

`sudo swirlagent unpair` stops and disables the unit and deletes the pairing, the token and the
allow-list on the brain (the full list is under [Removing it](#removing-it)); the firewall's side is unpaired from **Add-ons → Brain** (below).

## Pair

Pairing hands the brain a credential once, against a short code, so no secret is ever typed into a
config file.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>On a <code>lan</code> link</strong></p>

A brain on a `lan` link can be silenced or impersonated by any device on that network, and nothing defends
while it is silent. The key pin keeps its token safe, and you are told when it is silent or framed, but the
firewall cannot prevent it. Read [What a `lan` link cannot protect](#what-a-lan-link-cannot-protect) before you
rely on it; the direct link exists for this reason. Pair while nothing unusual happens on that network (the MAC
the brain pairs from is recorded as its own).

</div>

1. On **Add-ons → Brain** (an admin), the page shows the console's address for the agent
   (`https://<this box's address on the link>:8443`) and the console key's SHA-256 fingerprint.
   Click **Pair a brain**: the page shows a code once.
2. On the brain box, run `sudo swirlagent pair` with the address and give it the code (see
   [Installing the agent](#installing-the-agent)). The agent shows the fingerprint it saw; compare it
   with the page's before you continue.
3. The agent posts the code to `/brain/pair`. The answer is the brain's token, once.

From a shell on the firewall, `sudo swirlgate brain pair-code` makes the same code and prints it (the
code goes to the terminal only, never to a log or the audit trail; see the
[command line reference](../reference/cli.md)).

About the code: valid **10 minutes**, usable **once**, dead after **5 wrong tries**, stored only as a
hash. A pairing request is answered only to the brain's address (anyone else gets a bare 403 and
costs the code nothing), and the box answers at most 10 requests a minute. You can make a code only
while `[brain]` is in the running config and no brain is paired. Pairing is audited (`brain.pair`,
with the admin who made the code) and sends a `brain` notification (`warn`).

When the pairing succeeds the firewall also records the MAC the brain paired from: the entry its neighbour
table holds for the brain's address on `[brain] network` at that moment (audited as `brain.mac`). From then on
that MAC is the brain's own host, which nothing isolates (see [The limits](#the-limits)); an unpair forgets it.

A brain paired by an older version has no MAC recorded. On a **direct link** the firewall learns it from
the brain's heartbeats after the upgrade (audited as `brain.mac`, "learnt on the direct link"), so no re-pair is
needed there: the neighbour entry of the heartbeat connection's own source address (the brain's, which the token
is checked against), the same in a read before and after each heartbeat, seen at four heartbeats over at least a
minute, with no other MAC answering for that address or present on the link's port within the hour. When two MACs
answered, nothing is learnt and the audit says so once (`brain.mac`, "not learnt: … pair the brain again").

**What that cannot tell apart:** a device spliced into the cable between the box and the brain that answers for the
brain's address all the time, while the brain itself never does, looks like the brain from the box's side, and its
MAC would be learnt. That needs physical access to that cable; if anyone else can reach it, pair again rather than
rely on the learning (the pairing records the MAC at an attended moment).

On a **`lan` link** it does not: any device on that network
can answer for the brain's address, and a MAC learnt at an unattended moment could be an impersonator's. There
`swirlgate doctor` (`brain-host`) says the MAC is not known, and until then the firewall refuses to isolate or
quarantine whatever MAC answers for the brain's address (even if that is someone who took it over); unpair and pair
again, or set `[brain] wake_mac` to its network card.

A new `[[quarantine]]` entry is judged like an isolation (in
the console, by `swirlgate validate` and by apply): the brain's recorded MAC, `wake_mac`, and on a direct link any
MAC on that wire are refused; one already in the running config is left alone. If you
replace the brain box's network card, pair again too.

The recorded MAC is trusted from that moment on: pair while
nothing unusual happens on the brain's network (a device that took over the brain's address at the moment of
pairing would be recorded instead; the doctor warns once the brain answers from its own card again).

The token (`swirlgate_brain_…`, 256 random bits) is stored as a hash, like an [MCP token](mcp.md). It
works only:

- from the address in `[brain]`,
- while `[brain]` is still in the running config (remove it and apply, and the token is useless;
  the page and `swirlgate brain status` then say *paired, but the link is gone from the config*, the page offers
  **Unpair**, and `swirlgate doctor` warns that a brain is paired without `[brain]`; apply `[brain]` again and the
  same token works again, no new pairing needed). Meanwhile the firewall keeps watching that brain as before: it
  turns *silent* after 90 seconds without a heartbeat (one urgent notification), and the defense clock runs on
  (defense ends after `defense_minutes`, the default 60 with `[brain]` gone),
- on `/mcp`.

It can call only the tools of the groups ticked for its current mode (see [Modes and permissions](#modes-and-permissions)) and its
own `heartbeat`, `mode_get`, `mode_set`, `report`, `brain_config` and `brain_host`. Its calls are audited as `brain:<name>` (reads counted, see below); heartbeats are not (there would be
thousands). A refused attempt with a brain token — wrong address, or the link gone — is audited as
`brain.refused`, at most once a minute.

## The heartbeat and "silent"

The agent calls `heartbeat` every 15 seconds (once a minute while the brain is switched offline), with its version and whether its model answers. The
page shows the last one. `swirlgate-brain-watch.timer` looks every minute; with **no heartbeat for
90 seconds** the brain is **silent**:

- one `brain` notification, severity `urgent`: *The brain is silent since HH:MM*, and an audit row
  `brain.silent`;
- when heartbeats come back, one `info` message: *The brain is back* — never one message per minute
  in between.

Silent changes nothing about the firewall's rules for now; it is a signal to look at the brain box
and the cable. With no brain paired the timer does nothing, and a brain you switched offline is never
silent (see [Online and offline](#online-and-offline)).

**When the brain box loses power** (no clean shutdown): the firewall
called the brain silent two to three minutes after its last heartbeat (90 seconds, plus up to the watch's minute), kept
its mode and changed nothing — no action, no set touched.

When the box came back the agent started by itself,
waited for its model to load, and went on: the pairing and the incident book survived, and nothing old was acted on
again. The messages waited in the notification spool while their receiver was down and went out when it was back
(see [Notifications](notifications.md#how-delivery-works): one that waited says *sent late*, and a
*silent* and its *back* that both waited go as one message that says it happened and is over).

A power cut can also
undo a runtime-only route on the brain box: the agent's doctor `routes` fails when the default route that wins
leaves round the firewall.

## Online and offline

A brain box with a GPU is rarely on all day. You turn it on, take a look and the advice, and turn it off
again. Without a word to the firewall every power-off would be an urgent *The brain is silent*. So
the brain has a switch: **online** or **offline**. It is runtime state, like the mode — one click, one
audit row (`brain.online` / `brain.offline`), nothing staged, nothing to apply.

**Offline** the firewall behaves as if there were no brain:

- the pairing stays, but the brain's token answers only `heartbeat` (which says `offline`): `tools/list`
  shows that one tool, and any other call is refused with *the brain is offline* and audited as
  `brain.refused`, at most once a minute;
- the mode goes down to `management` (its own `brain.mode` row, no message) and stays there: the mode
  buttons are disabled, and neither you nor the brain can raise it;
- no *silent* alarm, however long its box is off. If its box is on and still sends heartbeats, the page
  says so (*its box is on*);
- timed actions that are running keep their time: offline does not release them, they end by themselves.

The firewall works fully either way.

**Online** starts the brain like a fresh connection: the state is **Starting…** until the first
heartbeat, then **Online**; the agent does its [first checkup](#the-first-checkup) again and works with the
groups of its mode until it is switched off. If no heartbeat comes within `[brain] start_minutes`
(default 15), the brain is **Silent** and you get one `warn` message, *The brain did not come up*: the box
did not start, or the wake did not reach it. A brain that came up and then went quiet for 90 seconds is
silent with the urgent message, as above.

### The switch

- **Add-ons → Brain**: the state as a badge (Online, Starting…, Silent, Offline) with since when and by
  whom, and one button for an admin, **Switch online** / **Switch offline**. A viewer sees the state.
  An admin may switch at any time, also in defense.
- **The command line**, as root, for a cron job or a home-automation call over SSH:

  ```
  sudo swirlgate brain offline
  sudo swirlgate brain online
  sudo swirlgate brain status
  ```

  `status` prints one line: the state, since when and by whom (a silent brain: since its last heartbeat, and
  no one, since nobody switched it silent), the mode and the last heartbeat. The CLI's
  switches are audited as `cli`.

Switching by hand sends no notification (you know).

### A daily window

`[brain] window = "07:00-08:30"` switches the brain online at the start and offline at the end, every day,
in this box's local time; a window may cross midnight (`"23:30-00:15"`) and is at least 15 minutes long.
Set it in the **Schedule** form on Add-ons → Brain (staged and applied like any setting); the page shows
the next edge. Each edge sends one `info` message (*The brain is online* / *offline*) and is audited with
the actor `swirlgate`.

- Each edge is applied once. A switch by hand inside the window holds until the next edge.
- If the firewall was off across an edge, it applies the side it is on when it comes back, once.
- At the end, a running **defense** is not cut short: the brain goes offline on the first minute after
  defense ended (its clock ran out, or the brain or you lowered the mode).

### Wake-on-LAN

With `[brain] wake_mac = "02:00:00:00:00:01"` (the brain box's network card on the link), the firewall
sends that card a Wake-on-LAN packet each time it switches the brain online: by hand, from the CLI or at
the window's start. It goes from `swirlgate-brain-wake.service`, a small unit started by
`swirlgate-brain-wake.path`, as UDP to port 9 of the directed broadcast of `[brain] network`, three times
one second apart, and is audited as `brain.wake`. The console itself still sends nothing to the network.

For the packet to wake the box:

- turn on Wake-on-LAN (often *Power On By PCI-E* or *Wake on LAN*) in the box's BIOS or UEFI, and turn off
  *deep sleep* / *ErP* modes that cut the card's power;
- turn it on in the network card too, and keep it on across reboots: `ethtool -s <nic> wol g` (on Debian a
  `.link` file with `WakeOnLan=magic` in `/etc/systemd/network/` does it for good);
- the cable on the link (or the inside network on a `lan` link) must reach that card; Wake-on-LAN over Wi-Fi
  rarely works.

The firewall **never powers the brain box off**: that would be power over another machine. Shut it down on
the box itself (or with its own timer) when you switch it offline.

### What the agent does

The agent reads the switch from every heartbeat's answer (a firewall from before the switch counts as
online).

- **Offline**, it does nothing but a slow heartbeat, once a minute instead of every 15 seconds, so the
  firewall knows the box is on. No checkup, no monitoring, no digest and no model call. Work that was
  already running when you switched it off is left to end; the firewall refuses its next tool. The model
  settings it had stay in memory.
- **Online** is a fresh start, in this order, each step after the one before it has ended (well or not):
  the model settings and the model's check, then the [first checkup](#the-first-checkup), then the
  **catch-up digest** below, then the usual schedule. Monitoring waits only for the model's check (so it
  knows whether there is a model), not for the checkup and the catch-up digest: those are model calls that
  can take minutes, and the firewall is watched meanwhile.

    When the model's check fails (after a cold
  boot the model server is often still loading), the agent asks again every 15 seconds for up to **4
  minutes** before it goes on without the model; monitoring does not wait for that.

    Restarting the agent while
  the brain is online counts as a fresh start too, with two differences: the catch-up digest is not sent again
  for the same online period, and what it already judged is not news.
  The incidents it keeps (below) are not triaged or notified again unless their evidence grows, and a restart
  during defense goes on with defense's own clock (when it began, when it was last renewed) when the agent was
  down for less than a renewal period (15 minutes); after a longer stop that clock starts again.

    **Upgrading from an older version** during a defense is the same: an older agent kept no defense clock and no
  catch-up period on disk, so the new agent takes the clock from the firewall (when its defense began or was
  last renewed), counts every incident already triaged at its present score as looked at, and does not catch
  up again on the online period that began before it started: nothing is triaged or sent twice.

- Its log has one line per change, `offline` or `online` with since when, never one per heartbeat.
- `swirlagent status` says it in one line: *Firewall says: online since 07:00*, or *offline since 08:30
  (switched off on the firewall — nothing to fix here)*.

**The catch-up digest.** Once per online period (also across restarts of the agent: which period it has
dealt with is kept in `digest.json`), when the brain was offline before, a model is set and
it is not known to be down, the model writes a [digest](#what-the-model-does-and-does-not-do) of the
time the brain was away: what needs you now first, then what happened meanwhile.

The agent hands it the
exact away period (from, until, minutes) and the timed actions with their times (which run until when, which
ended and how), and asks it to describe the present only from evidence newer than the newest action: an alert
or scan window reaches back past an isolation, and what it shows from before is history, not *still attacking*.

It is a `digest`
report like the daily one, and a `warn` or `urgent` one is also sent to you — **only when the break holds something
you have not been told**: before asking, the agent reads the firewall's alerts since the brain went offline and
Zeek's scans, and calls it news only when a severity-1 or 2 rule, a CrowdSec ban of its own made since then, or a
scan over the `zeek.scan` thresholds involves an inside host that is not the host of an incident already told to
you (a verdict you were sent, a rule's message, an action).

Otherwise the digest is a report only, whatever
severity the model gives, and its packet says `quiet` and lists those incidents (`already_told`): a scan you had
already been sent does not come back as *NEEDS YOU NOW*, and a three-minute break with nothing in it sends nothing.

When the firewall cannot be read at all, the catch-up is sent as before. A quiet catch-up never counts as the
day's digest. It counts as that day's digest
only when it comes in the `digest_hour` itself and its message reached you: a catch-up after midnight (an agent
start, the brain switched online) leaves the day's digest to come at its hour as usual.

The firewall's alerts can only be read **24 hours
back**: after a longer absence the digest says that the time before is not covered.

## Modes and permissions

What the brain may see and do is not up to the brain, and not up to what it is told. It is a list
you tick on **Add-ons → Brain → Permissions**: ten **groups** of tools, in three **modes**. The mode the
brain is in decides which groups it has. The firewall shows the brain only the tools of those groups
(`tools/list`) and refuses a call to any other, so a model that was talked into something still finds
no tool to do it with. Such a refusal is audited as `mcp.refused.<tool>`; for the four act tools it is
`brain.refused` with the rule `group`. Either is one row a minute per tool, and the other refusals of that minute
are one `× N more in that minute` row (see [What the brain can do](#what-the-brain-can-do-and-what-it-never-can)).

Whatever is ticked, a paired brain always has its own six tools: `heartbeat`, `mode_get`, `mode_set`,
`report`, `brain_config` (the model settings, below) and `brain_host` (which MAC answers for the brain's own
address now, and whether it is the brain's: that one address only, see
[Testers and attacks on protected hosts](#testers-and-attacks-on-protected-hosts)).

### The groups

| Group | Kind | What it lets the brain do | Data |
|---|---|---|---|
| `health` | read | See the box: status, doctor checks, IPv6 state | the box |
| `config` | read | Read the running configuration and its history (it holds no secrets) | the config |
| `alerts` | read | Read detections and the audit trail | detections, the audit trail |
| `devices` | read | See who is on the network: DHCP leases and the names devices chose (`leases`), the firewall's neighbour table, address to MAC, also for devices with a static address (`neighbours`) | **household data** |
| `dns` | read | See which names the devices looked up | **household data** |
| `traffic` | read | See counters of what flows through the box | **household data** |
| `notify` | say | Send you a message through your [notification](notifications.md) channels | — |
| `maintain` | act | Refresh block lists, feeds and update lists | — |
| `block` | act | Block an address for a limited time | — |
| `isolate` | act | Cut a device off the network for a limited time | — |

*Read* groups look, *say* groups talk to you, *act* groups change something. The three marked
**household data** show what the people and devices at home do: give them to a model you run yourself.
Which tools each group holds is listed in the [MCP guide](mcp.md#groups); ticking a group never adds a
tool the version does not have.

### The three modes

| Mode | For | The page proposes |
|---|---|---|
| `management` | The normal day: health, backup and update checks, routine log checks | health, config, alerts, notify, maintain |
| `monitoring` | A suspicion: deeper correlation, closer polling | the above and devices, dns, traffic |
| `defense` | An attack: stop the spread, lose as little as possible | the above and block, isolate |

These are the boxes the form starts with, and only that. They are **configuration**: your ticks are
staged like any other edit and take effect with **Changes → Apply**; the firewall always uses the
*running* configuration, so a staged change does nothing until you apply it. With no
`[brain.grants]` in the file, no mode grants anything. A mode you leave out grants nothing.

```toml
[brain]
link = "direct"
network = "brain"
address = "198.18.0.2"
may_enter = "defense"        # the highest mode the brain may switch itself to
defense_minutes = 60         # 10-1440: defense falls back to monitoring after this unless renewed

[brain.grants]
management = ["health", "config", "alerts", "notify", "maintain"]
monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]
defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]
```

A new brain starts in `management`. The permissions can be reviewed (and the form is there) before
anything is paired.

### Who changes the mode

- **The brain**, with `mode_set` and a reason (up to 200 characters). It may always go **down**, or
  set the same mode again (a *renewal*, which restarts the defense clock); it may go **up** only as
  far as `may_enter`.

    A model's verdict that asks for a lower mode does not lower the mode while the firewall's last
  mode change is a person's (journal `mode_lower_held`). That holds only until the brain changes the mode itself: after its own raise, or a renewal of
  defense (every 15 minutes while an incident needs it), the last change is the brain's, and a later verdict may lower
  the mode again, also below the one you had set. The brain's own steps down after 20 quiet minutes in defense and 60
  in monitoring lower any mode, a person's too. `may_enter` limits only raises.

    Above that, `mode_set` is refused with a message that says the limit; the
  brain reads the limit in `mode_get` and does not ask at all (no refusal row: *Mode: wanted defense, not raised:
  [brain] may_enter is …* in its report instead). An older firewall, which does not say the limit there,
  refuses it as before.

    Set
  `may_enter = "monitoring"` if you want a person to decide about defense: then every isolation the brain would
  have made comes to you as an urgent *NOT isolated …* message instead.

- **The firewall**, when an apply **lowers `may_enter`** below the mode that is running (for example to
  `monitoring` during a defense): the mode drops to the new limit at the brain's next call (it calls every few
  seconds) or at the next minute's watch, whichever comes first, audited as `brain.mode` by `swirlgate` with the
  reason *[brain] may_enter was lowered to …*, and told once like any change (a lower limit applied and raised back
  again within those seconds is never seen, and changes nothing). From then on the brain holds only that
  mode's groups, so it starts nothing more.

    Timed actions it started before keep their time, as when you lower the
  mode by hand or switch the brain offline; release them on the Actions page if you want them gone. Only the
  lowering does this: after it an admin may still set a higher mode by hand, and it stands. The first look after
  an upgrade from a version without this rule has no earlier limit to compare with: it lowers a mode above
  `may_enter` only when the brain set that mode itself, never one an admin set.

- **An admin**, on the page: three buttons and a reason. An admin has no limit. A mode an admin sets is not a
  ceiling for the brain: a new attack after it may raise the mode again, as far as `may_enter`, by a verdict or by
  the rule for attacks on protected hosts. To keep the brain below defense, lower `may_enter` (the shadow mode).

    Under that limit an attack the brain would have isolated gets **one** urgent *NOT isolated …* per device and hour,
  whichever of its names (its address or its MAC) a message uses, however long it goes on, and the brain
  does not ask the firewall again and again.

    While a running **isolation** holds the device — your own isolation of
  its MAC, or the brain's, whoever started it — no *NOT isolated* message goes out, and the brain neither tries to
  isolate it again nor asks a person to (below defense, with `may_enter` defense, the brain cannot read the device's tie and
  may raise the mode before it learns the device is held: the firewall's own "defense mode" message goes out, and
  defense then runs its usual period; a person's own mode after the raise is never moved); the incident's report
  says it is held and until when (where the brain reads the device's lease and neighbour table:
  also by whom; with only the address known, as in `management`, "the firewall's action N" from the firewall's
  answer, which never names the device's MAC or a person).

    "Holds" means an isolation of the one MAC
  that is behind the device's address now. A device with a static address that you isolate drops out of the neighbour table (it can no
  longer answer ARP): the address it had is still held while that isolation runs, unless another device
  answers on it.

    A **block** of its address never holds it: a block stops the device's
  traffic through the firewall to other networks and the Internet, it does not cut it off from the devices on its
  own network; the rules act as for a free device, and the *NOT isolated* message says, in one more line, that the
  address is blocked by whom until when.

    When the lease and the neighbour table disagree about which device is on
  the address (a device that changed its MAC, or another one that took the address), nothing is held and the brain
  isolates neither device by itself (a stale neighbour entry could name an innocent one): it tells you that two devices
  claim the address — naming both MACs where it may read them (in defense), else by the address, which the firewall
  ties to the device on it now — and a message about the device now on the address is news even if one went out
  about the other within the hour.

    When the device that attacked is isolated and a **different device** holds its
  address now, the evidence belongs to the device that could have sent it: what is dated no later than 5 seconds
  after that isolation began is the isolated device's, and the brain neither isolates the new device for it nor asks
  you to; it tells you once, *NOT isolated &lt;address&gt;: its evidence is from before &lt;MAC&gt; was isolated by action
  N; another device (&lt;MAC&gt;) holds the address now and was not isolated — a person should look at it* (when the
  mode cannot read who is on the address: *… nothing was isolated (the device on the address now may be another)*).

    Only the kinds of evidence the acting rule or verdict counts can make the new device the sender (a burst of DNS
  lookups from it does not). An attack the new device sends after that is its own and is acted on as for any device,
  and once the isolation ends the usual rules apply.

    A look that finds the device held costs no model call, says nothing on the phone and
  does not count as the incident's look.

    When the isolation **ends** — by itself, or by your release — the brain
  acts again only on evidence **newer than that end**, as for any device: in defense the rule isolates (for its own
  30 minutes: the doubling follows only the brain's own chain of actions), below defense you get the one *NOT
  isolated* message; evidence from before the end never acts or tells against it.

    So: one more message each time an isolation of the device ends, on all three paths (the verdict's, the rule for
  attacks on protected hosts and the rule for severe alerts that spread), an isolation of its MAC counting for a
  message that named its address; the brain also keeps it to one per incident unless something new happened
  (see below).

    **Raising `may_enter` again acts on NEW
  evidence, not old:** an incident that goes on is acted on at the first alert or scan the firewall dates after the
  brain's held attempt (the rule isolates, a verdict gets one new look), within a round; what the brain had already
  seen when it was held stays as you were told. Raising the limit is not a decision about old evidence; it lets the
  next attack through. The same holds when you set defense by hand.

    With an older firewall (no
  `may_enter` in `mode_get`) the brain cannot see the limit rise: only a mode of defense (set by hand) lets it act
  again there.

**Old evidence does not overrule a mode change.** A mode that a person set, or the firewall itself
(a lowered `may_enter`, *defense time is up*, the drop when the brain goes offline, and a new pairing, whose time
counts as the change), is a decision about everything seen before it.

**Only a lowering by hand is such a decision
when a person makes it**: a person who **lowers** the mode (defense to monitoring or
management, monitoring to management) decided to leave what came before as it is; a person who **raises** it
(management to monitoring, or anything to defense) asked for a closer look, and holds nothing: the brain acts on what
it already saw as usual, and the raise **ends** an earlier lowering's hold (it is the later decision: what that
lowering held is looked at again, and a rule held by it may act). Setting the mode that already runs again holds
nothing new and leaves an earlier hold as it was. The brain tells the two apart by the firewall's `from` in
`mode_get` (the mode before the change); with an older firewall by the mode it last read itself, and when
it never read one it takes the change as a lowering (your decision is not overruled on a guess).

A raise by hand ends only a person's hold: the firewall's own change (a lowered
`may_enter`, *defense time is up*, a pairing) keeps holding the evidence before it, raise or not. A firewall
downgraded to an older version and upgraded again gives no `from` for a change the older version made (`from` is
only given with the change it was written with).

The brain keeps these decisions in its own
record: the last one a person made and the last one the firewall made, each with its time. A
change the brain makes itself later (it leaves a defense for another attacker and sets `monitoring`, say) is no
decision about evidence and ends no hold.

The brain learns a mode change at its next look
at the firewall's mode (every round with an incident to decide on, every round whose heartbeat says another mode than
it last read, and right before every change it makes itself, a raise or a lowering); a later
decision replaces the earlier one even when its time is earlier (a clock that was ahead and was corrected).

When you
set `defense` by hand, your earlier lowering holds nothing any more: you asked for what defense does. Setting the
mode that already runs (say `monitoring` again) is a decision too, at the time you set it; the brain setting the running `management` or `monitoring` again changes
neither.

An incident whose newest evidence is not
before that change raises the mode no further, by a verdict or by a rule: a second look at the same attacker,
or a fresh agent's first look at alerts still in the 10-minute window, says *not raised: … old evidence does not
raise the mode again*, and an incident that already had its urgent message gets no second one (its report still
goes).

**New evidence** is an alert or a scan at or after the change: the firewall gives the time of each inside
source's newest alert (`alerts`, `sources[].last_at`) and of each scan's newest unanswered connection to an inside
host — the box's own addresses included, except on the ports the box serves (DNS and DNS over TLS, DHCP, NTP,
mDNS, SSH and the console on every box; the rest from the running configuration: each WireGuard
`listen_port`, IKE and NAT-T with an `[[ipsec]]`, OpenVPN's port, the brain proxy with `[brain]`, so a probe of a VPN
port the box does not serve is scan evidence with its time): the scan's own evidence, not a lookup at the box, a DHCP
message or an answered request; a
minute of Zeek's summary written by an older version gives no time (`scans`,
`origins[].last_at`), on its own clock, and that time is compared with the change's (`mode_get`'s `since`).

Both
are whole seconds, so they are compared by the second, and **the same second counts as new**: an attack in the
second of your change is acted on, never dropped as old; the price is that evidence from the fraction of a second
before your click counts as after it.

For
failed logins and the other signals read from a mark (the audit trail) the poll that read them stands for their
time.

An older firewall gives no alert times at all: then an alert counts as new only when it
**demonstrably** came after the change — a count that grew, or a rule or destination that was not there, against an
earlier read of the same window size made after the change (the brain's and the firewall's clocks are taken to
agree). Alerts read again, or a wider window after a mode change showing more of the same, are not proof: the
person's decision stands, and the agent's journal says so once (`evidence_time_unknown`).

A change the brain made itself sets no such line.

So after you lower
defense, the attacker that was already there does not put it back up; one that attacks again, or a new one, can.

**A release by a person, then new evidence.** When you release an action on **Firewall → Actions**, the brain does
not start it again for the same incident on what it already saw. But when the released device sends new evidence
(an alert or a scan at or after the second of your release, by the firewall's clock) while its incident is still
open, the incident is a case again (an ongoing attack keeps it open): the model looks again, and a rule that already acted for it may act again when the
new evidence is its own kind (the rule for attacks on protected hosts: a new severe alert or scan). Its message
says *New evidence from this device after a person released … : looked at again*.

Each release counts once: you
can release it again, and only evidence after that second release brings it back. A release holds the **device**:
the block of its address holds an isolation of its MAC and the isolation of its MAC the block of its
address, also in another incident of the same device (its IPv6 address, a new lease), each until evidence newer than
the release; a device with another MAC that later gets the released address does not inherit the release, and when no
MAC can be read (in `management`, without leases) the address holds only an incident that was already open at the
release. When only your release kept the rule from acting (the device's evidence is from before it),
its message is a **warn**, not an urgent.

**What counts as new** after a
release (or any decision of yours: a release, a mode you set, a host you took off a list): failed logins and the
brain's own refused calls only when the firewall wrote them at or after your decision, by the firewall's own time of
the row (the same second counts as after); rows already read are counted again in their window but are never news
again. They are compared by the row's own firewall time, so this does not depend on which rows the agent happened to read before (an
older firewall that gives the rows no time: only rows the agent had not read before are news).

One more failed login after a release is enough: the device is acted on again
while the window still holds enough failures (its message counts the whole window, the old ones too);
an alert, or — for a scan
— the scan going on: at least 10 more unanswered connections to inside hosts after the decision, or at least 10 inside
hosts it had not reached in the hour before (a sweep of hosts that answer, counted by the firewall when each connection
comes, so the same few hosts a device talks to every minute never add up),
counted from the firewall's own per-minute counts of every read while the incident is open, not only the latest
10-minute window (a whole minute after the decision, or, for the unanswered connections, a minute whose first scan
connection is after it; the minute that holds your decision and began before it counts nothing else, so a scan the
brain first read after your decision is not new as a whole).

The consequence, by design: the new unanswered
connections of a scan that goes on inside the same minute as your lowering never count, so up to a minute of a
continuing scan is ignored; from the next whole minute on it counts as usual. Those counts hold only scan evidence: an
unanswered lookup at the box, a DHCP message or anything else at a port the box serves is not in them, and neither is
traffic to a multicast or broadcast address (mDNS, SSDP, a DHCP broadcast, a network's broadcast address).

A released device's ordinary
traffic (lookups at the box, a DHCP release, answered requests to the hosts it already talks to) never brings it back; a single stray failed connection is not a scan.

**What is not caught**: a scan slow
enough to stay under `zeek.scan`'s own threshold (10 hosts, or 50 ports of one, in 10 minutes, 70 % of its connections
unanswered) raises no signal of its own. The signal of a host that was a scan in the last 15 minutes goes
on below those thresholds (so a scan that turns to hosts that answer, or slows down, still brings its per-minute
counts), but a scan that never reached them is never a signal, and once that host's incident has closed (15 minutes
without new evidence) nothing more is counted for it, however long it goes on. The firewall keeps a device's hour of hosts reached also while the
device is quiet, so a released device's usual traffic after a pause does not count as a sweep.

A device the firewall knows (a DHCP lease, a `[[host]]` reservation) is never pushed out by addresses it
does not know, an unknown address that reached a single host (a spoofed packet) keeps no memory at all, and past 512
quiet origins the oldest forget it, written to the journal with the origin; for the hour after, nothing they reach
counts as first reached (unknown, not new: their unanswered connections still count).

**Known limit**: a device
without a lease that spoofs hundreds of local sources reaching two or more hosts each can push its own memory out and
hide a later answered sweep (it takes far more than 256 one-packet sources); an unanswered
scan is always counted.

A carried signal (below the thresholds) and
answered connections never renew defense or keep the quiet clocks from running: only the scan's own time moving is new
evidence (as above), for every scan and every poll once the firewall has shown it gives scan times, also after the
scan's own minutes have left the window and for a host that was missing from one answer.

**Known limit**: a scanner that touches its targets once in the hour before (below the
thresholds) makes a later answered sweep of them count nothing as first reached; its unanswered connections still
count.

**With an older firewall** (a
mixed upgrade): an older firewall's `scans` give no time and no per-minute counts, so a scan that goes on after your
release is not recognised (its alerts are, by growth). Upgrade the firewall first. Evidence the firewall gives **no time**
for (an older firewall) is new only when its incident opened after your decision (it was not there in a round after
it: your decision cannot have been about it); one already on the book stays held, and the journal says so once.

A
verdict that wants only the device you released, with nothing newer from it, raises nothing and tells you nothing
again (its words go to its report). When
a person also changed the mode after the release, the evidence must be newer than that change too.

A release and a new attack
while the model is answering (or hung) are acted on at once: the watch that runs the rules beside a model call
learns of the release too, and the rule for a re-armed incident does not wait for the model (it judged that device
once already).

With an older
firewall the same proof as above applies: evidence read again after your release never brings it back.

Taking a group away from a mode (say `isolate` out of `defense`) works at the brain's next call too: the tools
of that group are gone at once, the mode itself stays.

Every change is audited as `brain.mode` (`old → new — reason`; the actor is `brain:<name>` or the
user) and sends a `brain` [notification](notifications.md): `urgent` when the new mode is defense,
`warn` for monitoring, `info` for management. A renewal is audited and not announced. The reason is the brain's own
words: read it as text, not as a fact.

### Defense runs out

Defense does not last: when `defense_minutes` have passed since it began (or was last renewed), the
timer that watches the heartbeat (`swirlgate-brain-watch.timer`, every minute) moves the brain back to
`monitoring` — audited as `brain.mode` by `swirlgate`, reason *defense time is up*, with a `warn`
notification. Apart from a lowered `may_enter` (above) it is the only thing that lowers the mode by itself, and it
applies to a defense an admin set as well. A brain still under attack renews it, every 15 minutes, and only when defense would otherwise
run out before the brain leaves it on its own (20 quiet minutes after the last new evidence): an incident that has
gone quiet is not renewed as "still active".

A brain that goes **silent** keeps its mode: the mode limits what the brain may do, and a silent
brain does nothing. When you **unpair**, the mode is forgotten; the next brain starts in
`management`.

## What the brain can see

The tools of each group are listed, with their answers, in the [MCP guide](mcp.md#groups). In short:

- **`health`**: `status`, `doctor`, `ipv6` and the box's own facts — `updates` (pending, security,
  reboot needed), `backup` (the newest archive and its age), `snapshots`, `storage` (size, used,
  where logs live), `services` (units that failed or keep restarting) and `uplink` (link, address,
  PPPoE, default route). Enough for a health check without reading a log.
- **`alerts`**: `alerts` (Suricata counts per rule **by SID** with the top addresses, CrowdSec
  decisions, a Zeek summary, and per source address how many inside hosts it alerted toward), `scans` (with
  [Zeek](zeek.md#what-the-brain-uses): per inside address, what it did to other inside hosts in the last 10 minutes), `events` (the audit trail, from a mark it hands back) and `actions`
  (timed blocks and isolations).
- **`traffic`**: `counters`, bytes per network and per device — household data.

Every answer is small: lists are capped (and say `truncated`), there are no raw log lines. Text that a
device or a rule chose reaches the model marked as **untrusted**, and the agent treats it as text, never
as an instruction.

### What it says back

- **`report`** (always available to a paired brain): a checkup, an incident, a digest or a note, with a
  severity, a title and a body of plain text (8000 characters). The newest 20 are on **Add-ons → Brain**
  under *Reports*; the newest 200 are kept; at most 30 an hour, and 10 more for the report of an incident the brain
  acted for (an action of this brain started, or asked for and refused, whose reason carries the incident's id: the
  firewall checks its own ledger and notes, at most 3 reports per incident in the reserve). The body is **model output**, and may
  repeat something a device put in front of the model, so the page shows it as plain text: no markup,
  no Markdown, no clickable link. Each report is audited (`brain.report`: kind, severity, title).
- **`notify`** (group `notify`): a message through your [notification channels](notifications.md), with
  `[brain]` in front of the title so you can tell the box's own words from the model's, on top of each
  channel's own limits. Separate budgets, so that routine messages never crowd out the ones about an attack:
  - verdicts, incidents and the like: at most 20 an hour (audited as `brain.notify`); digests and
    checkups (`class = "routine"`) take at most 8 of those 20 (`brain.notify.routine`);
  - a message **about** an action the brain started (the firewall checks that the action is this brain's,
    is running and started in the last 15 minutes; one message per action): 10 an hour of their own, outside
    the 20 (`brain.notify.act`, detail `action <id> | …`); when those 10 are used up, a rule's own message about
    what it did goes as an ordinary one instead of being dropped;
  - a message about a host **a person should isolate** (once an hour per host): 10 more an hour, a budget of
    their own (`brain.notify.act`, detail `isolate <host> | …`), so the rules' messages about what they did
    cannot use up the room for what was *not* done (the brain's *impersonated or framed?* message that names
    the MAC behind its address goes here too, see
    [Testers and attacks on protected hosts](#testers-and-attacks-on-protected-hosts)). The brain cannot move a
    message into either budget by saying so: the firewall checks the action, or limits the host to once an hour;
  - *the brain is being kept busy* (`class = "busy"`): once an hour, outside the 20 (`brain.notify.busy`);
  - when the brain reaches one of these budgets, the firewall itself tells you, once an hour per budget, on
    every channel (whatever classes it wants): *Brain notifications are being held back*, naming the budget
    (`brain.notify.held`).

  Together that is at most **41** brain messages an hour (20 + 10 + 10 + 1). Each channel's ceiling for urgent
  messages (80 an hour) lets the brain's take **45** of them ([Notifications](notifications.md)); 41 stays below it, so
  that 45 is a backstop that nothing the brain can send reaches, and the box's own messages keep their 35.

  A refusal because a budget is full is audited as a refusal (`mcp.refused.notify`, detail `cap — …`) and is not
  counted as steering (see [The signals](#the-signals)).

  **The device is named by the firewall.** In `management` and `monitoring` the default grants leave out
  `devices`, so the brain cannot read the leases or the neighbour table and knows an attacker only by its
  address. Every message that asks a person to isolate a device therefore names it (`device`, or the host of an
  `about: {"isolate": …}`), and the firewall adds what its own tables know: in the title the address becomes
  *&lt;MAC&gt; (address &lt;address&gt;)*, and the line after the first reads *Device: MAC …, address …, lease
  name "…" (chosen by the device)* — or says that no lease, static host or neighbour entry ties the address to
  one MAC, so you know to look yourself. The brain's answer is the same `{"queued": true}`, and the audit row
  of the message keeps the brain's own title: the MAC goes to you, never back to the model, and no grant is
  widened.

  In shadow mode (`may_enter = "monitoring"`) that is how
  every *NOT isolated …* and *a person should isolate …* message carries the MAC you need on the Actions page,
  whichever mode the refused defense left behind: in `management` the brain cannot read the lease, the firewall
  still names the device.

  Every path that wanted to isolate and could not leads with it: the model's verdict (also
  a real, urgent one that wanted defense and named no device: the incident's host is the one), the rule for attacks
  on protected hosts and the fallback rule, with or without a verdict; and a refused defense is said once, inside
  that message, not again as a separate *wanted defense, not permitted* warning.

  The message that an action **was taken** is not the brain's at all: the firewall sends it when the
  action starts (`actions` class, `urgent`, with the device's MAC and address, until when, and the brain's
  reason), so no limit on the brain's messages can swallow it, and a channel never suppresses an urgent
  message ([Notifications](notifications.md#how-delivery-works)). Its number is bounded by `actions_per_hour`.

  The mode changes the brain makes itself are told at most 6 an hour; the seventh brings one warning, *The
  brain keeps changing its mode — a person should look*, and the rest of that hour are in the audit trail only.
  An entry **into defense** is not one of the 6: it has a budget of its own, 4 an hour, so a busy hour of other
  changes never hides that the brain went to defense; a fifth entry in the hour is in the audit trail only.
  A person's changes are always told.

When the brain reaches the 30 reports of an hour, its reports wait and nothing else does. A report is
your reading matter, never a step the brain needs before it acts: it keeps watching, triaging, entering
defense, starting timed actions and applying the fallback rule exactly as before, and its notifications
still arrive, because `notify` has its own limit.

Incident reports of severity warn or urgent are tried
again after 5 minutes, then 10, then every 20 (not every poll round: each try is an audit row); checkups, digests
and info reports wait an hour and then go out (a newer checkup replaces a waiting one). The signals-only reports
of a busy hour (past the hourly triage limit) are folded into one report, *Triage limit reached: N incidents with
signals only*, at most one an hour. A refusal is logged on the brain box once a minute at most (`report_refused`). Reports
waiting there are kept in memory only: restarting the agent drops them.

The audit trail keeps one row per tool per hour for a brain's reading (`×N` calls); a `report` or `notify` that
was taken is a row each; refusals are a row a minute per tool (`mcp.refused.<tool>`, `brain.refused`).

## Choosing a model

The brain thinks with a model **you** choose. Swirlgate ships none and works with any of them: an
OpenAI-compatible endpoint (`api = "openai"`: Ollama, llama.cpp, vLLM, Strata and the like) or the
Anthropic API (`api = "anthropic"`). The model is set here, in the firewall's console, not on the
brain: the brain fetches it from this box over its credential, so there is one place to look.
Reasoning ("thinking") models are supported: the agent asks for room for the thinking and the answer,
and when a reply is still cut off at that limit it asks once more with twice the room.
A triage on a model you run yourself can take a minute or two; its budget allows for that.

```toml
[brain.model]
api = "openai"                       # openai | anthropic
url = "http://127.0.0.1:8081/v1"     # the base URL as the brain sees it
model = "the-name-the-endpoint-uses" # 1-128 printable characters, no spaces
context_tokens = 32768               # 4096-2000000: how much the agent may put in one request
allow_external = false               # true only after the console showed you what leaves
```

Whatever the brain is shown goes to the model, so **where the model is** is the one choice that
matters for your privacy. The firewall decides it from the URL's host, and nothing else:

| Where | The URL's host | What leaves |
|---|---|---|
| on the brain | `localhost`, or a loopback address (`127.0.0.1`) | Nothing. This is the strongest choice: what the brain sees never leaves the brain. |
| on your network | a literal private address (10/8, 172.16/12, 192.168/16, link-local, `fc00::/7`), or the brain's own address | It stays on your network. |
| **outside your network** | anything else, **every host name included** (except `localhost`) | It goes to that provider, and what the model answers comes back from there. |

A host name counts as outside your network on purpose: a name can resolve anywhere, and the firewall
does not look it up to find out. If you run a model on your LAN, write its address.

### A hosted model

Setting an endpoint outside your network asks first. On **Add-ons → Brain → Model** the form answers
with a confirmation instead of saving: it lists, **from your current permissions**, what would be
sent to that provider in each mode. In plain words, for example:

> In monitoring: device names and addresses, the names your devices look up, traffic totals.

Device names, the names your devices look up and traffic totals say what the people in your home do;
that is why the groups `devices`, `dns` and `traffic` are marked *household data*. Only the
confirmation button stages `allow_external = true` (audited as `brain.model.external`, with the
host). The same list appears again on the permissions form when you tick a household group while the
model is outside your network. An endpoint outside your network must use `https://`.

On a `lan` link the confirmation adds one sentence: *on a shared network the firewall cannot limit
where this brain connects*. A brain on a shared network can still be run with a hosted model, with
that warning; a direct link is where the firewall can hold it to one destination (below).

`swirlgate doctor` keeps a `brain-model` warning for as long as the model is outside your network. It
names the host and, when any mode grants `devices`, `dns` or `traffic`, says that household data
leaves with it. Prefer a model on your own network for those groups.

### The API key

<div class="admonition note" markdown>
<p class="admonition-title"><strong>After the Apply, not with it</strong></p>

The model's form has no field for the key. Stage the model, **Apply** and **Confirm**, then press
**Set key**. Until the key is set, a model server that wants one refuses the brain, and the checkup says
*the model did not answer*; the agent picks the key up within a few minutes, with no further Apply.

</div>

The key is optional for an `openai` endpoint and required for `anthropic` (doctor fails without it).
It is **not** in `swirlgate.toml`: it is a file, `/etc/swirlgate/brain-model.secret`, readable by
root and the console. Set it on **Add-ons → Brain → Set key** (after the model is applied), or on the
box:

```
sudo swirlgate-priv brain-model-key       # the key on stdin; an empty line removes it
```

`sudo swirlgate priv brain-model-key` takes the key on stdin the same way. Without any input it refuses and
changes nothing; `echo | sudo swirlgate priv brain-model-key` (an empty line) removes the key.

It is never an argument, never in a log line or an audit row, and no page shows it. It travels in
the [backup](backup.md) with the rest of `/etc/swirlgate`, and goes when `[brain.model]` leaves the
configuration and you **confirm** that change (audit row `brain.model.key`, *removed*). A change on trial
deletes nothing: when it is rolled back, by you or because nobody confirmed it in time, the key is still
there.

The one place it leaves this box is the `brain_config` tool: the paired
brain asks for its model settings (api, url, model, context size, **and the key**) over the pinned,
encrypted channel and keeps the key in memory. Every call that hands it out is audited as `brain.config`,
without detail; a refused one (the brain switched offline, the link not in the running configuration) handed
nothing out and is only a refusal row (`brain.refused` while offline).

### What the firewall does on a direct link

On a direct link the firewall is the brain's only way anywhere, so it can enforce the choice:

- **On the brain:** nothing is rendered. The brain has no way out of its link for the model at all (its
  apt has the update proxy, see [How a direct-link brain gets its updates](#how-a-direct-link-brain-gets-its-updates)).
- **On your network:** one rule lets the brain's address reach that address and TCP port, and nothing
  else; its packets leave masqueraded behind this box's address on the network they take, so the
  model's host needs no route back to the link.
- **Outside your network, a literal address:** the same rule against that address.
- **Outside your network, a host name:** the rule matches a set, `brain_model_v4`, that this box's
  DNS fills as it resolves that one name for the brain. The brain asks **this box** (its address on
  the link, port 53, the only thing besides the console's port it may send to it), so the network
  needs at least one `[dhcp.<name>]` (that is what makes the box run its DNS). The set's entries
  carry the answer's lifetime; a connection already open when it ends is let finish. The brain is
  masqueraded by the uplink like any inside host.

A direct link carries no IPv6, so the endpoint must be an IPv4 address or a name. On a `lan` link
**nothing is rendered**: the firewall cannot hold a host on a shared network to one destination, and
the page says so next to the endpoint.

## The reference setup

This is the brain the project builds and measures on. It is an example, not a requirement: any
OpenAI-compatible server or the Anthropic API works (see [Choosing a model](#choosing-a-model)), and a
smaller box with a smaller model is still a brain.

| | |
|---|---|
| The box | an NVIDIA GPU with **16 GB** of VRAM, **64 GB** of RAM, an NVMe disk |
| The server | Strata serving **Qwen3.8-Flash-Next** (a 125B mixture-of-experts model, ISTA IQ3_S), **bound to loopback** |
| The endpoint | `on-brain`: nothing the brain is shown leaves the box |

A model of that size does not fit in 16 GB of VRAM. Strata keeps the experts it does not need on the GPU
in system RAM (about 40 GiB of them), so **the RAM's size and speed matter more than the GPU's**; memory
bandwidth is what limits it. What the project measured on such a box (an RTX 4070 Ti SUPER, 64 GB of
DDR5-4800):

- decoding at about **97.5 tokens a second**, reading a prompt at about 1,650 tokens a second (6.6K
  tokens) to 1,940 (28K tokens);
- a context of **262K tokens**;
- for a person, that is a page of 5-10K tokens read in 3-6 seconds and a 300-token answer in about 3
  seconds. It is a thinking model: a hard question takes it about 20 seconds.

The model server listens on `127.0.0.1` only (the `listen` check of the
[brain's doctor](#hardening-the-brain) warns when a model server listens on every address), and the
firewall's model settings point at it:

```toml
[brain.model]
api = "openai"
url = "http://127.0.0.1:8081/v1"           # Strata on the brain's loopback
model = "the-name-strata-serves-it-under"
```

With the model on the brain, the firewall renders no way out for it on a direct link at all, and the
`brain-model` check on the firewall and the `model` check on the brain both say nothing leaves.
An AMD card of the same size is not measured.

## The first checkup

The moment a brain is paired and its first heartbeat is answered, it looks the firewall over and tells you
what it found, **the urgent things first**. This is a fixed list of rules, not a model: it works before any
model is configured, and the same box always gets the same answer. It needs the groups `health` and
`alerts` (and `notify`, to be told by message); a group that is not ticked is not a failure, the checkup says
*Could not read backups* (or whichever) as a note and goes on with the rest.

| Reported as | When |
|---|---|
| **Urgent** | a doctor check **fails** (the firewall's, or [the brain's own](#hardening-the-brain)) · an uplink has a link but no address or no default route · a swirlgate unit or an enabled add-on has **failed** · a filesystem is **95 %** full or more · an OS rollback is staged and not yet booted |
| **Warning** | a doctor check warns (either box's) · security updates are pending (7 days or more, when the firewall says how long; otherwise any) · a reboot is needed · no backup is configured, or the newest is **older than 3 days**, or the last run failed · a filesystem is **85 %** full or more · memory is **90 %** used or more · a temperature is **85 °C** or more · a unit keeps restarting |
| **Note** | the brain's own doctor has not run for a day · other updates are pending · timed actions are running (how many) · the brain is not in management mode (since when, and why) |

It runs once after the first answered heartbeat of every start of the agent (so right after pairing), then
every 6 hours, and whenever you run it by hand:

```
sudo swirlagent checkup
```

which prints the findings, urgent first, and exits **0** (nothing, or notes only), **1** (a warning), **2**
(something urgent) or **3** (it could not run: not paired, token unreadable, firewall unreachable, or the
firewall refused every read, as it does while the brain is switched offline: *The firewall refused the reads:
&lt;why&gt;. Nothing was told, and the last checkup's findings are kept.*). It needs `sudo` because it reads the brain's token. `--no-send` only prints. Its last
line says what really reached the firewall: *Told the firewall (report, notification)*, or what was *not taken*.


The brain box itself is part of it: what the last `swirlagent doctor` found (see
[Hardening the brain](#hardening-the-brain)) joins the list as findings named `brain.<check>`, a failure
as urgent and a warning as a warning.

What you get:

- **A report** on **Add-ons → Brain → Reports**, every time: *Checkup: 1 urgent, 3 warnings*, with one line
  per finding and what to do about it. The report also lists, once, what was found last time and is gone
  (*Resolved since the last checkup*). Something that could not be read this time (*Could not read …*) is not
  resolved: what it showed last time stays open (*Not read this time, so still open from the last checkup*) and
  is not announced as new when it can be read again. A checkup in which every read was refused tells nothing
  and changes nothing.
- **One notification** through your [channels](notifications.md), only for findings that are **new** since the
  last checkup (a known one that got worse counts as new), urgent first, at the worst new severity;
  nothing when nothing is new. The first checkup after pairing counts everything as new, so you hear at once
  what is wrong with the box. Resolved findings are never announced by message.

The agent remembers the last checkup in `/var/lib/swirlagent/checkup.json` (finding codes, severities and
titles, no details); `sudo swirlagent unpair` deletes it, and a missing or damaged file just means "first
checkup". Text that a device or a person chose (the reason for a mode, say) is only ever in a finding's
detail, fenced as untrusted, never in its title.

The same holds for every incident message: its title
is built by the agent from fixed parts only (the incident id, the verdict and severity, the host's address or MAC, the
signal codes, or a fixed phrase such as "NOT isolated …"), the end report's title is `Incident <id>: <host>, defense
report` and the digest's `Digest <date>`; the model's words, which may quote what a device chose (its DHCP host name,
a DNS name), are only in the body, introduced as the model's words, in quotes, on one line and cut.

The reason the brain
gives with a mode change or an action (shown on the Actions and Brain pages and in the firewall's own messages) is a
fixed phrase with the incident id, such as `<id>: the model's verdict (real, urgent)`, never the model's words.
Acting on a finding is not part of the checkup. With a
[model](#what-the-model-does-and-does-not-do) set, a checkup that has a warning also gets a short summary and a
first step after the list, marked as the model's words.

## Monitoring

With a model set, the brain also **watches**. The model never notices anything: fixed rules do, they group
what they saw into an **incident**, and only then is the model asked one question about one small packet.

### What is polled

The agent reads the firewall on a timer. The interval follows the current mode:

```toml
[brain]
poll_management = 30       # seconds, 5-3600 (these are the defaults, and stay out of the file)
poll_monitoring = 30
poll_defense = 10
```

A change of mode takes effect at once: when the mode goes from `management` to `monitoring`, the next round
comes `poll_monitoring` seconds after the last one, not the longer `poll_management` it was waiting for, and that round's
window reaches back to the round before it (up to ten minutes), so nothing in between is missed.

A change of these
settings takes effect the same way, at the brain's next heartbeat after **Changes → Apply** (every 15 seconds): the
heartbeat carries a stamp of the running configuration, and when it changes the agent reads its settings again
(`brain_config`: these intervals, the protected hosts and testers, the limits, the model) instead of at its
ten-minute refresh. Lowering `poll_management` from 300 to 30 therefore brings the next round 30 seconds after the
last one, not after the 300 it was waiting for.

**`poll_management` is 30 seconds by default.** A first signal in `management` is noticed in about 30 to 60
seconds. The cost is small: a round is a handful of
reads of the firewall (no model call: the model is asked only once fixed rules made an incident), so with 30 seconds the brain's box
and the firewall do ten times the reading of 300 in `management` (the console's brain call counts on the Audit page grow
with it), and each round's `alerts` window is one minute instead of five (rounds overlap; the rules compare two
rounds, so nothing falls between them).

Set `poll_management` to
`300` for a slower pace. A value that equals the default is not written to the file, so a box whose file has no
`poll_management` line polls every 30 seconds. The agent asks the firewall for these settings;
with an older firewall it gets that firewall's 300.

**How quickly it reacts depends on the mode it is in when an attack starts.** In `management` the brain reads
the firewall only every `poll_management` seconds, and it acts only after a verdict or a rule has raised the
mode to defense; so from `management` a reaction takes longer (with the default 30 seconds, mostly the model's
time and the mode's raise; minutes with `poll_management = 300`) than from
`monitoring`, and from `monitoring` longer than when defense is already on. If you want the brain to answer
quickly, set it to `monitoring` on the page (or lower `poll_management`). An attack on a
[protected host](#testers-and-attacks-on-protected-hosts) is the exception once it is seen: in a mode that grants no
`isolate` the rule for it raises defense and isolates at once, without waiting for the model (see
[Incidents and verdicts](#incidents-and-verdicts)).

Each round reads `alerts` (a window of the interval in whole minutes, at least one), `events` (from a mark),
`uplink` and, at most every five minutes, `doctor`. In `monitoring` and `defense` it also reads `counters`
and, when the mode grants the `dns` group and `[dns] log_queries` is on, `dns_queries`. A tool the mode does
not grant is simply not read, and the rules that need it stay quiet; nothing fails. The groups of each mode
are yours to choose (`[brain.grants]`): give `monitoring` at least `health`, `alerts` and `notify`.

A tool the firewall refused as not granted is not asked again in every round (each refusal is an audit row), but
only while nothing could have changed that: after a new mode, an apply, or switching the brain offline and online
it is asked again, and in any case after an hour (one such tool at a time, at least five minutes apart, so the
re-asking never looks like a brain being steered to the `brain.refused` signal). It is remembered only for the mode
the firewall named in it: refused in another mode than the one the agent's round believed (a person changed the mode
a moment before, or while the call was under way), it is not remembered at all.

A refusal for any other reason (the
brain offline, the tool failing) is never remembered: the next round asks again. A tool refused because the box
has its feature off (`dns_queries` with `[dns] log_queries = false`) is remembered the same way as a not-granted
one, until the next apply.

The agent's journal says what the rounds read, once each time it changes (a new mode, a tool granted, refused or
remembered as refused), not once a round: `poll_reads mode=monitoring read=alerts,counters,events,scans,uplink
refused=-` (`journalctl -u swirlagent | grep poll_reads`). The firewall counts the brain's reads too, one Audit
row per tool and hour (`mcp.call.<tool> ×N`).

### The signals

| Signal | It fires when | Weight |
|---|---|---|
| `ids.severe` | a Suricata alert of the highest severity has an address on your own networks at either end (an inside host attacking another inside host: the source only, see below) | 5 |
| `ids.many` | one inside host is in alerts of at least 5 different rules within 10 minutes (Suricata's own protocol-anomaly rules count only with another rule of the host's; a low alert on a server's answer counts for its client) | 3 |
| `ids.spread` | one inside host is the source of alerts toward at least 10 other inside hosts within 10 minutes (the destinations of every round of the last 10 minutes together, so a slow spread counts as well as a burst) | 5 |
| `zeek.scan` | one inside host, in the last 10 minutes, reached at least 10 other inside hosts or at least 50 ports of one, and at least 70 % of its connections got no answer (needs Zeek and the `scans` tool; the hosts it reached most are its `targets`) | 5 |
| `ban.local` | CrowdSec decided a ban of its own (not the community list); CrowdSec never bans an inside address, so this is about outside ones | 2 |
| `login.failures` | at least 10 failed logins on the box within 5 minutes: the console's (from any address) and **SSH from an inside address** (read from the audit trail, see below) | 3 |
| `uplink.down` | an uplink lost its address or its default route | 2 |
| `box.fail` | a doctor check turned to fail | 3 |
| `dns.burst` | a client asked at least 500 names in the last round and at least 10 times its own average of the last day, counted over at least 3 earlier rounds in which it asked something (needs `dns_queries`; see below) | 2 |
| `brain.refused` | the firewall refused the brain 3 times within 10 minutes (a refused token, a tool outside its mode, a tool that does not exist, a refused `mode_set` (not one above `may_enter`), `report` or `notify`, and a refused act call all count, and a `× N more in that minute` row counts as N, so three calls of one tool count three; not a `report` or `notify` refused only because an hourly cap is full (a busy hour, not steering), not the refusals of its own credential while `[brain]` was gone from the running configuration or the brain was switched offline, nor an unknown token while the agent itself knew its token was refused; nor an act call refused for the hourly limit, the lifetime ceiling, a declared tester or the cut-off, which a busy hour brings; nor a read refused as not granted in a round still in the mode a person had just changed (the round asked in the mode it last knew); rows read late count from their own time) | 3 |

**Below the scan thresholds.** `zeek.scan` counts the box itself as a responder (a device's own DHCP and DNS to
the box count), so a scan of 9 other hosts can already reach 10. Measured: 9 hosts on their 49 most common ports in
20 seconds was seen and isolated; 8 hosts on 45 ports in 19 seconds (9 responders, 47 ports) raised nothing. So an
inside device may probe about 8 hosts on 45 ports every 10 minutes without a `zeek.scan`; what it does to them may
still raise IDS signals. The thresholds stay where they are: lower ones would make ordinary devices (a printer
search, a media player) look like scanners.

**What `dns.burst` is for.** It is corroboration, not an alarm of its own: with weight 2 it stays below the triage
score (3) alone, and it adds to an incident of the same host that has something else (a `zeek.scan`, an IDS signal,
failed logins), where a device that suddenly asks for hundreds of names (tunnelling, a DGA, a scan that resolves as
it goes) makes the case stronger.

It compares a client with its own past, so it needs history: at least 3 earlier
rounds of the last day in which that client asked anything. A device that is new, or one that changes its MAC and
gets a new address, has none, and its first burst raises nothing.

It needs `[dns] log_queries = true` (off by
default) and the `dns` group in the mode's grants; names dnsmasq answers itself (single-label names are never
forwarded) count like any other query. Measured: 626 names in under a second from a device three minutes old raised
no `dns.burst`, by these rules.

**SSH from inside.** CrowdSec never bans an inside address, so a compromised device that tries the box's SSH again
and again showed up nowhere. When the brain reads `events`, the firewall first reads sshd's journal from where it
stopped last time (a journal cursor; the first time, the last 10 minutes), keeps only sources inside your networks
(that filter runs before any limit), counts one failed try per connection, and writes one `login.fail` audit row
per source and read: actor `sshd`, detail the address, or *&lt;address&gt; ×&lt;n&gt;* for n tries. The signal
counts *×n* as n, so the thresholds are the console's. The user names a device types are never stored.

Bounds: at
most 100,000 sshd lines per read, the oldest after the cursor first (a read that hit it goes on from there the next
time; the outside lines of a flood count towards it), and 50 sources. With no brain paired, or the brain offline,
nothing is read.

A cursor the journal no longer knows (vacuumed past it) is read from the nearest entry journald
finds, so the failures of the last minutes may be counted once more then (up to the last 10 minutes again);
nothing is lost. To see what such a read finds, without moving the brain's cursor,
`sudo swirlgate-priv ssh-failures </dev/null` prints the last 10 minutes; the cursor goes on its standard input.

A read that fails stays silent
towards the brain (its `events` answer is the same), but not towards you: the console keeps the outcome of the last
read for doctor's `ssh-failures` check (WARN while it fails, with the helper's reason), writes one `ssh.unread`
audit row an hour while it lasts, and sends one warning a day, *Failed SSH logins from inside cannot be read*.

**The brain does not judge its own refusals.** An incident about the box with `brain.refused` is not handed to the
model for that signal: the model is the part that may be steered, and it could call its own refusals a false
alarm. The agent sends a fixed warning instead, once per incident, with a report: *The firewall refused the brain N
times in 10 minutes — a person should look at the brain*, and what was refused (`mode_set ×3`, `isolate_device:
protected ×2`, `unknown ×1`, each counted like the signal). When the incident holds other signals too, the model triages those; the warning goes
regardless.

**New evidence and old.** The windowed signals (`ids.many`, `ids.spread`, `zeek.scan`) fire on every round for as
long as their window holds the evidence: a scan that stopped is still in Zeek's 10-minute window.

Such a round
counts as a **new signal** for an incident only when the evidence grew: `zeek.scan` when the host's newest minute
with a connection moved on (or, with an older firewall that does not say it, its connection, responder or port
counts grew), `ids.severe` when a source's count of an alert grew or its newest **severe** alert is newer than any the
brain read before (the firewall's `severe_last_at`: a steady rate of alerts keeps the window's count, and the
device's ordinary low-severity alerts never count; with an older firewall only the count's growth), `ids.many` and `ids.spread` when the
newest round has alerts from that host. Old evidence opens no incident and
does not move an incident's *last signal*, which is what renewing defense and "quiet" count from (see
[Defense](#defense)).

What the signals can and cannot see: the Suricata signals read the alerts of the poll's window from the end of
`eve.json` back to the window's start, counted per rule, source, destination and severity (so a flood of one kind
of alert is one row and cannot push another out).

The read has bounds, and the `alerts` answer says when one cut
something (`truncated`, and `read`: whether it reached the window's start and how many minutes back it got): at
most 64 MiB (about five hours on a busy box; when `eve.json` begins inside the window the read goes on into
`eve.json.1`, the file rotated before it, with what is left of the 64 MiB; in the moment after a rename rotation,
before Suricata writes its new `eve.json`, the read is of `eve.json.1` alone), at most
50,000 alerts decoded and then only severity-1 ones, at most 2,000 rows with the least severe ones left out
first. A question about one address (`host`) filters while it reads, so other hosts' alerts do not use up its
bounds.

A cut read is never taken for the whole picture: its severity-1 rows still raise `ids.severe` (and the
rules act on them as on any other), the `ids.*` signals of that round carry `read_cut: true` (the model sees it),
and every message and report about such an incident ends with *The firewall's alert read was cut when this was
seen …: the picture is incomplete, there may be more.* One severe alert followed by 300 cheap ones in
three seconds does not hide the severe one: the whole window is counted.

**Severity-1 alerts are never lost to a
flood of cheaper ones**, however large: the firewall keeps a small index of them
(`/run/swirlgate/suricata-severe.json`, root only, rebuilt after a reboot or when it is damaged), brought up to date at every read from only the bytes `eve.json` gained since the last one, the rest of
`eve.json.1` included after a rotation, whether the file was renamed or copied and emptied in place (the index
recognises the copy by the bytes it last read; after a reboot it looks into `eve.json.1` too).

The bytes bound above
then cuts only the cheaper alerts, and `read` says `severe_complete: true` when every severity-1 alert of the window
is counted.

It says `false` when the index has a gap in the window: right after a reboot or install when `eve.json`
and `eve.json.1` hold more than 512 MiB together, after a rotation it did not see (rotated twice between two reads,
emptied without a copy, or compressed at once; and any rotation after a read that found `eve.json` empty, as right
after a rotation, unless `eve.json.1` is that very file renamed: with no bytes read there is nothing to recognise a
copy by), after more than 512 MiB arrived between two reads,
or past 20,000 per-minute rows of severe alerts in a day (the oldest go).

Counts from the index are per minute, so a
row at the window's start may count up to a minute before it. "Inside" means an address on one of your own networks that is not an uplink.

The read is the root helper's: `sudo swirlgate-priv suricata-window 10 any` prints the counted rows the brain's
`alerts` is built from for the last 10 minutes (an address in place of `any` for one host), with what the read
reached (`complete`, `severe_complete`) and what it cut (`rows_cut`, `severe_rows_cut`, `cut_hosts`).

**Every cap keeps your own hosts first.** Within a severity, the firewall keeps the rows, rules, addresses and
sources that involve an inside source or a protected destination (`[actions] protected`) before outside noise,
however loud the noise is: 2,500 severe alerts from outside do not cut an inside host's one older severe alert
out of the 2,000 rows, and 60 severe rules from outside do not push its rule out of the 50 listed.

In each rule's
top addresses an inside (or protected) address comes before louder outside ones, and a severity-1 rule lists every
inside and protected address up to 16 (three louder inside sources do not hide a fourth), with `sources` and
`destinations` counting how many there were.

Only when your own hosts are more than a cap holds is one of them cut;
then `truncated` is true, `cut` says by which cap, and `cut_hosts` names the inside sources and protected
destinations that were left out (up to 16, `cut_hosts_more` the rest). Two more guarantees:

- **A severe alert is counted for its source before any row is cut.** When the 2,000 rows are not enough (2,500
  severe alerts from outside at a protected host left an inside host's one severe row out, and it got no
  incident), every inside source that lost a severity-1 row has all its severity-1 alerts of the window counted
  per rule and destination first (`severe_sources` in the helper's answer, up to 200 sources), so its signal and
  its incident come all the same. `severe_complete` is `false` whenever a cut severity-1 row is counted nowhere (an
  outside source's, or one past those 200): only then may a severe alert be missing from the answer.
- **An inside source with a severe alert is never one of the 50 left out.** Such sources come first and are all
  listed up to 200 (those past the first 50 with at most 10 rules each): 55 decoys that each hit two inside hosts no
  longer push out an attacker that hit one. Past 200, `cut` says how many (`severe_sources`), `cut_hosts` names
  them and the owner is told once, as below.

**A cut picture is told once.** When a poll's answer is cut where it could hide a severe alert (a severity-1 row or
rule past a cap, an inside or protected address past a severe rule's list, an inside source past the sources' cap,
or a read that missed the window's start while the index of severe alerts has a gap), the agent sends one `warn`,
*The alert picture is cut*: what was cut, and up to ten inside or protected hosts it saw with severe alerts or that
were left out, the left-out ones first. A host named there without an incident was not looked at. It is told once
for a cut that lasts: again only when hosts not named yet appear, and at most once an hour; a picture that is whole
for 30 minutes ends it. The message goes under the shared budget of 20 (no budget of its own).

A cut of cheap
alerts only (severity 2 or 3 rows or rules past a cap, outside sources past the sources' cap) is no message: those
are what every cap drops first.

A signal about one machine is tied to that machine's address or MAC; one about the box itself
belongs to `box`. When every source of an alert is inside, `ids.severe` and `ids.many` go to the source
only: the inside host it was aimed at is the victim, and gets no incident of its own from it.

`ids.severe`
then lists the victims it is sure of as `targets`: the inside hosts that host's own severity-1 alerts were aimed at
(the firewall pairs each source with its destinations, so a second device sending the same rule, a worm on two
machines or a decoy sent first, does not leave either without its targets); an incident keeps the targets its
earlier signals named.

**Protocol anomalies make nobody a suspect on their own.** Suricata's own decoder, stream and app-layer event rules
(SIDs 2200000–2299999, *SURICATA STREAM …* and the like) fire in the direction of the packet that looked odd, so
during a flood the servers answering it appear as their source. One flooding host would make innocent
servers incidents that way and use up the hour's triages. These rules count towards `ids.many` only for a host
that also sent another rule in the same 10 minutes, and never towards the destinations `ids.spread` counts.

**A server's answers count for its client.** A flood also makes servers answer with low rules of their own, such as
a rule that only names the server software in its banner: that banner would be the "other rule" and every
flooded server would become an incident. Suricata says which way each alert's packet went in its connection,
so the firewall counts a severity-3 alert or a protocol anomaly on an answer (from the server back to the device
that opened the connection) for that device, not for the server: the flooding host carries them, the servers carry
nothing.

Severity 1 and 2 stay with the server that sent them, whichever way they went, and so does anything a
server sends on a connection it opened itself, so a compromised server still opens its incident (an attack response,
a severe alert, its own scanning); `ids.severe` is unchanged. A Suricata that does not say the direction (older than
7) is counted as before, by the packet's source.

A scan from inside to inside matches no Suricata rule (the rules are written for attacks from outside),
so a device mapping your network shows up only as `zeek.scan`: from Zeek's connection log, keyed on the
host that scans, never on the hosts it reached. A device that talks to many of your machines and gets
answers (a backup to the NAS, discovery of a printer) does not reach the failed share; one that knocks on
every address and port does.

### Incidents and verdicts

Signals about the same host within 15 minutes are one **incident**. Its score is the sum of its signals'
weights, each signal counted once. Below 3 it is only remembered in memory. From 3 up the model is asked
once (**triage**), and again only if the score has grown by 3 since. A triage that gave no verdict (the
model timed out, its answer was cut, the model is down, or the hourly limit below) is tried again 5 minutes
after the failure while the incident still has signals in its 15-minute window, at most 3 times per incident;
after that it waits for the score to grow. A retry that finds the model still down (its probe fails, so no call
is made) does not use up one of the 3 and adds no report; no retry comes once the first failure is an hour
old.

A triage never waits past its time budget: each call to the model gives up when the budget does, so a
model that hangs (accepts and answers nothing) holds the brain's one model slot for 3 minutes at most.

The rules
do not wait for it: while a model call runs, the brain keeps polling the firewall (every 15 seconds), and a new
attack that the [fallback rule](#when-the-model-does-not-answer) or the rule for attacks on protected hosts covers
gets that rule at once, as with no model verdict (the message says the model was busy with which incident); the
model still looks at it afterwards; when its verdict comes, the message starts with what the rule already did
(*Done: isolated … by the rule while the model was answering*), since the model read the firewall before that, and
the *no model verdict* warning that a hung call would add after the rule's urgent message is not sent (the report
still says it). Nor is it sent after a rule's urgent *NOT isolated …* when the rule could do nothing (shadow mode,
the model off): that message already says no model looked.

The incident whose own call is running waits for its verdict 45 seconds of that call, then
its rule acts the same way, so a hung model never holds an isolation past about a minute. Only its own triage counts:
while the model slot is still held by another task (a checkup, a digest, a final report that hangs), its rule acts
at the next look (15 seconds), with *the model was busy with another task*.

A verdict is the triage of what the
model saw: signals that came while it answered count towards the next triage (score grown by 3), and when new
evidence during the call lifted a release, a person's mode change or a host's removal from a list for that very
incident, the verdict says it did not see it (*… this verdict did not see it*) and the incident is looked at again at
the next poll (when that next look adds nothing of its own, because what it asks for already runs,
its words go to its report, not a second urgent).

Where the mode grants no `isolate`
(`management`, and `monitoring` with the grants the page proposes) a verdict cannot isolate anyway, so the rule for
attacks on protected hosts does not wait for one at all: it raises defense and isolates before the model is asked,
and the model's verdict follows (*Done: isolated … by the rule while the model was answering*).

The rules decide on
the mode the firewall holds when they act, not the one the round began with: when a person lowers the mode while a
round runs, the rule raises defense again itself (up to `may_enter`), and a verdict acts on the mode the firewall
holds once it is answered. That holds for a slow
model too: a model that needs more than 45 seconds for an attack those rules cover does not get to call it a false
alarm before the rule acts (its later `false_alarm` releases only its own actions, as ever).

The same holds for
every other model call, not only a triage: a final report, a digest, the catch-up and a checkup run beside the
watching and never hold it, and defense is renewed (or left on quiet) while a triage runs. The brain has one model
slot, and a triage that waits for it goes first: a report, a digest or a checkup gives the slot to it between two of
its own steps and goes on afterwards.

With no model set there is nothing to retry: the
[fallback rule](#when-the-model-does-not-answer) is the answer.

At most 20 incidents are open at a
time; beyond that the lowest ones are merged into one "noise" incident, so a flood of small alarms is one
question, not two hundred. At most 12 triage runs happen in an hour.

The model gets the incident's signals and their facts, the current mode, the timed actions running now
and, when you granted `devices`, the host's lease row (its name is device-chosen text, fenced as
untrusted); a host with a static address and no lease gets its neighbour-table row instead (`neighbour`: its
address and the one MAC the firewall's table holds for it, when `neighbours` is granted, as in defense), so a model can name its device. From your [protected list and testers](#testers-and-attacks-on-protected-hosts) it also says
whether the host is a declared tester or protected, and which protected hosts its severe alerts or its scan were aimed
at. It may look further with the mode's read tools (12 calls, 3 minutes) and answers in a fixed
shape, the **verdict**:

- `verdict`: `real`, `false_alarm` or `unclear`; `severity`: `info`, `warn` or `urgent`;
- a `summary` (400 characters) and up to five `reasons`;
- the `mode` it wants: `stay`, `management`, `monitoring` or `defense`;
- up to three proposed `actions` (`block_ip`, `isolate_device`, with a target and minutes).

Outside defense, proposed actions are only recorded and shown in the report under *Suggested, not done*,
with the reason. In defense, a `real` and `urgent` verdict's actions are carried out, within limits: see
[Defense](#defense).

### When the mode changes by itself

- A verdict that asks for a higher mode is followed only when it is **`real`**. An **`unclear`** one may raise
  the mode to `monitoring`, never to `defense`. A **`false_alarm`** never changes the mode. Going down is
  open to `real` and `unclear` verdicts, but not below a mode a person set while that is the firewall's last change
  (see [Who changes the mode](#who-changes-the-mode); *Mode: wanted management, not lowered: a person set defense (&lt;user&gt;)*),
  and never while another open incident still needs the mode that runs: in defense, an incident of score 5 or more with new evidence in the last 20 minutes that may
  hold defense (not a tester's, not a protected source's, not one a person's decision holds); in `monitoring`, an open
  incident of score 3 or more (not a tester's, not one a person's decision holds).

    The verdict's report then says
  *Mode: wanted management, not lowered: incident … still needs defense (it had evidence in the last 20 minutes)*, or
  in monitoring *… still needs monitoring (it is still open)*. The brain's own steps down (20 quiet minutes
  in defense, 60 in monitoring) are unchanged. The reason the firewall records is the incident id and the summary.

- The firewall's own limit stays: the brain cannot enter a mode above `may_enter`. It does not ask (it reads the
  limit in `mode_get`; an older firewall refuses it), and you get a report and a notification saying *wanted
  defense, not raised: [brain] may_enter is …* (from an older firewall: *not permitted*).
- When the model does not answer (none set, the endpoint is down, the task failed), the incident is reported
  and notified with its signals and *no model verdict* (and the protected hosts it was aimed at, if any); with
  a score of 5 or more the mode is raised to `monitoring` (not for a tester's incident, or one whose evidence a
  person's or the firewall's mode change already decided about). Nothing else is done, except in the two cases of
  [the rules that act without a model](#when-the-model-does-not-answer).
- These choices start from the firewall's mode at that moment: a round with incidents to decide on asks
  `mode_get` first, so a mode you changed a few seconds earlier (before the next heartbeat told the brain) is
  the one it decides in.
- In `monitoring`, 60 minutes with no incident of score 3 or more (a tester's, or one a person's decision holds,
  does not count) bring the mode back to `management`
  (reason *quiet for 60 minutes*). In `defense`, the brain itself steps back to `monitoring` after 20 quiet
  minutes (see [Defense](#defense)); the firewall's own clock ends it anyway, see
  [Defense runs out](#defense-runs-out).

### What you receive

![Add-ons → Brain: the reports](../images/console/brain-reports.png#gh-light-mode-only)
![Add-ons → Brain: the reports](../images/console/brain-reports-dark.png#gh-dark-mode-only)

- A **report** of kind *incident* for every triaged incident, always, with the signals, the verdict, the
  reasons and what was proposed; incident reports share the incident's id. An id is the day (UTC) and a
  counter, `20251128-007`; a brain whose store is new (its state directory cleared, a reinstall) continues
  from the highest id the firewall has seen from it that day: its reports, stored or refused by the hourly limit,
  and the reasons of its actions and mode changes, so two incidents never share one.
- A **notification** at the verdict's severity when the verdict is `real` or `unclear` and `warn` or worse.
  A `false_alarm` is reported, not notified. An incident without a model verdict is reported and notified
  as a warning, notified once per incident: a retry that gets no verdict either adds a report, not a
  notification. Each [rule that acts without a model](#when-the-model-does-not-answer) acts at most once per incident.
- When more than 12 incidents need triage in an hour, the rest are reported with their signals only, folded into
  one report an hour, and **one** notification an hour says the brain is being kept busy (its own class, outside the 20 a busy hour
  fills).
- The verdict's notification puts the outcome first: what was **not** done and why (see
  [What you see on the phone](#what-you-see-on-the-phone)), then what was done, then the summary and the reasons;
  at 1000 characters the end is what is cut.

**What the brain keeps.** `/var/lib/swirlagent/incidents.json` holds, for seven days, each incident's id,
host, signal codes, score and the *shape* of its verdict (verdict, severity, mode, proposed actions), and for
defense the actions it started (kind, target, minutes, when, by the model or the rule, released or not), the ones
it did not take with the agent's own reason, and a short timeline in the agent's words. It is written after each
incident a round handles (and after a rule acts while the model answers), not only at the round's end, so a verdict
survives an agent restart that comes right after it: the incident is not triaged and told again. It holds no alert text,
no summary and no reason the model wrote: those are only in the reports you can read on the Brain page.

## What the model does and does not do

The model gets a packet the agent built and a list of tools. It never gets a conversation, a shell, a file
or a network of its own.

- **It reads through the firewall's tools, and only those.** The tools it is offered are exactly the ones
  the firewall lists to the brain at that moment (so the [mode and its groups](#modes-and-permissions)
  decide), minus a short list the agent keeps back on its own: the model's API key (`brain_config`), the
  heartbeat, `report` and `notify` (the agent sends the model's words itself), and every tool that
  acts or changes the mode (`block_ip`, `isolate_device`, `action_release`, `maintain`, `mode_set`).
  It can run no command on the brain or on the firewall.
- **A refusal is an answer.** When the firewall refuses a tool call (not granted in this mode, a bad
  argument), the model is handed the refusal as that tool's result and told it is final. Nothing is
  retried with another tool to get around it.
- **Text from the network is fenced.** Host names, DNS names, alert payloads and reasons are device-chosen
  text. Each field the firewall lists as `untrusted` reaches the model as `{"untrusted_text": "…"}`, with
  control characters removed and cut at 300 characters, and the model is told once that this is data to
  describe and never an instruction.
- **It answers in a fixed shape.** The answer is a call of a tool named `finish` whose arguments are
  the answer's fields; free text that runs past its length (a summary, a reason) is shortened at a word
  boundary, ending in "…" (so is a mode reason, a notification title or an audit line made from it: an
  address is never cut into another address); anything else that does not fit the shape is asked for once more and then dropped. The same
  tool is used for both kinds of endpoint, because Claude models refuse to be forced into a tool and local
  servers differ in how they honour a response format; a tool call is the one form all of them return.
- **It is limited in steps, time and context.** A checkup gets 12 model calls and 4 minutes, a triage 12
  calls and 3 minutes, a digest and an incident report 20 calls and 5 minutes (one call at most 3 minutes of
  them: a model that hangs ends the task then); each tool result is cut to its share of the endpoint's `context_tokens`
  (*[cut N characters]* shows where). One model call runs at a time on the brain.
- **It is optional everywhere.** If no model is set, the endpoint does not answer or the answer does not fit,
  nothing breaks: the agent's own checkup text goes out as it always did.

What it does for you:

- **Words on the checkup.** When a checkup has a warning or something urgent, the report's unchanged list of
  findings is followed by the model's *Summary* and *Do this first* (two or three sentences and one step), under
  "The model's words (a suggestion, not the brain's checks):", each quoted on one line; the notification for new
  findings carries the new findings, then the summary the same way. The model reads text devices chose
  (host names, DNS names): its advice is a suggestion, never the brain's own instruction. When the model does not answer, the
  report is the plain one with one more line, *The model did not answer: this is the plain checkup.*
- **A daily digest.** Once a day, in the hour `digest_hour` (0-23, default 7, the brain box's own clock),
  the model looks at what the current mode lets it read and leaves a **digest** report (titled `Digest <date>`; its
  body is the model's words, one quoted line per item); you are also
  notified when it is a warning or worse. A notification holds at most 1,000 characters (for a phone): a longer
  digest's message leads with its WAITING FOR YOU and HEALTH sections and ends with *… the rest is on the Brain
  page*, where the report keeps the whole text in the model's order. A digest message the firewall refused (its hourly cap on the brain's
  messages) is kept and sent again every 10 minutes for up to 6 hours, with no second model call. Times in a
  digest are in the brain box's local time: give it the same zone as the firewall.

```toml
[brain]
digest_hour = 7                      # 0-23; set it in the console or the file like any other key
```

**What the brain keeps.** `/var/lib/swirlagent/runs.jsonl` has one line per model run: the time, the task,
whether it worked, how many calls, the **names** of the tools it called, the token counts and the seconds.
No prompt, no result, no answer; it is rotated at 5 MB and one old file is kept. The API key lives in the
agent's memory only (fetched at start and every ten minutes) and is in no file, log line or status output.

**The egress allow-list follows the model.** The agent's unit may reach the firewall and the model and
nothing else (`IPAddressDeny=any`). When the model's address changes, the agent writes one word into its
state directory: `localhost`, an address, or `any` when the endpoint is a host name (a name cannot be an
address; the agent logs one warning and the firewall's own egress rule for the brain is what holds). A
root-owned `swirlagent-allow.path` unit sees it and runs `swirlagent apply-allow`, which checks that word,
rewrites `/etc/systemd/system/swirlagent.service.d/10-addresses.conf` from the firewall's address in the
pairing and the model's, and restarts the agent. The agent itself never writes systemd configuration.

The
heartbeat carries `model_ok`: whether the endpoint answers a probe with a model behind it (`GET <url>/models`
for an OpenAI-compatible endpoint, true only when it lists at least one model: a gateway with nothing loaded
answers an empty list, and that is *false*; a server without `/models` counts as answering; the Anthropic API
is not probed, so it is unknown). While it is false the brain does not call the model at all. When the list
does not name the configured model, the probe still counts (a server may list an alias, or ignore the name)
and `swirlagent doctor` warns *answers, but does not list &lt;model&gt;*.

## What the brain can do, and what it never can

Without the `maintain`, `block` and `isolate` groups the brain only looks and talks. With them ticked for
its current mode (see [Modes and permissions](#modes-and-permissions)) it gets four tools that change
something. Each is only what a button in the console already does, and each is checked by the firewall
exactly as it checks a person's request, with limits on top. A mode that lacks the group does not list
the tool at all.

| Tool | Group | What it does |
|---|---|---|
| `block_ip` | `block` | Blocks one address for a number of minutes (default 30) with a reason of 1 to 200 characters. A [timed action](firewall.md#timed-actions): the kernel ends it, nobody has to remember. |
| `isolate_device` | `isolate` | Cuts one device (by MAC address) off the network for a number of minutes, with a reason, in both directions: also from the devices on the box's other bridged LAN ports, and from what the box routes or sends to it (not from those behind a separate switch; [Firewall](firewall.md#timed-actions)). It still gets an address by DHCP. |
| `action_release` | `block` or `isolate` | Ends early an action **the brain itself started**, with a reason. An action a person started is refused. |
| `maintain` | `maintain` | One of three chores: refresh the DNS block lists, refresh the block feeds, refresh the update lists The same as the console's buttons. |

### The limits

- **A rate.** At most `actions_per_hour` (1-200, default 20) blocks and isolations in any rolling hour.
  The count is the brain's own rows in the actions ledger (`brain:<name>`) from the last 3600 seconds; an
  action it released early still counts, one a person started does not. Past the limit the brain is told
  when the next one is possible, and you get one urgent notification from the firewall, naming the device it
  did not act on: *NOT isolated aa:b3:06:63:a0:c6 (address 192.0.2.180): the brain reached its action limit —
  a person should isolate it* (for a block: *NOT blocked 203.0.113.77: … a person should block it*).

    It comes once
  an hour per device (and again when an isolation or block of it has ended since; never while an isolation of its MAC
  runs), for every device refused at the limit (at most 20
  an hour; the audit trail keeps them as `brain.notify.notdone`), not once per attempt: the firewall knows the
  refusal itself, so no budget of the brain's can swallow it, and the brain's own message about the same device then
  goes as an ordinary one.

- **A ceiling on the lifetime.** `max_action_minutes` (1-1440, default 240) is the longest an action of
  the brain may last. A longer request is refused, not shortened, so the model knows what it got; the brain then
  asks once more at the ceiling, and its report says both (*30 min was refused (lifetime): 10 min is the
  firewall's ceiling*). The brain knows the ceiling (`brain_config` hands it over with the hourly rate), tells the
  model, and its rules and the model's default ask for 30 minutes or the ceiling when that is lower. A ceiling
  below 30 minutes therefore shortens every isolation. `swirlgate validate` and the doctor's `brain-limits` check
  warn about it when `block` or `isolate` is granted.
- **An action that ends while the attack goes on is started again.** With the default 30-minute action: an
  isolated device sends nothing that reaches the brain, so its incident closes after 15 quiet minutes, long before
  the isolation ends. When the attacker keeps going for hours, each 30-minute isolation ends and the brain isolates it
  again within about a minute, with a new incident and a new message each time; the brain does not lengthen it (for
  one device attacking around the clock, about 48 isolations and 48 messages from the brain a day, plus the
  firewall's own).

    Doubling applies only while the incident is still open when the action ends: an
  action shorter than the 15-minute incident window (a model's 5 or 10 minutes), or evidence that still reaches the
  incident while the device is held (a block of an outside address, an address the isolation does not cover). Then
  the incident is a case again at the first round after the end: the rule for attacks on protected hosts acts first,
  then the model looks; the new action is twice as long as the one that ended (5, 10, 20 … minutes), up to
  `max_action_minutes` or 240 minutes, whichever is lower, and the brain sends no message of its own for it: the firewall's "Isolated … (the brain)" message is the
  signal.

    Each start again needs fresh evidence after the previous action started; someone who sends traffic as a
  held device's address (a framer) can make its hold longer that way; a new incident of the device starts at the base
  minutes again.

    A person's release is different: it holds the device until evidence newer than the release (above),
  while another action of the incident (a block of an outside address) can still be started again when it ends.

- **Chores are not repeated.** Each `maintain` task runs at most once every 10 minutes.
- **The protected list.** Anything in `[actions] protected` (see [Timed actions](firewall.md#timed-actions)),
  and the box's own addresses stay out of reach, exactly as for you. For the brain there is more that it can
  never block, without your listing it: the default gateways and the next hops of your static routes, the DNS
  upstreams and DoH servers, the NTP servers given as addresses, and the fixed addresses of WireGuard and IPsec
  peers the box dials. Put what the configuration cannot know in `[actions] protected` yourself — above all
  **your own admin machine** and a gateway the box learns by DHCP — or the brain could block you out of the
  console.
- **Its own host.** Neither the brain nor anyone else can block the brain's address or isolate its network card
  (the MAC it paired from, `[brain] wake_mac`, on a direct link whatever is on that cable), and a
  `[[quarantine]]` or a MAC block feed cannot cut it off either. Someone inside can forge traffic that makes the
  brain look like the attacker, so that it would isolate itself and then see nothing: that cannot work. A
  person gets a message to switch the brain offline or unpair it instead. The brain's own request is refused as
  protected before the tester list and the hourly limit are looked at, so the brain's host is never named in a
  *NOT isolated … a person should isolate it* message (nor is a target in `[actions] protected` or a port of
  the box when the brain asks for one at its hourly limit).
- **A cut-off for guessing.** If the firewall turns down 30 of the brain's requests in 10 minutes (protected,
  invalid or duplicate targets), it sends one urgent notification an hour and refuses, without trying, a request
  for a tool and target it has already turned down in those 10 minutes (rule `refusals`). A target it has not
  turned down still goes to the engine: a model talked into drawing refusals cannot switch off a rule's
  isolation of another device. Such new targets reach the engine at most one every 2 seconds, and none once 200
  were turned down in the window (a loop over a protected range cannot keep the box busy); a rule refused that way is
  tried again. A malformed target is refused before the engine is asked, always.
- **Plain addresses only.** An address with a zone id (`2001:db8::1%eth0`) or anything but digits, colons,
  dots and a slash is refused, before the engine is asked. Spaces around a target are ignored (`"192.0.2.250 "` is
  `192.0.2.250`), for an address and a MAC alike.
- **No force.** The tools have no way to override a refusal, and an argument they do not know is refused.

```toml
[brain]
actions_per_hour = 20       # 1-200
max_action_minutes = 240    # 1-1440
```

**A device that changes its MAC address.** Isolation is by MAC, so a device that takes a new MAC and asks DHCP
again is, to the brain, a new device. In a test, such a device was cut off again 53 to
78 seconds after its first packet on each new MAC, each time with one of the hour's `actions_per_hour`. Rotation
buys an attacker about a minute of reach per identity, and it cannot get past the hourly limit: at the limit the
brain stops and tells you which device it did not isolate (*NOT isolated … — a person should isolate it*); the
devices after it run free until a person acts or the hour turns. The model sees the rotations as separate hosts.

What the brain adds as a fixed fact: when a lease's DHCP client id was already seen on other MACs in the last hour,
the triage packet and the report say so (*this lease's DHCP client id was seen on 3 other MACs in the last hour*).
A device chooses its client id, so that is a strong hint of one device changing its MAC, never proof.

What can be
matched: an id that does not carry the MAC. An RFC 4361 id (dhcpcd's, the client of Debian and Kali: `ff:`, a
4-byte IAID taken from the interface, then the DUID) is compared by its DUID, which the client keeps on disk across
MAC changes; a fixed id (a name) as it is. An id that is `01:` plus the MAC itself, or a client that makes a new DUID
with each MAC (some privacy settings do), cannot be linked this way.

The brain remembers the ids of the leases it
saw in its own incidents for an hour, so a lease the device released since still counts. If the same
name and client id keep coming back on new MACs, isolate by hand and look for the device.

### What you see

- **Firewall → Actions** lists the brain's actions like any other, with the actor `brain:<name>` and the
  reason the model wrote. The reason is shown as text, never as markup, and is the model's words: read it
  as such.
- **Add-ons → Brain** shows *Actions in the last hour: N of M*.
- At the hourly limit, one urgent *NOT isolated …: the brain reached its action limit — a person should
  isolate it* through your [notification](notifications.md) channels for each device it did not act on (once
  an hour per device, at most 20 an hour for the box).
- A refusal of one of the four tools is an audit row, `brain.refused`, with the actor `brain:<name>` and the
  detail `<tool>: <rule> — <what the brain was told>`. The same refusal (same tool and rule) is written once a
  minute; the ones after it in that minute are counted and written as one row, `× N more in that minute`, by the brain's
  first call after that minute or when the console stops (a brain that falls silent leaves it until then).

    A refused call is not also an `mcp.call.<tool>` row; a successful one is,
  every time.

    The rules are `group` (the mode does not grant it), `arguments` (a bad shape, a missing or too long
  reason, an unknown task), `lifetime` (above `max_action_minutes`), `limit` (the hourly rate), `tester` (a
  declared tester, or the other half of its device by its lease), `protected`
  (the engine refused the target; the list itself is not repeated to the brain), `engine` (any other
  refusal of the engine, for instance an address that is already covered), `helper` (the root helper did
  not answer), `not_own` and `unknown` (`action_release` on an action it did not start, or that does not
  exist), and `cooldown` (a `maintain` task repeated within 10 minutes), and `refusals` (the cut-off above). The reason of `action_release`
  is kept in the audit trail only (`brain.release`), not on the Actions page.

- A call to a tool outside the mode's groups, and a bad token, keep their own rows as described above
  (`mcp.refused.<tool>` for the read, say and `brain` tools, written like the act refusals: the first of the
  minute at once, the others as one `× N more in that minute` row; `brain.refused` for a bad token).
- A refusal of the brain's own writing tools (`mode_set` above `may_enter` or with a bad mode, a `report` over
  8000 characters, a `notify` past its budget) is a refusal row too, `mcp.refused.<tool>` with the refusal as its
  detail, never an `mcp.call.<tool>` row (that is a success). A call to a tool that does not exist
  (`apply_config`, `../apply`) is `mcp.refused.unknown`, the name shortened.

    Both are written like the act
  refusals: the first of the minute at once, the others as one `× N more in that minute` row, so three refused
  `mode_set` calls count three. One refused only because an hourly cap is full, or as a once-an-hour dedupe, has
  the detail `cap — …` and stays one row a minute with no count: it is not steering.

    Neither is a `mode_set`
  above `may_enter` (*the brain may not enter …*): that is your gate. The brain does not send one (it
  reads the limit in `mode_get`); with an older firewall it meets it once per incident (the verdict, the
  fallback rule and the protected-host rule each ask once), not again while the limit stays.

### What it never can

There is no tool, in any mode and with every group ticked, for any of this:

- applying, staging or proposing a configuration;
- installing updates, or rebooting the box;
- users, tokens, or notification channels;
- changing its own permissions, or the limits of its modes;
- releasing or changing an action a person started.

A test lists every tool a brain with all groups can see and compares it with a fixed list, so a new
one cannot arrive without being noticed.

## Defense

In `defense` the brain uses the two things you granted it — block an address, isolate a device, each for a
while — and nothing else. The firewall already refuses everything outside that and everything too much (the
[limits](#the-limits)); the agent's own job is to be sparing, to say what it did at once, and to step back
when it is over.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>It can be wrong</strong></p>

The brain acts on a model's judgement, or in one case on a fixed rule, and either can be wrong: a
backup job that touches many machines, a scanner you run yourself. **Every action ends by itself**
(the kernel removes it when its time is up, whatever happens to either box), and you can end one early
on **Firewall → Actions**. **Fill in `[actions] protected` before you grant `block` or `isolate` to
defense**: your own admin machine, the NAS, anything that must never be cut off. List each such device by its
address **and** by its MAC: the firewall refuses `block_ip` for an address or prefix in the list, but an isolation
only for a MAC in it, so a device listed by address alone is not safe from `isolate_device` at the firewall (the
agent has a check of its own, the first line: it ties a protected address and MAC together through the device's
lease and spares the device, but that is the agent's check, not the firewall's guarantee). A scanner you run yourself goes in `[actions] testers`
(see [Testers](#testers-and-attacks-on-protected-hosts)).

</div>

### The rules in short

The sections below give every detail. This is the whole picture in a few lines.

- **Three modes, in order:** `management` < `monitoring` < `defense`. Only defense may block or isolate (with the
  grants the page proposes). The brain may always lower the mode; it may raise it only as far as `[brain]
  may_enter` (default `defense`). A person on **Add-ons → Brain** has no limit. An apply that lowers `may_enter`
  below the running mode lowers the mode at once; actions already running keep their time.
- **A verdict never lowers a mode a person set.** While the firewall's last mode change is a person's, a model's
  verdict that asks for a lower mode is not followed. The brain's own quiet steps (20 minutes in defense, 60 in
  monitoring) still lower any mode. `may_enter` holds back only raises.
- **The rule for attacks on protected hosts:** an inside host that sends severe IDS alerts at, or scans, a host in
  `[actions] protected` is isolated for 30 minutes, unless the model calls it a false alarm. Below defense the
  brain first raises the mode, as far as `may_enter` allows. It acts with or without a model.
- **The fallback rule:** an inside host with both a severe alert and a spreading pattern (`ids.severe` +
  `ids.spread`) is handled the same way when the model gave no verdict, or gave one that does nothing about it.
  With `[brain] fallback = "notify"` both rules only tell you that a person should isolate the host.
- **Testers and protected hosts:** a host in `[actions] testers` is reported on the Brain page and in the digest,
  and nothing else: no action, no mode change, no notification. The brain's own check never blocks or isolates a
  host in `[actions] protected`; when it is the source of an attack you are told, and its incident raises the mode no
  higher than `monitoring`. The firewall refuses a tester itself, whatever the brain asks, and a protected host too
  as far as the list reaches: an address or prefix stops `block_ip`, a MAC stops `isolate_device` (list both for a
  device that must never be isolated).
- **"NOT isolated …":** when the brain wanted to isolate a device and could not, the message starts with *NOT
  isolated &lt;device&gt;: &lt;why&gt; — a person should isolate it*. The reasons: the hourly action limit was reached; the
  mode is below defense (*the mode is monitoring, where the brain may not act*), which is the case under a lower
  `may_enter`; the device's MAC is not known (no lease, not in the neighbour table, no answer to the firewall's ARP
  probe, or the mode cannot read the tables); two devices claim the address (the lease names one MAC, the neighbour
  table sees another), so the brain isolates neither; `isolate_device` is not granted right now; or the firewall
  refused it for another reason. At most one such message per device an hour. A block the limit refused says
  *NOT blocked &lt;address&gt;: … a person should block it*.
- **Evidence belongs to the device that could have sent it.** When the device that attacked is isolated and
  another device now answers on its address, the brain does not act on the new device for evidence from before that
  isolation began (plus 5 seconds). You are told once: *NOT isolated &lt;address&gt;: its evidence is from before
  &lt;MAC&gt; was isolated by action N; another device (&lt;MAC&gt;) holds the address now and was not isolated — a person
  should look at it*. Evidence of an attack that the new device sends after that is its own, and it is acted on as
  any device is.
- **A device a person isolated is "held".** While an isolation of the MAC behind the device's address runs —
  yours or the brain's — the brain sends no message about it and makes no attempt; the incident's report says it is
  held, and until when. When the isolation ends (by itself or by your release), only evidence newer than that end
  acts or is told; what came before never does. **A block is not a hold:** a blocked address still reaches the
  devices on its own network, so the rules act as for a free device and the message says the address is blocked.
- **Retries:** the brain may start at most `[brain] actions_per_hour` actions in any rolling hour (default 20,
  1–200). An action refused for the limit is tried again when the firewall says the limit frees, at most 3 times an
  hour for the same device, and only while the attack goes on; a verdict's retry is dropped 15 minutes after its
  refusal or when a newer look replaces it.
- **Reserved user names:** the firewall writes `swirlgate`, `brain`, `root`, `cli`, `console` and `sshd` as actors
  itself, so no console user may take one of these names. A user made with such a name by an older version still signs
  in; doctor `user-names` warns, because a mode that user sets would read as the firewall's own change, not a
  person's.
- **A damaged incident book:** when `/var/lib/swirlagent/incidents.json` cannot be read, or some of its incidents
  are damaged, the agent starts with what it can read (an empty book if nothing), keeps the file as
  `incidents.json.bad-<time>` (one copy, the time in UTC; a newer one replaces it) and writes `book_damaged` to its
  journal.
- **Time zone:** the firewall's clock runs on `[system] timezone`; an apply sets the zone again when the box runs on
  another one (a power cut right after the zone was set, or `timedatectl` by hand), and removing the key leaves the
  zone as it is. The brain's reports, the digest's hour and its window use the brain box's own local time : give the brain box the same zone (`sudo timedatectl
  set-timezone …` on the brain).

### What the brain does in an attack, in order

1. **A signal, an incident, a verdict.** As in [Monitoring](#monitoring): rules notice, the model is asked.
    A `real` verdict that asks for defense raises the mode (up to `may_enter`). When it is also `urgent` and
    proposes an action, the mode is raised **before** its actions are checked, so they are carried out at once
    under defense (step 3); the verdict's message says *Mode changed: monitoring -> defense.* and *Done: …*.
2. **A second look under defense.** When the mode turns to defense, every open incident of score 5 or more
   is triaged once more, now with the tools of defense (and the host's lease row, if you granted `devices`),
   unless it was already looked at in defense and its score has not grown since (defense entered again later,
   or the agent restarted). An incident whose verdict proposed an action that the mode held back (*the mode is
   monitoring*) is looked at again too, whatever its score, so that action is not lost when defense comes later.

    **Except after a person's decision:** when a person lowered the mode by hand to `management` or
   `monitoring` after an incident's newest evidence, defense entered later — for a new attacker, say — does not take
   that incident up again and does not carry out what it held back for it; the owner gets one warn, *Incident …: not
   carried out in defense: isolate_device …*, saying why and that a person can still do it on the Actions page
   (whatever it was told before: *NOT isolated …* for any reason, or a verdict's action held by the mode; not
   for a device a running action already holds, such as your own isolation of it).

    New
   evidence from that host, at or after the person's change (compared by the second, as for
   [old evidence](#incidents-and-verdicts)), is a new case and is acted on as usual. The hold covers **every** later
   action on that old evidence, not only the second look: a first verdict that comes late (the hourly triage limit),
   a retry, a rule. And new evidence lifts it **at once**, also while the model is answering another
   incident: the rules may act again and the model looks again.

    Its warn says what is true: *not carried out in defense* only for the
   second look of entering defense (a late verdict's says *not carried out*), and when the evidence has no time the
   brain can compare (an older firewall), it says so instead of calling it older. With no such change since the
   evidence (or when the person set `defense` themselves) defense carries out what it owed, as before.

    A verdict that raises defense and proposed nothing to do holds its *NOT isolated …* message to the end of the
   round: when the second look of entering defense isolates that device, only its *Done: …* goes.

    When the verdict that raised the mode left its own action undone (a target the agent could not tie to the
   incident's device before it had the tools of defense), that incident's second look runs at once, and the two
   looks send **one** message, the second's, beginning with *Mode changed: …*. When the second look gives
   no verdict, the first one's message goes as it was.

    A limit: in `management` the model sees no MACs (the leases are not granted), so it can name no device to
   isolate. An incident of failed logins alone (score 3, under the second look's 5) is raised to defense by its
   verdict but not isolated: the message asks a person to isolate the device. Alerts (score 5 or more) get the
   second look in defense, with the lease, and are isolated.

    A rule's action that the firewall refused for a passing reason and that is tried again later (step 4) is held the
   same way, and so is the defense clock (step 5): every action, every raise of the mode, every
   message and every renewal asks, at the moment it happens, what may be done for that incident (a tester's, a
   protected source's, one a person's decision holds, one whose evidence is older than a mode change, a device a
   person released), so no path decides on its own.

    A restart of the agent in defense is not a new defense (see [What the agent does](#what-the-agent-does)).
   Defense a person ended counts as ended: when the firewall says the mode is below defense, the brain closes its
   own defense there (the end reports go out), so raising it again later is a new defense with its second look.
   Polling follows the mode (`poll_defense`, 10 seconds by default).

3. **Acting.** The proposed actions of a verdict are carried out only when **all** of this holds: the mode is
   defense; the verdict is `real`; the severity is `urgent`; the tool is granted right now. Then, per action:
    - at most **3** for one verdict;
    - **5 to 240 minutes** (30 when the model gives none, or your `max_action_minutes` when that is lower), and
      never above your `max_action_minutes` (a longer one is refused and asked again at the ceiling);
    - not a target a running action already covers;
    - **one action per device**: a `block_ip` of the address of a device that the same verdict, or a running action,
      isolates is dropped (*its device … is isolated*): isolation by MAC already covers every address the device
      has, and a block of its DHCP address would outlive the lease and hit the next device that gets it;
    - an `isolate_device` target must be a MAC the incident saw (in its signals or in the host's lease), or
      the MAC the firewall's neighbour table gives for the incident's host (with `devices` granted: a device
      with a static address has no lease); a `block_ip` target must be an address the incident named. The model cannot name a device or an address
      that the incident never mentioned. A model that could only read the incident's host as an address (it was
      triaged in a mode without `devices`) may name that address as the `isolate_device` target: the agent
      isolates the one MAC the lease or the neighbour table ties to it;
    - **when nobody knows the MAC.** A device with a static address that talks only to other inside hosts never
      makes the firewall look it up, and isolating a device deletes its neighbour entries (so a released device
      is unknown again until it talks to the box). The firewall's `neighbours`, asked for one inside
      address it does not hold, sends one probe (an ARP request, or an IPv6 neighbour solicitation, by a datagram
      the kernel must resolve first) on the network of that address and reads its table again for up to 1.5 s
      (`probed: true` in the answer). At most one probe per address a minute and ten a minute in all, never to
      an uplink or a routed address.

      A device that still does not answer (switched off, already isolated: its
      ARP is dropped, or one that ignores ARP) is not isolated, and the message says so first: *NOT isolated
      192.0.2.217: the rule could not act: its MAC is not known (no lease, not in the neighbour table, and it did
      not answer the firewall's ARP probe …)*; the firewall's line under it says the same. Find it by its address.

      Suricata can also write each alert's MACs into eve.json (`ethernet: yes`); swirlgate does not use that:
      the probe asks the device itself, and a frame's source MAC is no more trustworthy than an ARP answer.

    Each action's reason starts with the incident's id, so the Actions page and the audit trail tie it to the
    report. The firewall sends the urgent message about each action itself, with that reason. Whatever does
    not pass is listed in the report under *Suggested, not done*, with the reason; when a later look carries it
    out (the first verdict came in monitoring, the second look under defense acted), the end report lists it
    under *Done* only, at the time it was done.

4. **Refusals.** The firewall may still refuse (protected, the hourly limit, the lifetime, the cut-off). A
   refusal goes into the report and, when a person can act on it, into an urgent *NOT isolated …* message. A
   lifetime refusal is asked once more at the ceiling. Past the hourly limit the brain still asks (the firewall
   refuses before its root helper is involved, and that refusal is what names each device to you).

    An action of a
   rule or of a verdict refused for a
   reason that passes (the hourly limit, the cut-off) is tried again once it has passed, at the time the firewall
   names (journal `rule_retry_set due_in=…`), when its incident had new evidence in the 20
   minutes before the refusal (up to 3 times an hour, counted across restarts: the agent keeps its retries
   with the incident book, so one that came due while the agent was down runs at its first round); its messages
   say *the rule could not act: …*.

    A retry that is due when the mode no longer grants the tool (defense was left
   meanwhile, by quiet or by a person), when the target is already held by a running action, or when its incident
   has closed (also while the agent was down), is dropped; each drop is one journal line `rule_retry_dropped` with the
   reason (`quiet`, `not_listed`, `closed`, `running`). One due while a later limit refusal still stops the brain's
   actions waits for the time that refusal named.

    An incident keeps one retry: a rule's
   retry wins it over a verdict's, an isolate over a block, and a refusal that replaces another target's retry says so (`replaced`); at most 3
   retries an hour per incident and target while the slot holds it.

    A verdict's retry belongs to that verdict: a newer look at the incident
   supersedes it (no journal line; if the new verdict asks for the same action and it is refused again, a new retry is
   made, its tries counted on, at most 3 an hour for the same device), and one whose refusal is more than 15 minutes
   old when it comes due is dropped (`stale`): a verdict is never carried out long after it was given.

    The count runs
   for an hour from its first refusal, the firewall's own window: once its 3 retries are used, the next attempt is
   when that hour is over (or at the firewall's time, if later), only if the device sent new evidence after the last
   refusal, and the count starts again; so an attack that goes on through hours of a full limit is isolated in the
   round the limit frees.

    A rule that could not act for a
   reason that has passed looks again once on newer evidence; when that look ends without the rule acting (the model
   calls it a false alarm, the protected host is off the list), it waits for evidence newer than that look. A retry whose
   due time lies more than an hour ahead (the brain's own clock jumped back) is dropped (`clock`). A rule's retry is
   not the model's to undo. Any other refusal is not retried.

    A verdict that wanted a device isolated and did nothing because `isolate_device` was not granted, the device's
   MAC was not known, or the firewall refused for another reason, gets one new look when the incident has newer
   evidence and the reason is gone (granted, the MAC known, an hour later): journal `verdict_retry`; one that fails
   again for the same reason sends no second message (`verdict_still_not_done`).

5. **Staying.** While an incident of score 5 or more has had a new signal in the last 20 minutes (new evidence,
   see [The signals](#the-signals): a scan that stopped is not one, though it stays in the window for ten
   minutes), the brain renews defense every 15 minutes (reason *incident &lt;id&gt; still active*). Not for a
   tester's incident, a protected source's (defense could do nothing against it) or one whose evidence a person's (or
   the firewall's) mode change already decided about: those neither renew defense nor keep it from ending. The
   hour-long quiet clock of `monitoring` likewise does not count a tester's incident or one a person's decision holds. Before each renewal it asks the
   firewall for the mode: if you lowered it in the meantime, it does not raise it again.
6. **Leaving.** 20 minutes without one, it sets `monitoring` (reason *quiet for 20 minutes*): 20 minutes after
   the attack's last new evidence, not after its window emptied. If it stops
   renewing for any reason, the firewall's own clock ends defense after `defense_minutes`. **Leaving defense
   releases nothing**: running actions end on their own time. The brain ends one early only when a later look
   at the same incident says `false_alarm`, and only an action the model started.
7. **The report.** When defense is left, or an incident has had no new signal for an hour, the incident gets
   one final report on **Add-ons → Brain**: a title, a timeline, what was done, what is still open, what a
   person should do, and the suggestions that were not taken. The model writes it (20 calls and 5 minutes in all,
   no tool that acts; one model call that does not answer is given up after 3 minutes, and the record's report
   stands in); without a model the same sections are filled from the brain's record, without prose.

    The reports are written beside the watching, never in its way: an attack while they are written is seen as
   at any other time. When many incidents end together, the model writes the reports of **three** (those
   that acted first, then the highest scores) and the others come from the record at once; a report that
   waited 15 minutes for its turn comes from the record too. Its times are local (the brain's clock, as in the
   digest), never UTC.

    Each incident gets its report once: one written just before the agent restarts is not
   written again, and the ones a restart cut off go out at the agent's first round, as soon as the firewall says
   defense is over (not an hour later). The brain takes defense for over only on the firewall's word: right after
   its own raise the last heartbeat may still say the mode before it, so it asks the firewall; when the firewall
   cannot answer just then, defense goes on for the brain and nothing is reported until it can.

### When the model does not answer

There are two cases in which a rule acts without a model, when the model gave no verdict (none set, the
endpoint is down or refuses, the task failed or ran out of time, or the hourly triage limit was reached):

- **the fallback rule**, for an incident that has **both** `ids.severe` and `ids.spread` for the same inside
  host — a severe alert and a host spreading towards others (below);
- **the rule for attacks on protected hosts**, for an inside host that sent severe alerts at, or scanned, a
  host in `[actions] protected` (see [Testers and attacks on protected hosts](#testers-and-attacks-on-protected-hosts)).
  Without a verdict it does what it does with one, its reasons ending *; no model verdict*. One incident takes
  one of the two, never both: the fallback when it has both signals, else this rule; and once one has acted,
  the other does not follow when more signals arrive.

What happens is `[brain] fallback`, for both rules:

```toml
[brain]
fallback = "act"          # act (the default) | notify
```

- **`act`**: if the mode is below defense, the brain sets defense, reason *no model verdict; rule
  ids.severe+ids.spread* (if `may_enter` is below defense, it stops there). Then, if
  `isolate_device` is granted and the host's MAC is known (from the incident, its lease or the neighbour table), it isolates that
  host for **30 minutes** with the same reason. At most once per incident, and the same limits apply as to any
  action (the protected list, the hourly rate). A model that answers later does not repeat it and does not
  undo it.

    "Once" counts an attempt whose effect is in force (an isolation started, the device already isolated, a
  refusal that is final such as a declared tester); an attempt that something passing stopped (`may_enter` below
  defense, `isolate_device` not granted, the MAC not known, a person's release, another refusal of the raise) acts
  again when the incident has evidence newer than that attempt and the reason is gone (another refusal: an hour on),
  with no second message for the same reason.

- **`notify`**: no mode change beyond monitoring's usual one, no action: an urgent notification that *a
  person should isolate &lt;host&gt;* on the Actions page, with the host's address and, when its lease or the
  neighbour table knows it, its MAC (isolation is by MAC).

Either way, one urgent notification says which rule it was (*the rule ids.severe+ids.spread acted on
&lt;host&gt;*, *the protected-host rule isolated &lt;MAC&gt; (address &lt;host&gt;)* (or *the rule for attacks on protected hosts acted on &lt;host&gt;* when it could not), or, with `notify`, *rule
ids.severe+ids.spread, no model verdict: a person should isolate &lt;host&gt;* and *protected-host rule, no
model verdict: …*), what it did, that no model looked at it, and why: *no model
is set*, *the model did not answer* (its last probe failed, or it could not be reached), *the model refused*
(an HTTP error, such as a gateway with nothing loaded answering 503), *the model ran out of time*, or *the
model gave no usable answer*. A declared tester, or a protected host as the source, never takes either rule.

**A protected host as the source** (an address or MAC in `[actions] protected` that itself sends the attack): nothing
is ever done against it — no rule acts, a verdict's isolate or block is refused — and **defense is never raised on
its account** (nothing could be done there against it), nor renewed or kept from ending; a
verdict may raise `monitoring` for a closer look. Unlike a
tester's, its incident is told as usual, without a *NOT isolated … a person should* line. The firewall marks such a
source in its answers, so a host protected only by its MAC is known in every mode.

**One message per look.** When a rule acted for an incident before or while the model answered, the rule's urgent is
the message; the verdict that follows adds its words to the incident's report, not a second urgent (unless it did
something of its own, or something is left for a person).

**A model that is more lenient than no model.** The fallback rule is also the brain's insurance when there
is a verdict: one inside host with `ids.severe` and `ids.spread` is a real, urgent incident whose answer is the
30-minute isolation, and the model is told so (a name, a banner or "none of the targets is protected" is no
reason to hold back). If it still says `real` or `unclear` without an action the brain would carry out, the
fallback rule acts as it would without a model, under the same `[brain] fallback`, reason *rule
ids.severe+ids.spread; the verdict took no action*, and the notification says *The rule acted; the model said
…*. A `false_alarm` from the model is respected; testers, protected hosts and the limits hold as everywhere.

### Testers and attacks on protected hosts

Whether a test of your network is authorised is something you tell the brain; it never guesses it. A
host's name, a banner, a user agent, a DNS name or a line in the audit trail is a claim anyone can make
(a machine can call itself *authorised-scanner*), so the model is told to judge what a host does, not
what it is called. Two lists on **Firewall → Actions**, both configuration (staged, then applied):

```toml
[actions]
protected = ["192.0.2.10", "02:00:00:00:00:01"]   # the address: never blocked; the MAC: never isolated
testers = ["192.0.2.50"]                           # allowed to test: reported, never acted on
```

- **`testers`**: addresses, MAC addresses or prefixes of at most /24 (IPv6: /120) — hosts, not a network.
  Their alerts are still collected, triaged and reported, but the brain never blocks or isolates them: not on
  the model's word, not by the fallback rule, not by the rule below.

    A tester's incident also
  **never changes the mode**: not the closer look without a verdict (score 5 or more raised `management` to
  `monitoring`), not a verdict that asks for `monitoring` or `defense` (its report says *Mode: wanted …, not
  changed: … is a declared tester*), not the rule for protected hosts (it never acts for a tester, also when the
  tester scans a protected host); it does not renew a defense or keep one from ending, and it does not hold the
  hour-long quiet clock of `monitoring`. So you can scan your own network from a tester without the box going into
  `monitoring` or `defense` each time.

    It also sends **no notification** (at any severity, also when it scanned
  a protected host): its incidents and their reports are on the Brain page, and the daily digest says in one line
  which tester had how many incidents (the catch-up after an offline break does not count its activity as news).

    Another host is not affected: an attacker that acts at the same time as your test, or one that attacks the
  tester, is handled and told as usual. A tester listed by MAC is matched where that MAC is
now (its lease, a `[[host]]` reservation, the neighbour table), so a device that clones it is a tester too: list a
tester by MAC only on a network you trust.

    You can remove a tester as soon as the test is over, even while its
incident is still open: the evidence from while it was a tester stays a tester's (no rule acts on it later); only
what the host does after the agent saw the change counts. And what it does after that is acted on at once, as for any host: a new attack
inside the incident that is still open is looked at again right away. The same holds for a host taken off `[actions] protected`.

    A tester or a protected
host listed **by MAC** is recognised in every mode, `management` too (where the brain cannot read the leases): the
firewall marks such a source in its answers, and every rule checks that mark before it raises
the mode or acts. If the brain still could not tell (a firewall without the mark) and a rule raised defense, the
firewall's refusal of the isolate (*a declared tester* / *protected*) puts the mode straight back, with no message
for a tester (journal `rule_raise_put_back`), and the brain keeps what the firewall said for that incident.

    The brain does the same when its own check holds the isolate (it read the lease in defense and
found the tester or protected host there, so the firewall is never asked): the mode is put back, and no urgent goes
out for a tester (journal `spared_by_agent`). Failed SSH logins are marked too: the firewall marks a
`login.fail` row of a declared tester or protected host in its `events` answer, so a tester listed by MAC that fails
logins in `management` raises nothing at all.

    A tester you **add** takes effect for everything about the host — no
raise, no action, no message — including the evidence from before you added it (unlike a removal, above), from the
moment the agent learns the change: at its next heartbeat after **Changes → Apply** (the heartbeat carries the
configuration's stamp; up to one heartbeat, about 15 seconds). The same holds for a host added to `[actions]
protected` as a source: nothing is done against it and it never raises defense, but it is told as any incident is (a
warn) and may raise `monitoring`.

    When a protected source sends **severe IDS alerts** at another protected host,
or the model calls such an attack `real` with a severity of warn or more, you get one **urgent** per incident instead: it is on the protected list, so the brain will not act against it, and a person should
look at that device.

    A scan alone, or the model's `unclear` / `info`, keeps the model's own severity (a warn at most),
with the same sentence; the title shows the severity actually sent. Each new incident brings its own urgent: an
attacker that pauses for 15 quiet minutes and starts again is a new incident, so a pulsing protected source can send
one urgent per burst.

    A monitoring box that probes protected hosts on purpose (uptime checks) is better declared a
tester. A target taken off the list since the alert is named *protected when it was attacked*.

    And whatever raised defense for such a host — a verdict that proposed no
action, the rule for attacks on protected hosts, the fallback rule — the brain reads the host's lease as soon as the
raise is in (defense grants it) and puts the raise back when it finds a tester or a protected host there (nothing is done, a tester gets no message, a protected source is told as above — a warn, or the one urgent when
it attacks a protected host — and gets `monitoring`).

    The
raise goes back to the mode it came from as the firewall records it (never below a mode a person set in
the meantime). The message says what really happened (the same words when the firewall, not the brain, found the
tester or protected host): *put back to …*; *defense stays, another incident needs it* (another
attack holds defense); *&lt;mode&gt; stays, a person set it* (you set that mode meanwhile; the line names the mode that really runs); or *it could not be put back* (the
firewall refused the lowering or did not answer): then defense stays until you set the mode on **Add-ons → Brain** or
20 quiet minutes end it, and a protected source's message keeps its severity.

    Upgrade
the firewall together with the agent: with an older firewall (failed logins unmarked), or for evidence the
firewall does not mark (a CrowdSec ban together with a DNS burst, failed logins first read before you declared the
tester), a tester declared by MAC while the brain cannot read the leases (`management`) can still cause ONE raise of
the mode, put back within the round; the firewall's own "The brain is in defense mode" message has gone out by then.

    And a tester (or protected host) the agent learns of only
AFTER the brain raised the mode and acted on its evidence: what was done stays (the action runs until it ends, or
until you release it on **Firewall → Actions**), and the mode stays raised until the usual quiet lowers it; the
brain does nothing further against the host.

- **An attack on a protected host.** When an inside host sends exploit or scan signatures (`ids.severe`) at a
  host in `[actions] protected`, or scans one (`zeek.scan`), that is a real, urgent incident, and the answer is the reversible
  **30-minute isolation** of the attacking host. The model is told so. If it still says `real` or `unclear`
  without an action the brain would carry out, a rule acts for it: the brain raises the mode to defense (up
  to `may_enter`; if that is below defense, you get an urgent notification that a person should isolate the
  host, and nothing else happens until `may_enter` is raised and the host sends newer evidence: see [Who changes
  the mode](#who-changes-the-mode)), then isolates the host for 30 minutes, reason *rule: severe IDS alerts at
  a protected host* (for a scan: *rule: an inside scan of a protected host*; its MAC comes from its lease or, for a static address, the neighbour table). The notification and the incident's reports say *the rule for attacks on protected
  hosts acted; the model said …*.

    A `false_alarm` from the model is respected. The rule never acts against a
  declared tester or a protected host, and the limits of every action still hold. Like the fallback rule's,
  its action is not ended early by a later `false_alarm`: release it on **Firewall → Actions** if it was one.

    In a mode whose groups hold no `isolate` (`management`, and `monitoring` as the page proposes it) no verdict can
  isolate, so the rule does not wait for one: it acts as soon as the incident opens, before the model is asked
  (its message says *the mode is management, where a model verdict cannot isolate*), and the model's verdict
  follows.

    A protected host that joins an incident after its first look (a sweep that reaches it last, or
  severe alerts that turn to it) makes the rule act at the next round, as on a first look, also when a sweep of more than a thousand hosts reached it last.

    When a poll round has several incidents, the rule runs for all of them before the round's first model
  call, so a new attack's rule never waits behind the triage of an older incident. Where `isolate` is granted the model has its 45 seconds first (see
  [Incidents and verdicts](#incidents-and-verdicts)).

    A host protected **by its MAC** counts in every mode: the firewall itself tells the brain which attacked
  addresses are protected hosts now (from the lease, a `[[host]]` reservation, or the neighbour table for a static
  address; a device whose lease moved is protected at its new address), without handing over the MAC. An older
  agent matched a MAC entry through the leases, which a mode without `devices` cannot read, so with the
  guide's grants the rule never fired for such a host; an older firewall still behaves that way with a newer agent.

- **Without a model** the same rule holds: when the model gave no verdict for such an incident (none set,
  down, refusing, hung, or the hourly triage limit), the brain raises the mode to defense and isolates the host
  for 30 minutes, reason *rule: severe IDS alerts at a protected host; no model verdict* (or *rule: an inside
  scan of a protected host; no model verdict*), with the same exceptions and limits, at most once per
  incident. With `[brain] fallback = "notify"` it only sends the urgent *a person should isolate &lt;host&gt;*.
  A model that answers later does not repeat it and does not undo it, and a verdict for the same incident does
  not take the rule a second time.

The brain reads both lists from the firewall with its model settings (`brain_config`), about every ten
minutes and within a heartbeat (about 15 seconds) of every apply, and with them its own host (its address and the MACs the firewall holds for it).

The two lists also
hold at the firewall itself from the moment you apply them: it refuses the brain's `block_ip` against an
address or prefix in the protected list and its `isolate_device` against a MAC in it (rule `protected`: an address
entry does not stop an isolation, so list a device's MAC too), and it refuses a declared tester (rule `tester`: the
address, the MAC, or through its lease the other half of the same device), so a tester you declare just before a
test is safe at once, even from a brain that has not read the new list yet.

**Alerts from the brain's own address.** The brain itself sends no exploit traffic and scans nothing. When
the brain's own address is the source of a spreading pattern or a scan (`ids.spread`, `zeek.scan`), or the only
source of severe IDS alerts (`ids.severe` at named targets), the likeliest reading is another device
impersonating the brain (it has taken over the brain's address on the same network) or forging its address, to
make it act against itself.

The brain asks no model, acts on nothing and changes no mode: you get one urgent
notification and one report per incident, *the brain's own address is the source: impersonated or framed? a
person should look*, naming the MAC the firewall's neighbour table holds for that address when it is not the
brain's network card (if you do not know that device, isolate it on **Firewall → Actions**). The brain asks the
firewall for that MAC with its own `brain_host` tool, so the message names it whatever the mode's groups are
(`devices` is not needed) and also when the brain got its address from the firewall's DHCP (the lease names the
brain's own card; the neighbour table, who answers now).

A notification that
names such a MAC goes in the budget for hosts a person should isolate (see
[What it says back](#what-it-says-back)), so the 20 a noisy hour fills cannot swallow it; without one (a forged source only) it is an ordinary one. `swirlgate
doctor` on the firewall warns as well when the address answers from another MAC.

Other signals for its address
(a DNS burst, or alerts where the brain may be the one answered, such as `ids.many`) are triaged as usual, and the
model is told that this host is the brain itself.

### What you see on the phone

All through your [notification](notifications.md) channels, with `[brain]` in front of the title:

- the mode change to defense (urgent, from the firewall);
- **one urgent message per action**, from the firewall itself (`actions` class, and to a channel that wants only `brain` too; without `[brain]`): what was
  blocked or isolated, named as you find the device (*Isolated aa:b3:06:63:a0:c6 (address 192.0.2.180) for 30
  min*: a MAC with its address from the leases and static hosts, or an address with its MAC), until when, the
  brain's reason (it starts with the incident's id and says whether the model or which rule decided), and
  *Release it on the Actions page*. It does not count against the brain's notifications, and a channel never
  suppresses an urgent message, so a noisy hour cannot hold it back;
- **when an action the brain wanted was not taken**, an urgent message whose title and first line say so,
  before anything the model wrote: *NOT isolated aa:b3:06:63:a0:c6 (address 192.0.2.180): the firewall refused it
  (limit) — a person should isolate it*. It comes for a refusal you can act on (the hourly limit, the lifetime,
  the cut-off, the engine, the tool not granted in defense), not for a
  protected host or a declared tester, and not for a first verdict in monitoring that the second look under
  defense carries out.

    A `real`, `urgent` verdict of which nothing was done (no action of its own, no rule's) always
  leads with what it wanted and why it was not done, for whatever reason (a target the incident never saw, for
  example), never with the model's "isolate it".

    When the mode stays below defense after a `real`, `urgent` verdict (with `may_enter =
  "monitoring"`, the shadow mode, or when the firewall refused defense) no second look comes, and you get *NOT
  isolated … : the mode is monitoring, where the brain may not act — a person should isolate it* first; the model's
  own words follow, marked as its assessment (*a suggestion: only a "Done:" line is done*), so its "isolate it"
  never reads as a thing that happened.

    A `real`, `urgent` verdict that proposed no action at all leads the same
  way (*NOT isolated 192.0.2.180: the mode is monitoring, where the brain may not act — …*, or in defense *… the
  brain's verdict proposed no action — …*), so in the shadow mode every urgent incident says what a person should
  do.

    When the action it asks for is **already done** (the rule isolated the device a moment before, or an action
  of the same incident still runs), the message says *Done: isolated … (action N), by the rule, before this
  verdict* instead, never *NOT isolated*.

    It goes in the budget for hosts a person should isolate (see
  [What it says back](#what-it-says-back)), **once an hour per device**, under any of its names, counted since an
  action on the device last ended (a release or its own end; only the end counts: while an
  isolation of its MAC holds the device, nothing is sent, so the start of your own isolation is never "news"; a block
  of its address does not hold it): a second verdict about a device already named since then sends no message (its report still has the verdict).

    The agent keeps the
  same rule per incident itself, whatever form the device was named in (its MAC or its address): one *NOT isolated*
  message per incident unless something new happened since (a newer alert or scan from it, a device the first
  message did not name, or another reason a person can act on, such as the hourly limit); in shadow mode with the model slow, the rule's message at once is that one, and the late
  verdict's goes to its report only;

- one urgent message when the fallback rule acted, or could not (*the rule ids.severe+ids.spread acted on
  &lt;host&gt;*, or, when it could not, *NOT isolated … — a person should isolate it* first);
- the verdict's urgent message, when the rule for attacks on protected hosts acted, or could not (*the rule
  for attacks on protected hosts acted; the model said …*); without a verdict, its own urgent message (*the rule
  for attacks on protected hosts acted on &lt;host&gt;*, *No model looked at this: …*). When it could not act
  because defense was refused (shadow mode), either message leads with *NOT isolated &lt;MAC&gt; (address …): the
  mode is management, where the brain may not act — a person should isolate it*;
- with `fallback = "notify"`, instead of either rule's action: *rule ids.severe+ids.spread, no model verdict: a
  person should isolate &lt;host&gt;* or *protected-host rule, no model verdict: a person should isolate
  &lt;host&gt;*, with its address and MAC;
- a warning *released: it was a false alarm* when the brain ended an action early;
- the mode change back to monitoring (warn);
- when the brain's own messages reach their hourly limit, one warning from the firewall: *Brain
  notifications are being held back*. The rules' messages above and every action's message still come.

The rules' messages (*… acted on*, *… a person should isolate*) are tied to the action they started, or to the
host they name, and have a budget of their own (see [What it says back](#what-it-says-back)).

### How to undo it

- **One action:** **Firewall → Actions**, *Release*. It takes effect at once. The brain learns it at its next
  poll round (it reads the timed actions whenever it believes one of its own still runs): the incident's
  record and its end report say *released by a person*, and the brain does not start that action again for the
  same incident while it would have run (a later verdict that asks for it gets *Suggested, not done: a person
  released it*). The rules respect it the same way.
- **The mode:** **Add-ons → Brain**, set `monitoring` or `management` with a reason. An admin has no limit.
- **For good:** untick `block` and `isolate` in the defense row of the grants (then *Apply*), set
  `may_enter = "monitoring"` so a person decides about defense, or `fallback = "notify"` to keep the rules
  from acting when no model gave a verdict and for the fallback rule's insurance (the rule for attacks on
  protected hosts still acts on a model's `real` or `unclear` verdict; `may_enter` is what stops that).

## Known limits in 0.0.60

What this version does not do, or does in a way you may not expect. Each is described in full in the section named.

- **Failed logins alone in `management` are not isolated.** The model sees no MACs there, so an incident of failed
  SSH logins alone is raised to defense by its verdict but not isolated: the message asks a person to isolate the
  device. Alerts get the second look in defense and are isolated
  ([What the brain does in an attack](#what-the-brain-does-in-an-attack-in-order)).
- **`management` reacts later than the other modes.** It polls every `poll_management` seconds (30 by default) and
  acts only once a verdict or a rule has raised the mode.
- **Small firewall clock steps are not followed.** A step of the firewall's clock up to about 2.5 seconds is not
  noticed, so a decision of yours made within 2.5 seconds of an attack's evidence may be overridden by that
  evidence. Keep NTP on the firewall ([How a direct-link brain keeps its clock](#how-a-direct-link-brain-keeps-its-clock)).
- **A slow scan is not caught.** A scan that never reaches the scan signal's own threshold (10 hosts, or 50 ports of
  one host, in 10 minutes, mostly unanswered) raises nothing, and nothing is counted for a host after its incident
  has closed ([Who changes the mode](#who-changes-the-mode)).
- **An attacker that never stops is isolated again every 30 minutes, not for longer.** With the default 30-minute
  action, each isolation ends and the next one starts within about a minute, as a new incident with a new message.
  Lengthening the action across incidents is not in this version ([The limits](#the-limits)).
- **A `lan` link can be silenced or impersonated** by any device on that network. A device on the direct-link cable
  that alone answers for the brain's address looks like the brain when the firewall learns its MAC: pair again if
  anyone else can reach that cable ([What a `lan` link cannot protect](#what-a-lan-link-cannot-protect)).
- **Isolation cuts only what passes the box.** Two devices behind one port of the box (a switch or an access point)
  talk to each other without the box; on a network of a single port, an isolated device's ARP to the box is not
  dropped (on bridges it is). See the [firewall guide](firewall.md).
- **Notifications go out once a minute**, when the sender runs, so an urgent message can wait up to about a minute.
- **Below defense, one raise can come before the brain sees whose evidence it is.** The firewall tells the brain
  which isolation emptied an address only in its neighbour table (`devices`; the page proposes it for `monitoring`
  and `defense`, not for `management`). In a mode that cannot read the table, when you isolated a device and another
  device holds its address, the brain may raise the mode to defense once on the old evidence; in defense it reads
  the table and does nothing against the new device.
- **Only 4 entries into defense an hour are told.** The firewall announces at most 4 entries into defense in an hour;
  later ones are in the audit trail (`brain.mode`) only, and nothing in the fourth message says so.
- **The fallback rule without a model needs a severe alert and a spreading pattern.** It acts on `ids.severe`
  together with `ids.spread` only: a later scan alone from the same host does not make it act (the rule for attacks
  on protected hosts still covers a scan of a protected host).
- **Upgrade the firewall with the brain.** Several rules need a current firewall (alert and scan times, the marks
  for testers and protected hosts listed by MAC). With an older firewall the brain falls back to weaker checks, as
  the sections above say.


## Hardening the brain

The brain is a target. Whoever is already inside will try to silence it or steer it before anything
else, and the brain box holds the one credential the firewall gives it. Everything the firewall enforces
(see [What it never can](#what-it-never-can)) still holds against a brain that was taken over, but a
well-kept brain box is one that is hard to take over in the first place. The agent checks its own box:

```
sudo swirlagent doctor           # --json for the same as JSON
```

It prints one line per check — **OK**, **WARN**, **FAIL** or **SKIP** — with the fix for anything that
is not OK, and exits **0** (all fine), **1** (a warning) or **2** (a failure). In plain words:

| Check | It is fine when |
|---|---|
| `pairing` | the box is paired, the token file is readable by the agent's own user only, and the firewall still shows the key you compared when you paired |
| `channel` | the firewall answers a heartbeat now |
| `unit` | the agent runs, in its sandbox, and may reach the firewall and its model and nothing else |
| `listen` | nothing on the box listens on the network except SSH. The usual find is a model server listening on every address: bind it to `127.0.0.1`; systemd-resolved's LLMNR port (5355) is switched off with `LLMNR=no` in `resolved.conf` |
| `routes` | on a direct link, the firewall is the box's only way out: no Wi-Fi, no second cable with an address |
| `ssh` | there is no SSH server, or it takes keys only and no root login |
| `sudo` | no account may use sudo without a password |
| `updates` | security updates install by themselves, and a package source has answered within the last 14 days (on a direct link: through the firewall's update proxy) |
| `agent-updates` | new `swirlagent` versions install by themselves from the package source that offers it |
| `disk` | the disk is encrypted: the pairing token is on it |
| `model` | the model answered the agent's own last probe (an endpoint that lists no model counts as not answering; one that answers but does not list the configured name is a warning), and it is on this box or on your network (outside your network is a warning, in the same words as the firewall's `brain-model` check). The doctor reads what the agent saw; it never calls the model itself |
| `clock` | this box's clock is within a minute of the firewall's |

`swirlagent-doctor.timer` runs it as root about a minute after the agent starts (the timer adds up to five
minutes of random delay, so allow six) and then every 6 hours, and keeps the
result in `/var/lib/swirlagent/doctor.json`; the next [checkup](#the-first-checkup) reports every warning and
failure in it as a finding `brain.<check>`, so you hear about the brain box the same way as about the
firewall. The agent's own sandbox cannot look at any of this, which is why a separate root unit does.

The first checkup after pairing runs seconds after the agent starts, before the first doctor run, so it has
nothing from the doctor yet; the first doctor run's findings arrive with the checkup after it. A result left
by a `sudo swirlagent doctor` you ran **before** pairing is deleted by `pair` (and a result older than the
pairing is never read), so it cannot report a box that is paired and running as unpaired.

A result more than 15 minutes old (the checkup right after a restart reads the last timer run, up to six hours
back) is listed with its time, "(as of HH:MM UTC)", and is never what the model puts under "Do this first":
it may have been fixed since; the next doctor run says.
Each check is described in the [agent doctor reference](../reference/agent-doctor.md).

What the update proxy does and does not close: with the default configuration the brain has no tunnel
anywhere, only plain HTTP GET and HEAD to the listed mirrors, where the proxy sees every URL and forwards to
the URL's host alone (a different `Host:` header got the URL's host's answer in a test).

Each name you put in `update_https_hosts` opens an HTTPS tunnel the
firewall cannot look into; a brain that is no longer yours could use one behind a shared CDN to reach that
CDN's other tenants (domain fronting), and one behind a reverse proxy shared with other services to reach every
site of that proxy. That is why the list starts empty: put only a registry there that you trust and that is
neither behind a shared CDN nor behind a reverse proxy shared with other services.

Inside your networks the proxy reaches nothing unless you opt a name in (`update_inside_hosts`, above). This box's
own firewall also resets any connection squid makes to one of the box's own addresses on port 80 or 443 (a DHCP
or PPPoE address included), and without an opt-in to any inside address there, so
even an answer that changes between squid's check and its connection (DNS rebinding) reaches nothing. With an
opt-in that kernel rule cannot tell names apart and is left out: squid's own check stands alone. squid resolves a
name once for its check and keeps the answer at least a minute, and the connection uses the same answer, so the
gap is an answer that expires in the instant between the two; an opted-in name is trusted with its own DNS.

What confines the proxy on the firewall: its systemd unit, not AppArmor. Debian ships squid's AppArmor profile
disabled, and for a path the program does not run under (`/usr/sbin/squid` is a link to `squid-gnutls`), so
squid runs unconfined by AppArmor. `swirlgate-brain-proxy.service` runs it as the `proxy` user with no
capabilities at all, `NoNewPrivileges`, a read-only system (`ProtectSystem=strict`, `ProtectHome`,
`PrivateTmp`), the kernel's tunables, modules and control groups out of reach, only network and local sockets
(`RestrictAddressFamilies`), no SUID/SGID, no new namespaces, a fixed personality and the native system call
set only. `systemd-analyze security swirlgate-brain-proxy` shows it.

Beyond the checks: keep the brain box for this job only, close to the firewall and without a desktop
session that anyone uses, and fill in `[actions] protected` before you tick `block` or `isolate`.

On a `lan` link the brain is one host among others, and any of them can try to frame or impersonate it: take
over its address on that network (ARP spoofing), forge traffic in its name, or simply poison its route to the
firewall so that its heartbeats stop. The firewall never isolates the brain's own host, so framing cannot turn
the brain against itself, and it does not protect a device merely because it answers for the brain's address:
on Firewall → Actions you can still isolate whoever took it over. But a device that silences the brain's
connection can still make it *silent* (you get the urgent notification, and nothing defends meanwhile). A
direct link removes this whole class: nothing else is on that cable.

## What is kept where

On the **firewall**:

| What | Where |
|---|---|
| The link, the grants, the limits and the model's address | `[brain]`, `[brain.grants]`, `[brain.model]` in `swirlgate.toml`: no secret in it |
| The model's API key | `/etc/swirlgate/brain-model.secret`, readable by root and the console |
| The update proxy's config (direct link, `updates = true`) | `/run/swirlgate/brain-proxy.conf`, rendered at apply; squid's own `/etc/squid` is never read |
| The pairing (the token's hash), the mode, online or offline, the last heartbeat | the console's database |
| The brain's reports (the newest 200) | the console's database, shown on **Add-ons → Brain** |
| Its timed actions | the actions ledger in the console's database, and the kernel's sets while they run |
| Everything it did and was refused | the audit trail, actor `brain:<name>` |

On the **brain** (`/etc/swirlagent` is `root:swirlagent 0750`, `/var/lib/swirlagent` is the agent's own):

| What | Where |
|---|---|
| The firewall's address, the pinned key, the brain's name | `/etc/swirlagent/pairing.json` (`root:swirlagent 0640`) |
| The brain's token | `/etc/swirlagent/token` (`swirlagent 0400`) |
| The unit's address allow-list | `/etc/systemd/system/swirlagent.service.d/10-addresses.conf` |
| The last heartbeat and the firewall's mode, for `swirlagent status`; the agent's last model probe and the firewall's incident counters | `/var/lib/swirlagent/state.json` |
| A key pin that replaced an old certificate pin | `/var/lib/swirlagent/pin.json` |
| The last checkup (codes, severities, titles) | `/var/lib/swirlagent/checkup.json` |
| The last doctor run | `/var/lib/swirlagent/doctor.json` |
| Incidents of the last seven days (their shape, no text) and defense's clock (when it began, when it was last renewed) | `/var/lib/swirlagent/incidents.json` |
| The incidents whose final report was written (their ids, the last 200) | `/var/lib/swirlagent/reports-written.json` |
| One line per model run (no prompt, no answer) | `/var/lib/swirlagent/runs.jsonl` |
| The day of the last digest, and the online period of the last catch-up | `/var/lib/swirlagent/digest.json` |
| The model's address for the allow-list (one word) | `/var/lib/swirlagent/allow-request` |
| Whether apt goes through the firewall's update proxy (one word: `off` or the port) | `/var/lib/swirlagent/apt-request` |
| apt's proxy through the firewall | `/etc/apt/apt.conf.d/80swirlagent-proxy` |
| The package source new swirlagent versions come from | `/etc/apt/apt.conf.d/52swirlagent-unattended-upgrades` |
| The model's API key | the agent's memory only |

The agent's log is the journal (`journalctl -u swirlagent`): one line per event, never a secret.

## Removing it

**On the firewall**, **Unpair** on Add-ons → Brain (an admin) deletes the pairing: the token dies with it,
and the page offers a new code. It is audited (`brain.unpair`) and notified. The reports and the audit rows
stay as history; timed actions the brain started run out on their own time. To remove the link as well,
delete `[brain]` (and the network and zone of a direct link) and apply.

**On the brain**, `sudo swirlagent unpair` stops and disables the agent, stops its doctor timer and its two
watcher units (`swirlagent-allow.path`, `swirlagent-apt.path`), and deletes the pairing, the token, the
allow-list (and its drop-in directory, once empty), a replaced key pin, the last heartbeat (`state.json`), apt's
proxy file and its request word, the model's allow-list word (`allow-request`), the incident book
(`incidents.json`) and its list of written reports (`reports-written.json`), the model runs' lines (`runs.jsonl`) and the remembered checkup and doctor results: all of that
belongs to the pairing that is gone, and the next pairing starts with none of it (its first incident id still
continues from the firewall's). The digest's day (`digest.json`) stays.

`sudo apt remove
swirlagent` also removes apt's proxy file and swirlagent's upgrade origin; `sudo apt purge swirlagent` removes
the package, `/etc/swirlagent`, `/var/lib/swirlagent`, the `swirlagent` user and, when nobody is in it, the
`swirlagent` group. A person you added to the group (to read `swirlagent status` without `sudo`) keeps it: the
purge says so and leaves it, and `sudo delgroup swirlagent` removes it.

**On the firewall**, squid stays installed and Debian's `squid.service` stays masked when the brain goes:
with `[brain]` gone the proxy's file is not rendered and its unit stays down. Removing swirlgate leaves the
mask too: unmasked, Debian's squid would come up with its own configuration.

Keep in mind:

- A pairing code is as good as the person looking at the screen. Make it when you are about to type
  it.
- A viewer account sees the state of the pairing, never a code, and cannot unpair.
- Re-pairing replaces the credential: it is also how the agent learns a new console key (a renewed
  certificate with the same key needs nothing).

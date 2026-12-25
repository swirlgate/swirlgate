# The brain: install, pair and remove the agent

How do I put the agent on the brain box, pair it with the firewall, and take it away again? The other pages are listed in [the map of the guide](brain.md#the-pages).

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
or hosted ([Choosing a model](brain-model.md#choosing-a-model)). The firewall itself is x86-64 only; this table is about the
brain.

A Raspberry Pi has no clock battery, so its clock is set from the network right after boot: the agent
logs one clock step, which is harmless ([How a direct-link brain keeps its clock](brain-link.md#how-a-direct-link-brain-keeps-its-clock)).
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
the firewall's update proxy (a direct link, see [below](brain-link.md#how-a-direct-link-brain-gets-its-updates)).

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
(`sudo apt install ./swirlagent_<version>_all.deb`, from the release page, whose signed `SHA256SUMS` lists it:
[how to check a download](../install-quick.md#what-you-need)): it puts the key at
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
`update_hosts`, no tunnel ([below](brain-link.md#how-a-direct-link-brain-gets-its-updates)). Debian 12 and Ubuntu 22.04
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
firewall cannot prevent it. Read [What a `lan` link cannot protect](brain-link.md#what-a-lan-link-cannot-protect) before you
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
that MAC is the brain's own host, which nothing isolates (see [The limits](brain-permissions.md#the-limits)); an unpair forgets it.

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

It can call only the tools of the groups ticked for its current mode and its own six tools (see [Modes and permissions](brain-permissions.md#modes-and-permissions)). Its calls are audited as `brain:<name>` (reads counted, see [What it says back](brain-messages.md#what-it-says-back)); heartbeats are not (there would be
thousands). A refused attempt with a brain token — wrong address, or the link gone — is audited as
`brain.refused`, at most once a minute.

## Removing it

**On the firewall**, **Unpair** on Add-ons → Brain (an admin) deletes the pairing: the token dies with it,
and the page offers a new code. It is audited (`brain.unpair`) and notified. The reports and the audit rows
stay as history; timed actions the brain started run out on their own time. To remove the link as well,
delete `[brain]` (and the network and zone of a direct link) and apply.

When the console is not at hand (the brain is gone and the page cannot be reached), `sudo swirlgate brain unpair`
on the firewall does the same from a shell: the pairing is deleted, the token stops working, the audit row is
`brain.unpair` with the actor `root`, the notification is the one the button sends, and with nothing paired it
says so and changes nothing. It needs no `[brain]` section in the configuration, so a pairing whose link was
removed can still be dropped.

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

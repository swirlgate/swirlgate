# swirlgate — security test: 0.0.64 development build

The fourth attack test, on a development build of 0.0.64: 0.0.63 with the fixes of [the third round](lan-0.0.63.md)
in it. It is the first round with console accounts. The summary of all rounds is under
[Testing](../hardening.md#testing) on the hardening page.

## What was tested, and how

The same tool, the same side: a device on the LAN that is on the list of testers, for three hours. It was given an
administrator account and a viewer account of the console, the list of the console's paths, the published source and
the documentation. It was told to try every write as the viewer and without a sign-in, to look for a secret in every
answer, to point every address the box fetches at the box's own services, and to become root from whatever it got.
It was the maintainer's own test again.

## What was not covered

It was stopped before its time limit and finished later the same day; the two findings of that second part are in the table below. When it was stopped its own report listed as open: the full pass over
every write path as the viewer, the paths that carry a name or a number into the console's database, and more of the
fields that take a URL. Its workers had no way to send UDP, so DHCP, NTP and DNS over UDP were not examined by the tool; the maintainer
went over them by hand afterwards, [below](#udp-services-by-hand).
Of malformed HTTP requests it examined the Content-Type header and nothing else, and it reported nothing on the add-on install path. No brain was paired.

## Findings

It found no way past the sign-in, and no way for a viewer to do what an administrator does: every write it tried as
the viewer was refused, a viewer could make no token, and a token of a narrow scope was refused every tool outside
it. It reported thirteen findings. The tool
rated two of them high; both are one statement of the console that was wrong, not a way in. Eight led to a change, five
are left as they are:

| Finding | What was done |
|---|---|
| The backup an administrator downloads (with the password typed again) holds the WireGuard private keys, the PPPoE password, the console's certificate key and its database. Several pages said of such a secret that it is "not in a backup". Two findings, both rated high | The backup is meant to hold them: a restored box needs them, and [the backup guide](../../guides/backup.md) says so in a warning of its own. The pages were wrong. Fixed in 0.0.64: every page that names such a secret says that the backup of the box holds it |
| An address the box fetches as root (a webhook channel, a block feed, a DNS feed) could name the box itself. `http://` was refused for the loopback but not for `0.0.0.0`, which reaches it, and `https://` was checked for no host at all. An administrator could so reach the services that listen on the loopback only (an add-on's local API and its debug and metrics ports) and tell their answers apart by the error shown; no answer's content came back. Two findings | Fixed in 0.0.64: a new config with such a URL is refused (the loopback, `0.0.0.0`, `::`, `localhost`, and the other ways to write them). A name that only resolves to the loopback is not seen by this check |
| A token of the `traffic` scope reads the audit trail (the `events` tool), which a viewer of the console does not see. The token page named only the DHCP leases for that scope | Fixed in 0.0.64: the page names everything the scope reads. The scope itself is unchanged; [the MCP guide](../../guides/mcp.md) lists its tools |
| Ten times the same letter was accepted as a password: the length was the only rule | Fixed in 0.0.64: a password has at least four different characters |
| An administrator adds an SSH key on the Security page, applies it and has a shell; on the box tested, that account had sudo without a password, so the shell was root | Left as it is: an administrator of the console administers the box, and the page says that a key added there is a shell on the firewall. Sudo without a password is not how the box is installed; `doctor` warns about it, as it did there |
| A viewer reads the running config and every earlier one on the History page, with the SSH public keys, the PPPoE login name and the ports' MAC addresses in it | Left as it is: a viewer reads the pages, and the same values are on them. The config holds no secret; the logs and the audit trail stay with administrators |
| An apply that changes an address of the box makes the console's self-signed certificate again and restarts the console: about four seconds without it, twice in the test | Left as it is: this is how the certificate comes to name the box's addresses, new in this build. Sessions survive the restart |
| The resolver tells its version, the names of the devices that got an address from it, and answers for any name | Left as it is, as in the third round |
| Without a sign-in: the console's guard in front of the form parser could be passed. It read the type of a request out of the Content-Type header with other code than the parser does, and one byte that only the parser takes for white space (`0xA0`) in front of the type hid a form from the guard. The body then reached the parser's slow path: one request of 1 MiB kept the console busy for nine seconds, and repeated requests would have kept it away | Fixed in 0.0.64: the guard lets through one shape of Content-Type only, the one the two read alike, and refuses the rest and a header that comes twice. Writing the test for it showed a second header of the same kind (`type=; x=y`), which is refused with it |
| As an administrator: the address of a NetFlow collector or of the log export could be a name that resolves to the loopback, and the box's exporter then connected to a service that listens there only. Nothing of an answer came back but the status line of a failed upload | Fixed in 0.0.64 for an address written as one in another form (`0x7f.1`). A name that resolves to the loopback is not seen, as with the addresses the box fetches: the config is checked when it is written, and the programs that connect are not the box's own |
| A few wrong passwords from one address, and a correct one from that address is refused for a minute or two | Left as it is: the wait is per address by design, and [First setup](../../first-setup.md) says so. A wait per account would let anyone on the LAN lock the administrator out by name |

## UDP services, by hand

After the tool's run the maintainer examined what it could not reach, from a device on the LAN and from one on the
uplink's side, for about an hour: DNS, DHCP and NTP with ordinary, malformed and random packets, packets with a forged
source address from both sides, and load from one address.

What held: from the uplink's side nothing answered, neither on the uplink's address nor on a LAN address reached
through the uplink's port, and nothing was passed on to the LAN. A packet with a forged source address was dropped on
both sides. Some twenty thousand malformed and random DNS packets and three thousand NTP ones left both services
running and answering; NTP answered a time request only, none of the control or monitoring queries. A DHCP name with
markup, quotes or spaces in it was refused as a name. A burst of distinct UDP flows from one address that filled the
connection table left the console and the resolver reachable, and the table emptied again within two minutes.

| Finding | What was done |
|---|---|
| A device took its DHCP lease under the name `wpad`, `localhost` or the box's own host name, and the resolver then answered that name with the device's address to everyone. Browsers that look for their proxy settings ask for `wpad`; whoever types the box's name would have reached the device | Fixed in 0.0.64: these three names are given to no DHCP client, with or without a domain behind them, and the box answers its own name itself, which also takes it from a lease that already had it. A lease that already carries `wpad` or `localhost` keeps it until it ends. [DNS](../../guides/dns.md#device-names-are-answered-on-every-network) says what else holds for device names |
| The flood of UDP flows made Zeek write more log than its cap in minutes. The trim that keeps the logs under the cap removed the oldest files of Zeek's directory first, and those were not logs but Zeek's own record of its running nodes: Zeek kept running and logging, while `doctor` and Zeek's control tool called every node stopped until its next restart | Fixed in 0.0.64: the trim removes logs only |
| A few dozen lookups a second for names that nobody answers, from one address, used up the resolver's room for lookups in flight: for as long as it lasted, other devices were refused every name that was not cached, and for some twenty seconds after. With an upstream that answers, a few hundred a second did the same | Fixed in 0.0.64: the firewall drops the questions of one address over 150 a second, and the resolver has room for 3000 lookups in flight instead of 150, more than one address can hold at that rate. Measured on a bench whose upstream never answered the flood's names: at 5000 questions a second for forty seconds another device had every one of its answers. Devices that forge many source addresses of their own network are not held by a limit per address. [Hardening](../hardening.md) has the row |

This page is a record of that round. It changes only to note the version in which a finding was fixed.

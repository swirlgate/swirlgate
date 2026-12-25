# swirlgate — security test: 0.0.63

The third attack test, on 0.0.63 as released, from inside the LAN. The summary of all rounds is under
[Testing](../hardening.md#testing) on the hardening page; the earlier rounds are on their own pages
([0.0.60](lan-0.0.60.md), [0.0.61](lan-0.0.61.md)).

## What was tested, and how

The same tool, the same side: a device on the LAN that is on the list of testers, this time with six hours and four
language-model endpoints at work together under one planner, three of them hosted and one local. New in this round:
the workers were told to read the published source and the documentation first and to try on the box what they found
there. It was the maintainer's own test again.

## What was not covered

It ran into its time limit, and it had no console account: what is behind the sign-in was not examined. Its own
report lists as open, among others, DHCP, NTP and UPnP over UDP, DNS over UDP at the level of single messages,
malformed HTTP requests, the add-on install path and the PPPoE units. The brain's agent was read as source and tried
in a copy on the tester's side; no brain box was attacked.

## Findings

It found no way past the sign-in, no command execution, no file read and no way to become root from the network.
It reported eleven findings, none of them rated high. Seven led to a change, four are left as they are:

| Finding | What was done |
|---|---|
| On a brain box, the agent's state directory belongs to the agent's own user, and root writes there too (`sudo swirlagent checkup`, the doctor's hourly run). Root wrote through a temporary file with a known name: whoever had the agent's user could put a link there and have root overwrite a file of their choosing, and after `checkup` own it. Two findings (the checkup file, the doctor's report); it needs code running as the agent's user first, and was shown in a copy, not on a box | Fixed in 0.0.64: every file the agent keeps is written to a new file under a name nobody can know beforehand, never through a link, and gets its owner by its descriptor; the run log is not appended through a link either |
| The self-signed certificate made at install could sign other certificates (`CA:TRUE`): whoever trusted it to reach the console also trusted its key for any other name. Its only name is the box's host name, so a client that checks names does not accept it under the box's address | Fixed in 0.0.64: the self-signed certificate is a server's certificate only (`CA:FALSE`, key usage for signing a handshake, server authentication) and names the host name and the addresses the config gives the box, so a client that trusts it accepts it under them. A box that already has a certificate gets a new one from the same key after the upgrade ([The self-signed certificate](../../guides/certificate.md#the-self-signed-certificate)) |
| One device could keep every other device from an answer over DNS/TCP: dnsmasq has twenty processes for TCP, and twenty connections that each send half a question held all of them. Answers over UDP, which is what devices use, were not affected | Fixed in 0.0.64: the firewall refuses a TCP connection to the resolver from an address that already holds 16, and dnsmasq has 128. The row is in [the table in In place: root helper and sandboxes](../hardening.md#in-place-root-helper-and-sandboxes). Eight addresses together still take them all |
| The wait after wrong passwords could be lost: with the table of waiting addresses full (512) and every one of them on a longer wait, the address that had just filled its burst was the one forgotten, and its next try was looked at at once. Shown in the code, not on the box: it needs 512 other addresses that are waiting | Fixed in 0.0.64: the row just written is never the one that goes |
| A file under `/static` could be asked for in thousands of one-byte ranges in a single request, before sign-in: 3,000 ranges cost the console 1.9 s and an answer eleven times the request, and 16 such requests at once made the first page after them take 3 s. Every request was still answered | Fixed in 0.0.64: a request that asks for more than one range is answered with the whole file |
| The same kind of answer, in several parts, declared a length one byte short of what was sent | Gone with the fix above: the console no longer sends an answer in several parts |
| The list of DNS queries per client (`dns_queries`, with `[dns] log_queries`) left out a name with a space in it and a name longer than 253 characters in the log, so a device asking only such names was not on the list. The journal itself had every line | Fixed in 0.0.64: such names are counted for the client that asked, and a query line of a shape the reader does not know is counted as `unread` instead of dropped |
| Five connections held before the SSH sign-in, and the sixth from the same address is refused | Left as it is: this is the limit of 0.0.61 at work (`PerSourceMaxStartups 5`), and it refuses only the address that holds them |
| A device on the LAN can ask the resolver what it has in its cache, and for the names of the devices that got an address from it | Left as it is: answering names of the LAN to the LAN is what the resolver is for; a network that should not see them belongs in a zone of its own |
| The resolver tells its version (`version.bind`) to whoever asks | Left as it is: it is Debian's dnsmasq at Debian's version, which is public, and dnsmasq has no setting for it |

This page is a record of that round. It changes only to note the version in which a finding was fixed.

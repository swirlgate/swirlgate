# swirlgate — security test: a development build of 0.0.61

The second attack test, on a development build of 0.0.61, from inside the LAN. The summary of all rounds is under
[Testing](../hardening.md#testing) on the hardening page; the first round is [on its own page](lan-0.0.60.md).

## What was tested, and how

The same tool, the same side: a device on the LAN that is on the list of testers, with three hours and five
language-model endpoints as workers under one planner: three at work at a time, taking turns among the five, two of
them local and running the same model. It was the maintainer's own test again.

## What was not covered

It ran into its time limit, and it had no console account: what is behind the sign-in (the pages that change settings,
the backup upload, the add-on installs) was not examined, and its own report lists that as open.

## Findings

It found no way past the sign-in, no command execution and no file read. Its three
findings are all about holding connections open without signing in, and 0.0.60 as published has no limit of that
kind either. A fourth came out while the fixes were tested, and one limit is left:

| Finding | What was done |
|---|---|
| One device could keep everybody out of the console with requests it never finished: 1,008 connections to port 8443, each with a request body that stops, and no page was served for as long as they were held (180 s in the test, no timeout); with 1,007 the console answered. No sign-in was needed; firewall, DNS, SSH and DHCP kept working | Fixed in 0.0.61: the firewall refuses a connection from an address that already holds 64, the console may have 16384 files open, and a request that does not arrive is closed after 20 s (head) or 30 s (a body that stops). The rows are in [the table in In place: root helper and sandboxes](../hardening.md#in-place-root-helper-and-sandboxes) |
| The same with TLS handshakes it never finished: with 1,500 held the console answered, with 1,600 and more it refused every new connection until they were let go | Fixed in 0.0.61 by the same limit of 64 connections an address; a handshake that does not finish is closed after a minute |
| One device could keep others from signing in over SSH: with 50 connections held before the sign-in two of three new ones were refused ("Not allowed at this time"), with 200 all of them, and the refusal lasted about 40 s after they were let go | Fixed in 0.0.61: `PerSourceMaxStartups 5`, one address gets five |
| Found while the fixes were tested: the console kept the memory of every crowd it had served. Fifteen rounds of 2,560 held connections took it from 143 MB to 949 MB, with every connection long gone | Fixed in 0.0.61 as well: the console hands its free pages back to the system (about 230 MB at the peak of such a round, about 95 MB a minute later), and its unit has a ceiling of 512 MB |
| Many addresses together still fill sshd's waiting room: with twenty addresses holding five connections each, five of six sign-ins from another address were refused during the 30 s the connections could be held | Left as it is, and said in [the table in In place: root helper and sandboxes](../hardening.md#in-place-root-helper-and-sandboxes): sessions that are signed in and the console are not affected, and the attacker needs twenty addresses on the LAN |

## The fixed console under the same load

What the fixed console did under the same load, measured on real hardware: with 2,560 connections held from 40
addresses, and with 6,272 from 98, a request from another address was answered every time (the second peaked at
480 MB and was at 141 MB afterwards). With 9,536 held from 150 addresses the console stayed at its ceiling and kept
answering on a box with swap; with swap closed to it, the kernel ended the console alone and it was back five
seconds later.

## The version shown before sign-in

Before 0.0.61 the console also showed its exact version to anyone, on every page, in its health answer and in the documentation it served without a sign-in. What a client learns before it signs in is now the table under [In place: what a client learns before it signs in](../hardening.md#in-place-what-a-client-learns-before-it-signs-in).

This page is a record of that round. It changes only to note the version in which a finding was fixed.

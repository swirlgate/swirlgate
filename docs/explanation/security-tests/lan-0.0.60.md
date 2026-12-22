# swirlgate — security test: a release candidate of 0.0.60

The first attack test, on a release candidate of 0.0.60: from inside the LAN, plus a separate check of the WAN side.
The summary of all rounds is under [Testing](../hardening.md#testing) on the hardening page.

## The LAN side

Before 0.0.60 a release candidate was attacked from inside its own LAN, the side of the box that trusts most.
The attacking device was on the box's list of testers (`[actions] testers`), so nothing blocked or isolated it
while it worked. Three language models ran the attack in parallel for about two hours, as workers under one
shared planner. This was the maintainer's own test, not an independent audit, and it covered the LAN side
only. The brain's link and the installer were not attacked.

Three findings came out:

| Finding | What was done |
|---|---|
| A NUL in a request path (`%00`) made the console answer 500 and log a traceback | Fixed in 0.0.60: the request-body guard answers 400 before any route sees the path ([In place: the request-body guard](../hardening.md#in-place-the-request-body-guard)) |
| The resolver lets upstream answers in `127.0.0.0/8` and `0.0.0.0` through, and tells its version | Left as it is, with the reasons, in [DNS answers](../hardening.md#dns-answers-what-the-box-filters-and-what-it-does-not) |
| The console does not check the `Host` header of a request | Fixed in 0.0.61: the console refuses a request under a name that is not the box's own ([The `Host` header](../hardening.md#the-host-header)) |

## The WAN side

The WAN side was checked on its own: a connection attempt to each of the 65,535 TCP ports of a release
candidate's WAN address found none open and none refused (the input policy drops), and CrowdSec banned the
scanning address. A running box on a PPPoE line was then scanned from a host on the internet: all 65,535 TCP
ports filtered, and none of the 200 most common UDP ports answered, not even with "port unreachable", so a
scan does not show which UDP port WireGuard listens on.

This page is a record of that round. It changes only to note the version in which a finding was fixed.

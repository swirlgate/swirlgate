# How swirlgate is built and tested

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

Swirlgate starts with one maintainer and is written with AI coding agents. Most of the code was typed by a
model, under one person's direction. Every check one maintainer can run on a project of this size has been
run. The aim is a community project, and this page says how the work is done so far, what those checks are,
and what only other people can add. Read it before you decide whether to put the box in front of your
network.

</div>

## Who writes the code

- **One person decides what the product does.** Every behaviour starts as a written requirement: what the
  feature is for, what it must never do, and how it is tested.
- **Models write most of the code, the tests and the documentation** from those requirements. Hosted and local
  models are both used.
- **The maintainer checks behaviour**, on test machines, on real hardware and on the router of their own
  network, and runs the checks in the table below. Its last column says when each one runs; not all of them run
  before every release.

That is a different way of working from a project where each line passes a second human reviewer, and it
would be wrong to present it as the same thing. The checks below are what it relies on.

## What checks the result

| Check | What it is | Where it runs |
|---|---|---|
| Unit tests | More than 8,000 test functions in more than 500 test files; the test code is larger than the product code. On a pull request they run on Debian 13 with the packages a box runs, Debian's fixes included. Required for every change. | on every pull request (`test` workflow) and locally |
| Linter | Ruff reads all Python code for mistakes such as undefined names, unused imports and code that does not parse. It has to report nothing. | on every pull request (`test` workflow) and locally (`make lint`) |
| Static analysis | CodeQL reads the Python, the console's JavaScript and the workflows for known classes of defect. The list of its alerts is open to the repository's maintainers only. Anybody can see the workflow's runs on the *Actions* tab, and [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/swirlgate/swirlgate) says whether changes are analysed. | on every pull request, on `main` and weekly (`codeql` workflow) |
| Fuzzing | Generated and mutated input for the code that reads what the network or an administrator sends: the console's request guard and `Host` check, the configuration and its addresses and URLs, the DNS query log, the DHCP leases, Suricata's events, the PPPoE notes. The libraries under it are Debian's packages, as on a box. A crash or a hang is a finding. | a few minutes on every pull request and about an hour every week (`fuzz` workflow); locally too ([`fuzz/README.md`](https://github.com/swirlgate/swirlgate/blob/main/fuzz/README.md)) |
| Strict documentation build | The pages are built with every link and anchor checked, and the reference pages are generated from the code, so the two cannot drift apart silently. | locally; a broken link fails the build |
| VM suite | A firewall in a virtual machine with real interfaces: apply and rollback with the console killed in between, the root helper's refusals, SSH keys, snapshots, the console end to end (`tests/vm/bench.sh`). | on a hypervisor, before a release; not in CI |
| Real hardware | The installer ISO and each release candidate on x86 boxes; upgrades from one candidate to the next, interrupted ones included. | by hand, before a release |
| Brain scenarios | The firewall with its brain switched on, on real hardware, with scripted attacks from another device: scans, attacks on protected devices, forged addresses, a brain that is silenced. | by hand, per release candidate |
| Attack from the LAN | A build attacked from inside its LAN for hours by several language models under one planner. The WAN side was scanned on every TCP port once, for 0.0.60. | by hand, for some releases and not for all; every round and its findings: [Testing](hardening.md#testing) |
| Reads by other models | Changes to safety mechanisms are read again by models that did not write them, with no knowledge of the author's reasoning. Findings are checked against the code before anything is changed. | before a release |
| Daily use | The maintainer's own network has run on swirlgate since November 2026. | one household |

0.0.60 went through more than sixty release candidates before it was published. Most of them came from
findings of the rows above.

## What only other people can add

- **No independent audit.** Nobody outside the project has reviewed the code or tested the product.
- **A model reading a model's code is not a person reading it.** It finds real defects, and it shares blind
  spots with the author.
- **Tests show what was thought of.** The project's own tests cover the behaviour somebody wrote down.
- **One household is not a fleet.** Long-run evidence comes from one network, with one provider and one set
  of hardware. The [hardware page](hardware.md) lists what was measured and on what.
- **The version says so too.** 0.0.60 is the first public release of a pre-1.0 project.

Closing these gaps is what the project wants a community for: a second pair of eyes on a safety mechanism,
a hardware report, a test nobody thought of (`CONTRIBUTING.md` and `GOVERNANCE.md` in the repository). If what is there today is not enough for the
place you would put the box, that is a reasonable conclusion. Trying it
[in a VM](../guides/proxmox.md) costs nothing and replaces no router.

## What you can check yourself

- **The tests.** `WEB=1 make test` runs the suite; the workflow's runs are public on the repository's
  *Actions* tab.
- **What the box listens on.** `sudo swirlgate doctor` lists unexpected listeners and the hardening checks,
  and [Hardening](hardening.md) says where each one is set.
- **What the model can do.** The [threat model](threat-model.md) lists every limit and who enforces it, and
  one test compares the brain's full list of tools with a fixed list.
- **Where the packages come from.** The apt repository's key and its fingerprint are in `SECURITY.md`; a
  release page has a signed list of its files (`SHA256SUMS`, `SHA256SUMS.asc`; the release key's fingerprint is
  in `SECURITY.md` too), and the source of every Debian package on it is published
  with it ([third-party licences](third-party.md)).
- **How the repository is kept.** [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/swirlgate/swirlgate)'s
  checks run in the repository's own workflow, on every change to `main` and every week, and OpenSSF publishes
  the result: pinned build steps, token permissions, branch rules, signed releases. The checks and the scoring
  are theirs, not the project's; the run is the project's.
- **What the base is.** Debian stable, Debian's signed kernel, Debian's own security updates. Swirlgate adds
  packages; it does not rebuild the distribution.

## Why the public history is short

The repository starts with one commit for 0.0.60. The development history before it was full of one home
network's addresses, device names and measurements, and was not published. Changes since then arrive as pull
requests, each with a `test` run and signed-off commits.

## Contributions written with a model

The same rule applies to everybody, the maintainer included: say that a model helped, and stand behind the
change. `CONTRIBUTING.md` in the repository has the details.

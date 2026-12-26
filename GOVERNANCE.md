# Governance

swirlgate is meant to become a community project: built, reviewed and steered by the people who run it. It
starts with one maintainer, and staying that way is not the plan. This page says who decides what today, how
that changes as people join, and what the project's relation to money is.

## Where this is going

| Step | What changes |
|---|---|
| Today | One maintainer. Contributions come as issues and pull requests. |
| A second maintainer | Merging in their area, a second reader for every change to a safety mechanism, a second holder of the release keys. |
| Several maintainers | Areas with their own maintainers (firewall, console, add-ons, the brain, documentation, hardware). Decisions by agreement among them. |
| A community project | A written decision process that no single person can overrule, and the domain, keys and package host held by more than one person or by an organisation. |

None of these steps waits for a date. Each waits for people.

## Who decides today

- **One maintainer decides**, on scope, design, what is merged and when a version is released: Orkun Soylu,
  who started the project.
- **Decisions are made in the open**, in the issue or pull request they belong to, with the reason written
  down. A decision can be reopened with a new argument, in a new issue.
- **What fits the project** is written in [`CONTRIBUTING.md`](CONTRIBUTING.md). A proposal that goes against
  one of those lines is a proposal to change the line, and is discussed as that.

## Becoming a maintainer

There is no second maintainer yet. Getting one is the first goal on the way above.

- **You do not need to start with code.** A hardware report, a documentation fix, a translation, a review of
  somebody else's pull request and an answer in an issue all count ([`CONTRIBUTING.md`](CONTRIBUTING.md)).
- A maintainer is somebody who has contributed for a while, in code, review, documentation or hardware
  testing, and whose judgement the existing maintainers trust in the area they would look after.
- An existing maintainer proposes it in an issue. With one maintainer, that one decides; from two on, the
  maintainers decide together, and a tie leaves things as they are.
- A maintainer can merge in their area. Release signing stays with as few people as possible.

## What depends on one person today

Said plainly, because it matters for a firewall:

| What | Held by | If it is lost |
|---|---|---|
| The apt repository's signing key | the maintainer | A new key has to be announced, and every box has to be given it by hand. |
| The release signing key | the maintainer | Boxes keep updating: apt does not use this key. A new key has to be published in [`SECURITY.md`](SECURITY.md), and the lists and tags of new releases are signed with that one. |
| The domain, the site and the package host | the maintainer | Boxes keep running and keep getting Debian's security updates. New swirlgate versions stop arriving. |
| Release decisions and security reports | the maintainer | See above. |

A box that no longer gets swirlgate versions is still a Debian system: the configuration is one readable
file, and the rendered nftables, networkd and dnsmasq files are standard ones.

Sharing each row with other people is part of the way above.

## Releases and security updates

- **Debian's security updates** come from Debian and install daily by themselves. They do not depend on this
  project.
- **swirlgate versions** arrive through the apt repository. There is no fixed release calendar before 1.0,
  and only the latest release is supported ([`SECURITY.md`](SECURITY.md)).
- **A vulnerability in swirlgate** is fixed in a new version on the usual update path. One that was reported gets
  an advisory with the fix; one the project's own tests found is named in the release note and, for an attack test,
  on that round's page.

## Licence and money

- **All of swirlgate is free software** under GPL-3.0-or-later: the firewall, the console, the agent, the
  installer and the documentation's sources.
- **What is free today stays free, for good.** The firewall and every add-on that exists in 0.0.60, and their
  later versions, stay in this tree under this licence. No feature is ever moved behind a payment, an account
  or a licence key.
- **New add-ons may one day cost money.** None exists and none is planned today. If one comes, it is something
  new next to the free firewall, never a piece taken out of it, and this page will say so before it ships.
- **There is no contributor licence agreement.** Contributions come under the project's licence with a
  sign-off ([`CONTRIBUTING.md`](CONTRIBUTING.md)), so nobody, the maintainer included, can take the whole
  code base under another licence without every contributor's agreement.
- **The maintainer earns his living as a consultant** and may offer paid help with swirlgate: installation,
  support, or a feature somebody needs sooner. Work paid for that way goes into the same public tree under
  the same licence.
- **The name and the logo** are the project's marks. The project is not a legal body, so today they belong to
  the maintainer, Orkun Soylu. The brand page in the documentation says how they may be
  used.

If any of this changes, it changes here first, in a pull request anybody can read.

## Changing this page

By pull request, like everything else. The maintainers decide.

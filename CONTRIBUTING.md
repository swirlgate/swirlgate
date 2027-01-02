# Contributing to Swirlgate

Thank you for looking. Swirlgate is a small project with one maintainer. This page says how to help in a
way that does not waste anybody's time.

## Ways to help

You do not need to write code to contribute.

- **Ask a question, or say what you built.** [Discussions](https://github.com/swirlgate/swirlgate/discussions) is
  the place for questions, ideas and setups; an issue is for a bug or a concrete change.
- **Report a bug.** Say what you did, what you expected and what happened, with the version
  (`dpkg-query -W swirlgate`) and the output of `sudo swirlgate doctor`. Take addresses, names and keys you
  do not want public out of what you paste.
- **Report hardware.** A box swirlgate runs well on, or one it does not: the board, the network cards
  (their model, and what `swirlgate ports` shows for them: the driver and the link speed of each) and what you saw. This is how the [hardware page](docs/explanation/hardware.md) grows.
- **Improve the documentation.** A step that was unclear to you is unclear to the next reader too.
- **Translate the console.** A new language, or the pages a language still lacks: see
  [Translating the console](#translating-the-console).
- **Propose a change.** Describe the problem first, then the idea.

## Open an issue before a pull request

**Open an issue and wait for a go before you write code.** This is not a judgement of your work: agreeing on
the idea first is cheaper for both sides than discussing a finished change that does not fit. A pull request
without an issue behind it may be closed with a pointer to this page.

The exception: a typo, a broken link or a one-line correction to the documentation can come as a pull
request straight away.

## What fits, and what does not

Swirlgate stays small on purpose. A change has a good chance when it keeps to the lines the project already
follows:

- **Debian stable underneath.** Software comes from Debian's own archive, at Debian's versions. A change that
  needs a package from elsewhere, or a newer version than Debian ships, needs a strong reason.
- **The firewall is x86-64 and Debian only.** The `swirlagent` package runs on the firewall box and nowhere else.
- **One file describes the box.** Every setting lives in `swirlgate.toml`, is checked before it is applied,
  and rolls back by itself when an apply cuts the owner off. A feature that cannot work that way does not
  fit yet.
- **The console is rendered on the server.** No JavaScript framework, no build step, no web fonts.
- **Defaults are for everybody.** No default, example or wording that only suits one home or one provider.

## Proposing an add-on

Add-ons are part of the source tree, and a new one arrives as a pull request: there is no plugin system.
Open an issue with the "Add-on proposal" template first. [`dev/ADDONS.md`](dev/ADDONS.md) says what an add-on
is here, what is accepted, and which pieces it needs.

## Translating the console

The console speaks English and Turkish. Every other language starts with a contribution,
and a partial one is fine: a sentence with no entry in a language's catalogue shows in English.

- **One file per language.** A catalogue is a plain gettext file,
  `swirlgate/web/locale/<code>/LC_MESSAGES/swirlgate.po`, with `<code>` the language's two-letter code
  (`de`, `fr`, `es`). Copy the Turkish one as a start: it lists the sentences the pages ask for, in the
  order of the pages. Set `Language:` and `Plural-Forms:` in its header for your language.
- **Translate the `msgstr` lines, never the `msgid` lines.** A `msgid` is the English sentence exactly as the
  page asks for it. Keep the named placeholders (`%(name)s`) and the links inside a sentence as they are, and
  leave product names alone (Suricata, Zeek, CrowdSec, WireGuard, DNS, DHCP and the like).
- **A new language needs two more lines.** Its code in `LANGUAGES` in `swirlgate/users.py`, and its own name
  (as its speakers write it) as a choice in the language form of `swirlgate/web/templates/users.html`.
- **Check it.** `WEB=1 make test T=test_web_i18n` and `WEB=1 make test T=test_i18n` compile the catalogues
  and fail on a broken entry. The compiled `.mo` file is made when the package is built: do not commit one.
- **To see it,** build the package (`make deb`), install it on a test box and pick the language under
  **System → Users → Language**.

You do not need to open an issue first for a translation. If you cannot build or test, send the `.po` file
in a pull request anyway and say so: a maintainer runs the checks.

## A change that can be merged

- One topic per pull request, described in plain words: the problem, then what the change does.
- Tests for what you changed, and the whole suite passing: `WEB=1 make test`
  (one file: `WEB=1 make test T=test_config`).
- `make lint` reports nothing. It looks for mistakes such as an unused import or an undefined name, not for
  layout; the rules are in `pyproject.toml`, and the same check runs on every pull request.
- A new reader of what the network sends gets a fuzz target, and a reader you change keeps its own passing:
  [`fuzz/README.md`](fuzz/README.md).
- Documentation in the same change. Anything a user can see changes `docs/` too; `make docs` builds the
  pages and fails on a broken link or anchor.
- No test value copied from a real network: use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) and locally administered MAC addresses (`02:…`).
- Messages in English; the console's texts go through the translation catalogue (`swirlgate/web/locale/`).
- Comments say why the code is the way it is, for a reader who was not there: no ticket or plan numbers, no
  dates of decisions, no names of anyone's machines. A test's name says what it checks.

### The environment for the tests

`WEB=1 make test` makes a virtual environment in `.venv` and installs the current PyPI releases of the libraries, at least
at the versions Debian 13 has (`pyproject.toml`). That works on any system with Python 3.13 or newer.

**The pull-request check uses other builds: Debian's.** It runs in a Debian 13 container and installs the console's
libraries and pytest with `apt`, because a box runs those packages and not PyPI's releases. A test that passes on your
machine and fails there most often meets an older library: code has to work with Debian 13's version. On Debian 13 you can
have the same environment: install the packages `.github/workflows/test.yml` lists, then make the virtual environment by
hand before the first `make`:

```sh
python3 -m venv --system-site-packages .venv
```

**A new `Depends:` of the package** (`packaging/build-deb.sh`) goes into the `apt-get install` line of the `test` workflow, and
a `python3-…` package into the one of the `fuzz` workflow too. A test fails until it is there.

**Two tools come from PyPI, by version and hash:** the linter (`.github/requirements-ci.txt`) and the fuzzer
(`.github/requirements-fuzz.txt`), which Debian does not have. No other file names their versions. Never add a library there
that a box takes from Debian: scanners read these files, and the PyPI release with Debian's version number lacks Debian's
fixes. Dependabot proposes the next versions once a week, in one pull request that changes the version and the hashes; when a
new `ruff` reports something new, mend it in the same pull request. To make an entry by hand, take the hashes from
the JSON PyPI serves for the release:

```sh
curl -s https://pypi.org/pypi/ruff/<version>/json | jq -r '.urls[].digests.sha256 | "    --hash=sha256:\(.) \\"' | sort
```

**The container image** is named by digest in both workflows, and nothing proposes the next one. An old digest does no
harm: the packages come from Debian's archive on every run. A maintainer changes it when Debian publishes a point release:

```sh
docker buildx imagetools inspect debian:13 --format '{{.Manifest.Digest}}'
```

[`AGENTS.md`](AGENTS.md) has the working rules in detail, for people and for tools.

## Sign your commits off

Every commit carries a `Signed-off-by:` line (`git commit -s`). With it you state the
[Developer Certificate of Origin](https://developercertificate.org/): the change is yours to give, or you
have the right to pass it on, under the project's licence. Use a name you are known by and an address that
reaches you; anonymous contributions are not taken.
A check on the pull request looks for the line in every commit.

## Sign your commits

The sign-off is a line of text. `main` also takes only commits with a signature, the ones GitHub shows as
*Verified*. An SSH key you already have is enough:
[GitHub's guide to signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits).
`git commit -S` signs one commit, `git config commit.gpgsign true` every commit of the repository.

If you cannot sign, say so in the pull request. A maintainer can then put your commits on top of `main` and sign
them: you stay the author, and the signature says who brought the commit in.

There is no contributor licence agreement. You keep the copyright in what you write.

## Changes written with an AI tool

They are welcome under the same bar as any other change, and with two rules:

- **Say so.** Add an `Assisted-by: <tool>` line to the commit message, or say it in the pull request.
- **It is your change.** You have read it, run it and can explain every line of it. A pull request or a bug
  report that was generated and sent without that is closed. This holds most of all for security reports:
  check that the problem is real before you report it.

## Security problems

Do not open a public issue for a security problem. Follow [`SECURITY.md`](SECURITY.md): GitHub's private
vulnerability reporting first, an e-mail as the fallback.

## Review

The maintainer reads every issue and pull request. There is no promise of a date, and a change can be
declined even when it works: every feature is something to keep working on every box for years.

## Conduct

Be kind and stay on the subject. Disagree about the idea, not the person. The [code of conduct](CODE_OF_CONDUCT.md) has
the rest, and where to write when something happens.

## Licence of your contribution

Swirlgate is free software under the **GPL-3.0-or-later**, see [`LICENSE`](LICENSE). What you contribute is
licensed the same way.

## The name and the logos

"Swirlgate" and its logos are the project's marks; the project is not a legal body, so today they belong to its
maintainer, Orkun Soylu. The code is free; the name and the logos are not part of
that licence. [`docs/brand/README.md`](docs/brand/README.md) says what you may do with them.

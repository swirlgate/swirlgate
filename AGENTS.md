# Swirlgate — agent rules

## Bench (dev/BENCH.md is the source of truth)
- Bench host: `ssh $SWIRLGATE_BENCH` (the bench host) only; passwordless sudo works there.
- The bench host is a VM on a hypervisor that may be on demand. Start or stop it only when whoever started
  your session gave you access to the hypervisor and said you may; without that, stop when it does not answer
  and say so. If a run leaves the VM unreachable, stop and report; do not repair from elsewhere.
- A base snapshot of the bench host should exist, taken by whoever has the hypervisor. Have a new one taken
  before reboot-*/pin-* suites or before installing a new swirlgate version on the bench; apply/rollback runs
  (`all` and the feature suites) do not need one.
- The bench never touches any machine but its own host; production installs are the
  reviewer's job after review.
- Run flow: `tools/bench-sync.sh` (never a hand-written `rsync ./`: it can copy a home directory
  with credentials to the host) puts the source in `/tmp/swirlgate-src`; build the .deb + install it + refresh `/opt/swirlgate`
  (both must be current), then `sudo bash /opt/swirlgate/tests/vm/bench.sh <suite>`. Do not bump the
  version for bench runs.
- Report the suite's full PASS/FAIL output with the commit hash; report FAILs as they are.
- `teardown` at the end of a session. `reboot-*`/`pin-*` only when asked.

## Workflow
- Tests: `make lint` and `WEB=1 make test`. Reviewer sub-agent on `git diff origin/main..HEAD` before any push.
- **Docs are part of done.** A change a user, an admin or an operator can notice (a config key, a
  console page or card, a CLI verb, a doctor check, a default, the installer) is not finished until
  `docs/` says it: the guide that covers it (a new one in `zensical.toml`'s nav if none does), the
  console's Docs link (`DOCS_OF` in `swirlgate/web/app.py`) when a page gains one, and the generated
  reference (`python tools/gen_docs.py`: `tools/config-keys.toml`, `tools/doctor-checks.toml`). Last
  step before the commit; the release notes come from the same text.

## Comments
Comments are for the next reader, a person or a tool who knows nothing of how the code came to be. A comment says
why the code is the way it is: a reason, an invariant, a trap of the platform, a unit or a limit. It does not record
our own history: no brief, plan, finding or review ids, no release-candidate numbers as points in time, no dates of
decisions, no "asked for by", no names of our own machines or test rigs, no story of an incident. The same holds for
docstrings, for strings the program prints or writes into generated files, for test docstrings and for the notes
under `dev/`. A measured figure may name the hardware it was measured on where the user documentation does so.

## Markdown that works on GitHub and on the docs site
`docs/` is built by Zensical and read on GitHub; both must show clean text (`test_docs_reference.py` enforces the first four).
- Admonition: `<div class="admonition note" markdown>`, then `<p class="admonition-title"><strong>Title</strong></p>`, a blank line, the body, a blank line, `</div>` (see top of `docs/guides/brain-overview.md`). Never `!!!` / `???` / `=== "Tab"`.
- Pictures: `![alt](x.png#gh-light-mode-only)` + `![alt](x-dark.png#gh-dark-mode-only)`; never `#only-light`. Sized or styled images: `<img src="x.svg" alt="…" width="72">`, never `![…](x){ width=… }`; GitHub drops `style` and `class`.
- No `{#id}` / `{ .class }` after headings or links, no `--8<--`, no `:material-…:`. A link target that is not a heading's own slug: put `<a id="x"></a>` in the heading (as `tools/gen_docs.py` does).
- Outside code, write `<host>` as `` `<host>` `` or `&lt;host&gt;`: both GitHub and the site treat it as a tag.
- A table row is one line and a `|` inside code is `\|`. Link to files (`page.md#heading`), not to a directory or `index.md`; anchors are GitHub's slug (lower case, spaces to `-`, punctuation dropped), which the site's matches for ASCII headings.
- Check: `make docs` (strict build), and `gh api -X POST markdown -f mode=gfm -f text=…` for GitHub's rendering.

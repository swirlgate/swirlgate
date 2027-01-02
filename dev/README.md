# dev/ — maintainer notes

Not product documentation (that is `docs/` and the top-level README). This directory holds how swirlgate
is built:

| | |
|---|---|
| `ROADMAP.md` | the backlog |
| `BENCH.md` | the test bench |
| `ADDONS.md` | how to contribute an add-on |
| `INSTALLER.md` | the installer ISO: what it does, how it is tested, what a published one needs |
| `APT-REPOSITORY.md` | the public apt repository's publish path |
| `RELEASE-SIGNING.md` | how a release's files and tag are signed |
| `V6.md`, `multiwan.md`, `THEME.md` | design notes: IPv6, several uplinks, the console's look |
| `brain/` | the brain's design, the map of the agent's decision core, and the tools to study a model |
| `NOTES-*.md` | measurements and the reasons that follow from them |
| `BUGS.md` | upstream bugs and limits, and what swirlgate does about each |
| `sizing/` | the sizing runs, their coefficients and notes (the scripts are in `tools/sizing/`) |

Notes about any one person's deployment (addresses, host names) are kept out of this repository; what is
here is about the product.

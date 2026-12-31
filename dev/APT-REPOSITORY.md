# The public apt repository (apt.swirlgate.org) — maintainer notes

How the project's packages get from a build to `apt.swirlgate.org`, who holds what, and what to do when it
goes wrong. The tool: `tools/apt-repo.sh`
(`tools/apt-repo.sh` with no verb prints its usage). User-facing text: `docs/guides/updates.md`,
`docs/install.md`.

## Two machines

| | build machine | signing machine |
|---|---|---|
| does | `make deb`, `tools/apt-repo.sh sums`, the matrix (has a container engine) | `add`, `promote`, `refresh`, `rollback`, `upload`, `verify` |
| holds | the source, agents with sudo | the signing subkey (passphrase), the R2 token (`~/.config/rclone/rclone.conf`), `~/.config/swirlgate/apt-repo.env` |
| never holds | the signing key, the R2 token | — |

The signing key must stay out of reach of whatever runs on the build machine; that is the whole point
of the split. The signing machine needs the script, `packaging/apt/swirlgate.gpg` and `packaging/apt/index.html` (a git checkout is one way; a plain
copy of those three paths in the layout below is enough) and only these packages: `sudo apt install apt-utils gnupg gpgv rclone
xz-utils curl` (dpkg, coreutils and util-linux are on every Debian). The script names the package to
install when a tool is missing.

`SHA256SUMS` travels with the `.deb`s and `add` refuses a file that is not listed or does not match: that
catches a broken or mixed-up copy. It is not a defence against the build machine itself — the signing machine
signs what that machine built, so a compromised build machine means a signed bad package. Copy by
pulling from the signing machine (`scp build:…`); the build machine needs no way into the signing machine.

## Setup on the signing machine (once)

The script finds the trust anchor next to itself: it must run as `<dir>/tools/apt-repo.sh` with
`<dir>/packaging/apt/swirlgate.gpg` in place (`SWIRLGATE_APT_PUBKEY` names another path). A git checkout gives
that, and so does the repository's source archive of the commit being released, which needs no git. Take it
from the repository itself, not from the build machine: the archive key and the script that signs are what the
split keeps out of the build machine's reach. `<dir>` below is `~/swirlgate-apt-src`. While the repository is private the URL needs a token; use a
checkout, or `gh api repos/swirlgate/swirlgate/tarball/<commit>` in its place.

```
mkdir -p ~/swirlgate-apt-src && curl -fsSL https://github.com/swirlgate/swirlgate/archive/<commit>.tar.gz \
    | tar -xz --strip-components=1 -C ~/swirlgate-apt-src
mkdir -p ~/.config/swirlgate
cp ~/swirlgate-apt-src/tools/apt-repo.env.example ~/.config/swirlgate/apt-repo.env
$EDITOR ~/.config/swirlgate/apt-repo.env        # SWIRLGATE_APT_KEY=<fingerprint>, SWIRLGATE_APT_REMOTE=swirlgate-apt:swirlgate-apt
```

The working tree is `~/.local/share/swirlgate-apt/` (`tree/` is what is served, `prev/` the indexes before
the last write, `synced` the remote's state at the last pull or upload). The bucket is the source of truth:
every write verb pulls first, and `upload` refuses when the bucket changed under it.

## Key handling rules

- One key: primary `ed25519`, certify only, 3 years, **offline** on two media with its revocation
  certificate, never on a networked machine after O1. One signing subkey `ed25519`, 2 years, in the
  signing machine's GnuPG home with a passphrase (no OpenPGP token yet).
- Never on the build machine, never in CI, never in this repository, never in an agent's reach. The
  script never generates, imports, exports or moves a key.
- `packaging/apt/swirlgate.gpg` is the trust anchor: binary, exactly one key. The script signs only when
  `SWIRLGATE_APT_KEY` is that key (primary or a subkey of it) and keeps a signature only when `gpgv` checks it
  against that file alone. A subkey the file does not carry is refused.
- The fingerprint is published in `docs/install.md`, `docs/guides/updates.md`, `SECURITY.md`, every
  release's notes, and one of the maintainer's public profiles.

## Maintainer steps

**O1. The key** (signing machine, ~45 min):
```
gpg --quick-generate-key 'Swirlgate archive signing key <archive@swirlgate.org>' ed25519 cert 3y
FPR=<the fingerprint it printed>
gpg --quick-add-key "$FPR" ed25519 sign 2y                                  # gpg asks for a passphrase
gpg --armor --export-secret-keys "$FPR" > swirlgate-archive-primary.asc     # → two offline media,
cp ~/.gnupg/openpgp-revocs.d/"$FPR".rev <each medium>/                      #   with the revocation certificate
gpg --batch --yes --delete-secret-keys "$FPR!"                              # the primary's secret only
shred -u swirlgate-archive-primary.asc
gpg -K "$FPR"                                                               # must show sec# and ssb
gpg --export "$FPR" > swirlgate.gpg                                         # binary; hand it and $FPR to the agent
```
The agent commits `swirlgate.gpg` as `packaging/apt/swirlgate.gpg` with the fingerprint in the docs;
bring the signing machine's copy of the repository up to that commit before the first `add`.

**O2. Cloudflare** (~40 min; the `swirlgate.org` zone is in the maintainer's account):
1. R2 → Create bucket `swirlgate-apt`. Settings → Public access → Custom Domains → Connect Domain
   `apt.swirlgate.org`. Leave the `r2.dev` URL disabled.
2. SSL/TLS → Edge Certificates: **Always Use HTTPS: Off** (it is zone-wide: "for all subdomains and
   hosts", https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/ —
   the same page says to "use a single redirect to selectively perform the redirect to HTTPS").
   **HSTS: on**, max-age 12 months, **Include subdomains: Off**, **Preload: Off**. The header then goes out
   over https from every host of the zone, `apt.swirlgate.org` too, and never over http; apt does not act
   on it. `includeSubDomains` would make every client that keeps HSTS and has seen the site ask for
   `apt.swirlgate.org` by https only, and `preload` would do that without a visit and is slow to undo.
3. Rules → Redirect Rules → Create (Single Redirect), name `https except apt`:
   - When incoming requests match — custom filter expression:
     `(not ssl and http.host ne "apt.swirlgate.org")`
   - Then: URL redirect, type **Dynamic**, expression
     `wildcard_replace(http.request.full_uri, r"http://*", r"https://${1}")`, status **301**, preserve
     query string on.
   The target is Cloudflare's own HTTP→HTTPS template (request URL `http://*`, target `https://${1}`,
   https://developers.cloudflare.com/rules/url-forwarding/ and …/single-redirects/settings/); `ssl` is
   "whether the connection from the client to Cloudflare is encrypted"
   (https://developers.cloudflare.com/ruleset-engine/rules-language/fields/). The combined filter is ours,
   not a documented example: the go-live checks below are what proves it. Free plan: 10 such rules per zone.
4. Only when HSTS is to come from the website's hosts alone (the zone's HSTS in step 2 then stays off):
   Rules → Transform Rules → Modify Response Header → Create, name `hsts website`: when
   `(ssl and http.host in {"swirlgate.org" "www.swirlgate.org"})`, **Set static**
   `Strict-Transport-Security` = `max-age=31536000` (no `includeSubDomains`, no `preload`). Cloudflare's
   HSTS page names "a response header transform rule" as the per-host way
   (https://developers.cloudflare.com/ssl/edge-certificates/additional-options/http-strict-transport-security/).
   Either this rule or the zone setting, not both.
5. Caching → Cache Rules → Create, name `apt indexes`: when `http.host eq "apt.swirlgate.org" and
   starts_with(http.request.uri.path, "/dists/")`, **Bypass cache**.
6. Rules → Configuration Rules → Create: when `http.host eq "apt.swirlgate.org"`, **Browser Integrity Check:
   Off**. Security → Bots: Bot Fight Mode stays off.
7. R2 → Manage API tokens → Create: **Object Read & Write**, this bucket only. On the signing machine:
   `rclone config create swirlgate-apt s3 provider Cloudflare access_key_id <id> secret_access_key <secret>
   endpoint https://<account id>.r2.cloudflarestorage.com` (stays in `~/.config/rclone/rclone.conf`).
   `upload` passes `--s3-no-head`: Debian 13's rclone (1.60.1) asks R2 after every PUT for the version it was told, R2 has no
   versions and answers 501, and each stage's first attempt then ends in `Failed to copy: NotImplemented` with the file
   already there. rclone 1.61 stopped asking (https://rclone.org/changelog/#v1-61-0-2022-12-20). Each file still goes out with its
   MD5, which R2 checks. A copy by hand with this rclone needs the same flag.

**O3. A release candidate into `testing`** (~30 min; again for every candidate):
```
# build machine, on the rc commit
make deb
tools/apt-repo.sh sums dist/swirlgate_<v>_all.deb dist/swirlagent_<v>_all.deb      # writes dist/SHA256SUMS

# signing machine
mkdir -p ~/swirlgate-debs/<v> && cd ~/swirlgate-debs/<v>
scp build:<checkout>/dist/swirlgate_<v>_all.deb build:<checkout>/dist/swirlagent_<v>_all.deb build:<checkout>/dist/SHA256SUMS .
# refresh the script from the commit being released first (the archive step above, with that commit)
cd ~/swirlgate-apt-src
tools/apt-repo.sh add testing ~/swirlgate-debs/<v>/swirlgate_<v>_all.deb ~/swirlgate-debs/<v>/swirlagent_<v>_all.deb
tools/apt-repo.sh verify local
tools/apt-repo.sh upload
tools/apt-repo.sh verify http
tools/apt-repo.sh verify https

# build machine (or anywhere with a container engine): the four releases, from the live host
tools/apt-repo-matrix.sh http://apt.swirlgate.org --suite testing --version <v>
tools/apt-repo-matrix.sh https://apt.swirlgate.org --suite testing --version <v>
```
To run the matrix before the upload instead: `tools/apt-repo.sh serve` on the signing machine and
`tools/apt-repo-matrix.sh http://127.0.0.1:8765 --suite testing --version <v>` there (needs docker or
`CONTAINER=podman`).

Under a failed release the script prints the end of that release's log, and `--logs DIR` keeps all four logs
in a directory you name (the daily check uploads them when it fails). A step that fetches from the
distribution's own mirrors gets a second try after ten seconds; a release that needed one says so in its line.

**O4. A second release candidate** in `testing` (for an upgrade test between candidates): O3 again with the next candidate.

**O5. The launch release**: O3 with `0.0.60` (built from the release commit — never a
renamed release candidate), then on the signing machine:
```
tools/apt-repo.sh promote 0.0.60          # the same files testing lists, into stable; older candidates leave testing
tools/apt-repo.sh upload
tools/apt-repo.sh verify http && tools/apt-repo.sh verify https
```
and `tools/apt-repo-matrix.sh http://apt.swirlgate.org --version 0.0.60` (stable is the default suite).
Attach both `.deb`s, the ISO and its `.sha256` to the GitHub release `v0.0.60` with the key fingerprint in
the notes, and the signed list of them (`SHA256SUMS`, `SHA256SUMS.asc`: `RELEASE-SIGNING.md`).

**O6. Re-sign at least every 14 days** (a calendar reminder; CI fails at 10 days left):
```
tools/apt-repo.sh refresh && tools/apt-repo.sh upload
```
`refresh` changes only `Release`, `Release.gpg` and `InRelease` of both suites (new `Date`, `Valid-Until`
30 days on). A box whose apt sees nothing newer for 30 days refuses the source (`E: Release file … is
expired`, `apt-get update` exits 100 — measured on Debian 12/13, Ubuntu 22.04/24.04).

**O7. A box that still takes the packages from a private registry:** add the source file and key as in
`docs/guides/updates.md`, run `apt update`, check that `apt-cache policy swirlgate` shows `apt.swirlgate.org`, and
remove the private-registry source after one release taken from the public one. `tools/publish-deb.sh` is the
uploader for such a registry.

**Go-live switch for CI:** GitHub → Settings → Secrets and variables → Actions → Variables:
`SWIRLGATE_APT_LIVE` = `true`. Until then the daily `apt-repo` workflow is skipped.

## What the suites hold

- **Both packages of a release**: `swirlgate` and `swirlagent` are built from one tree and published in one `add`.
  Switching the brain on installs the `swirlagent` the suite has, so a suite without it cannot switch a brain on.
  A box updates the two like any other packages; neither waits for the other.
- One pool for both suites; a pool file is never replaced (same name with other bytes is refused: bump the
  version) and never deleted, on the signing machine or in the bucket.
- `stable`: the 3 newest releases of each package. Only releases; only a file `testing` already lists.
- `testing`: the 3 newest releases plus up to 3 candidates (`~` in the version) newer than stable's newest
  release; promoting a release drops the candidates older than it.
- Every index is in `by-hash/SHA256/` too, every generation kept (the bucket never deletes), so an apt
  holding an older `InRelease` still finds the files it names.

## Upload order

`upload` checks the whole tree first (signatures against `packaging/apt/swirlgate.gpg`, every index by name
and by hash, every listed package's size and SHA256), refuses when the bucket's `InRelease` is not the one
this tree was built on, and then copies in six steps: pool → `swirlgate.gpg` (and, right after it, the landing
page, see below) → by-hash → `Packages*` → `Release` + `Release.gpg` → `InRelease`. Pool and by-hash files are `--immutable` (a different file under
the same name fails the upload). A reader at any moment gets an `InRelease` whose by-hash files and
packages are already there. An upload that dies halfway leaves the old `InRelease` in place: run it
again. At the end it fetches `https://apt.swirlgate.org/dists/*/InRelease` and fails (exit 2) when the CDN
serves an old one: purge the cache, or fix the cache rule (O2.5).

## The landing page

The root of `apt.swirlgate.org` shows a small page (what the address is, how to add the repository, the key's
fingerprint). Its source is `packaging/apt/index.html`, beside the key file; it holds `@FINGERPRINT@` where the
fingerprint goes, and the tool fills in the primary key's fingerprint from `swirlgate.gpg`, so it is never typed
twice. Every write (`add`, `promote`, `refresh`, `rollback`) and `upload` render it into the tree as `index.html`;
`upload` sends it as `text/html; charset=utf-8` right after the key and replaces whatever page is in the bucket,
also one put there by hand. `SWIRLGATE_APT_INDEX` names another source.

`verify local` and `status` accept exactly one file at the root of the tree besides `dists/`, `pool/` and
`swirlgate.gpg`: `index.html`. Any other name fails both, and `upload` refuses to go on. A page that is not the one the
source makes is accepted with a note (the next upload replaces it).

The storage does not serve a directory index, so `https://apt.swirlgate.org/` alone answers an error: the page
needs a rewrite rule at the CDN, once. Rules → Transform Rules → Rewrite URL → Create, name `apt landing page`: when
`(http.host eq "apt.swirlgate.org" and http.request.uri.path eq "/")`, rewrite the path to the static value
`/index.html`. Check it with `curl -sI https://apt.swirlgate.org/` → `200`, `content-type: text/html`; the rule must
not touch `/dists/` or `/pool/`.

## Go-live checklist (in order)

1. `curl -sI http://apt.swirlgate.org/dists/stable/InRelease` → `200`, no `Location:`, no
   `Strict-Transport-Security:`.
2. `curl -sI http://swirlgate.org/` → `301`, `Location: https://swirlgate.org/` (the redirect rule, O2.3);
   the same for `http://www.swirlgate.org/`.
3. `curl -sI https://apt.swirlgate.org/dists/stable/InRelease` → `200`, `cf-cache-status` not `HIT`. A
   `Strict-Transport-Security:` here (without `includeSubDomains`) does no harm: apt does not act on it, and
   `verify` checks for the header over http only.
4. `curl -s http://apt.swirlgate.org/dists/stable/InRelease | grep -E '^(Origin|Suite|Valid-Until):'` →
   `Swirlgate`, `stable`, a date at least 20 days away.
5. `curl -s https://apt.swirlgate.org/swirlgate.gpg | gpg --show-keys` → the published fingerprint.
6. `tools/apt-repo.sh verify http` and `verify https` → `all checks passed`.
7. `tools/apt-repo-matrix.sh http://apt.swirlgate.org --version 0.0.60` → four releases `ok`.
8. `SWIRLGATE_APT_LIVE=true` set; the `apt-repo` workflow run by hand once, green.
9. The release page `v0.0.60` public, with both `.deb`s, the ISO and its `.sha256` (and, for a release that is
   signed, `SHA256SUMS` and `SHA256SUMS.asc`: `RELEASE-SIGNING.md`).
10. A box on `stable`: switching the brain on installs the `swirlagent` that `stable` offers.
11. `swirlgate.org/docs`: the install and updates guides show `apt.swirlgate.org` and the fingerprint.

## Rollback

- **A bad index or a bad package in a suite:** `tools/apt-repo.sh rollback && tools/apt-repo.sh upload`.
  It puts the indexes from before the last write back and **signs them again with a new Date**:
  apt ignores a `Release` dated before the one it already holds (measured: no warning, exit 0, the newer
  index kept, on all four releases), so uploading the previous tree as it was would reach only boxes that
  never saw the bad one. Only one step back is kept (`prev/`); a pull from the bucket clears it. For a bad
  package further back: build a fixed version and publish it — a version is never re-used.
- **The host down or broken beyond that:** the guides already say "install the `.deb` from the release
  page"; the `.deb`s are on the GitHub release. Nothing on a box needs undoing: a failing source makes apt
  skip it.
- **A suspected key compromise:** first take the suites down — delete `dists/` from the bucket in the R2
  console (the script has no verb for it on purpose): `apt-get update` then fails for this source and apt
  installs nothing new from it, while boxes keep what they have. Then revoke the subkey with the primary
  (offline media), announce it in every place the fingerprint is published, and publish again with a new
  subkey and a new `swirlgate.gpg` (next section; a key compromise is the case it cannot fix by itself).

## How a box gets the key, and rotating it

**Delivery.** `swirlgate` carries `packaging/apt/swirlgate.gpg` as `/usr/share/swirlgate/keyring/swirlgate.gpg` (a
build from a tree without the file says so and carries none). On `configure` its postinst copies the file to
`/usr/share/keyrings/swirlgate.gpg` when that is missing or differs, by a temporary file and a rename, mode 0644,
never failing the installation (an unreadable or unwritable case prints one line and leaves the file as it was).
`swirlagent` carries no key: it is installed beside `swirlgate` and from the same source. Decisions:

- **Only the key, never `/etc/apt/sources.list.d/swirlgate.sources`.** A box installed from a local `.deb` or
  with another source must not silently gain a repository; the installer (`installer/apt-source.sh`) writes the
  source because installing from the ISO is the owner's choice of that repository, and a package install is not.
  A key next to no source does nothing.
- **Replaced when it differs.** `/usr/share/keyrings/swirlgate.gpg` is the project's file; a box that pinned another
  key there loses it at the next upgrade of `swirlgate`. A key of one's own belongs in a file of its own.
- **Left after remove and purge**: an apt source may still name it. It is not a dpkg-owned file, so nothing deletes it.
- A box that never had the key (a `.deb` install with no source) gets the file too, harmlessly.
- **An older package puts an older key back.** "When different" has no sense of which key is newer: after a
  rotation, `apt install ./old.deb`, `apt install swirlgate=<old>`, or a `dpkg-reconfigure` of a package that was
  downgraded, installs that package's key over the new one, and `apt update` then says `Missing key` / `NO_PUBKEY`
  for the repository signed with the new subkey. No merge is built, on purpose (a merge would have to decide which key to trust).
  Symptom: `Missing key` right after a package was installed. Cause: the file now holds the older key. Fix:
  install the newest `swirlgate`, which carries the newest key, or fetch the key by hand
  (`docs/guides/updates.md`, Troubleshooting).
- **A package built without the key file carries none**, so it neither installs nor replaces one.

**Rotation, same primary (a new signing subkey, or a longer expiry of the subkey or the primary).** The published
file is `gpg --export <primary fingerprint>`, which holds the primary and every subkey with its latest binding
signature, so extending an expiry also changes the file. Steps, in this order:

1. On the signing machine with the primary brought back from the offline media (as in "Later" below): add the new
   signing subkey (`gpg --quick-add-key "$FPR" ed25519 sign 2y`) or extend (`gpg --quick-set-expire "$FPR" 2y
   <subkey fingerprint>`), then `gpg --export "$FPR" > swirlgate.gpg` and `gpg --show-keys swirlgate.gpg` (old and
   new subkey both listed, one `pub`). The primary goes back offline.
2. Commit it as `packaging/apt/swirlgate.gpg`, build a release (a new version: never re-used), and publish it
   with `SWIRLGATE_APT_KEY=<the old subkey fingerprint>`: the release is signed by the key every box already
   trusts, and carries the new file. `tools/apt-repo.sh` accepts this file (one `pub`, the signing key is among
   its subkeys).
3. Boxes get the file with their next upgrade of `swirlgate` (System → Maintenance → Updates, or `swirlgate
   upgrade`); the nightly run does not install swirlgate, so the owner of a box decides when. Keep signing with
   the old subkey until shortly before it expires; only then switch `SWIRLGATE_APT_KEY` to the new one.
4. A box that did not upgrade in time refuses the repository (`Missing key`). What cannot be solved by a package:
   it needs the key by hand, which is the command in `docs/guides/updates.md` (Troubleshooting): `curl` (`sudo apt install curl` first on a base install) of
   `https://apt.swirlgate.org/swirlgate.gpg`, `gpg --show-keys` against the published fingerprint, `apt update`;
   or `apt install ./swirlgate_<version>_all.deb` from the release page, which carries the key.
5. **Reinstalling or downgrading to a package from before the rotation puts the older archive key file back.**
   `apt install ./old.deb`, `apt install swirlgate=<old>` or `apt install --reinstall` of an older version rewrites
   `/usr/share/keyrings/swirlgate.gpg` with the key that package carries (see "An older package puts an older key back"
   above), and `apt update` then says `Missing key` / `NO_PUBKEY` for the source signed with the new subkey. What to do:
   install the current `swirlgate` again, which carries the current key, or fetch the key by
   hand as in step 4. Nothing in the package prevents this; it is documented, not fixed (no merge of keys, on purpose).

**Dates to put in the calendar** (the keys of 2026-12-06: signing subkey expires **2028-12-05**, primary
**2029-12-05**):

| Date | What |
|---|---|
| 2028-06-05 | start: new subkey (or extension) made, a release candidate carrying the new file in `testing` |
| 2028-09-05 | the release carrying it is in `stable` (three months before the subkey expires) |
| 2028-11-20 | switch `SWIRLGATE_APT_KEY` to the new subkey (the old one still valid for two weeks) |
| 2028-12-05 | the old subkey expires: a box without the new file now refuses the source |
| 2029-06-05, 2029-09-05, 2029-12-05 | the same three steps for the primary's own expiry (extend it with `gpg --quick-set-expire "$FPR" 3y`; the file changes) |

**A different primary (a compromised or lost key).** Not solvable by a package: a package signed by a key that
may be in someone else's hands is no way to hand out its replacement. Revoke, announce the new fingerprint
everywhere the old one is published (see Rollback, "A suspected key compromise"), and every box takes the key by
hand as in step 4. When the primary is replaced on purpose while the old one is still sound, a transition file
holding both primaries (`cat old.gpg new.gpg > swirlgate.gpg`, a valid keyring) can ship in a package signed by
the old key; `tools/apt-repo.sh` refuses such a file today (`key_file_ok`: exactly one primary), so that rotation
first needs the script to accept two primaries during the transition, with its test.

## Risks (what plain HTTP and the CDN can and cannot do)

- Nobody without the key can forge or alter a package or an index: apt checks the `InRelease` signature
  and every file's SHA256 (a tampered `Packages` gives "Hash Sum mismatch"; a repository signed by another
  key gives `NO_PUBKEY`; both tested in `tests/test_apt_repo.py`).
- Someone on the path or the CDN **can withhold** updates: serve an older, validly signed index. A box that
  never saw a newer one takes it; a box that did keeps its newer one, silently. Both tested. `Valid-Until`
  bounds the freeze to 30 days, after which apt refuses the source.
- They **can see** which files a box fetches (that it runs swirlgate, which version).
- The bucket's request logs are in the maintainer's Cloudflare account; Cloudflare sees every request.

## Later

- **Move the signing subkey to an OpenPGP-capable token** (a YubiKey 5 series, firmware ≥ 5.2.3 for
  ed25519) and rotate — no date pressure. How: generate a new signing subkey on the signing machine with the
  primary brought back from the offline media for the occasion (`gpg --import` from the medium,
  `gpg --quick-add-key "$FPR" ed25519 sign 2y`, `gpg --edit-key "$FPR"` → `key N` → `keytocard`, then delete
  the primary's secret again as in O1), re-export `swirlgate.gpg`, commit it. **Users do need the new file:**
  a box's `/usr/share/keyrings/swirlgate.gpg` is the export it downloaded, holding the primary and the
  subkeys of that day; a signature by a subkey added later does not verify against it (`gpgv`: "No public
  key", apt then refuses the source). So: keep signing with the old subkey
  (`SWIRLGATE_APT_KEY=<old subkey fingerprint>`; the script passes it to gpg exactly), publish the new
  `swirlgate.gpg` (served at the root and carried by the `swirlgate` package, see "How a box gets the key"), wait until the boxes
  have it, then switch `SWIRLGATE_APT_KEY` to the new subkey and let the old one expire or revoke it. The primary
  and the published fingerprint stay the same.

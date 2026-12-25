# Signed releases — maintainer notes

How the files on a release page and the release's tag get a signature a reader can check. The tool:
`tools/release-sign.sh` (with no verb it prints its usage). User-facing text: `docs/install.md`,
`docs/install-quick.md`, `SECURITY.md`.

## What is signed

| | signed by | checked with |
|---|---|---|
| packages on `apt.swirlgate.org` | the archive key (`APT-REPOSITORY.md`) | `packaging/apt/swirlgate.gpg`, by apt |
| the release page's files: the ISO, its source archive, both `.deb`s | the release key, through one `SHA256SUMS` and its `SHA256SUMS.asc` | `packaging/release/swirlgate-release.gpg`, by `gpgv` |
| the tag `v<version>` | the release key | the same file, imported into a keyring (`gpg --import`), by `git verify-tag` |

A release page carries one list, `SHA256SUMS`, with a line for each file the project built for it (the ISO,
its source archive, both `.deb`s), and one detached signature over it, `SHA256SUMS.asc`. The signature says the list is the project's; the list says a
file is the one the project built. A `.sha256` beside a file says only that the download is whole: it comes
from the same page as the file.

The release key is a key of its own. It signs lists and tags and nothing else, the archive key signs the
apt indexes and nothing else, and `release-sign.sh` refuses a key file that holds the archive key. Losing one
key then leaves the other's signatures standing.

## Two machines

The split is the apt repository's (`APT-REPOSITORY.md`, "Two machines"): the build machine makes the files
and the list, the signing machine holds the release key's signing subkey and signs the list. The signing
machine does not need the ISO: it signs the list, and checks against it whatever listed file it does have
(the `.deb`s it put into the apt repository). As there, a compromised build machine means a signed bad
file; the signature proves where a file came from, not that the build was clean.

## The key (once, on the signing machine)

```
gpg --quick-generate-key 'Swirlgate release signing key <release@swirlgate.org>' ed25519 cert 3y
FPR=<the fingerprint it printed>
gpg --quick-add-key "$FPR" ed25519 sign 2y                                  # gpg asks for a passphrase
gpg --armor --export-secret-keys "$FPR" > swirlgate-release-primary.asc     # → two offline media,
cp ~/.gnupg/openpgp-revocs.d/"$FPR".rev <each medium>/                      #   with the revocation certificate
gpg --batch --yes --delete-secret-keys "$FPR!"                              # the primary's secret only
shred -u swirlgate-release-primary.asc
gpg -K "$FPR"                                                               # must show sec# and ssb
gpg --export "$FPR" > swirlgate-release.gpg                                 # binary: gpgv reads it as a keyring
```

`swirlgate-release.gpg` is committed as `packaging/release/swirlgate-release.gpg`, and its fingerprint is
published in `SECURITY.md`, on the quick install page and in every release's notes. Then, on the
signing machine, `~/.config/swirlgate/release.env` from `tools/release-sign.env.example` with
`SWIRLGATE_RELEASE_KEY=$FPR`.

Before the signing subkey expires its expiry is **extended** (`gpg --quick-set-expire "$FPR" 2y <subkey
fingerprint>`, with the primary brought back from the offline media as in `APT-REPOSITORY.md`, "How a box gets
the key, and rotating it"), and the exported file is committed again. Extend, do not replace: a signature
made by a subkey that has since expired no longer passes `release-sign.sh verify`, so a new subkey beside an
expired one would turn every older release's list bad.

## A release

```
# build machine, on the release commit, once the ISO and its source archive are built
tools/release-sign.sh sums dist/swirlgate_<v>_all.deb dist/swirlagent_<v>_all.deb \
    dist/swirlgate-installer-<v>-amd64.iso dist/swirlgate-installer-<v>-sources.tar      # writes dist/SHA256SUMS

# signing machine: the list travels with the .debs (apt-repo.sh add reads the same list)
mkdir -p ~/swirlgate-debs/<v> && cd ~/swirlgate-debs/<v>
scp build:<checkout>/dist/swirlgate_<v>_all.deb build:<checkout>/dist/swirlagent_<v>_all.deb build:<checkout>/dist/SHA256SUMS .
<checkout>/tools/release-sign.sh sign SHA256SUMS                                         # writes SHA256SUMS.asc

scp SHA256SUMS.asc build:<checkout>/dist/                                               # the signature goes back

# build machine: the whole set is checked before it is attached
tools/release-sign.sh verify --all dist/SHA256SUMS
```

Every copy is started from the signing machine, as with the apt repository: the build machine needs no way
into it. `sign` names the listed files it did not find beside the list; for a release that is the ISO and the source
archive. `verify --all` fails when a listed file is absent, so it is the check to run where every file is.

Attach `SHA256SUMS` and `SHA256SUMS.asc` to the release with the files. The list is made once per release:
a file added later means a new list and a new signature, never a second list.

## The tag

On the signing machine, in a git checkout that has the release commit:

```
git tag -s -u "$FPR" v<v> <release commit> -m 'swirlgate <v>'
git verify-tag --raw v<v> 2>&1 | grep VALIDSIG        # the line must end with $FPR
git push <remote> v<v>
```

`git verify-tag` checks against the keyring of whoever runs it, so on the signing machine a plain "good
signature" would be said for any key that keyring holds; the `VALIDSIG` line names the primary key that
signed. A reader imports the key file first (`gpg --import swirlgate-release.gpg`).

The release page is then made from that tag (`gh release create v<v> --verify-tag`), never by letting the
release create the tag: a tag made that way is unsigned. A tag is not moved or signed again once pushed.

## What a reader runs

```
curl -fsSLO https://raw.githubusercontent.com/swirlgate/swirlgate/main/packaging/release/swirlgate-release.gpg
gpg --show-keys swirlgate-release.gpg                       # the published fingerprint
gpgv --keyring ./swirlgate-release.gpg SHA256SUMS.asc SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

`gpgv` needs no keyring of the reader's own and no trust setting: it says `Good signature` when the list was
signed by the key in that file, and fails otherwise. It does **not** look at whether that key has expired or
been revoked (it prints `Good signature` for both; `release-sign.sh verify` refuses both). What protects a
reader is therefore the file itself: `packaging/release/swirlgate-release.gpg` holds only a key that is in
use, and a reader takes it from the repository at the time of the check, not from an old download.
`--ignore-missing` lets a reader who downloaded only the ISO check only the ISO.

## If the key is lost or exposed

This holds for the signing subkey as much as for the primary: `gpgv` does not see a revocation, so revoking
a subkey and committing the file again protects nobody. The exposed key has to leave the file.

Generate a new key as above, commit its file in place of the old one with the new fingerprint on every page
that prints it, and sign the current release's list (and a new tag for the next release) with the new key.
Publish the old key's revocation certificate from the offline media, and say all of it in an advisory:
signatures by the old key prove nothing from then on, for any release, and a release that is not signed
again can no longer be checked.

# Signed releases — maintainer notes

How the files on a release page and the release's tag get a signature a reader can check. The tool:
`tools/release-sign.sh` (with no verb it prints its usage). User-facing text: `docs/install.md`,
`docs/install-quick.md`, `SECURITY.md`.

## What is signed

| | signed by | checked with |
|---|---|---|
| packages on `apt.swirlgate.org` | the archive key (`APT-REPOSITORY.md`) | `packaging/apt/swirlgate.gpg`, by apt |
| the release page's files: the ISO, its source archive, both `.deb`s | the release key, through one `SHA256SUMS` and its `SHA256SUMS.asc` | `packaging/release/swirlgate-release.gpg`, by `gpgv` |
| the tag `v<version>` | the release key | the same file, by `git verify-tag` |

A release page carries one list, `SHA256SUMS`, with a line for every file a reader may download, and one
detached signature over it, `SHA256SUMS.asc`. The signature says the list is the project's; the list says a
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
published where the archive key's is: `SECURITY.md`, the install pages, every release's notes. Then, on the
signing machine, `~/.config/swirlgate/release.env` from `tools/release-sign.env.example` with
`SWIRLGATE_RELEASE_KEY=$FPR`.

The subkey's expiry is extended, or a new subkey added, the way the archive key's is (`APT-REPOSITORY.md`,
"How a box gets the key, and rotating it"); the file changes each time and is committed again. Signatures made before stay good: a reader
checks an old release with the current file, which holds every subkey the key ever had.

## A release

```
# build machine, on the release commit, once the ISO and its source archive are built
tools/release-sign.sh sums dist/swirlgate_<v>_all.deb dist/swirlagent_<v>_all.deb \
    dist/swirlgate-installer-<v>-amd64.iso dist/swirlgate-installer-<v>-sources.tar      # writes dist/SHA256SUMS

# signing machine: the list travels with the .debs (apt-repo.sh add reads the same list)
cd ~/swirlgate-debs/<v>
scp build:<checkout>/dist/swirlgate_<v>_all.deb build:<checkout>/dist/swirlagent_<v>_all.deb build:<checkout>/dist/SHA256SUMS .
<checkout>/tools/release-sign.sh sign SHA256SUMS                                         # writes SHA256SUMS.asc

# build machine: the signature comes back, and the whole set is checked before it is attached
scp signing:swirlgate-debs/<v>/SHA256SUMS.asc dist/
tools/release-sign.sh verify --all dist/SHA256SUMS
```

`sign` names the listed files it did not find beside the list; for a release that is the ISO and the source
archive. `verify --all` fails when a listed file is absent, so it is the check to run where every file is.

Attach `SHA256SUMS` and `SHA256SUMS.asc` to the release with the files. The list is made once per release:
a file added later means a new list and a new signature, never a second list.

## The tag

On the signing machine, in a git checkout that has the release commit:

```
git tag -s -u "$FPR" v<v> <release commit> -m 'swirlgate <v>'
git verify-tag v<v>
git push <remote> v<v>
```

The release page is then made from that tag (`gh release create v<v> --verify-tag`), never by letting the
release create the tag: a tag made that way is unsigned. A tag is not moved or signed again once pushed.

## What a reader runs

```
curl -fsSLO https://raw.githubusercontent.com/swirlgate/swirlgate/main/packaging/release/swirlgate-release.gpg
gpg --show-keys swirlgate-release.gpg                       # the published fingerprint
gpgv --keyring ./swirlgate-release.gpg SHA256SUMS.asc SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

`gpgv` needs no keyring of the reader's own and no trust setting: it says `Good signature` for the key in
that file or it fails. `--ignore-missing` lets a reader who downloaded only the ISO check only the ISO.

## If the key is lost or exposed

Publish the revocation certificate from the offline media, generate a new key as above, commit the new file
and the new fingerprint, and sign the current release's list again with the new key. Say so in an advisory:
signatures by the revoked key prove nothing from then on, for any release.

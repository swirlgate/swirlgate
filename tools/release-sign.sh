#!/bin/bash
# The files of a release page (the installer ISO, its source archive, the .debs): one SHA256SUMS that
# lists them, and one detached signature over that list. The files are built on one machine and the
# list is signed on another.
#
#   tools/release-sign.sh sums <file>…               (build machine) SHA256SUMS beside the files
#   tools/release-sign.sh sign <SHA256SUMS>          (signing machine) SHA256SUMS.asc beside the list
#   tools/release-sign.sh verify [--all] <SHA256SUMS>   the signature, then every listed file beside the list
#
# A reader checks a download in two steps: the signature says the list is the project's, the list says
# the file is the one the project built. The release key signs nothing but such lists and the release
# tags; it is not the apt repository's key, so that losing one does not put the other in doubt.
#
# What it needs from the operator comes from the environment or, for what the environment does not set,
# ~/.config/swirlgate/release.env (SWIRLGATE_RELEASE_CONFIG elsewhere; tools/release-sign.env.example):
#   SWIRLGATE_RELEASE_KEY     the signing key's full fingerprint (the primary's or the signing subkey's)
#   SWIRLGATE_RELEASE_PUBKEY  the public key readers check against (default packaging/release/swirlgate-release.gpg)
# The script never generates, exports, imports or moves a key. It signs only with the configured
# fingerprint, only when that is the one key in the public key file, and keeps a signature only after
# gpgv has checked it against that file alone.
set -euo pipefail
umask 022
export LC_ALL=C

REPO=$(cd "$(dirname "$0")/.." && pwd)

die() { echo "release-sign: $*" >&2; exit 1; }
say() { echo "release-sign: $*" >&2; }

CONFIG=${SWIRLGATE_RELEASE_CONFIG:-$HOME/.config/swirlgate/release.env}
if [ -r "$CONFIG" ]; then
    # KEY=value lines only (no shell is run); a variable the environment sets wins.
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in ''|'#'*) continue ;; esac
        [[ $line =~ ^(SWIRLGATE_RELEASE_(KEY|PUBKEY))=(.*)$ ]] ||
            die "$CONFIG: not a setting this script knows: $line"
        name=${BASH_REMATCH[1]}; value=${BASH_REMATCH[3]}
        value=${value#\"}; value=${value%\"}; value=${value#\'}; value=${value%\'}
        [ -n "${!name+x}" ] || printf -v "$name" '%s' "$value"
    done < "$CONFIG"
fi
KEY=$(printf '%s' "${SWIRLGATE_RELEASE_KEY:-}" | tr -d ' ' | tr a-f A-F)
PUBKEY=${SWIRLGATE_RELEASE_PUBKEY:-$REPO/packaging/release/swirlgate-release.gpg}
PUBKEY=${PUBKEY/#\~/$HOME}
APT_PUBKEY=$REPO/packaging/apt/swirlgate.gpg

TMP=$(mktemp -d "${TMPDIR:-/tmp}/release-sign.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

need_tools() {  # need_tools <command>…: each one, or the package that brings it
    local c pkg missing=""
    for c in "$@"; do
        command -v "$c" >/dev/null && continue
        case $c in gpg) pkg=gnupg ;; gpgv) pkg=gpgv ;; *) pkg=coreutils ;; esac
        case " $missing " in *" $pkg "*) ;; *) missing="$missing $pkg" ;; esac
    done
    [ -z "$missing" ] || die "missing tools: sudo apt install$missing"
}

primaries_of() {  # primaries_of <key file>: the fingerprint of every primary key in it, one per line
    local home rows
    home=$(mktemp -d "$TMP/gnupg.XXXXXX")
    rows=$(GNUPGHOME=$home gpg --batch --quiet --with-colons --show-keys "$1" 2>/dev/null) ||
        die "$1 is not an OpenPGP key file, so the release key cannot be told from the apt repository's"
    printf '%s\n' "$rows" | awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;p=0}'
}
PRIMARY="" SUBKEYS="" SIGNER=""
key_file_ok() {  # the public key file: binary, exactly one primary key, not the apt key; sets PRIMARY and SUBKEYS
    [ -r "$PUBKEY" ] || die "no public key file $PUBKEY (export the release key there: dev/RELEASE-SIGNING.md)"
    # gpgv reads a keyring, and a keyring is the binary form.
    [ "$(head -c 5 "$PUBKEY")" != "-----" ] || die "$PUBKEY is ASCII-armored; gpgv wants the binary form (gpg --export, no --armor)"
    local home rows
    home=$(mktemp -d "$TMP/gnupg.XXXXXX")
    rows=$(GNUPGHOME=$home gpg --batch --quiet --with-colons --show-keys "$PUBKEY" 2>/dev/null) ||
        die "$PUBKEY is not an OpenPGP key"
    [ "$(printf '%s\n' "$rows" | grep -c '^pub:')" = 1 ] || die "$PUBKEY must hold exactly one key"
    # A reader that stops early (awk's exit) must not sit behind a pipe: with pipefail a writer that is
    # still writing then dies of SIGPIPE and the script ends with 141 and no message.
    PRIMARY=$(awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;exit}' <<<"$rows")
    SUBKEYS=$(printf '%s\n' "$rows" | awk -F: '$1=="sub"{s=1;next} s&&$1=="fpr"{print $10;s=0}')
    [ -n "$PRIMARY" ] || die "no fingerprint in $PUBKEY"
    # The apt key file may hold two primaries while that key is being replaced: none of them signs a release.
    local apt_keys
    if [ -r "$APT_PUBKEY" ]; then
        apt_keys=$(primaries_of "$APT_PUBKEY")      # its own statement: a failure in $( ) must end the script
        ! grep -qx "$PRIMARY" <<<"$apt_keys" ||
            die "$PUBKEY holds the apt repository's key: releases are signed with a key of their own"
    else
        say "note: no $APT_PUBKEY here, so the release key was not compared with the apt repository's"
    fi
}
need_key() {  # before anything is signed: the configured fingerprint is the key in the file
    [ -n "$KEY" ] || die "no signing key: set SWIRLGATE_RELEASE_KEY (the full fingerprint) in $CONFIG or the environment"
    [[ $KEY =~ ^[0-9A-F]{40}$ ]] || die "SWIRLGATE_RELEASE_KEY must be a full 40-hex-digit fingerprint, not '$KEY'"
    key_file_ok
    if [ "$KEY" != "$PRIMARY" ] && ! grep -qx "$KEY" <<<"$SUBKEYS"; then
        die "SWIRLGATE_RELEASE_KEY $KEY is not the key in $PUBKEY ($PRIMARY): refusing to sign with it"
    fi
    # The primary's fingerprint lets gpg pick the newest signing subkey; a subkey's is used exactly ("!").
    SIGNER=$KEY; [ "$KEY" = "$PRIMARY" ] || SIGNER="$KEY!"
}
check_sig() {  # check_sig <signature> <list>: one good signature by the key in $PUBKEY, else fail
    local st
    st=$(gpgv --status-fd 1 --keyring "$(realpath "$PUBKEY")" "$1" "$2" 2>/dev/null) || return 1
    [ "$(printf '%s\n' "$st" | grep -c '^\[GNUPG:\] VALIDSIG ')" = 1 ] || return 1
    ! grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG) ' <<<"$st" || return 1
    printf '%s\n' "$st" | awk -v p="$PRIMARY" '$2=="VALIDSIG" && $NF == p { ok=1 } END { exit ok ? 0 : 1 }'
}

# A list names files, never paths: it is checked in the directory a reader downloaded into, and a name
# with a directory in it would make `sha256sum -c` read somewhere else.
NAME_RE='[A-Za-z0-9][A-Za-z0-9._+~-]*'
read_list() {  # read_list <SHA256SUMS>: "<sum> <name>" lines on stdout; dies on a line that is not one
    local line
    declare -A seen=()
    [ -s "$1" ] || die "$1 is missing or empty"
    while IFS= read -r line || [ -n "$line" ]; do
        [[ $line =~ ^([0-9a-f]{64})\ \ ($NAME_RE)$ ]] ||
            die "$1: not a '<sha256>  <file name>' line: $line"
        [ -z "${seen[${BASH_REMATCH[2]}]+x}" ] || die "$1 lists ${BASH_REMATCH[2]} twice"
        seen[${BASH_REMATCH[2]}]=1
        echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
    done < "$1"
}
check_files() {  # check_files <SHA256SUMS> <all: 0|1>: every listed file beside the list matches; sets ABSENT
    local d sum name got bad=0
    d=$(dirname "$1")
    ABSENT=""
    read_list "$1" > "$TMP/list"
    while read -r sum name; do
        if [ ! -f "$d/$name" ]; then
            ABSENT="$ABSENT $name"
            continue
        fi
        got=$(sha256sum "$d/$name"); got=${got%% *}
        if [ "$got" = "$sum" ]; then echo "ok   $name"; else echo "FAIL $name does not match the list"; bad=1; fi
    done < "$TMP/list"
    [ "$bad" = 0 ] || die "a file beside $1 is not the file the list names"
    if [ -n "$ABSENT" ]; then
        [ "$2" = 0 ] || die "listed but not beside $1:$ABSENT"
        say "not beside the list, so not checked:$ABSENT"
    fi
}

cmd_sums() {
    [ $# -gt 0 ] || die "usage: sums <file>…"
    need_tools sha256sum
    local d f; d=$(dirname "$1")
    for f in "$@"; do
        [ "$(dirname "$f")" = "$d" ] || die "sums: all files must be in one directory"
        [ -f "$f" ] || die "sums: no file $f"
        [[ $(basename "$f") =~ ^$NAME_RE$ ]] || die "sums: a name the list cannot carry: $(basename "$f")"
        case $(basename "$f") in
            SHA256SUMS|SHA256SUMS.asc) die "sums: the list does not list itself or its signature: $f" ;;
        esac
    done
    (cd "$d" && for f in "$@"; do sha256sum "$(basename "$f")"; done) > "$TMP/sums"
    read_list "$TMP/sums" >/dev/null
    cp "$TMP/sums" "$d/SHA256SUMS"
    cat "$d/SHA256SUMS"
    say "wrote $d/SHA256SUMS"
}

cmd_sign() {
    [ $# = 1 ] || die "usage: sign <SHA256SUMS>"
    need_tools gpg gpgv sha256sum
    need_key
    # The list came from the build machine. What of it is here (the .debs that went into the apt
    # repository, as a rule) must be what the list says, so one release cannot carry two builds.
    check_files "$1" 0
    gpg --quiet --yes --local-user "$SIGNER" --digest-algo SHA512 --armor --detach-sign \
        --output "$TMP/list.asc" "$1" ||
        die "gpg could not sign with $KEY (is its secret key in this keyring?)"
    check_sig "$TMP/list.asc" "$1" || die "the signature does not verify against $PUBKEY alone: refusing"
    cp "$TMP/list.asc" "$1.asc"
    say "wrote $1.asc (key $PRIMARY)"
}

cmd_verify() {
    local all=0
    [ "${1:-}" != --all ] || { all=1; shift; }
    [ $# = 1 ] || die "usage: verify [--all] <SHA256SUMS>"
    need_tools gpg gpgv sha256sum
    key_file_ok
    [ -f "$1.asc" ] || die "no signature $1.asc"
    read_list "$1" >/dev/null
    check_sig "$1.asc" "$1" || die "$1.asc is not a good signature over $1 by the key in $PUBKEY"
    echo "ok   signature by $PRIMARY"
    check_files "$1" "$all"
}

cmd=${1:-}
[ $# -eq 0 ] || shift
case $cmd in
    sums) cmd_sums "$@" ;;
    sign) cmd_sign "$@" ;;
    verify) cmd_verify "$@" ;;
    *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac

#!/bin/bash
# The project's public apt repository (apt.swirlgate.org): build, sign, check and upload it.
# The .debs are built on one machine and signed on another; SHA256SUMS travels with them.
#
#   tools/apt-repo.sh sums <deb>…                   (build machine) SHA256SUMS beside the .debs
#   tools/apt-repo.sh add <stable|testing> [--sums F] <deb>…   checked against SHA256SUMS, into a suite, signed
#   tools/apt-repo.sh promote <version>             the files testing lists at <version>, into stable
#   tools/apt-repo.sh refresh                       re-sign both suites: new Date/Valid-Until, nothing else
#   tools/apt-repo.sh rollback                      the indexes before the last write, signed again
#   tools/apt-repo.sh verify local [dir]|http [url]|https [url]   [--min-days N]
#   tools/apt-repo.sh upload                        the tree to the rclone remote, indexes last
#   tools/apt-repo.sh pull | status | serve [port]
#
# A static tree: one pool for both suites (a file in it is never replaced or deleted), per suite
# main/binary-{all,amd64,arm64}/Packages(.xz) with by-hash copies, Release, Release.gpg, InRelease.
# The indexes are the only state: which versions a suite holds is what its Packages lists.
#
# What it needs from the operator comes from the environment or, for what the environment does not set,
# ~/.config/swirlgate/apt-repo.env (SWIRLGATE_APT_CONFIG elsewhere; tools/apt-repo.env.example):
#   SWIRLGATE_APT_KEY     the signing key's full fingerprint (the primary's or the signing subkey's)
#   SWIRLGATE_APT_REMOTE  rclone remote:bucket the tree is uploaded to (credentials stay in rclone.conf)
#   SWIRLGATE_APT_DIR     the working tree (default ~/.local/share/swirlgate-apt)
#   SWIRLGATE_APT_HOST    the served name, for verify http|https and upload's cache check
#   SWIRLGATE_APT_PUBKEY  the public key users trust (default packaging/apt/swirlgate.gpg)
#   SWIRLGATE_APT_INDEX   the landing page's source (default index.html beside the public key file)
# The script never generates, exports, imports or moves a key. It signs only with the configured
# fingerprint, only when that is the one key in the public key file, and keeps a signature only after
# gpgv has checked it against that file alone.
set -euo pipefail
umask 022
export LC_ALL=C

REPO=$(cd "$(dirname "$0")/.." && pwd)
SUITES=(stable testing)
ARCHES=(all amd64 arm64)
COMPONENT=main
KEEP=3                 # versions per package per suite (testing: 3 releases + 3 candidates)
VALID_DAYS=30          # Valid-Until = Date + 30 days; refresh at least every 14
MIN_DAYS=10            # verify fails when Valid-Until is closer than this

die() { echo "apt-repo: $*" >&2; exit 1; }
say() { echo "apt-repo: $*" >&2; }

CONFIG=${SWIRLGATE_APT_CONFIG:-$HOME/.config/swirlgate/apt-repo.env}
if [ -r "$CONFIG" ]; then
    # KEY=value lines only (no shell is run); a variable the environment sets wins.
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in ''|'#'*) continue ;; esac
        [[ $line =~ ^(SWIRLGATE_APT_(KEY|REMOTE|DIR|HOST|PUBKEY|INDEX))=(.*)$ ]] ||
            die "$CONFIG: not a setting this script knows: $line"
        name=${BASH_REMATCH[1]}; value=${BASH_REMATCH[3]}
        value=${value#\"}; value=${value%\"}; value=${value#\'}; value=${value%\'}
        [ -n "${!name+x}" ] || printf -v "$name" '%s' "$value"
    done < "$CONFIG"
fi
DIR=${SWIRLGATE_APT_DIR:-$HOME/.local/share/swirlgate-apt}
DIR=${DIR/#\~/$HOME}
TREE=$DIR/tree         # what is served: pool/, dists/, swirlgate.gpg, index.html
PREV=$DIR/prev         # dists/ before the last write (rollback)
SYNCED=$DIR/synced     # the remote's InRelease hashes at the last pull or upload
KEY=$(printf '%s' "${SWIRLGATE_APT_KEY:-}" | tr -d ' ' | tr a-f A-F)
REMOTE=${SWIRLGATE_APT_REMOTE:-}
HOST=${SWIRLGATE_APT_HOST-apt.swirlgate.org}
PUBKEY=${SWIRLGATE_APT_PUBKEY:-$REPO/packaging/apt/swirlgate.gpg}
PUBKEY=${PUBKEY/#\~/$HOME}
INDEX_SRC=${SWIRLGATE_APT_INDEX:-$(dirname "$PUBKEY")/index.html}
INDEX_SRC=${INDEX_SRC/#\~/$HOME}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/apt-repo.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

need_tools() {  # need_tools <command>…: each one, or the package that brings it
    local c pkg missing=""
    for c in "$@"; do
        command -v "$c" >/dev/null && continue
        case $c in
            apt-ftparchive) pkg=apt-utils ;; gpg) pkg=gnupg ;; gpgv) pkg=gpgv ;; rclone) pkg=rclone ;;
            xz) pkg=xz-utils ;; dpkg-deb|dpkg) pkg=dpkg ;; curl) pkg=curl ;; flock) pkg=util-linux ;;
            python3) pkg=python3 ;; *) pkg=coreutils ;;
        esac
        case " $missing " in *" $pkg "*) ;; *) missing="$missing $pkg" ;; esac
    done
    [ -z "$missing" ] || die "missing tools: sudo apt install$missing"
}
TOOLS_WRITE=(apt-ftparchive gpg gpgv xz dpkg-deb dpkg flock sha256sum)

PRIMARY="" SUBKEYS="" SIGNER=""
key_file_ok() {  # the public key file: binary, exactly one primary key; sets PRIMARY and SUBKEYS
    [ -r "$PUBKEY" ] || die "no public key file $PUBKEY (export the archive key there: dev/APT-REPOSITORY.md)"
    [ "$(head -c 5 "$PUBKEY")" != "-----" ] || die "$PUBKEY is ASCII-armored; apt's Signed-By wants the binary form (gpg --export, no --armor)"
    local home rows
    home=$(mktemp -d "$TMP/gnupg.XXXXXX")
    rows=$(GNUPGHOME=$home gpg --batch --quiet --with-colons --show-keys "$PUBKEY" 2>/dev/null) ||
        die "$PUBKEY is not an OpenPGP key"
    [ "$(printf '%s\n' "$rows" | grep -c '^pub:')" = 1 ] || die "$PUBKEY must hold exactly one key"
    # A reader that stops early (awk's exit, grep -q, head) must not sit behind a pipe here: with pipefail a writer
    # that is still writing then dies of SIGPIPE and the script ends with 141 and no message. Here-strings and
    # readers that read to the end instead.
    PRIMARY=$(awk -F: '$1=="pub"{p=1;next} p&&$1=="fpr"{print $10;exit}' <<<"$rows")
    SUBKEYS=$(printf '%s\n' "$rows" | awk -F: '$1=="sub"{s=1;next} s&&$1=="fpr"{print $10;s=0}')
    [ -n "$PRIMARY" ] || die "no fingerprint in $PUBKEY"
}
need_key() {  # before anything is signed: the configured fingerprint is the key in the file
    [ -n "$KEY" ] || die "no signing key: set SWIRLGATE_APT_KEY (the full fingerprint) in $CONFIG or the environment"
    [[ $KEY =~ ^[0-9A-F]{40}$ ]] || die "SWIRLGATE_APT_KEY must be a full 40-hex-digit fingerprint, not '$KEY'"
    key_file_ok
    if [ "$KEY" != "$PRIMARY" ] && ! grep -qx "$KEY" <<<"$SUBKEYS"; then
        die "SWIRLGATE_APT_KEY $KEY is not the key in $PUBKEY ($PRIMARY): refusing to sign with it"
    fi
    # The primary's fingerprint lets gpg pick the newest signing subkey; a subkey's is used exactly ("!").
    SIGNER=$KEY; [ "$KEY" = "$PRIMARY" ] || SIGNER="$KEY!"
}
render_index() {  # render_index <file>: the landing page's source with the key file's fingerprint filled in
    local fp
    [ -r "$INDEX_SRC" ] || die "no landing page source $INDEX_SRC (packaging/apt/index.html beside the public key file)"
    grep -q '@FINGERPRINT@' "$INDEX_SRC" || die "$INDEX_SRC has no @FINGERPRINT@ to fill in"
    [ -n "$PRIMARY" ] || key_file_ok
    fp=$(printf '%s' "$PRIMARY" | sed -E 's/(....)/\1 /g; s/^(.{4} .{4} .{4} .{4} .{4}) /\1  /; s/ $//')
    sed "s/@FINGERPRINT@/$fp/g" "$INDEX_SRC" > "$1"
}
check_root() {  # check_root <tree>: the top level holds only what the repository serves; anything else fails
    local e
    for e in "$1"/* "$1"/.[!.]*; do
        [ -e "$e" ] || continue
        case ${e##*/} in dists|pool|swirlgate.gpg|index.html) ;; *) fail "a file the repository does not serve is at the root of the tree: ${e##*/}" ;; esac
    done
}
can_sign() {  # before anything is written: the keyring signs with $KEY and gpgv checks it against $PUBKEY
    echo "swirlgate apt-repo signing check" > "$TMP/probe"
    gpg --quiet --yes --local-user "$SIGNER" --digest-algo SHA512 --clearsign --output "$TMP/probe.asc" "$TMP/probe" ||
        die "gpg could not sign with $KEY (is its secret key in this keyring?)"
    check_sig "$TMP/probe.asc" || die "a signature with $KEY does not verify against $PUBKEY alone: refusing"
}
check_sig() {  # check_sig <signed file> [<data file>]: one good signature by the key in $PUBKEY, else fail
    local st
    st=$(gpgv --status-fd 1 --keyring "$(realpath "$PUBKEY")" "$@" 2>/dev/null) || return 1
    [ "$(printf '%s\n' "$st" | grep -c '^\[GNUPG:\] VALIDSIG ')" = 1 ] || return 1
    ! grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG) ' <<<"$st" || return 1
    printf '%s\n' "$st" | awk -v p="$PRIMARY" -v k="$KEY" '
        $2=="VALIDSIG" { if ($NF == p && (k == "" || k == $3 || k == p)) ok=1 }
        END { exit ok ? 0 : 1 }'
}

vsort_desc() {  # versions on stdin, newest first (dpkg's order: 0.1.0~rc3 < 0.1.0)
    local -a vs=() out=()
    local v i placed
    while IFS= read -r v; do [ -n "$v" ] && vs+=("$v"); done
    for v in "${vs[@]+"${vs[@]}"}"; do
        placed=0
        for i in "${!out[@]}"; do
            if dpkg --compare-versions "$v" gt "${out[$i]}"; then
                out=("${out[@]:0:$i}" "$v" "${out[@]:$i}"); placed=1; break
            fi
        done
        [ "$placed" = 1 ] || out+=("$v")
    done
    [ "${#out[@]}" = 0 ] || printf '%s\n' "${out[@]}"
}
is_candidate() { [[ $1 == *"~"* ]]; }   # a version such as 0.1.0~rc3 is a release candidate, never stable

# A suite's members are the pool paths its binary-all/Packages lists. Every rebuild writes the same
# stanzas into all three arch indexes, from one scan of the pool.
members_of() {  # members_of <dists dir> <suite>
    local f=$1/$2/$COMPONENT/binary-all/Packages
    if [ -f "$f" ]; then awk '/^Filename: /{print $2}' "$f"; fi
}
scan_pool() {  # every .deb in the pool: "<path> <package> <version>" lines, and the stanzas in $TMP/pool.stanzas
    (cd "$TREE" && apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false \
        -o APT::FTPArchive::SHA512=false packages pool 2>"$TMP/ftparchive.err") > "$TMP/pool.stanzas" ||
        { cat "$TMP/ftparchive.err" >&2; die "apt-ftparchive packages failed"; }
    awk '/^Package: /{p=$2} /^Version: /{v=$2} /^Filename: /{f=$2} /^$/{if(f)print f, p, v; f=""}
         END{if(f)print f, p, v}' "$TMP/pool.stanzas" > "$TMP/pool.index"
}
prune() {  # prune <suite> <newest stable per package file>: member paths on stdin → kept paths on stdout
    local suite=$1 newest=$2 path pkg ver top n
    declare -A pkg_of=() ver_of=() path_of=() pkgs=()
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        pkg=$(awk -v f="$path" '$1==f{print $2}' "$TMP/pool.index")
        ver=$(awk -v f="$path" '$1==f{print $3}' "$TMP/pool.index")
        if [ -z "$pkg" ] || [ -z "$ver" ]; then die "$path is listed but not in the pool"; fi
        pkg_of[$path]=$pkg; ver_of[$path]=$ver; path_of[$pkg/$ver]=$path; pkgs[$pkg]=1
    done
    for pkg in "${!pkgs[@]}"; do
        local -a rel=() cand=()
        while IFS= read -r ver; do
            if is_candidate "$ver"; then cand+=("$ver"); else rel+=("$ver"); fi
        done < <(for path in "${!pkg_of[@]}"; do
                     [ "${pkg_of[$path]}" = "$pkg" ] && echo "${ver_of[$path]}"; done | vsort_desc)
        n=0
        for ver in "${rel[@]+"${rel[@]}"}"; do
            if [ $n -lt $KEEP ]; then echo "${path_of[$pkg/$ver]}"; fi; n=$((n + 1))
        done
        [ "$suite" = testing ] || continue          # stable never lists a candidate
        top=$(awk -v p="$pkg" '$1==p{print $2}' "$newest")
        n=0
        for ver in "${cand[@]+"${cand[@]}"}"; do
            # a candidate older than stable's newest release drops out (at promotion)
            if [ -n "$top" ] && dpkg --compare-versions "$ver" lt "$top"; then continue; fi
            if [ $n -lt $KEEP ]; then echo "${path_of[$pkg/$ver]}"; fi; n=$((n + 1))
        done
    done
}
write_packages() {  # write_packages <dists dir> <suite> <member list file>: Packages, .xz and by-hash per arch
    local d=$1/$2/$COMPONENT arch pkg f
    # stanzas in a fixed order: by package, newest version first
    awk 'NR==FNR{k[$1]=1; next} ($1 in k){print $2, $3, $1}' "$3" "$TMP/pool.index" > "$TMP/order.pv"
    : > "$TMP/order"
    while IFS= read -r pkg; do
        awk -v p="$pkg" '$1==p{print $2}' "$TMP/order.pv" | vsort_desc | while IFS= read -r ver; do
            awk -v p="$pkg" -v v="$ver" '$1==p && $2==v{print $3}' "$TMP/order.pv"
        done >> "$TMP/order"
    done < <(awk '{print $1}' "$TMP/order.pv" | sort -u)
    [ "$(wc -l < "$TMP/order")" = "$(grep -c . "$3" || true)" ] || die "a member of $2 has no stanza"
    : > "$TMP/Packages"
    while IFS= read -r f; do
        awk -v f="$f" '/^Filename: /{hit=($2==f)} {buf=buf $0 "\n"} /^$/{if(hit) printf "%s", buf; buf=""; hit=0}
                       END{if(hit) printf "%s\n", buf}' "$TMP/pool.stanzas" >> "$TMP/Packages"
    done < "$TMP/order"
    for arch in "${ARCHES[@]}"; do
        mkdir -p "$d/binary-$arch/by-hash/SHA256"
        cp "$TMP/Packages" "$d/binary-$arch/Packages"
        xz -T1 -9 -c "$TMP/Packages" > "$d/binary-$arch/Packages.xz"
        for f in Packages Packages.xz; do
            cp "$d/binary-$arch/$f" "$d/binary-$arch/by-hash/SHA256/$(sha256sum < "$d/binary-$arch/$f" | cut -d' ' -f1)"
        done
    done
}
write_release() {  # write_release <dists dir> <suite>: Release from the indexes as they are, then sign it
    local s=$1/$2 now date until
    rm -f "$s/Release" "$s/InRelease" "$s/Release.gpg"
    now=$(date -u +%s)
    date=$(date -u -d "@$now" '+%a, %d %b %Y %H:%M:%S UTC')
    until=$(date -u -d "@$((now + VALID_DAYS * 86400))" '+%a, %d %b %Y %H:%M:%S UTC')
    {
        printf 'Origin: Swirlgate\nLabel: Swirlgate\nSuite: %s\nCodename: %s\nComponents: %s\n' "$2" "$2" "$COMPONENT"
        printf 'Architectures: %s\nAcquire-By-Hash: yes\nDate: %s\nValid-Until: %s\n' "${ARCHES[*]}" "$date" "$until"
        (cd "$s" && apt-ftparchive -o APT::FTPArchive::MD5=false -o APT::FTPArchive::SHA1=false \
            -o APT::FTPArchive::SHA512=false release .) | sed -n '/^SHA256:$/,$p'
    } > "$TMP/Release.new"                          # outside the suite: it must not list itself
    mv "$TMP/Release.new" "$s/Release"
    [ "$(sed -n '/^SHA256:$/,$p' "$s/Release" | grep -c ' main/binary-')" = $((2 * ${#ARCHES[@]})) ] ||
        die "Release for $2 does not list the ${#ARCHES[@]}×2 indexes"
    gpg --quiet --yes --local-user "$SIGNER" --digest-algo SHA512 --clearsign --output "$s/InRelease" "$s/Release" ||
        die "gpg could not sign with $KEY"
    gpg --quiet --yes --local-user "$SIGNER" --digest-algo SHA512 --armor --detach-sign --output "$s/Release.gpg" "$s/Release" ||
        die "gpg could not sign with $KEY"
    if ! check_sig "$s/InRelease" || ! check_sig "$s/Release.gpg" "$s/Release"; then
        die "the signature on $2 does not verify against $PUBKEY alone: nothing changed"
    fi
    if ! gpgv --keyring "$(realpath "$PUBKEY")" --output "$TMP/signed" "$s/InRelease" 2>/dev/null ||
       ! cmp -s "$TMP/signed" "$s/Release"; then die "InRelease for $2 does not carry exactly its Release"; fi
}

lock() {
    if [ ! -d "$TREE/dists" ] && [ -d "$PREV/dists" ]; then
        die "$TREE/dists is missing (an interrupted write?): the last good indexes are in $PREV/dists; check them and move them back"
    fi
    mkdir -p "$DIR" "$TREE/pool" "$TREE/dists"
    exec 9>"$DIR/lock"
    flock -n 9 || die "another apt-repo run holds $DIR/lock"
}
need_rclone() {
    [ -n "$REMOTE" ] || die "no remote: set SWIRLGATE_APT_REMOTE (rclone remote:bucket) in $CONFIG"
    command -v rclone >/dev/null || die "rclone is not installed"
}
state_local() {  # "<suite> <sha256 of InRelease, or ->" per suite, of a tree
    local s
    for s in "${SUITES[@]}"; do
        if [ -f "$1/dists/$s/InRelease" ]; then echo "$s $(sha256sum < "$1/dists/$s/InRelease" | cut -d' ' -f1)"
        else echo "$s -"; fi
    done
}
state_remote() {  # the same for the remote; dies on any error but "not there"
    local s code list
    for s in "${SUITES[@]}"; do
        code=0; list=$(rclone lsf --files-only "$REMOTE/dists/$s/" 2>"$TMP/rclone.err") || code=$?
        if [ $code = 3 ] || { [ $code = 0 ] && ! grep -qx InRelease <<<"$list"; }; then
            echo "$s -"; continue
        fi
        [ $code = 0 ] || { cat "$TMP/rclone.err" >&2; die "cannot list $REMOTE/dists/$s (rclone exit $code)"; }
        rclone cat "$REMOTE/dists/$s/InRelease" > "$TMP/remote.InRelease" || die "cannot read $REMOTE/dists/$s/InRelease"
        echo "$s $(sha256sum < "$TMP/remote.InRelease" | cut -d' ' -f1)"
    done
}
empty_state() { ! grep -qv ' -$' "$1"; }
pull() {  # bring the remote's tree here unless this tree holds signed work the remote has not got yet
    if [ -z "$REMOTE" ]; then say "no remote configured: working on the local tree only"; return; fi
    need_rclone
    state_remote > "$TMP/remote.state"
    state_local "$TREE" > "$TMP/local.state"
    if cmp -s "$TMP/remote.state" "$TMP/local.state"; then cp "$TMP/remote.state" "$SYNCED"; return; fi
    if empty_state "$TMP/remote.state"; then say "the remote holds no indexes yet: nothing to pull"; return; fi
    if [ -f "$SYNCED" ] && cmp -s "$TMP/remote.state" "$SYNCED"; then
        say "this tree has changes the remote has not got yet (upload them); not pulling"; return
    fi
    if ! empty_state "$TMP/local.state" && { [ ! -f "$SYNCED" ] || ! cmp -s "$TMP/local.state" "$SYNCED"; }; then
        die "the remote changed since this tree last saw it, and this tree has changes of its own: $DIR/tree
  either upload from the machine that made the remote's changes, or move $TREE away and pull again"
    fi
    say "pulling $REMOTE"
    rclone copy --checksum "$REMOTE" "$TREE" || die "pull from $REMOTE failed"
    state_local "$TREE" > "$TMP/local.state"
    cmp -s "$TMP/remote.state" "$TMP/local.state" || die "the remote changed during the pull; run it again"
    key_file_ok
    verify_dir "$TREE/dists" 0 > "$TMP/pull.verify" ||
        { grep '^FAIL' "$TMP/pull.verify" >&2; die "the pulled tree is incomplete (an interrupted pull?): run pull again"; }
    cp "$TMP/remote.state" "$SYNCED"
    rm -rf "$PREV"                                  # its prev/ belonged to another history
}

# A write builds a new dists/ beside the tree, signs and checks it, and only then swaps it in; the old
# one becomes prev/ (rollback). The pool only ever gains files.
stage_begin() { rm -rf "$DIR/stage"; mkdir -p "$DIR/stage"; cp -a "$TREE/dists" "$DIR/stage/dists"; }
stage_commit() {
    verify_dir "$DIR/stage/dists" 1 > "$TMP/stage.verify" ||
        { grep '^FAIL' "$TMP/stage.verify" >&2; die "the new indexes did not verify: nothing changed"; }
    rm -rf "$PREV.old"; [ ! -d "$PREV" ] || mv "$PREV" "$PREV.old"
    mkdir -p "$PREV"
    mv "$TREE/dists" "$PREV/dists"
    mv "$DIR/stage/dists" "$TREE/dists"
    rm -rf "$DIR/stage" "$PREV.old"
    cp "$PUBKEY" "$TREE/swirlgate.gpg"
    if [ -r "$INDEX_SRC" ]; then render_index "$TREE/index.html"
    else say "note: no landing page source at $INDEX_SRC; the tree's page is not written"; fi
}
rebuild() {  # both suites from $TMP/{stable,testing}.want: pruned, written, signed, swapped in
    local s pkg
    scan_pool
    for s in "${SUITES[@]}"; do sort -u -o "$TMP/$s.want" "$TMP/$s.want"; done
    prune stable /dev/null < "$TMP/stable.want" | sort > "$TMP/stable.keep"
    awk 'NR==FNR{k[$1]=1; next} ($1 in k){print $2, $3}' "$TMP/stable.keep" "$TMP/pool.index" > "$TMP/stable.pv"
    while IFS= read -r pkg; do
        echo "$pkg $(awk -v p="$pkg" '$1==p{print $2}' "$TMP/stable.pv" | vsort_desc | sed -n 1p)"
    done < <(awk '{print $1}' "$TMP/stable.pv" | sort -u) > "$TMP/newest"
    prune testing "$TMP/newest" < "$TMP/testing.want" | sort > "$TMP/testing.keep"
    stage_begin
    for s in "${SUITES[@]}"; do
        write_packages "$DIR/stage/dists" "$s" "$TMP/$s.keep"
        write_release "$DIR/stage/dists" "$s"
    done
    stage_commit
}
pool_path() {  # pool_path <package> <version>: pool/main/<s>/<package>/<package>_<version, no epoch>_all.deb
    local p=$1 v=${2#*:} d
    case $p in lib?*) d=${p:0:4} ;; *) d=${p:0:1} ;; esac
    echo "pool/$COMPONENT/$d/$p/${p}_${v}_all.deb"
}
FROM_POOL=0                                         # set by promote only: its files are pool files already
cmd_add() {
    local sums="" from_pool=$FROM_POOL suite="" a
    local -a args=()
    while [ $# -gt 0 ]; do
        case $1 in
            --sums) sums=${2:?--sums needs a file}; shift 2 ;;
            -*) die "add: unknown option $1" ;;
            *) args+=("$1"); shift ;;
        esac
    done
    [ "${#args[@]}" -ge 2 ] || die "usage: add <stable|testing> [--sums SHA256SUMS] <deb>…"
    suite=${args[0]}
    set -- "${args[@]:1}"
    [ "$suite" = stable ] || [ "$suite" = testing ] || die "suite must be stable or testing, not '$suite'"
    need_tools "${TOOLS_WRITE[@]}"
    need_key
    [ $from_pool = 1 ] || can_sign
    local deb pkg ver arch path want_sum
    declare -A seen=()
    if [ $from_pool = 0 ]; then
        # The .debs were built on another machine: each must be listed, with this sum, in the
        # SHA256SUMS that came with them (default: the one beside the first .deb).
        sums=${sums:-$(dirname "$1")/SHA256SUMS}
        [ -r "$sums" ] || die "no $sums: on the build machine, tools/apt-repo.sh sums <deb>… writes it; copy it with the .debs"
    fi
    : > "$TMP/new"
    mkdir -p "$TMP/debs"
    local n=0 copy
    for a in "$@"; do
        [ -f "$a" ] || die "$a: no such file"
        if [ $from_pool = 1 ]; then
            case $(realpath "$a") in "$(realpath "$TREE/pool")"/*) ;; *) die "$a is not in the pool" ;; esac
        fi
        # From here on only this private copy is used: what was checked is what goes into the pool.
        n=$((n + 1)); copy=$TMP/debs/$n.deb
        cp "$a" "$copy" || die "cannot copy $a"
        if [ $from_pool = 0 ]; then
            want_sum=$(awk -v f="$(basename "$a")" '{n=$2; sub(/^\*/, "", n)} n==f{print $1}' "$sums")
            [ -n "$want_sum" ] || die "$(basename "$a") is not listed in $sums"
            [ "$(sha256sum < "$copy" | cut -d' ' -f1)" = "$want_sum" ] ||
                die "$a does not match its sum in $sums: copy it again"
        fi
        deb=$copy
        pkg=$(dpkg-deb -f "$deb" Package 2>/dev/null) || die "$a is not a .deb"
        ver=$(dpkg-deb -f "$deb" Version); arch=$(dpkg-deb -f "$deb" Architecture)
        [[ $pkg =~ ^[a-z0-9][a-z0-9+.-]+$ ]] || die "$a: bad package name '$pkg'"
        dpkg --validate-version "$ver" 2>/dev/null || die "$a: bad version '$ver'"
        [ "$arch" = all ] || die "$a is Architecture: $arch; this repository takes 'all' packages only"
        [ -z "${seen[$pkg]:-}" ] || die "two files for $pkg in one add"
        seen[$pkg]=1
        if [ "$suite" = stable ] && is_candidate "$ver"; then
            die "$pkg $ver is a release candidate: stable takes releases only (build the release, add it to testing first)"
        fi
        echo "$deb $(pool_path "$pkg" "$ver") $pkg $ver" >> "$TMP/new"
    done
    lock
    pull
    for s in "${SUITES[@]}"; do members_of "$TREE/dists" "$s" > "$TMP/$s.want"; done
    while read -r deb path pkg ver; do
        if [ -f "$TREE/$path" ]; then
            cmp -s "$deb" "$TREE/$path" || die "$path is already in the pool with other bytes: a version is never rebuilt, bump it"
        elif [ "$suite" = stable ]; then
            die "$pkg $ver is not in the pool: add it to testing first (stable takes the same file)"
        fi
        if [ "$suite" = stable ] && ! grep -qxF "$path" "$TMP/testing.want"; then
            die "$pkg $ver is not in testing: stable takes only a file testing lists"
        fi
    done < "$TMP/new"
    while read -r deb path pkg ver; do
        if [ ! -f "$TREE/$path" ]; then
            mkdir -p "$TREE/$(dirname "$path")"
            { cp "$deb" "$TREE/$path.part" && chmod 644 "$TREE/$path.part" && mv "$TREE/$path.part" "$TREE/$path"; } ||
                die "cannot write $TREE/$path"
        fi
        echo "$path" >> "$TMP/$suite.want"
    done < "$TMP/new"
    rebuild
    while read -r deb path pkg ver; do
        grep -qxF "$path" "$TMP/$suite.keep" || say "note: $pkg $ver is older than the $KEEP newest in $suite and is not listed"
    done < "$TMP/new"
    say "$suite: added $(awk '{print $3, $4}' "$TMP/new" | paste -sd, -); signed with $KEY"
    cmd_status
}
cmd_promote() {
    [ $# = 1 ] || die "usage: promote <version>"
    local ver=$1 path
    if is_candidate "$ver"; then
        die "$ver is a release candidate: build the release from its own commit, add it to testing, then promote it"
    fi
    need_tools "${TOOLS_WRITE[@]}"; need_key; can_sign; lock; pull
    scan_pool
    local -a debs=()
    while IFS= read -r path; do
        if [ "$(awk -v f="$path" '$1==f{print $3}' "$TMP/pool.index")" = "$ver" ]; then debs+=("$TREE/$path"); fi
    done < <(members_of "$TREE/dists" testing)
    [ "${#debs[@]}" -gt 0 ] || die "testing lists nothing at version $ver"
    exec 9>&-                                       # cmd_add takes the lock again
    FROM_POOL=1 cmd_add stable "${debs[@]}"
}
cmd_refresh() {
    [ $# = 0 ] || die "usage: refresh"
    need_tools "${TOOLS_WRITE[@]}"; need_key; can_sign; lock; pull
    local s
    for s in "${SUITES[@]}"; do [ -f "$TREE/dists/$s/Release" ] || die "no $s suite yet: nothing to refresh (add a package first)"; done
    stage_begin
    for s in "${SUITES[@]}"; do write_release "$DIR/stage/dists" "$s"; done
    stage_commit
    say "re-signed ${SUITES[*]}: valid until $(sed -n 's/^Valid-Until: //p' "$TREE/dists/stable/Release")"
}
cmd_rollback() {
    [ $# = 0 ] || die "usage: rollback"
    need_tools "${TOOLS_WRITE[@]}"; need_key; can_sign; lock; pull
    [ -d "$PREV/dists" ] || die "no previous tree in $PREV"
    # The previous indexes, signed again with a fresh Date: an apt that already has the newer index
    # takes an older-dated one only as long as that is still valid, and the by-hash files it names stay.
    local s a
    stage_begin
    for s in "${SUITES[@]}"; do
        for a in "${ARCHES[@]}"; do
            for f in Packages Packages.xz; do
                [ -f "$PREV/dists/$s/$COMPONENT/binary-$a/$f" ] || die "$PREV has no $s $a $f"
                cp "$PREV/dists/$s/$COMPONENT/binary-$a/$f" "$DIR/stage/dists/$s/$COMPONENT/binary-$a/$f"
                cp "$PREV/dists/$s/$COMPONENT/binary-$a/$f" \
                   "$DIR/stage/dists/$s/$COMPONENT/binary-$a/by-hash/SHA256/$(sha256sum < "$PREV/dists/$s/$COMPONENT/binary-$a/$f" | cut -d' ' -f1)"
            done
        done
        write_release "$DIR/stage/dists" "$s"
    done
    stage_commit
    say "the indexes are back to the previous write's, signed again; upload them"
    cmd_status
}

FAILS=0 WHERE="" DISTS="" ROOT="" BASE=""
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
ok() { echo "ok   $*"; }
fetch() {  # fetch <path in the tree> <out>
    case $WHERE in
        local) if [ "${1%%/*}" = dists ]; then cp "$DISTS/${1#dists/}" "$2" 2>/dev/null; else cp "$ROOT/$1" "$2" 2>/dev/null; fi ;;
        *) curl -fsS --max-time 120 -o "$2" "$BASE/$1" 2>/dev/null ;;
    esac
}
field() { sed -n "s/^$1: //p" "$2" | sed -n 1p; }
verify_dir() {  # verify_dir <dists dir> <min days>: the local checks on a dists/ beside $TREE/pool
    WHERE=local DISTS=$1 ROOT=$TREE verify_core "$2"
}
verify_core() {  # every suite: signature, fields, every index by name and by hash, every listed package
    local min=$1 s a f sum size got now vu d
    FAILS=0
    key_file_ok
    now=$(date -u +%s)
    : > "$TMP/files"
    for s in "${SUITES[@]}"; do
        if ! fetch "dists/$s/InRelease" "$TMP/InRelease"; then fail "$s: no InRelease"; continue; fi
        if check_sig "$TMP/InRelease"; then ok "$s: InRelease signed by $PRIMARY"
        else fail "$s: InRelease does not verify against $PUBKEY"; continue; fi
        gpgv --keyring "$(realpath "$PUBKEY")" --output "$TMP/Release" "$TMP/InRelease" 2>/dev/null
        if fetch "dists/$s/Release" "$TMP/Release.plain" && fetch "dists/$s/Release.gpg" "$TMP/Release.gpg"; then
            cmp -s "$TMP/Release" "$TMP/Release.plain" || fail "$s: Release differs from what InRelease signs"
            check_sig "$TMP/Release.gpg" "$TMP/Release.plain" || fail "$s: Release.gpg does not verify"
        else fail "$s: no Release or Release.gpg"; fi
        for kv in "Origin=Swirlgate" "Label=Swirlgate" "Suite=$s" "Codename=$s" "Components=$COMPONENT" \
                  "Architectures=${ARCHES[*]}" "Acquire-By-Hash=yes"; do
            [ "$(field "${kv%%=*}" "$TMP/Release")" = "${kv#*=}" ] || fail "$s: ${kv%%=*} is '$(field "${kv%%=*}" "$TMP/Release")', not '${kv#*=}'"
        done
        d=$(date -u -d "$(field Date "$TMP/Release")" +%s 2>/dev/null) || d=""
        vu=$(date -u -d "$(field Valid-Until "$TMP/Release")" +%s 2>/dev/null) || vu=""
        if [ -z "$d" ] || [ -z "$vu" ]; then fail "$s: Date or Valid-Until missing"
        else
            [ $((vu - d)) = $((VALID_DAYS * 86400)) ] || fail "$s: Valid-Until is not Date + $VALID_DAYS days"
            [ "$d" -le $((now + 300)) ] || fail "$s: Date is in the future"
            if [ $((vu - now)) -lt $((min * 86400)) ]; then
                fail "$s: valid until $(field Valid-Until "$TMP/Release"), less than $min days away: refresh and upload"
            else ok "$s: valid until $(field Valid-Until "$TMP/Release") ($(( (vu - now) / 86400 )) days)"; fi
        fi
        sed -n '/^SHA256:$/,/^[^ ]/p' "$TMP/Release" | awk '/^ /{print $1, $2, $3}' > "$TMP/sums"
        local -a want=()
        for a in "${ARCHES[@]}"; do want+=("$COMPONENT/binary-$a/Packages" "$COMPONENT/binary-$a/Packages.xz"); done
        [ "$(awk '{print $3}' "$TMP/sums" | sort | paste -sd' ')" = "$(printf '%s\n' "${want[@]}" | sort | paste -sd' ')" ] ||
            fail "$s: Release lists $(awk '{print $3}' "$TMP/sums" | paste -sd' '), not exactly Packages and Packages.xz per arch"
        if grep -q '\.gz$' "$TMP/sums"; then fail "$s: a .gz index is listed"; fi
        while read -r sum size f; do
            for p in "dists/$s/$(dirname "$f")/by-hash/SHA256/$sum" "dists/$s/$f"; do
                if ! fetch "$p" "$TMP/idx"; then fail "$s: $p is missing"; continue; fi
                got=$(sha256sum < "$TMP/idx" | cut -d' ' -f1)
                if [ "$got" != "$sum" ] || [ "$(stat -c %s "$TMP/idx")" != "$size" ]; then fail "$s: $p does not match Release"; fi
            done
        done < "$TMP/sums"
        fetch "dists/$s/$COMPONENT/binary-all/by-hash/SHA256/$(awk -v f="$COMPONENT/binary-all/Packages" '$3==f{print $1}' "$TMP/sums")" \
            "$TMP/Packages" || continue
        awk '/^Filename: /{f=$2} /^Size: /{z=$2} /^SHA256: /{h=$2} /^Architecture: /{a=$2}
             /^$/{if(f)print f, z, h, a; f=""} END{if(f)print f, z, h, a}' "$TMP/Packages" >> "$TMP/files"
        ok "$s: lists $(awk '/^Package: /{p=$2} /^Version: /{print p "=" $2}' "$TMP/Packages" | paste -sd' ' -)"
    done
    sort -u "$TMP/files" | while read -r f size sum arch; do
        [ "$arch" = all ] || echo "FAIL $f is Architecture: $arch"
        if ! fetch "$f" "$TMP/deb"; then echo "FAIL $f is missing"; continue; fi
        [ "$(sha256sum < "$TMP/deb" | cut -d' ' -f1)" = "$sum" ] && [ "$(stat -c %s "$TMP/deb")" = "$size" ] ||
            echo "FAIL $f does not match its index"
    done > "$TMP/poolcheck"
    cat "$TMP/poolcheck"
    FAILS=$((FAILS + $(grep -c '^FAIL' "$TMP/poolcheck" || true)))
    [ -s "$TMP/poolcheck" ] || ok "pool: $(sort -u "$TMP/files" | wc -l) packages present and matching"
    return $((FAILS > 0))
}
cmd_verify() {
    local min=$MIN_DAYS where="" arg=""
    while [ $# -gt 0 ]; do
        case $1 in
            --min-days) min=${2:?}; shift 2 ;;
            local|http|https) where=$1; shift ;;
            *) arg=$1; shift ;;
        esac
    done
    [ -n "$where" ] || die "usage: verify local [dir] | http [url] | https [url]  [--min-days N]"
    need_tools gpg gpgv sha256sum curl
    [ -z "$KEY" ] || need_key
    case $where in
        local)
            ROOT=${arg:-$TREE}; [ -d "$ROOT/dists" ] || die "no tree at $ROOT"
            WHERE=local DISTS=$ROOT/dists verify_core "$min" || true
            if [ -f "$ROOT/swirlgate.gpg" ] && cmp -s "$ROOT/swirlgate.gpg" "$PUBKEY"; then ok "swirlgate.gpg is $PUBKEY"
            else fail "swirlgate.gpg in the tree is not $PUBKEY"; fi
            check_root "$ROOT"
            if [ -f "$ROOT/index.html" ] && [ -r "$INDEX_SRC" ]; then
                render_index "$TMP/index.html"
                if cmp -s "$TMP/index.html" "$ROOT/index.html"; then ok "index.html is the page of $INDEX_SRC"
                else echo "note index.html is not the page of $INDEX_SRC (the next upload replaces it)"; fi
            fi ;;
        http|https)
            if [ -n "$arg" ]; then BASE=${arg%/}; else
                [ -n "$HOST" ] || die "no host: SWIRLGATE_APT_HOST, or give the URL"; BASE=$where://$HOST; fi
            WHERE=$where verify_core "$min" || true
            if curl -fsS --max-time 60 -o "$TMP/key" "$BASE/swirlgate.gpg" && cmp -s "$TMP/key" "$PUBKEY"; then
                ok "$BASE/swirlgate.gpg is $PUBKEY"
            else fail "$BASE/swirlgate.gpg is missing or not $PUBKEY"; fi
            : > "$TMP/headers"
            curl -sS --max-time 60 -o /dev/null -D "$TMP/headers" "$BASE/dists/stable/InRelease" || true
            tr -d '\r' < "$TMP/headers" > "$TMP/h"
            head -n1 "$TMP/h" | grep -q ' 200' || fail "$BASE/dists/stable/InRelease answers $(head -n1 "$TMP/h")"
            if grep -qi '^location:' "$TMP/h"; then fail "$BASE redirects ($(grep -i '^location:' "$TMP/h")): an apt behind a filtering proxy cannot follow that"; fi
            # over https the header is the zone's own and apt does not act on it; over http it must not appear
            if [ "$where" = http ] && grep -qi '^strict-transport-security:' "$TMP/h"; then fail "$BASE sends HSTS"; fi
            if grep -qi '^cf-cache-status: *hit' "$TMP/h"; then fail "the CDN serves InRelease from its cache (cf-cache-status: HIT)"; fi ;;
    esac
    if [ "$FAILS" -gt 0 ]; then echo "$FAILS problem(s)"; return 1; fi
    echo "all checks passed"
}

cmd_upload() {
    [ $# = 0 ] || die "usage: upload"
    need_tools gpg gpgv sha256sum curl rclone flock; need_key; need_rclone; lock
    [ -f "$TREE/dists/stable/InRelease" ] || die "nothing to upload in $TREE"
    render_index "$TREE/index.html"                 # a page put there by hand is replaced by the one the tool makes
    FAILS=0; check_root "$TREE" > "$TMP/root.out"
    [ "$FAILS" = 0 ] || { cat "$TMP/root.out"; die "the tree holds files the repository does not serve: not uploading"; }
    WHERE=local DISTS=$TREE/dists ROOT=$TREE verify_core 1 > "$TMP/verify.out" ||
        { cat "$TMP/verify.out"; die "the tree does not verify: not uploading"; }
    cmp -s "$TREE/swirlgate.gpg" "$PUBKEY" || die "$TREE/swirlgate.gpg is not $PUBKEY: not uploading"
    state_remote > "$TMP/remote.state"
    state_local "$TREE" > "$TMP/local.state"
    if cmp -s "$TMP/remote.state" "$TMP/local.state"; then say "the remote already has these indexes"
    elif ! empty_state "$TMP/remote.state" && ! { [ -f "$SYNCED" ] && cmp -s "$TMP/remote.state" "$SYNCED"; }; then
        die "the remote's indexes are not the ones this tree was built on (someone else uploaded): pull first"
    fi
    # In this order, so that an apt reading at any moment finds every file the InRelease it got names:
    # 1 the pool, 2 the key, 3 the by-hash files, 4 Packages*, 5 Release + Release.gpg, 6 InRelease.
    # Nothing is ever deleted; pool and by-hash files are never replaced (--immutable).
    # only what an index lists goes out: a .deb left in the pool by a failed add stays private
    for s in "${SUITES[@]}"; do members_of "$TREE/dists" "$s"; done | sort -u > "$TMP/1"
    echo swirlgate.gpg > "$TMP/2"
    (cd "$TREE" && find dists -path '*/by-hash/SHA256/*' -type f | sort) > "$TMP/3"
    (cd "$TREE" && find dists -path '*/binary-*/Packages*' -type f ! -path '*/by-hash/*' | sort) > "$TMP/4"
    (cd "$TREE" && find dists -maxdepth 2 -type f \( -name Release -o -name Release.gpg \) | sort) > "$TMP/5"
    (cd "$TREE" && find dists -maxdepth 2 -type f -name InRelease | sort) > "$TMP/6"
    local i flags
    for i in 1 2 3 4 5 6; do
        if [ $i = 4 ]; then                         # one publisher at a time: look again before any index
            state_remote > "$TMP/remote.now"
            cmp -s "$TMP/remote.now" "$TMP/remote.state" ||
                die "the remote's indexes changed during this upload (another publisher?): nothing of this tree's indexes was written; pull first"
        fi
        flags=(--checksum --files-from-raw "$TMP/$i")
        case $i in 1|3) flags+=(--immutable) ;; esac
        rclone copy "${flags[@]}" "$TREE" "$REMOTE" ||
            die "upload step $i of 6 failed; the remote's InRelease is still the old one and everything it names is there (plain-name indexes may already be new): run upload again"
        if [ $i = 2 ]; then                         # the landing page, with the content type a browser needs
            echo index.html > "$TMP/page"
            rclone copy --checksum --header-upload "Content-Type: text/html; charset=utf-8" --files-from-raw "$TMP/page" "$TREE" "$REMOTE" ||
                die "the landing page was not uploaded; the indexes are untouched: run upload again"
        fi
    done
    state_remote > "$TMP/remote.state"
    cmp -s "$TMP/remote.state" "$TMP/local.state" || die "after the upload the remote's InRelease is not this tree's"
    cp "$TMP/local.state" "$SYNCED"
    say "uploaded to $REMOTE"
    if [ -n "$HOST" ]; then
        local s bad=0
        for s in "${SUITES[@]}"; do
            if ! curl -fsS --max-time 60 -D "$TMP/h" -o "$TMP/live" "https://$HOST/dists/$s/InRelease"; then
                say "could not fetch https://$HOST/dists/$s/InRelease"; bad=1; continue; fi
            if grep -qi '^cf-cache-status: *hit' "$TMP/h" || ! cmp -s "$TMP/live" "$TREE/dists/$s/InRelease"; then
                say "https://$HOST serves an old $s InRelease ($(grep -i '^cf-cache-status' "$TMP/h" | tr -d '\r')): purge the CDN cache"; bad=1
            fi
        done
        [ $bad = 0 ] || exit 2
        say "https://$HOST serves the new indexes"
        if curl -fsS --max-time 60 -D "$TMP/h" -o "$TMP/live" "https://$HOST/index.html" 2>/dev/null; then
            grep -qi '^content-type: *text/html' "$TMP/h" || say "note: https://$HOST/index.html is not served as text/html"
            cmp -s "$TMP/live" "$TREE/index.html" || say "note: https://$HOST/index.html is not this tree's page yet (a cache?)"
        else say "note: https://$HOST/index.html could not be fetched"; fi
    fi
}

cmd_sums() {  # on the build machine: SHA256SUMS beside the .debs, for the copy to the signing machine
    [ $# -gt 0 ] || die "usage: sums <deb>…"
    local d; d=$(dirname "$1")
    for f in "$@"; do [ "$(dirname "$f")" = "$d" ] || die "sums: all .debs must be in one directory"; done
    (cd "$d" && for f in "$@"; do sha256sum "$(basename "$f")"; done) > "$d/SHA256SUMS"
    cat "$d/SHA256SUMS"
    say "wrote $d/SHA256SUMS"
}
root_report() {  # the `status` verb: the landing page, and any file at the root the repository does not serve
    FAILS=0
    if [ -f "$TREE/index.html" ]; then
        if [ -r "$INDEX_SRC" ] && [ -r "$PUBKEY" ] && command -v gpg >/dev/null; then
            key_file_ok; render_index "$TMP/index.html"
            if cmp -s "$TMP/index.html" "$TREE/index.html"; then echo "page     the page of $INDEX_SRC"
            else echo "page     differs from $INDEX_SRC (the next upload replaces it)"; fi
        else echo "page     index.html (its source or the key file is not readable here: not compared)"; fi
    else echo "page     (none yet)"; fi
    check_root "$TREE"
    [ "$FAILS" = 0 ]
}
cmd_status() {
    local s
    for s in "${SUITES[@]}"; do
        if [ -f "$TREE/dists/$s/Release" ]; then
            printf '%-8s %s; valid until %s\n' "$s" \
                "$(awk '/^Package: /{p=$2} /^Version: /{print p "=" $2}' "$TREE/dists/$s/$COMPONENT/binary-all/Packages" | paste -sd' ' -)" \
                "$(sed -n 's/^Valid-Until: //p' "$TREE/dists/$s/Release")"
        else printf '%-8s (none yet)\n' "$s"; fi
    done
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case $cmd in
    add) cmd_add "$@" ;;
    promote) cmd_promote "$@" ;;
    refresh) cmd_refresh "$@" ;;
    rollback) cmd_rollback "$@" ;;
    verify) cmd_verify "$@" ;;
    upload) cmd_upload "$@" ;;
    pull) lock; pull ;;
    status) cmd_status; root_report ;;
    sums) cmd_sums "$@" ;;
    serve) [ -d "$TREE/dists" ] || die "no tree at $TREE"
           python3 -m http.server --bind 127.0.0.1 --directory "$TREE" "${1:-8765}" ;;
    *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac

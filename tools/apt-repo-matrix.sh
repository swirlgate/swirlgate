#!/bin/bash
# The distribution matrix for the public apt repository: in a throwaway container per release, write the
# deb822 source with Signed-By, `apt-get update` (no W:/E:/N: line allowed), install swirlagent from the
# repository and run it; on Debian 13 also resolve and download swirlgate; elsewhere expect apt to refuse
# swirlgate on its dependencies (python3 >= 3.13, systemd >= 256), which is correct.
#
#   tools/apt-repo-matrix.sh <base-url> [--suite stable|testing] [--key FILE] [--version V] [--images "…"]
#
# <base-url> is http://apt.swirlgate.org, https://apt.swirlgate.org, or a loopback copy
# (`tools/apt-repo.sh serve` → http://127.0.0.1:8765): containers run with --network host so 127.0.0.1 is
# this machine's. --key defaults to packaging/apt/swirlgate.gpg; the key the host serves is compared with it.
# --version: the swirlagent (and swirlgate) version that must be the candidate. Runs `docker`, or
# CONTAINER=podman. Run it on a machine whose container engine is local and disposable.
# Exit 0 when every release passed; one line per release either way.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
BASE="" SUITE=stable KEY=$REPO/packaging/apt/swirlgate.gpg VERSION="" ENGINE=${CONTAINER:-docker}
IMAGES="debian:12 debian:13 ubuntu:22.04 ubuntu:24.04"
while [ $# -gt 0 ]; do
    case $1 in
        --suite) SUITE=${2:?}; shift 2 ;;
        --key) KEY=${2:?}; shift 2 ;;
        --version) VERSION=${2:?}; shift 2 ;;
        --images) IMAGES=${2:?}; shift 2 ;;
        -*) echo "unknown option $1" >&2; exit 2 ;;
        *) BASE=${1%/}; shift ;;
    esac
done
[ -n "$BASE" ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ -r "$KEY" ] || { echo "no key file $KEY" >&2; exit 1; }
command -v "$ENGINE" >/dev/null || { echo "no $ENGINE" >&2; exit 1; }
KEY=$(realpath "$KEY")
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/apt-matrix.XXXXXX")

# What runs inside each container (plain sh: the images differ). Prints "RESULT <words>" last.
cat > "$LOGS/inside.sh" <<'EOF'
set -u
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
fail() { echo "RESULT FAIL $*"; exit 1; }
apt-get -q update >/dev/null 2>&1 || fail "the distribution's own apt-get update"
apt-get -q install -y --no-install-recommends ca-certificates curl gpg >/dev/null 2>&1 || fail "installing curl/gpg"
mkdir -p /usr/share/keyrings
cp /key.gpg /usr/share/keyrings/swirlgate.gpg
if curl -fsS -o /tmp/served.gpg "$BASE/swirlgate.gpg"; then
    cmp -s /tmp/served.gpg /usr/share/keyrings/swirlgate.gpg || fail "$BASE/swirlgate.gpg is not the expected key"
else fail "cannot fetch $BASE/swirlgate.gpg"; fi
gpg --show-keys --with-colons /usr/share/keyrings/swirlgate.gpg | awk -F: '$1=="fpr"{print "key " $10; exit}'
printf 'Types: deb\nURIs: %s\nSuites: %s\nComponents: main\nSigned-By: /usr/share/keyrings/swirlgate.gpg\n' \
    "$BASE" "$SUITE" > /etc/apt/sources.list.d/swirlgate.sources
apt-get -q update > /tmp/update.out 2>&1; code=$?
cat /tmp/update.out
notes=$(grep -E '^(W|E|N): ' /tmp/update.out || true)
[ $code = 0 ] || fail "apt-get update exited $code"
[ -z "$notes" ] || fail "apt-get update said: $(echo "$notes" | head -n3 | tr '\n' ' ')"
grep -q "$BASE.* $SUITE InRelease" /tmp/update.out || fail "no InRelease line for $BASE $SUITE"
cand=$(apt-cache policy swirlagent | awk '/Candidate:/{print $2}')
[ -n "$cand" ] && [ "$cand" != "(none)" ] || fail "swirlagent has no candidate"
[ -z "$WANT" ] || [ "$cand" = "$WANT" ] || fail "swirlagent candidate $cand, not $WANT"
apt-cache policy swirlagent | grep -q "$BASE" || fail "swirlagent does not come from $BASE"
apt-get -q install -y swirlagent > /tmp/install.out 2>&1 || { tail -n 20 /tmp/install.out; fail "apt-get install swirlagent"; }
grep -E '^(W|E): ' /tmp/install.out && fail "apt-get install swirlagent warned"
v=$(swirlagent --version 2>&1) || fail "swirlagent --version: $v"
gate="swirlgate refused (correct: Debian 13 only)"
if [ "$ID" = debian ] && [ "$VERSION_ID" = 13 ]; then
    scand=$(apt-cache policy swirlgate | awk '/Candidate:/{print $2}')
    [ -z "$WANT" ] || [ "$scand" = "$WANT" ] || fail "swirlgate candidate $scand, not $WANT"
    apt-get -q install -s -y swirlgate > /tmp/sim.out 2>&1 || { tail -n 20 /tmp/sim.out; fail "swirlgate does not resolve"; }
    apt-get -q install -y --download-only swirlgate > /tmp/dl.out 2>&1 || { tail -n 20 /tmp/dl.out; fail "swirlgate download"; }
    ls /var/cache/apt/archives/swirlgate_*_all.deb >/dev/null 2>&1 || fail "swirlgate .deb not downloaded"
    gate="swirlgate $scand resolves and downloads"
elif apt-get -q install -s -y swirlgate >/dev/null 2>&1; then
    fail "swirlgate resolves on $ID $VERSION_ID (it must not: python3 >= 3.13, systemd >= 256)"
fi
echo "RESULT ok swirlagent $cand installed ($v); $gate"
EOF

rc=0
for image in $IMAGES; do
    log=$LOGS/$(echo "$image" | tr ':/' '__').log
    "$ENGINE" run --rm --network host -e BASE="$BASE" -e SUITE="$SUITE" -e WANT="$VERSION" \
        -v "$KEY:/key.gpg:ro" -v "$LOGS/inside.sh:/inside.sh:ro" "$image" sh /inside.sh > "$log" 2>&1 || true
    result=$(sed -n 's/^RESULT //p' "$log" | tail -n1)
    [ -n "$result" ] || result="FAIL the container did not finish (see $log)"
    printf '%-14s %s\n' "$image" "$result"
    case $result in ok*) ;; *) rc=1 ;; esac
done
echo "logs: $LOGS"
exit $rc

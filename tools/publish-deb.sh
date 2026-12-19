#!/bin/sh
# Upload dist/swirlgate_<version>_all.deb and dist/swirlagent_<version>_all.deb to a Debian package
# registry (Forgejo/Gitea API), so boxes whose apt knows that registry see both releases on the
# console's Updates page, and a brain box can `apt install swirlagent` at the firewall's version.
#
# Where to is not in the repo: ~/.config/swirlgate/publish.env (REGISTRY=…/api/packages/<owner>/debian,
# DIST=trixie, COMPONENT=main). Token: ~/.config/forgejo/package-token (package: write), else
# `git credential fill` for the registry's host. The token goes in through stdin, never an argument.
# Each package is checked and uploaded on its own: a version already there is skipped for that
# package (the registry refuses to replace one — bump pyproject.toml), and does not hold back the
# other one. Both .deb files are checked before anything is uploaded.
set -eu
cd "$(dirname "$0")/.."
ENV=${PUBLISH_ENV:-$HOME/.config/swirlgate/publish.env}
[ -r "$ENV" ] || { echo "no $ENV (REGISTRY=…, DIST=…, COMPONENT=…)" >&2; exit 1; }
# ShellCheck cannot follow per-user config files outside the repo.
# shellcheck source=/dev/null
. "$ENV"
: "${REGISTRY:?}" "${DIST:=trixie}" "${COMPONENT:=main}"
VERSION=$(python3 -c 'import tomllib;print(tomllib.load(open("pyproject.toml","rb"))["project"]["version"])')
PKGS='swirlgate swirlagent'
build_of() {  # which script builds this package's .deb
    [ "$1" = swirlgate ] && echo packaging/build-deb.sh || echo packaging/build-agent-deb.sh
}
for pkg in $PKGS; do
    deb=dist/${pkg}_${VERSION}_all.deb
    [ -f "$deb" ] || { echo "$deb is missing: $(build_of "$pkg") first" >&2; exit 1; }
done
host=$(printf '%s' "$REGISTRY" | sed -E 's#^https?://([^/]+)/.*#\1#')
TOKEN_FILE=${TOKEN_FILE:-$HOME/.config/forgejo/package-token}
if [ -r "$TOKEN_FILE" ]; then token=$(cat "$TOKEN_FILE"); else
    token=$(printf 'protocol=https\nhost=%s\n\n' "$host" | GIT_TERMINAL_PROMPT=0 git credential fill | sed -n 's/^password=//p'); fi
[ -n "$token" ] || { echo "no registry token" >&2; exit 1; }
# What the registry already holds, read once: "<package> <version>" per line.
have=$(curl -fsS "$REGISTRY/dists/$DIST/$COMPONENT/binary-all/Packages" 2>/dev/null \
        | awk '/^Package: /{p=$2} /^Version: /{print p, $2}') || have=''
for pkg in $PKGS; do
    deb=dist/${pkg}_${VERSION}_all.deb
    if printf '%s\n' "$have" | grep -qxF "$pkg $VERSION"; then
        echo "= $pkg $VERSION already published"; continue
    fi
    code=$(printf 'Authorization: token %s\n' "$token" |
        curl -sS -o /dev/null -w '%{http_code}' -H @- --upload-file "$deb" "$REGISTRY/pool/$DIST/$COMPONENT/upload")
    [ "$code" = 201 ] || { echo "upload of $deb failed: HTTP $code" >&2; exit 1; }
    echo "+ $pkg $VERSION → $REGISTRY ($DIST $COMPONENT)"
done

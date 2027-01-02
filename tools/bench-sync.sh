#!/bin/sh
# Copy this checkout to the remote test host (/tmp/swirlgate-src).
#
# The source is the repo this script lives in, never the current directory: a bare `rsync ./` run from the
# wrong directory would send a whole home directory (git credentials, ssh keys) to the host. The script
# refuses anything that is not the swirlgate repo.
set -eu
HOST=${SWIRLGATE_BENCH:?set SWIRLGATE_BENCH=user@bench-host}
SRC=$(cd "$(dirname "$0")/.." && pwd)

if ! grep -qx 'name = "swirlgate"' "$SRC/pyproject.toml" 2>/dev/null || [ ! -d "$SRC/swirlgate" ] \
        || [ ! -f "$SRC/tests/vm/bench.sh" ]; then
    echo "bench-sync: $SRC is not the swirlgate repo, nothing sent" >&2
    exit 2
fi
case "$SRC" in
    "$HOME"|/|/home|/root) echo "bench-sync: refusing to send $SRC" >&2; exit 2 ;;
esac

exec rsync -a --delete --exclude .git --exclude .venv --exclude .venv-docs --exclude dist --exclude .dev \
    --exclude __pycache__ --exclude .pytest_cache --exclude '*.egg-info' --exclude .dev-shots --exclude .cache \
    --exclude /site --exclude /site-box --exclude /public --exclude /installer/cache \
    "$SRC/" "$HOST:/tmp/swirlgate-src/"

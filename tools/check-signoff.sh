#!/usr/bin/env bash
# Every commit of a pull request carries a "Signed-off-by: Name <address>" line (CONTRIBUTING.md, the
# Developer Certificate of Origin). Usage: tools/check-signoff.sh <base> <head>
# Checks the commits in base..head, merge commits left out. Exit 1 names each commit without the line.
# A line whose address is not the author's is reported as a note, not a failure: the maintainer looks.
set -euo pipefail
base=${1:?usage: check-signoff.sh <base> <head>}
head=${2:?usage: check-signoff.sh <base> <head>}
bad=0 n=0
for c in $(git rev-list --no-merges "$base..$head"); do
  n=$((n + 1))
  subject=$(git log -1 --format=%s "$c")
  lines=$(git log -1 --format=%B "$c" | grep -E '^Signed-off-by: [^<>]+ <[^<>@ ]+@[^<>@ ]+>$' || true)
  if [ -z "$lines" ]; then
    echo "MISSING  ${c:0:12}  $subject"
    bad=$((bad + 1))
    continue
  fi
  author=$(git log -1 --format=%ae "$c")
  if ! grep -qiF "<$author>" <<<"$lines"; then
    echo "note     ${c:0:12}  signed off, but not with the author's address: $subject"
  fi
done
if [ "$bad" -gt 0 ]; then
  echo
  echo "$bad of $n commit(s) have no Signed-off-by line."
  echo "Add it with:  git commit --amend -s   (one commit)   or   git rebase --signoff $base   (all of them)"
  echo "What the line means: CONTRIBUTING.md, \"Sign your commits off\"."
  exit 1
fi
echo "ok: $n commit(s), each signed off"

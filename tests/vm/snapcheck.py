#!/usr/bin/env python3
"""Answer one question about `swirlgate-priv snapshots-status` JSON, read from stdin.

The bench suite asks about the same read over and over, and each question inside a shell string
inside `eval` is a quoting trap that breaks on the bench, not here. So the questions live in one
file the suite calls:

    swirlgate priv snapshots-status | python3 tests/vm/snapcheck.py <what> [argument]

Exit 0 means yes, 1 means no, 2 means the answer did not make sense (bad JSON, unknown question).
`print-*` questions write their answer to stdout and exit 0 when it is not empty.
"""
import json
import sys


def main() -> int:
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    arg = sys.argv[2] if len(sys.argv) > 2 else ""
    try:
        doc = json.load(sys.stdin)
    except ValueError:
        print("snapcheck: the status did not parse as JSON", file=sys.stderr)
        return 2
    if not isinstance(doc, dict):
        return 2
    rb = doc.get("rollback") or {}
    snaps = doc.get("snapshots") or []
    apt_pre = [s for s in snaps if s.get("type") == "pre" and s.get("description") == "apt"]

    if what == "layout":
        return 0 if rb.get("layout_ok") else 1
    if what == "count":
        print(len(snaps))
        return 0
    if what == "numbers":
        print(" ".join(str(s.get("number")) for s in snaps))
        return 0
    if what == "pre":                       # the newest apt pre: the rollback target
        print(apt_pre[-1].get("number") if apt_pre else "")
        return 0 if apt_pre else 1
    if what == "post":                      # the post that closes that pre (never a target)
        if not apt_pre:
            return 1
        want = str(apt_pre[-1].get("number"))
        posts = [s for s in snaps if s.get("type") == "post" and str(s.get("pre_number")) == want]
        print(posts[-1].get("number") if posts else "")
        return 0 if posts else 1
    if what == "staged":
        return 0 if rb.get("staged") is not None else 1
    if what == "staged-is":                 # staged, and to snapshot <arg>
        return 0 if (rb.get("staged") or {}).get("number") == int(arg) else 1
    if what == "staged-root":               # the staged record names an old root under <arg>
        name = (rb.get("staged") or {}).get("old_root") or ""
        return 0 if name.startswith(arg) else 1
    if what == "done-is":                   # rebooted into it: done, and to snapshot <arg>
        return 0 if (rb.get("done") or {}).get("number") == int(arg) else 1
    if what == "oldroots":                  # names of the old roots, one per line
        print("\n".join(r.get("name") or "" for r in rb.get("old_roots") or []))
        return 0
    if what == "oldroot":                   # the first old root whose name starts with <arg>
        name = next((r.get("name") or "" for r in rb.get("old_roots") or []
                     if (r.get("name") or "").startswith(arg)), "")
        print(name)
        return 0 if name else 1
    if what == "has-numbers":               # every number in the file <arg> is still listed
        want = open(arg).read().split()
        have = {str(s.get("number")) for s in snaps}
        return 0 if want and all(n in have for n in want) else 1
    print(f"snapcheck: I do not know the question {what!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

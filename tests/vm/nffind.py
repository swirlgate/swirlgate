#!/usr/bin/env python3
"""Ask nfrecv.py's log whether a flow was seen. Exit 0 when it was, 1 when it was not.

    python3 nffind.py /run/swirlgate-bench/nfrecv.jsonl --src 192.168.30.101 --dst 198.51.100.1
    python3 nffind.py ... --version 9          # only datagrams whose header says v9 count
"""
from __future__ import annotations

import argparse
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--src")
    ap.add_argument("--dst")
    ap.add_argument("--version", type=int)
    args = ap.parse_args()
    try:
        lines = [json.loads(line) for line in open(args.log)]
    except (OSError, ValueError):
        return 1
    for entry in lines:
        if args.version is not None and entry.get("version") != args.version:
            continue
        for flow in entry.get("flows", []):
            if (args.src is None or flow.get("src") == args.src) and \
               (args.dst is None or flow.get("dst") == args.dst):
                return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Run files → coefficients (README.md: the format of both).

    derive.py [RUN.json …] [--out dev/sizing/coefficients.json]

With no run files: every file in dev/sizing/runs/ that is not from a VM (box.virtual), oldest first, so
a newer run of the same box and scenario replaces an older one. A VM run named on the command line is
derived like any other.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="*", type=Path)
    ap.add_argument("--out", type=Path, default=REPO / "dev" / "sizing" / "coefficients.json")
    a = ap.parse_args(argv)
    files = a.runs or sorted((REPO / "dev" / "sizing" / "runs").glob("*.json"))
    runs = []
    for f in files:
        data = json.loads(f.read_text())
        if data.get("schema") != measure.SCHEMA:
            print(f"derive.py: {f}: schema {data.get('schema')}, expected {measure.SCHEMA}", file=sys.stderr)
            return 1
        if not a.runs and measure.is_virtual(data):     # VM runs are in the docs, not in the calculator
            continue
        runs.append((str(f.relative_to(REPO)) if f.is_relative_to(REPO) else str(f), data))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(measure.derive(runs), indent=2) + "\n")
    print(f"wrote {a.out} from {len(runs)} run file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

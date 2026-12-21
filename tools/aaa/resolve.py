# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Pick the advisory snapshot a build should be assessed against.

The newest one derived for that build, and only that build. A snapshot carries that
build's scanner output and its derived CVE sets, so another build's will not do -
`scripts/assess-run.sh` refuses a mismatch, and resolving to one here would only move the
refusal to the far side of several minutes of work.

Synthetic snapshots are skipped unless `--allow-synthetic`. A real build assessed against
the scenario fixture's EPSS, KEV and scanner output produces a manifest citing a real
build id with synthetic data behind it, which is a measurement-shaped thing that is not
one. The scenario run dispatches with an explicit build id, which is what earns the flag.

Nothing found is an answer, not a failure: `advisory=` comes back empty and the caller
words the remedy, because a build machine and a hosted runner do not have the same next
step.

Usage:
    python -m tools.aaa.resolve --registry registry --build-id <build-id>
"""

from __future__ import annotations

import argparse
import json
import pathlib


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--build-id", required=True)
    parser.add_argument(
        "--allow-synthetic",
        action="store_true",
        help="accept the scenario fixture's snapshot; only for an explicitly named build",
    )
    args = parser.parse_args(argv)

    root = pathlib.Path(args.registry) / "advisory"
    wanted = args.build_id
    # <date>/<build id>/snapshot.json. Sorted, so the newest date this build has a
    # snapshot for is last.
    candidates = []
    for record in sorted(root.glob("*/*/snapshot.json")) if root.is_dir() else []:
        entry = json.loads(record.read_text())
        if entry.get("synthetic") and not args.allow_synthetic:
            continue
        if entry.get("derived_for_build") != wanted:
            continue
        candidates.append(record.parent)
    print(f"advisory={candidates[-1] if candidates else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

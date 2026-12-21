#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Print what is registered, and what carrying it costs.

Two things are worth seeing together. Which builds are registered, with the
database revisions their assessments are pinned to, because that is what makes an
assessment re-derivable. And the size, on disk and in git, because the registry is
tracked deliberately and the decision to keep it that way should be made against a
number rather than a feeling.

A synthetic registration is marked. The scenario fixture is registered into the same
registry, and a figure quoted from it is not a measurement.

Usage: scripts/show-registry.py [registry-path]
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys


def _run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result.stdout.strip()


def main(argv: list[str]) -> int:
    registry = pathlib.Path(argv[1] if len(argv) > 1 else "registry")
    catalogue = registry / "builds/index.jsonl"
    if not catalogue.exists():
        print(f"nothing registered under {registry}")
        return 0

    for line in catalogue.read_text().splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        mark = "  (SYNTHETIC)" if entry.get("synthetic") else ""
        print(f"{entry['build_id']}{mark}  {entry['image']} / {entry['machine']}")
        print(f"  registration {entry['registration_digest']}")
        print(f"  components   {entry['components'].get('shipped')} shipped")
        for name, revision in entry["database_revisions"].items():
            print(f"  db           {name} @ {revision}")
        if entry.get("minimum_element_gaps"):
            print("  declared unknown: " + ", ".join(entry["minimum_element_gaps"]))

    print("\non disk")
    print("  " + _run(["du", "-sh", str(registry)]))
    print("in git")
    for line in _run(["git", "count-objects", "-vH"]).splitlines():
        if line.startswith("size-pack"):
            print("  " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

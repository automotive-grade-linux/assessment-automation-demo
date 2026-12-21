#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Print the 2026 CISA minimum element coverage of every registered build.

A view, not a computation: `tools/sbom/normalize.py` works the coverage out and records
it in the index, and this reads it back. The distinction matters because the
numbers a talk quotes have to come from the registered artefact rather than from a
tool re-deriving them on the spot, where a change to the tool would silently move
the figure.

Every line carries its denominator, and the two that are satisfied while answering
nothing carry that too: an identifier that reaches no advisory database, and a
timestamp that records when the source was dated.
docs/content/en/sbom/minimum-elements.md has the mapping behind each element and
the reasons behind the four declared unknown.

Usage: scripts/show-coverage.py [registry-path]
"""

from __future__ import annotations

import json
import pathlib
import sys


def main(argv: list[str]) -> int:
    registry = pathlib.Path(argv[1] if len(argv) > 1 else "registry")
    indexes = sorted(registry.glob("builds/*/normalized.index.json"))
    if not indexes:
        print(f"no registered build under {registry}")
        return 0

    for path in indexes:
        index = json.loads(path.read_text())
        # The directory is named by build id. The index's own build_id field is
        # whatever the caller passed to normalize, which is the build it belongs to.
        print(f"{path.parent.name}  ({index['component_counts']['shipped']} shipped)")
        for element, detail in index["minimum_element_coverage"].items():
            of, present = detail.get("of"), detail["present"]
            share = f"{present}/{of}" if of else str(present)
            extra = f"  usable: {detail['usable']}" if "usable" in detail else ""
            print(f"    {element:34s} {share:>10s}{extra}")
        print("  declared unknown:")
        for unknown in index["known_unknowns"]:
            print(
                f"    {unknown['element']:34s} "
                f"{unknown['components']}/{unknown['of']}  {unknown['declaration']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

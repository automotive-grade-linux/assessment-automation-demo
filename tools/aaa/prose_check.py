# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check a prose-extraction answer before anyone reads it as evidence.

Shape before content. A real model answered per record, so `affected_files` arrived as
a list, and `set([]) - set([])` is empty - the check passed on a document nothing
downstream could read.

Provenance is required where there is a claim to attribute and meaningless where there
is not, and only the prose route is permitted: a structured derivation is
`tools/sbom/affected_files.py`'s job, and a Skill claiming one would be claiming
provenance it did not earn.

Usage:
    python -m tools.aaa.prose_check --output runs/2026-05-04/skill-output.advisory-prose-extraction.json
"""

from __future__ import annotations

import argparse
import json
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    payload = json.load(open(args.output))
    files = payload.get("affected_files", {})
    provenance = payload.get("provenance", {})
    # Shape before content. A real model answered per record, so affected_files arrived
    # as a list, and `set([]): set([])` is empty, the check passed on a document
    # nothing downstream could read. An empty mapping means no files; a list means the
    # aggregation did not happen.
    for name, value in (("affected_files", files), ("provenance", provenance)):
        if not isinstance(value, dict):
            print(
                f"{name} is {type(value).__name__}, not a mapping of CVE to value. "
                "Downstream reads the aggregate shape; this is a per-record answer that "
                "was never folded.",
                file=sys.stderr,
            )
            return 1
    # Provenance is required where there is a claim to attribute, and meaningless where
    # there is not. The Skill's own instructions say an empty answer with a reason is the
    # correct one for most records, so demanding a provenance for those invites a model to
    # fill the gap with a word like "no_evidence" - and then refuses the whole output over
    # the answers that were right.
    found = {cve for cve, paths in files.items() if paths}
    missing = sorted(found - set(provenance))
    if missing:
        print(
            "provenance is required for every entry; missing for "
            + ", ".join(missing[:10]),
            file=sys.stderr,
        )
        return 1
    # Only the prose route is permitted from this Skill. The structured routes are
    # tools/sbom/affected_files.py's job, and a Skill claiming one would be claiming
    # provenance it did not earn.
    allowed = ("derived:advisory_text",)
    bad = {
        cve: p
        for cve, p in provenance.items()
        if cve in found and not p.startswith(allowed)
    }
    if bad:
        print(f"provenance outside the permitted set: {bad}", file=sys.stderr)
        return 1
    # Counted by what was found, not by what was asked. Every subject comes back with a
    # key whether or not a path survived, and "5 CVEs with affected files" for five empty
    # lists is a number that reads as evidence.
    found = {cve: paths for cve, paths in files.items() if paths}
    print(
        f"{len(found)} CVEs with affected files, all carrying provenance; "
        f"{len(files) - len(found)} answered with none"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

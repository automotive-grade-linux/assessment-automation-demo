# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Merge the derived affected-file sets into the one document the gate reads.

Two routes produce affected files. `tools/sbom/affected_files.py` derives them with no
inference, from CVE List `programFiles` or from a fix commit in the pinned patch
corpus. The `advisory-prose-extraction` Skill reads prose for the residue, which is
the weakest evidence in the system.

**The deterministic route always wins a collision.** A Skill result for a CVE the
derivation already answered is redundant at best, and letting it overwrite would
mean the weakest evidence displacing the strongest for no reason other than
running later. Provenance and strength are kept per CVE so the gate can tell which
route answered.

This lived in the scenario fixture's reviewer script, which put a step of the real
pipeline inside the test fixture: `scripts/assess-run.sh` called
`scenarios/review.py` on every run, including real builds. The merge is
deterministic and has no reviewer in it, so it belongs here.

Usage:
    python -m tools.sbom.affected_merge --tool-derived runs/<id>/affected-files.tools.json \
        --skill-output runs/<id>/skill-output.advisory-prose-extraction.json \
        --out runs/<id>/affected-files.json
"""

from __future__ import annotations

import argparse
import json
import pathlib

SCHEMA = "aaa.affected-files/1"


def merge(tool: dict, skill: dict | None) -> tuple[dict, list[str]]:
    merged = {
        "schema": tool.get("schema", SCHEMA),
        "affected_files": dict(tool.get("affected_files", {})),
        "provenance": dict(tool.get("provenance", {})),
        "strength": dict(tool.get("strength", {})),
        "notes": dict(tool.get("notes", {})),
    }
    skipped: list[str] = []
    for cve, files in ((skill or {}).get("affected_files") or {}).items():
        if cve in merged["affected_files"]:
            skipped.append(cve)
            continue
        if not files:
            # The Skill answered and found nothing, which is the right answer for most
            # of these. Recording an empty list with `derived:advisory_text` would put
            # a prose-derived claim in the set for a CVE where prose yielded nothing,
            # and count it as this route's contribution. Keep the reason, drop the
            # claim.
            note = (skill.get("notes") or {}).get(cve)
            if note:
                merged["notes"].setdefault(cve, note)
            continue
        merged["affected_files"][cve] = sorted(files)
        merged["provenance"][cve] = skill["provenance"][cve]
        merged["strength"][cve] = (skill.get("strength") or {}).get(cve, "weak")
        quoted = (skill.get("quoted") or {}).get(cve)
        if quoted:
            merged["notes"][cve] = quoted
    return merged, sorted(skipped)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool-derived", required=True)
    parser.add_argument("--skill-output")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    tool = json.loads(pathlib.Path(args.tool_derived).read_text())
    skill = (
        json.loads(pathlib.Path(args.skill_output).read_text())
        if args.skill_output
        else None
    )
    merged, skipped = merge(tool, skill)
    pathlib.Path(args.out).write_text(json.dumps(merged, indent=1, sort_keys=True) + "\n")

    total = len(merged["affected_files"])
    if skipped:
        print(
            f"{total} CVEs with affected files ({len(skipped)} skill entries "
            "skipped: the deterministic route already answered)"
        )
    else:
        print(f"{total} CVEs with affected files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

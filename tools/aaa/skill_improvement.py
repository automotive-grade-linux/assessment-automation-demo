# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Assemble a Skill-improvement request from a review comment, and apply nothing.

Rewriting instructions in prose so a future run behaves differently is inference, not
text substitution: the comment says what went wrong, and turning that into guidance
requires understanding both. Appending the comment to the SKILL.md would produce a file
that grows without converging, and instructions that contradict themselves are worse than
instructions that are merely wrong.

So this records the complaint, the digest of the instructions as they stand, and whichever
run artefacts are there to argue from - then exits 2, because nothing was applied. Exiting
zero would read as "the correction is in", and the caller acts on that.

Usage:
    python -m tools.aaa.skill_improvement --skill identity-resolution \
        --skill-file skills/reasoning/identity-resolution/SKILL.md \
        --complaint "cited a component the run never asked about" \
        --run runs/2026-05-04 --out runs/2026-05-04/skill-change-request.identity-resolution.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", required=True)
    parser.add_argument("--skill-file", required=True)
    parser.add_argument("--complaint", default="")
    parser.add_argument("--run", default="")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    skill, skill_file = args.skill, args.skill_file
    complaint, run, out = args.complaint, args.run, args.out
    request = {
        "schema": "aaa.skill-change-request/1",
        "skill": skill,
        "skill_file": skill_file,
        "complaint": complaint,
        "raised_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "current_instructions_sha": None,
        "evidence": {},
        "note": "Rewriting the instructions is not automated. Attach the failing "
                "records, decide what guidance would have prevented them, and change "
                "the SKILL.md in a reviewed commit.",
    }

    text = pathlib.Path(skill_file).read_bytes()
    request["current_instructions_sha"] = f"sha256:{hashlib.sha256(text).hexdigest()}"

    if run:
        run_dir = pathlib.Path(run)
        for name in ("scored.jsonl", "reconciliations.verified.json", "regressions.json"):
            candidate = run_dir / name
            if candidate.exists():
                request["evidence"][name] = str(candidate)

    pathlib.Path(out).write_text(json.dumps(request, indent=1, sort_keys=True) + "\n")
    print(f"change request written to {out}")
    print(
        f"No change was applied to {skill_file}. Rewriting instructions is inference, "
        "not substitution; see the script header. A human takes it from here.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

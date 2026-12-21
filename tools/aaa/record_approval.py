# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Turn a human's approval of a generation into the record downstream reads.

Approval is an act, not a field: somebody looked at the statements that move toward
`not_affected` and said yes. This program writes down what they approved, and nothing
else. It decides no status, it edits no verdict, and it never invents an approver.

Which statements need approving is settled by invariant 3 and not by this program.
Anything that raises the stated risk - `affected`, `under_investigation` - is automatic
and needs nobody's signature. Only a move toward `not_affected` needs one, so only
those are recorded, and the delta the reviewer saw is where they are read from.

Two surfaces call this, which is why it is a program rather than a paragraph of shell.
On GitHub the approval is a merged pull request and `.github/workflows/review-merge.yml`
calls it with the merging login. Locally, or in the review application, a person names
themselves. The logic lived inline in the workflow, and a second copy in the
application would have been a second answer to "what did they approve" - which is how
this repository once ended up with two implementations of one digest recipe.

What happens to the output is somebody else's job: `tools/aaa/regress.py record`
appends it to the decision corpus, and `tools/aaa/register_vex.py` records the approved
document under its generation.

Usage:
    python -m tools.aaa.record_approval --run runs/<id> --approved-by <who> \
        [--out runs/<id>/approved.jsonl]
"""

from __future__ import annotations

import argparse
import json
import pathlib

SCHEMA = "aaa.assessment/1"


def approved_keys(run: pathlib.Path) -> set[tuple[str, str]]:
    """The (component, CVE) pairs the reviewer approved, read from the delta.

    The delta is what they were shown, so it is what they approved. A statement that
    did not move is not in it, and a statement that moved toward more risk is in it
    and needs no approval - hence the filter on status.

    The product id is a purl and the component name is its last segment. That is how
    `tools/aaa/overlay.py` builds it, and reading it back is the join.
    """
    keys: set[tuple[str, str]] = set()
    for path in sorted((run / "delta").glob("*.json")):
        item = json.loads(path.read_text())
        statement = item["statement"]
        if statement["status"] == "not_affected":
            keys.add(
                (
                    statement["products"][0]["@id"].rsplit("/", 1)[-1],
                    statement["vulnerability"]["name"],
                )
            )
    return keys


def approve(run: pathlib.Path, by: str) -> tuple[list[dict], set[tuple[str, str]]]:
    """Stamp the approved records with who approved them.

    The record already carries a `decision` slot with nulls in it, because the
    assessment knows a human has to fill it and says so rather than leaving the
    absence to be inferred.
    """
    keys = approved_keys(run)
    records = [
        json.loads(line)
        for line in (run / "scored.jsonl").read_text().splitlines()
        if line.strip()
    ]
    approved = []
    for record in records:
        if (record["component"]["name"], record.get("cve")) in keys:
            record["decision"] = {"by": by, "approved": True}
            approved.append(record)
    return approved, keys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument(
        "--approved-by",
        required=True,
        help="who approved, as they wish to be recorded. No default: an invented "
        "approver is a false claim about a human act",
    )
    parser.add_argument(
        "--out",
        help="default: <run>/approved.jsonl, which is what regress record reads",
    )
    args = parser.parse_args(argv)

    run = pathlib.Path(args.run)
    approved, keys = approve(run, args.approved_by)
    out = pathlib.Path(args.out) if args.out else run / "approved.jsonl"
    out.write_text(
        "".join(
            json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
            for record in approved
        )
    )
    print(
        f"{len(approved)} approval(s) to record for {args.approved_by} "
        f"(the delta carried {len(keys)} not_affected statement(s)) -> {out}"
    )
    # Zero is a legitimate answer and not a failure: a generation whose delta moved
    # nothing toward not_affected has nothing for a human to approve, and saying so
    # beats an empty file nobody can tell apart from a missing one.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

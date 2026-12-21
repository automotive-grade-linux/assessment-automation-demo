#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The reviewer action a scenario run needs, and nothing else.

``approve`` marks the reviewer's decision on named (component, cve) pairs in a
scored assessment file. In deployment this is the pull-request merge; here it is
made explicit so ``tools/regress record`` has decisions to build its corpus from.
It refuses to approve a record whose proposal is missing - approving nothing is
not a decision.

``merge-affected`` used to be the second subcommand here, and
``scripts/assess-run.sh`` called it on every run - so a step of the real pipeline
sat inside the test fixture, which the directory's old name (``demo/``) made easy
to miss. The merge is deterministic and has no reviewer in it, so it moved to
``tools/sbom/affected_merge.py``.

Usage:
    python3 scenarios/review.py approve --assessments R/scored.jsonl \
        --pair openssl:CVE-2026-11001 --reviewer reviewer-scenario \
        --out R/approved.jsonl
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


def _load_jsonl(path: str) -> list[dict]:
    return [
        json.loads(line)
        for line in pathlib.Path(path).read_text().splitlines()
        if line.strip()
    ]


def _write_jsonl(path: str, records: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")


def approve(args: argparse.Namespace) -> int:
    wanted = set()
    for pair in args.pair:
        component, _, cve = pair.partition(":")
        if not component or not cve:
            print(f"expected component:cve, got {pair!r}", file=sys.stderr)
            return 1
        wanted.add((component, cve))

    records = _load_jsonl(args.assessments)
    approved = []
    for record in records:
        key = (record["component"]["name"], record.get("cve"))
        if key not in wanted:
            continue
        if not record.get("proposal"):
            print(
                f"refusing to approve {key}: there is no proposal to approve",
                file=sys.stderr,
            )
            return 1
        record["decision"] = {"by": args.reviewer, "approved": True}
        approved.append(key)

    missing = wanted - set(approved)
    if missing:
        print(f"pairs not present in the assessment: {sorted(missing)}",
              file=sys.stderr)
        return 1

    _write_jsonl(args.assessments, records)
    _write_jsonl(
        args.out,
        [r for r in records if (r["component"]["name"], r.get("cve")) in wanted],
    )
    for component, cve in sorted(approved):
        print(f"approved: {cve} / {component} (by {args.reviewer})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    first = sub.add_parser("approve")
    first.add_argument("--assessments", required=True)
    first.add_argument("--pair", action="append", required=True,
                       help="component:cve, repeatable")
    first.add_argument("--reviewer", required=True)
    first.add_argument("--out", required=True)


    args = parser.parse_args(argv)
    return approve(args)


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check that an improvement did not flip a decision a human already made.

Whether a Skill became smarter is not a testable proposition. Whether it changed
a verdict somebody already approved is. So the loop is protected by replacing
the subjective question with the objective one.

Every human approval is appended to a corpus as (frozen evidence set ->
approved status). When a Skill, a registry entry or a threshold changes, each
corpus entry is re-evaluated against its own frozen inputs. A flip is not
necessarily a defect - the improvement may be a correction - but it must be
surfaced and re-approved explicitly. Silent absorption is the failure mode
this guards against.

Usage:
    python -m tools.aaa.regress record  --assessments runs/<id>/approved.jsonl \
        --corpus corpus/decisions.jsonl
    python -m tools.aaa.regress check   --assessments runs/<id>/proposed.jsonl \
        --corpus corpus/decisions.jsonl --out runs/<id>/regressions.json
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

from ..sbom import spdxio

SCHEMA = "aaa.decision-corpus/1"


def _key(record: dict) -> str:
    return f"{record['component']['name']}|{record.get('cve')}"


def _evidence_fingerprint(record: dict) -> str:
    """Digest of the facts the decision rested on.

    Deliberately excludes the run id and the proposal: an entry is keyed by the
    evidence, so a later run with the same evidence must reach the same
    conclusion or explain itself.
    """
    return spdxio.sha256_canonical(
        {
            "entry_state": record.get("entry_state"),
            "upstream": {
                key: record.get("upstream", {}).get(key)
                for key in ("status", "status_notes", "reason_class", "derived_by")
            },
            "checks": sorted(
                (c["id"], c["result"]) for c in record.get("checks", [])
            ),
        }
    )


def record_approvals(records: list[dict], corpus_path: str) -> int:
    """Append newly approved decisions to the corpus."""
    path = pathlib.Path(corpus_path)
    existing: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip():
                entry = json.loads(line)
                existing[entry["key"]] = entry

    added = 0
    for record in records:
        decision = record.get("decision") or {}
        if not decision.get("approved"):
            continue
        proposal = record.get("proposal") or {}
        entry = {
            "schema": SCHEMA,
            "key": _key(record),
            "cve": record.get("cve"),
            "component": record["component"]["name"],
            "evidence_fingerprint": _evidence_fingerprint(record),
            "approved_status": proposal.get("status"),
            "approved_justification": proposal.get("justification"),
            "approved_by": decision.get("by"),
            "approved_at": decision.get("at"),
            "run_id": record.get("run_id"),
        }
        if existing.get(entry["key"]) != entry:
            existing[entry["key"]] = entry
            added += 1

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for key in sorted(existing):
            handle.write(
                json.dumps(existing[key], sort_keys=True, ensure_ascii=False) + "\n"
            )
    return added


def check(records: list[dict], corpus_path: str) -> dict:
    corpus = {}
    path = pathlib.Path(corpus_path)
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip():
                entry = json.loads(line)
                corpus[entry["key"]] = entry

    flips: list[dict] = []
    evidence_changed: list[dict] = []
    unseen = 0
    matched = 0

    for record in records:
        entry = corpus.get(_key(record))
        if entry is None:
            unseen += 1
            continue
        proposal = record.get("proposal") or {}
        now = proposal.get("status")
        fingerprint = _evidence_fingerprint(record)

        if fingerprint != entry["evidence_fingerprint"]:
            # The inputs moved, so a different conclusion is expected. Reported
            # separately: this is not a regression, and conflating the two would
            # bury the ones that matter.
            evidence_changed.append(
                {
                    "key": entry["key"],
                    "approved_status": entry["approved_status"],
                    "current_status": now,
                    "note": "evidence differs from the approved decision; "
                    "re-decision is expected rather than a regression",
                }
            )
            continue

        matched += 1
        if now != entry["approved_status"] or proposal.get(
            "justification"
        ) != entry.get("approved_justification"):
            flips.append(
                {
                    "key": entry["key"],
                    "cve": entry["cve"],
                    "component": entry["component"],
                    "approved": {
                        "status": entry["approved_status"],
                        "justification": entry.get("approved_justification"),
                    },
                    "now": {
                        "status": now,
                        "justification": proposal.get("justification"),
                    },
                    "approved_in_run": entry["run_id"],
                    "requires": "explicit re-approval",
                }
            )

    return {
        "corpus_size": len(corpus),
        "matched_on_identical_evidence": matched,
        "not_in_corpus": unseen,
        "evidence_changed": evidence_changed,
        "flips": flips,
        "verdict": "clean" if not flips else "re-approval required",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    add = sub.add_parser("record", help="append approvals to the corpus")
    add.add_argument("--assessments", required=True)
    add.add_argument("--corpus", default="corpus/decisions.jsonl")

    run = sub.add_parser("check", help="re-evaluate the corpus after a change")
    run.add_argument("--assessments", required=True)
    run.add_argument("--corpus", default="corpus/decisions.jsonl")
    run.add_argument("--out")

    args = parser.parse_args(argv)
    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]

    if args.command == "record":
        added = record_approvals(records, args.corpus)
        print(f"corpus updated: {added} new or changed entries")
        return 0

    result = check(records, args.corpus)
    if args.out:
        spdxio.write_json(args.out, result)
    print(
        json.dumps(
            {k: v for k, v in result.items() if k not in ("flips", "evidence_changed")},
            indent=1,
        )
    )
    if result["flips"]:
        print(f"\n{len(result['flips'])} approved decision(s) changed:")
        for flip in result["flips"]:
            print(
                f"  {flip['component']} {flip['cve']}: "
                f"{flip['approved']['status']} -> {flip['now']['status']} "
                f"(approved in {flip['approved_in_run']})"
            )
        print("\nThis is not necessarily wrong. It must be re-approved, not absorbed.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

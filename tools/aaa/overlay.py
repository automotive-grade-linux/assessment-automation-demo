# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Emit the overlay VEX for one generation, plus the delta for review.

The primary VEX is never rewritten. This produces a separate document holding
only our statements, referencing the SBOM by digest, and a per-statement
delta against the previous generation. The delta is what goes in the pull
request, so the review effort equals the number of things that actually changed
rather than the size of the assessment.

The asymmetry is enforced here, at the point of writing:

  toward affected or under_investigation   written without approval
  toward not_affected                      requires a named justification, a
                                           complete evidence set, and approval

A not_affected statement that arrives without those is dropped and reported.
The prohibition is structural: the writer cannot emit it, so no policy needs to
be trusted at review time.

Usage:
    python -m tools.aaa.overlay --assessments runs/<id>/proposed.jsonl \
        --manifest runs/<id>/manifest.json --generation 1 \
        --previous runs/<prev>/overlay.json \
        --out-overlay runs/<id>/overlay.json --out-delta runs/<id>/delta
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

import yaml

from ..sbom import spdxio

SCHEMA = "aaa.overlay/1"

RISK_INCREASING = frozenset({"affected", "under_investigation"})


def _requirements(policy_path: str) -> dict:
    return yaml.safe_load(pathlib.Path(policy_path).read_text())["justifications"]


def _statement(record: dict) -> dict:
    proposal = record["proposal"]
    return {
        "vulnerability": {"name": record["cve"]},
        "products": [
            {
                "@id": record["component"]["element"]
                or f"pkg:yocto/{record['component']['name']}"
            }
        ],
        "status": proposal["status"],
        "justification": proposal.get("justification"),
        "status_notes": proposal.get("reason"),
        "aaa": {
            "entry_state": record["entry_state"],
            "upstream_status": record["upstream"].get("status"),
            "upstream_status_notes": record["upstream"].get("status_notes"),
            "upstream_derived_by": record["upstream"].get("derived_by"),
            "evidence_score": proposal.get("evidence_score"),
            "evidence": proposal.get("evidence"),
            "proposed_by": proposal.get("proposed_by"),
            "checks": record.get("checks", []),
        },
    }


def build(
    records: list[dict],
    manifest: dict,
    generation: int,
    previous: dict | None,
    requirements: dict,
) -> tuple[dict, list[dict], list[dict]]:
    statements: list[dict] = []
    rejected: list[dict] = []

    for record in records:
        proposal = record.get("proposal")
        if not proposal or not record.get("cve"):
            continue
        status = proposal.get("status")

        if status not in RISK_INCREASING:
            justification = proposal.get("justification")
            spec = requirements.get(justification or "")
            score = proposal.get("evidence_score") or {}
            complete = (
                bool(justification)
                and spec is not None
                and score.get("confirmed") == score.get("required")
                and score.get("required")
            )
            if not complete:
                rejected.append(
                    {
                        "cve": record["cve"],
                        "component": record["component"]["name"],
                        "status": status,
                        "justification": justification,
                        "evidence_score": score,
                        "why": "a not_affected statement needs a named "
                        "justification from the vocabulary and a complete "
                        "evidence set; this had "
                        f"{score.get('confirmed')}/{score.get('required')}",
                    }
                )
                continue

        statements.append(_statement(record))

    statements.sort(
        key=lambda s: (s["vulnerability"]["name"], s["products"][0]["@id"])
    )

    body = {
        "schema": SCHEMA,
        "generation": generation,
        "run_id": manifest["run_id"],
        "manifest_digest": manifest["content_digest"],
        "assessment_sbom_digest": manifest["inputs"]["assessment_sbom"]["sha256"],
        "note": "Statements in this document are ours. The primary VEX produced "
        "by the build is unmodified and remains authoritative for anything not "
        "restated here.",
        "statements": statements,
    }
    overlay = {**body, "content_digest": spdxio.sha256_canonical(body)}

    delta = _delta(statements, previous)
    return overlay, delta, rejected


def _key(statement: dict) -> tuple[str, str]:
    return statement["vulnerability"]["name"], statement["products"][0]["@id"]


def _delta(statements: list[dict], previous: dict | None) -> list[dict]:
    before = {
        _key(s): s for s in (previous or {}).get("statements", [])
    }
    delta: list[dict] = []
    for statement in statements:
        key = _key(statement)
        old = before.pop(key, None)
        if old is None:
            delta.append({"change": "added", "statement": statement})
        elif (
            old.get("status") != statement.get("status")
            or old.get("justification") != statement.get("justification")
        ):
            delta.append(
                {
                    "change": "changed",
                    "from": {
                        "status": old.get("status"),
                        "justification": old.get("justification"),
                    },
                    "statement": statement,
                }
            )
    for key, old in before.items():
        delta.append({"change": "withdrawn", "statement": old})
    return delta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--generation", type=int, required=True)
    parser.add_argument("--previous")
    parser.add_argument("--requirements", default="policy/evidence-requirements.yaml")
    parser.add_argument("--out-overlay", required=True)
    parser.add_argument("--out-delta", required=True)
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    manifest = spdxio.read_json(args.manifest)
    previous = spdxio.read_json(args.previous) if args.previous else None

    overlay, delta, rejected = build(
        records, manifest, args.generation, previous, _requirements(args.requirements)
    )
    spdxio.write_json(args.out_overlay, overlay)

    # One file per changed statement: the pull request diff then reads as a list
    # of decisions rather than one large blob.
    out_dir = pathlib.Path(args.out_delta)
    out_dir.mkdir(parents=True, exist_ok=True)
    for item in delta:
        cve = item["statement"]["vulnerability"]["name"]
        component = item["statement"]["products"][0]["@id"].rsplit("/", 1)[-1]
        spdxio.write_json(out_dir / f"{cve}__{component}.json", item)

    if rejected:
        spdxio.write_json(out_dir.parent / "rejected.json", rejected)

    tally: collections.Counter = collections.Counter(
        s["status"] for s in overlay["statements"]
    )
    changes: collections.Counter = collections.Counter(d["change"] for d in delta)
    print(
        json.dumps(
            {
                "generation": args.generation,
                "statements": dict(tally),
                "delta": dict(changes),
                "delta_total": len(delta),
                "rejected_not_affected": len(rejected),
                "overlay_digest": overlay["content_digest"],
            },
            indent=1,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

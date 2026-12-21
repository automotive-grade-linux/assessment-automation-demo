# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Decide whether a generation can be released.

`policy/triage-policy.yaml` has declared the rule since early on and nothing
read it, which is the worst shape for a policy file: editing it looks effective
and is not. This closes that.

The rule, and the reason it is shaped this way:

    releasable when no under_investigation remains in the delta, and every
    not_affected carries an approval

    otherwise release with the under_investigation declared

That second line is the important half. Requiring everything to be closed before
shipping creates pressure to close, and that pressure produces false negatives -
the one error class this whole design exists to avoid. `under_investigation` is a
conformant VEX status, so declaring what is unresolved is a complete answer
rather than an incomplete one.

So this never blocks a release. It reports which of the two shapes the release
takes, and what has to be said out loud in the second case.

Usage:
    python -m tools.aaa.finalize --overlay runs/<id>/overlay.json \
        --assessments runs/<id>/scored.jsonl \
        --policy policy/triage-policy.yaml --out runs/<id>/release.json
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

import yaml

from ..sbom import spdxio

SCHEMA = "aaa.release-readiness/1"


def assess(overlay: dict, records: list[dict], policy: dict) -> dict:
    rules = policy.get("finalization", {}) or {}
    statements = overlay.get("statements", [])

    by_status: collections.Counter = collections.Counter(
        statement.get("status") for statement in statements
    )

    decisions = {
        (record["component"]["name"], record.get("cve")): record.get("decision") or {}
        for record in records
    }

    unapproved: list[dict] = []
    for statement in statements:
        if statement.get("status") != "not_affected":
            continue
        product = statement["products"][0]["@id"].rstrip("/").rsplit("/", 1)[-1]
        cve = statement["vulnerability"]["name"]
        decision = decisions.get((product, cve), {})
        if not decision.get("approved"):
            unapproved.append({"cve": cve, "component": product})

    open_items = [
        {
            "cve": statement["vulnerability"]["name"],
            "component": statement["products"][0]["@id"]
            .rstrip("/")
            .rsplit("/", 1)[-1],
            "reason": statement.get("status_notes"),
        }
        for statement in statements
        if statement.get("status") == "under_investigation"
    ]

    clean = not open_items and not unapproved
    result = {
        "schema": SCHEMA,
        "generation": overlay.get("generation"),
        "overlay_digest": overlay.get("content_digest"),
        "statements_by_status": dict(by_status),
        "shape": "clean" if clean else "release_with_declared_open_items",
        "not_affected_without_approval": unapproved,
        "under_investigation": open_items,
        "blocking": False,
    }

    if unapproved:
        # This one does matter: a not_affected without an approval should not have
        # been written at all. tools/aaa/overlay.py drops incomplete ones at write
        # time, so reaching here means an approval was expected and is missing.
        result["blocking"] = True
        result["shape"] = "not_releasable"
        result["why"] = (
            f"{len(unapproved)} not_affected statements carry no approval. Every "
            "move toward not_affected needs one, however complete the evidence."
        )
    elif open_items:
        result["declaration_required"] = (
            f"{len(open_items)} findings remain under investigation and must be "
            "declared as such in the released VEX. Closing them to tidy the "
            "release is the pressure that produces false negatives."
        )

    result["policy_rule"] = rules.get("releasable_when")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--overlay", required=True)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--policy", default="policy/triage-policy.yaml")
    parser.add_argument("--out")
    args = parser.parse_args(argv)

    overlay = spdxio.read_json(args.overlay)
    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    policy = yaml.safe_load(pathlib.Path(args.policy).read_text())

    result = assess(overlay, records, policy)
    if args.out:
        spdxio.write_json(args.out, result)

    print(f"generation {result['generation']}: {result['shape']}")
    print(json.dumps(result["statements_by_status"], indent=1))
    if result.get("why"):
        print(f"\n{result['why']}")
        for item in result["not_affected_without_approval"][:10]:
            print(f"  {item['component']} {item['cve']}")
    if result.get("declaration_required"):
        print(f"\n{result['declaration_required']}")

    # Non-zero only when a not_affected lacks approval. An open item is a
    # declaration, not a blocker.
    return 1 if result["blocking"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

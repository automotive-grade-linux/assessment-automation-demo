# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check an integrated assessment: it proposes, and a proposal is not a decision.

This Skill is the one that reads everything known about a package and says what the
pattern means. Two things follow from that, and both are checkable here.

It answers per package, so its subject is a component rather than a CVE. A proposal
about a component the run did not ask about is out of scope, and scope is the run's.

And it proposes a status. Invariant 2 says no model output alone changes a status, so
what this program does is keep the proposal legible as one: the status is recorded
under `proposed_status`, a package-level action is recorded as an action rather than as
a verdict, and `llm_self_confidence` is carried through and weighted zero. A field
claiming to *be* a status - `status`, `decision`, `final` - is refused, because a
downstream reader scanning for a status field would find one.

`assessment: insufficient` and a named incoherence are results. The Skill's own
instructions say a proposal that notes an incoherence and stops is worth more than one
that proceeds because a count was satisfied, so those are counted rather than treated
as failures to answer.

Usage:
    python -m tools.aaa.integrated_check \\
        --output runs/<id>/skill-output.integrated-assessment.json \\
        --subjects runs/<id>/skill-subjects.integrated-assessment.json \\
        --out runs/<id>/integrated-assessment.checked.json
"""

from __future__ import annotations

import argparse
import json
import pathlib

from ..sbom import spdxio

SCHEMA = "aaa.integrated-assessment-check/1"

ASSESSMENTS = ("coherent", "incoherent", "insufficient")
PROPOSED_STATUS = ("not_affected", "affected", "under_investigation", "fixed")

# A field that reads as a decision rather than as a proposal. The Skill may say what it
# thinks; it may not say it in a field a reader would take for the answer.
FORBIDDEN_FIELDS = ("status", "decision", "final_status", "verdict", "approved")


def _per_component(output: dict, field: str) -> dict:
    value = output.get(field)
    return value if isinstance(value, dict) else {}


def check(output: dict, subjects: set[str]) -> dict:
    proposals = _per_component(output, "proposed_status")
    assessments = _per_component(output, "assessment")
    actions = _per_component(output, "package_level_action")
    incoherence = _per_component(output, "incoherence")
    reasoning = _per_component(output, "reasoning")
    confidence = _per_component(output, "llm_self_confidence")

    named = sorted(set(proposals) | set(assessments) | set(incoherence))
    accepted: list[dict] = []
    dropped: list[dict] = []

    for component in named:
        if component not in subjects:
            dropped.append(
                {
                    "component": component,
                    "why": "not in the package list this run asked about",
                }
            )
            continue
        state = assessments.get(component)
        status = proposals.get(component)
        problems = []
        if state is not None and state not in ASSESSMENTS:
            problems.append(f"assessment {state!r} is not one of {ASSESSMENTS}")
        if status is not None and status not in PROPOSED_STATUS:
            problems.append(f"proposed_status {status!r} is not a VEX status")
        if state == "coherent" and status is None:
            problems.append("called coherent without proposing anything")
        if problems:
            dropped.append({"component": component, "why": "; ".join(problems)})
            continue
        accepted.append(
            {
                "component": component,
                "assessment": state,
                "proposed_status": status,
                # The reason this Skill earns its cost: an action about the package
                # removes records instead of deciding them one at a time.
                "package_level_action": actions.get(component),
                "incoherence": incoherence.get(component) or [],
                "reasoning": reasoning.get(component),
                # Carried so the record is complete and weighted zero everywhere, as
                # the Skill's own instructions say. A model's opinion of itself is not
                # evidence.
                "llm_self_confidence": confidence.get(component),
                "requires_human": True,
            }
        )

    forbidden = sorted(field for field in FORBIDDEN_FIELDS if field in output)
    body = {
        "schema": SCHEMA,
        "model": output.get("_model"),
        "accepted": accepted,
        "dropped": dropped,
        "with_package_level_action": [
            item["component"] for item in accepted if item["package_level_action"]
        ],
        "with_incoherence": [
            item["component"] for item in accepted if item["incoherence"]
        ],
        "fields_that_read_as_a_decision": forbidden,
        "note": "Every entry requires a human. This program checks that a proposal is "
        "shaped like one; it never turns one into a status.",
    }
    if forbidden:
        raise SystemExit(
            "the output carries "
            + ", ".join(forbidden)
            + ": a field a reader would take for the answer. This Skill proposes, and "
            "a status comes from a human through the review, so the proposal has to "
            "stay named as one."
        )
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--subjects", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    subjects = {
        item["component"]
        for item in spdxio.read_json(args.subjects).get("subjects", [])
        if item.get("component")
    }
    report = check(spdxio.read_json(args.output), subjects)
    spdxio.write_json(args.out, report)

    print(
        f"integrated assessment: {len(report['accepted'])} package(s) assessed, "
        f"{len(report['with_package_level_action'])} with an action that removes "
        f"records, {len(report['with_incoherence'])} naming an incoherence, "
        f"{len(report['dropped'])} dropped"
    )
    for item in report["accepted"]:
        print(f"  {item['component']:28} {item['assessment']} -> {item['proposed_status']}")
        if item["package_level_action"]:
            print(f"    action: {str(item['package_level_action'])[:110]}")
        for problem in item["incoherence"]:
            print(f"    incoherent: {str(problem)[:110]}")
    for item in report["dropped"]:
        print(f"  dropped {item['component']}: {item['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Decide which layer handles each record.

The routing decision is deterministic and made here, never by a model: a model that
chooses its own escalation leaves no answer to "why did this record reach a human".

So routing reads countable facts only - what is missing, whether a document could
supply it, and whether the justification needed is one a script may settle at all.

Layers:
    L1  our deterministic checks; terminal
    L2  a small model, extraction and grouping only; never terminal
    L3  a large model, evidence assembly and proposal; never terminal
    L4  human; always terminal

L2 exists because some inputs are missing from structured data but present in
prose, and pulling them out is checkable afterwards. That is the whole criterion
for putting work on a cheap model: not that the task is easy, but that a script
can tell whether the answer was right.

Usage:
    python -m tools.aaa.route --assessments runs/<id>/gated.jsonl \
        --policy policy/triage-policy.yaml --out runs/<id>/routed.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

import yaml

from . import scope

# Reason classes for which the VEX vocabulary has no justification term. They cannot
# become a conformant not_affected, so no inference helps and the record goes to a
# person. Read from policy rather than restated here, or editing the policy would look
# effective without being it.
def unmappable(requirements: dict | None = None) -> frozenset[str]:
    if requirements is None:
        import pathlib as _pathlib

        import yaml as _yaml

        requirements = _yaml.safe_load(
            (
                _pathlib.Path(__file__).parents[2]
                / "policy/evidence-requirements.yaml"
            ).read_text()
        )
    return frozenset(requirements.get("unmappable_reason_classes") or ())


UNMAPPABLE = unmappable()

# Reason classes whose statement is taken as upstream wrote it. Each rests on
# something a script could in principle re-derive: the recipe's patch set, the
# advertised version range, the build configuration, rather than on a claim about the
# world, which is why adopting them is defensible.
#
# It is not a record of anything having been re-derived: the gate reads `Ignored` and
# leaves `Patched` alone, so 19,178 of 20,741 records on the reference build are adopted
# on upstream's word. That is a decision. Verifying them means checking the advisory
# range and the applied patches independently, and the SBOM cannot support the second
# half once SPDX_INCLUDE_SOURCES is on
# (docs/content/en/findings/compiled-sources.md#two-settings-coupled).
ADOPTED_REASONS = frozenset(
    {
        "patched",
        "fixed-version",
        "backported-patch",
        "cpe-stable-backport",
        "fix-file-included",
        "version-not-in-range",
        "not-applicable-config",
        "not-applicable-platform",
    }
)

# What each layer may be asked for. Kept as data so a new task has to be
# classified before it can be routed anywhere.
#
# L2 is deliberately thin. Affected-file derivation, CVSS extraction and grouping by
# fix commit are all mechanical: programFiles says it outright, a commit's .patch lists
# what it changed, CVSS is a structured field, so they live in tools/.
#
# What is left is the one case where structured data is absent and only prose remains:
# an advisory naming a file in its description, with no programFiles and no resolvable
# patch reference. On the reference image that is 19 of 145 CVEs, 13 of them in one
# component, and the weakest evidence in the system, which is why the strength tier
# exists.
L2_TASKS = ("extract_from_advisory_prose",)
# Named because one program outside this one has to cite it: tools/aaa/skill_request.py
# turns this task into a Skill's subject list. Repeating the string there would put the
# task name in two places, and a tool that merely carries a task name is indistinguishable
# from one that implements it.
PROPOSE_JUSTIFICATION = "propose_justification"
L3_TASKS = (
    PROPOSE_JUSTIFICATION,
    "disambiguate_identity",
    "reconcile_conflict",
    "assess_integrated",
)


def _features(record: dict) -> dict:
    """Countable facts about a record. No interpretation."""
    upstream = record.get("upstream", {})
    gate = record.get("gate") or {}
    checks = {c["id"]: c["result"] for c in record.get("checks", [])}
    return {
        "entry_state": record.get("entry_state"),
        "upstream_status": upstream.get("status"),
        "reason_class": upstream.get("reason_class"),
        "derived_by": upstream.get("derived_by"),
        "gate_result": gate.get("result"),
        "affected_files_known": checks.get("gate.affected_files_known") == "pass",
        "index_sanity": checks.get("gate.index_sanity"),
        "compiled_sources_enabled": checks.get("gate.compiled_sources_enabled")
        == "pass",
        "has_usable_identifier": bool(upstream.get("usable_identifier")),
        "has_fix": bool(upstream.get("action_statement")),
        # Whether tools.sbom.affected_files has run for this record. Without it, a
        # missing affected-file set says nothing about whether inference is
        # needed: only that the cheap path has not been tried.
        "deterministic_derivation_attempted": "gate.affected_files_known"
        in checks,
    }


def route(record: dict, policy: dict, in_scope: str | None = None) -> dict:
    """Return {layer, tasks, why}. One reason per record, in plain words."""
    feature = _features(record)
    state = feature["entry_state"]
    reason = feature["reason_class"]

    # --- out of the product's scope, before anything else -----------------
    # Asked first because it is the cheapest true answer: a host tool cannot be in the
    # product. The record keeps its upstream status and its scope, and the reason says
    # which question was declined rather than implying the CVE was assessed. The scope is
    # resolved here when the caller did not pass one, so a default in the signature
    # cannot shadow the policy's value.
    if scope.excluded(record, in_scope or scope.resolve(policy)):
        return {
            "layer": scope.excluded_layer(policy),
            "tasks": [],
            "why": scope.WHY_EXCLUDED,
        }

    # --- straight to a human, regardless of anything else -----------------
    if reason in UNMAPPABLE:
        return {
            "layer": "L4",
            "tasks": [],
            "why": f"reason class {reason!r} has no justification term in the "
            "vocabulary; no inference can make it expressible",
        }

    if state == "unassessed":
        if feature["has_usable_identifier"]:
            return {
                "layer": "L1",
                "tasks": [],
                "why": "identifier is usable; the component should have been "
                "matched and was not - a matching problem, not a judgement one",
            }
        return {
            "layer": "L3",
            "tasks": ["disambiguate_identity"],
            "why": "no usable identifier, so nothing above this layer has ever "
            "seen the component",
        }

    if state == "asserted":
        gate_result = feature["gate_result"]
        if gate_result is None:
            # The gate only applies to verdicts computed from a source list.
            # Everything else is an assertion this repository either adopts as
            # written or hands to a person. Neither is a re-derivation.
            if feature["reason_class"] in ADOPTED_REASONS:
                return {
                    "layer": "L1",
                    "tasks": [],
                    "why": f"upstream's statement is adopted as written: reason "
                    f"class {feature['reason_class']!r} rests on the version range "
                    "or the patch set, which is upstream's to compute. Nothing "
                    "here re-derived it",
                }
            return {
                "layer": "L4",
                "tasks": [],
                "why": f"reason class {feature['reason_class']!r} is not "
                "mechanically checkable and has no extraction that would make "
                "it so",
            }
        if gate_result in ("pass", "not_applicable"):
            return {
                "layer": "L1",
                "tasks": [],
                "why": "the upstream assertion was verified deterministically"
                if gate_result == "pass"
                else "declared in a recipe by a maintainer; a human already owns it",
            }
        if gate_result == "fail":
            return {
                "layer": "L4",
                "tasks": [],
                "why": "the upstream not_affected rests on a source list that "
                "cannot be shown to be a compiled-sources list; only a person "
                "may keep or drop that verdict",
            }
        if gate_result == "incomplete" and not feature["affected_files_known"]:
            if feature["deterministic_derivation_attempted"]:
                return {
                    "layer": "L2",
                    "tasks": ["extract_from_advisory_prose"],
                    "why": "no programFiles and no resolvable patch reference, so "
                    "the deterministic deriver had nothing to work from; the "
                    "advisory description is the only remaining source and it is "
                    "weaker evidence",
                }
            return {
                "layer": "L1",
                "tasks": [],
                "why": "affected files have not been derived yet; run "
                "tools.sbom.affected_files before routing this record",
            }
        return {
            "layer": "L4",
            "tasks": [],
            "why": "gate incomplete for a reason extraction cannot supply",
        }

    # --- residual: the actual work queue ----------------------------------
    if state == "residual":
        if not feature["affected_files_known"]:
            if not feature["deterministic_derivation_attempted"]:
                # Almost always resolvable without inference: 108 of 145 on the
                # reference image. Sending it to a model first would spend the
                # expensive path on work a script does better.
                return {
                    "layer": "L1",
                    "tasks": [],
                    "why": "affected files have not been derived yet; "
                    "tools.sbom.affected_files resolves most cases with no inference",
                }
            return {
                "layer": "L2",
                "tasks": ["extract_from_advisory_prose"],
                "why": "the deterministic deriver found no programFiles and no "
                "resolvable patch reference; prose is the only source left",
            }
        if not feature["compiled_sources_enabled"] or feature["index_sanity"] != "pass":
            return {
                "layer": "L3",
                "tasks": ["propose_justification"],
                "why": "the compiled-sources route is unavailable for this "
                "component, so any remaining justification needs evidence "
                "assembled rather than a file comparison",
            }
        proposal = record.get("proposal") or {}
        if proposal.get("status") == "affected" and not feature["has_fix"]:
            return {
                "layer": "L4",
                "tasks": [],
                "why": "affected with no fix available - a remediation decision, "
                "not a matching question",
            }
        return {
            "layer": "L1",
            "tasks": [],
            "why": "settled by comparing affected files against the compiled set",
        }

    return {"layer": "L4", "tasks": [], "why": "unclassified record"}


def apply(records: list[dict], policy: dict, in_scope: str | None = None) -> list[dict]:
    in_scope = scope.resolve(policy, in_scope)
    for record in records:
        decision = route(record, policy, in_scope)
        unknown = set(decision["tasks"]) - set(L2_TASKS) - set(L3_TASKS)
        if unknown:
            raise ValueError(
                f"unclassified task(s) {sorted(unknown)}: a task must be assigned "
                "to a layer before it can be routed"
            )
        record["routing"] = decision
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--policy", default="policy/triage-policy.yaml")
    parser.add_argument("--out", required=True)
    scope.add_argument(parser)
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    policy = yaml.safe_load(pathlib.Path(args.policy).read_text())
    records = apply(records, policy, args.triage_scope)

    with open(args.out, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")

    layers: collections.Counter = collections.Counter()
    tasks: collections.Counter = collections.Counter()
    reasons: collections.Counter = collections.Counter()
    for record in records:
        layers[record["routing"]["layer"]] += 1
        for task in record["routing"]["tasks"]:
            tasks[task] += 1
        reasons[(record["routing"]["layer"], record["routing"]["why"][:60])] += 1

    print(json.dumps({"by_layer": dict(sorted(layers.items()))}, indent=1))
    if tasks:
        print(json.dumps({"tasks_requested": dict(tasks)}, indent=1))
    print("\nwhy records landed where they did:")
    for (layer, why), count in reasons.most_common():
        print(f"  {count:6d}  {layer}  {why}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

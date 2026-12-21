# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Score a record from tool-derived signals, and keep the components.

Two scores, never one, because they answer different questions and mixing them
lets a signal chosen for ranking end up gating a verdict:

    applicability_score   how well supported is the claim about *this build*
    priority_score        how much should a human care, and in what order

Severity signals - CVSS, EPSS, KEV - belong only in the second. A low-EPSS
vulnerability that applies still needs a verdict, so letting exploitation
likelihood influence whether the evidence is sufficient would lose findings by
importance rather than by evidence.

The model's self-reported confidence is one signal here, not the decision. It is
recorded with the others and carries a weight like anything else. What makes that
safe is the weight: it starts at zero and is raised only if calibration against
approved decisions shows it predicts anything. The weight of a model's opinion of
itself is an output of the improvement loop, not an assumption going in.

Hard preconditions are handled elsewhere, in tools/aaa/gate.py. A composite score
never decides whether a not_affected may stand - the gate does, and it is a short
list of booleans rather than a logic language, which is what keeps it reviewable.
Score decides routing among records that already passed.

The signal vector is stored, not only the total. Weights change when calibration
says they should, and storing components means historical records can be
re-scored offline instead of re-running inference. It also lets the regression
check tell "re-weighted" from "re-decided".

Usage:
    python -m tools.aaa.score --assessments runs/<id>/routed.jsonl \
        --policy policy/scoring.yaml [--severity runs/<id>/severity.json] \
        --out runs/<id>/scored.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

import yaml

SCHEMA = "aaa.score/1"

# Ordinal strength by provenance. A path the CNA published as structured data
# and a path a model lifted out of prose are both "an affected file", and
# treating them as the same fact is what a plain count gets wrong.
AFFECTED_FILES_STRENGTH = {
    "cvelist_v5.programFiles": 1.0,
    "derived:fix_commit": 0.9,
    "derived:recipe_patch": 0.85,
    "derived:advisory_text": 0.5,
}

IDENTIFIER_STRENGTH = {
    "feed_reachable_purl": 1.0,
    "cpe_with_vendor": 0.7,
    "cpe_wildcard_vendor": 0.3,
    "yocto_only": 0.0,
}

CROSSCHECK_STRENGTH = {
    "both": 1.0,
    "primary_only": 0.6,
    "suppressed_by_primary_vex": 1.0,
    "secondary_only": 0.3,
}

UPSTREAM_VERDICT_STRENGTH = {
    ("recipe", "pass"): 1.0,
    ("recipe", None): 1.0,
    ("recipe", "not_applicable"): 1.0,
    ("tool", "pass"): 0.8,
    ("tool", "incomplete"): 0.4,
    ("tool", "fail"): 0.0,
}


def _identifier_class(record: dict) -> str:
    component = record.get("component", {})
    purls = component.get("purls") or []
    cpes = component.get("cpes") or []
    if any(not purl.startswith("pkg:yocto/") for purl in purls):
        return "feed_reachable_purl"
    for cpe in cpes:
        parts = cpe.split(":")
        if len(parts) > 3 and parts[3] not in ("*", "", "-"):
            return "cpe_with_vendor"
    if cpes:
        return "cpe_wildcard_vendor"
    return "yocto_only"


def _affected_files_class(record: dict) -> str | None:
    source = (record.get("proposal") or {}).get("affected_files_source")
    if not source:
        return None
    for prefix in AFFECTED_FILES_STRENGTH:
        if source.startswith(prefix):
            return prefix
    return "derived:advisory_text"


def signals(record: dict, severity: dict) -> dict[str, dict]:
    """Every signal, with its value and where the value came from."""
    checks = {check["id"]: check["result"] for check in record.get("checks", [])}
    gate = (record.get("gate") or {}).get("result")
    upstream = record.get("upstream", {})
    crosscheck = (record.get("crosscheck") or {}).get("label")
    external = severity.get(record.get("cve") or "", {})

    out: dict[str, dict] = {}

    identifier = _identifier_class(record)
    out["identifier_strength"] = {
        "value": IDENTIFIER_STRENGTH[identifier],
        "basis": identifier,
        "group": "applicability",
    }

    if crosscheck:
        out["crosscheck_agreement"] = {
            "value": CROSSCHECK_STRENGTH.get(crosscheck, 0.3),
            "basis": crosscheck,
            "group": "applicability",
        }

    affected = _affected_files_class(record)
    if affected:
        out["affected_files_strength"] = {
            "value": AFFECTED_FILES_STRENGTH[affected],
            "basis": affected,
            "group": "applicability",
        }

    if checks.get("gate.no_affected_file_in_index") == "pass":
        out["reachability_evidence"] = {
            "value": 1.0,
            "basis": "no affected file in the compiled set, verified",
            "group": "applicability",
        }
    elif checks.get("gate.index_sanity") == "pass":
        out["reachability_evidence"] = {
            "value": 0.7,
            "basis": "source list usable but the affected files were compiled",
            "group": "applicability",
        }

    key = (upstream.get("derived_by"), gate)
    if key in UPSTREAM_VERDICT_STRENGTH:
        out["upstream_verdict_strength"] = {
            "value": UPSTREAM_VERDICT_STRENGTH[key],
            "basis": f"{upstream.get('derived_by')} verdict, gate {gate}",
            "group": "applicability",
        }

    # Recorded, weighted, and never alone. See the module docstring.
    confidence = (record.get("proposal") or {}).get("llm_self_confidence")
    if confidence is not None:
        out["llm_self_confidence"] = {
            "value": float(confidence),
            "basis": "model self-report, unverified by construction",
            "group": "applicability",
        }

    for name, field in (
        ("cvss_base", "cvss_base"),
        ("epss", "epss"),
        ("kev", "kev"),
    ):
        if field in external:
            value = external[field]
            out[name] = {
                "value": (
                    1.0
                    if (field == "kev" and value)
                    else (0.0 if field == "kev" else float(value) / (10.0 if field == "cvss_base" else 1.0))
                ),
                "basis": f"{field} from the frozen severity snapshot",
                "group": "priority",
            }

    return out


def score(record: dict, weights: dict, severity: dict) -> dict:
    vector = signals(record, severity)
    result: dict[str, dict] = {}

    for group in ("applicability", "priority"):
        applicable = {
            name: entry for name, entry in vector.items() if entry["group"] == group
        }
        group_weights = weights.get(group, {})
        used = {
            name: group_weights.get(name, 0.0)
            for name in applicable
            if group_weights.get(name, 0.0) > 0
        }
        # Normalise by the full configured weight, not by the weight of the
        # signals that happen to be present. Dividing by what is present makes a
        # single strong signal score 1.0, which reads as "well supported" when it
        # means "barely examined". A missing signal has to cost something, for
        # the same reason a missing gate condition does: absence of evidence is
        # not evidence of absence.
        configured_weight = sum(
            weight for name, weight in group_weights.items() if weight > 0
        )
        value = (
            sum(applicable[name]["value"] * weight for name, weight in used.items())
            / configured_weight
            if configured_weight
            else None
        )
        result[group] = {
            "score": round(value, 4) if value is not None else None,
            # Coverage says how much of the possible evidence was actually
            # available. A score is not comparable across records without it.
            "evidence_coverage": (
                round(sum(used.values()) / configured_weight, 4)
                if configured_weight
                else None
            ),
            "signals_used": sorted(used),
            "signals_present_but_unweighted": sorted(
                set(applicable) - set(used)
            ),
            "signals_absent": sorted(
                set(group_weights) - set(applicable)
            ),
        }

    # An unknown EPSS is not a low EPSS. Dividing by the full configured weight
    # is right for applicability: missing evidence should cost something, but
    # applying it to priority would rank a brand-new CVE below one measured as
    # harmless, purely because the model has not scored it yet. So priority
    # carries a completeness flag and the queue keeps unknowns in their own band
    # rather than sorting them to the bottom.
    priority = result["priority"]
    priority_unknown = (
        priority["evidence_coverage"] is not None
        and priority["evidence_coverage"] < 1.0
    )

    return {
        "schema": SCHEMA,
        "applicability_score": result["applicability"]["score"],
        "priority_score": priority["score"],
        "priority_incomplete": priority_unknown,
        "priority_unknown_signals": priority["signals_absent"],
        "detail": result,
        # Stored so that re-weighting after calibration does not require
        # re-running inference.
        "vector": {name: entry for name, entry in vector.items()},
        "weights_digest": weights.get("_digest"),
        "calibration_state": weights.get("calibration_state", "uncalibrated"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--policy", default="policy/scoring.yaml")
    parser.add_argument(
        "--severity",
        help="frozen CVSS/EPSS/KEV snapshot; without it priority_score is null "
        "and the human queue is ordered by evidence alone",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    policy = yaml.safe_load(pathlib.Path(args.policy).read_text())
    weights = policy["weights"]
    weights["calibration_state"] = policy.get("calibration_state", "uncalibrated")
    severity = json.loads(pathlib.Path(args.severity).read_text()) if args.severity else {}

    buckets: collections.Counter = collections.Counter()
    unweighted: collections.Counter = collections.Counter()
    for record in records:
        record["score"] = score(record, weights, severity)
        value = record["score"]["applicability_score"]
        buckets[
            "none"
            if value is None
            else f"{int(value * 5) / 5:.1f}-{int(value * 5) / 5 + 0.2:.1f}"
        ] += 1
        for name in record["score"]["detail"]["applicability"][
            "signals_present_but_unweighted"
        ]:
            unweighted[name] += 1

    with open(args.out, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")

    print(f"calibration state: {weights['calibration_state']}")
    print("applicability_score distribution:")
    for bucket, count in sorted(buckets.items()):
        print(f"  {bucket:>10s}  {count}")
    if unweighted:
        print("\npresent but carrying zero weight:")
        for name, count in unweighted.most_common():
            print(f"  {name:26s} {count}")
    if not severity:
        print("\nno severity snapshot supplied; priority_score is null throughout")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

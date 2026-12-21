# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Assemble the frozen inputs one Skill is entitled to see.

What a Skill may look at is bounded by what the run froze, and by an entitlement
table rather than by whatever happens to be in the run directory. Keeping the table
here puts that boundary in one place; `tools/aaa/broker.py` is the only other way in,
and it logs every read.

A Skill absent from the table has no entitlement defined, which is an error rather
than a default of "everything the run froze".

Usage:
    python -m tools.aaa.skill_context --skill identity-resolution \
        --run runs/2026-05-04 --out runs/2026-05-04/skill-context.identity-resolution.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

# Two of these name a surface rather than a manifest input, and they are the two that
# decide what the harness may offer as a tool. `advisory_records` is the frozen CVE List
# record set: `cvelist_v5` pins the revision, and a pinned revision is not a readable
# record, and `source_content` is upstream source served one file at a time by
# `tools/aaa/broker.py`. Naming them here is what makes widening a Skill's reach an edit
# to this table rather than an argument somebody remembered to pass: the harness offered
# `read_cve_record` and `read_source` to every Skill, and whether either worked depended
# on whether a caller happened to supply a path.
SURFACES = ("advisory_records", "source_content")

# A Skill absent from this table has no entitlement defined, which is an error
# rather than a default of "everything the run froze".
ENTITLEMENTS = {
    "advisory-prose-extraction":  ["cvelist_v5", "advisory_records", "evidence_bundle"],
    # cvelist_v5 only. tools/aaa/freeze.py records an NVD or OSV snapshot when a run pins
    # one and this pipeline pins neither, so naming them entitled a Skill to inputs no
    # manifest has ever carried: the same mistake as entitling the reconciliation
    # Skill to the scanner's database.
    "cve-record-lookup":          ["cvelist_v5"],
    "compiled-index-query":       ["compiled_index"],
    "normalized-sbom-query":      ["normalized_index"],
    "evidence-bundle-query":      ["evidence_bundle"],
    # The scanner's output, not its database. The database is Grype's own cache and
    # tools/aaa/freeze.py records it only when a run happens to pass one, so naming it here
    # denied these Skills the scan we do pin, and a Skill asked to reconcile two tools
    # without one of them answers, honestly, that there is nothing to reconcile.
    "scanner-output-reader":      ["secondary_scanner_output"],
    "severity-lookup":            ["severity_snapshot"],
    "prior-generation-lookup":    ["previous_overlay"],
    "integrated-assessment":      ["normalized_index", "compiled_index",
                                   "severity_snapshot", "previous_overlay"],
    "identity-resolution":        ["normalized_index", "evidence_bundle"],
    # Wider than the rest, deliberately. Two of the ids a human-decidable justification
    # requires are out of reach without it: `entry_point_evidence` needs the call site,
    # which is source content, and `packageconfig_state` is only evidence against a named
    # affected feature, which is in the advisory record. A Skill that cannot reach either
    # declines every subject, which is the correct answer to the wrong question.
    "justification-proposal":     ["normalized_index", "compiled_index",
                                   "evidence_bundle", "cvelist_v5",
                                   "advisory_records", "source_content"],
    "tool-output-reconciliation": ["normalized_index", "cvelist_v5",
                                   "secondary_scanner_output"],
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    skill = args.skill
    out = args.out
    run = pathlib.Path(args.run)
    manifest = json.loads((run / "manifest.json").read_text())

    if skill not in ENTITLEMENTS:
        print(
            f"no input entitlement defined for '{skill}'. Add one rather than "
            "letting it default to everything the run froze.",
            file=sys.stderr,
        )
        return 1

    inputs = manifest.get("inputs", {})
    context = {
        "run_id": manifest["run_id"],
        "manifest_digest": manifest["content_digest"],
        "inputs": {},
    }
    absent = []
    for name in ENTITLEMENTS[skill]:
        if name in SURFACES:
            # Not a manifest input: a surface the harness opens, recorded so the context
            # states what this Skill may read rather than only what it may cite.
            context.setdefault("surfaces", []).append(name)
            continue
        entry = inputs.get(name)
        if entry is None:
            # Legitimately absent in some runs: there is no previous overlay before
            # generation two, and no scanner database if the secondary did not run.
            absent.append(name)
            continue
        context["inputs"][name] = entry

    context["absent_inputs"] = absent

    # The rules the answer has to satisfy, for the Skill whose step 2 says to look up
    # what a justification requires. It had no way to: policy is not in its reach, so a
    # real model invented plausible evidence ids: affected_version_in_range,
    # gating_api_is_opt_in, that no justification counts, and reported 1 of 4 against a
    # requirement list of 3. This is not evidence and not a brokered read; it is the
    # vocabulary the output is checked against, so it belongs in the instructions.
    if skill == "justification-proposal":
        import yaml

        requirements = yaml.safe_load(
            pathlib.Path("policy/evidence-requirements.yaml").read_text()
        )
        context["justifications_you_may_propose"] = {
            name: {"requires": rule.get("requires")}
            for name, rule in requirements["justifications"].items()
            if rule.get("decidable_by") == "human"
        }
        # How to read the recipe variables, because a real model hedged on exactly this
        # and the hedge cost an evidence item. `recipe_vars` are the expanded values
        # captured from the build, so an empty string is a value: the recipe defines
        # none. The distinction matters because an unexpanded PACKAGECONFIG, which is
        # what the SBOM carries: looks the same to a reader who is not told.
        context["how_to_read_recipe_vars"] = (
            "recipe_vars in the evidence bundle are expanded values read back from the "
            "build, not the SBOM's unexpanded text. An empty string therefore means the "
            "recipe defines nothing for that variable, which is a fact you may cite. It "
            "does not mean the value is unknown. A variable nobody captured is absent "
            "from recipe_vars rather than empty."
        )
        context["evidence_id_rule"] = (
            "Use only the ids listed under the justification you propose. An id outside "
            "that list does not count toward the score, however well supported - "
            "tools/aaa/justification_proposals.py reports it separately. Put a finding that "
            "has no id in `notes`."
        )
    pathlib.Path(out).write_text(json.dumps(context, indent=1, sort_keys=True) + "\n")
    if absent:
        print(f"inputs not present in this run: {', '.join(absent)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

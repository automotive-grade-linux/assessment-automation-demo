# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Build the request one Skill is asked, and record what it was asked about.

The request on stdout is what `AAA_SKILL_RUNNER` reads: the Skill's instructions, its
frozen context, and the subject list. The subject list is also written beside the
answer, because it is provenance - a proposal is only in scope if the run asked about
that record - and because the output checks read it, so no checker has to know which
routing task sends work to which Skill.

Every subject comes from a program under `tools/`, since deciding what to ask about is
not a judgement. A Skill with no subject list gets one conversation about the whole
run, which is what a Skill that summarises a generation wants.

Usage:
    python -m tools.aaa.skill_request --skill identity-resolution --run runs/2026-05-04 \
        --skill-file skills/reasoning/identity-resolution/SKILL.md \
        --context runs/2026-05-04/skill-context.identity-resolution.json > request.json
"""

from __future__ import annotations

import argparse
import json
import pathlib

from tools.aaa import skill_context
from tools.aaa.route import PROPOSE_JUSTIFICATION

# What this Skill is asked about, one subject at a time. Every entry comes from a
# program under tools/, because deciding what to ask about is not a judgement, and a
# Skill with no subject list gets one conversation about the whole run, which is what
# a Skill that summarises a generation wants.
SUBJECTS = {
    "advisory-prose-extraction": ("affected-files.tools.json", "unresolved"),
    "identity-resolution": ("identity-subjects.json", "subjects"),
    # tools/aaa/route.py names the task; asking about anything it did not route here would
    # be a model choosing its own escalation, which is the one thing routing exists to
    # prevent.
    "justification-proposal": ("routed.jsonl", f"task:{PROPOSE_JUSTIFICATION}"),
    # Findings the mechanical pass could not settle. The ones it did settle have a
    # cause already, and paying a model to agree with it buys nothing.
    "tool-output-reconciliation": ("scan-interpretation.json", "needs_reconciliation"),
    # Packages, not records. This Skill's own instructions say a package-level answer
    # removes records rather than deciding them, and tools/aaa/route.py decides per record
    #, so nothing could route to it. tools/aaa/package_view.py names the packages worth
    # looking at, and a package with no signal is not one.
    "integrated-assessment": ("package-view.json", "signalled_packages"),
}


def _routed(run_dir, task):
    subjects = []
    for line in (run_dir / "routed.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if task in ((record.get("routing") or {}).get("tasks") or []):
            subjects.append(
                {
                    "cve": record["cve"],
                    "component": record["component"]["name"],
                    "why_routed": record["routing"]["why"],
                }
            )
    return subjects


def _signalled_packages(run_dir):
    payload = json.loads((run_dir / "package-view.json").read_text())
    return [
        {
            "scope": "package",
            "component": package["component"],
            "versions": package["versions"],
            "counts": package["counts"],
            "signals": package["signals"],
            "reason_classes": package["reason_classes"],
            # Capped, because a component with 459 of them makes the question no
            # clearer and the count is already in `counts`.
            "residual_without_affected_files": package[
                "residual_without_affected_files"
            ][:20],
            "identifiers": package["identifiers"],
        }
        for package in payload["packages"]
        if package["signals"]
    ]


def _needs_reconciliation(run_dir, records):
    payload = json.loads((run_dir / "scan-interpretation.json").read_text())
    subjects = []
    for finding in payload["findings"]:
        if finding.get("mechanically_settled_cause"):
            continue
        # Whether a frozen advisory record exists for this identifier, answered here
        # rather than left for the model to discover. The scanner reports GHSA ids as
        # well as CVEs, and the frozen set is CVE List V5 keyed by CVE, so a GHSA
        # subject sent without this reads as a missing record rather than as an
        # identifier the pinned corpus does not cover.
        available = bool(
            records and (pathlib.Path(records) / f"{finding['cve']}.json").exists()
        )
        subjects.append(
            {
                "cve": finding["cve"],
                "component": finding["component"],
                "searched_by_cpes": finding.get("searched_by_cpes"),
                "matchers": finding.get("matchers"),
                "advisory_record_available": available,
            }
        )
    return subjects


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--skill-file", required=True)
    parser.add_argument("--context", required=True)
    # The record directory lives in the advisory snapshot rather than the run, and a
    # Skill that reads advisory prose needs it.
    parser.add_argument("--records", default="")
    # Where upstream archives sit, for the Skill entitled to source content. A DL_DIR on
    # this machine, or a cache scripts/fetch-sources.sh filled from the URLs and digests
    # the registration recorded. Either way the broker checks the digest before serving.
    parser.add_argument("--dl-dir", default="")
    # A cap for a trial run against a real model. Not a silent one: the output records
    # how many were available beside how many were asked.
    parser.add_argument("--limit", default="")
    args = parser.parse_args(argv)

    skill, run, skill_file = args.skill, args.run, args.skill_file
    context, records, limit = args.context, args.records, args.limit
    # The entitlement decides, not the caller. A path passed for a Skill the table does
    # not entitle is dropped here, so widening a reach stays an edit to one table.
    run_dir = pathlib.Path(run)
    entitled = set(skill_context.ENTITLEMENTS.get(skill) or ())
    if "advisory_records" not in entitled:
        records = ""
    dl_dir = args.dl_dir if "source_content" in entitled else ""
    if not dl_dir and "source_content" in entitled:
        # Where the build's archives sat, as the bundle recorded it. Not covered by the
        # bundle's digest: it is a property of a machine, which is exactly why the
        # broker checks each archive against the digest that is covered. On a machine
        # where that directory is gone, scripts/fetch-sources.sh fills a cache from the
        # URLs and digests the registration holds, and AAA_SOURCE_DIR names it.
        index = run_dir / "evidence-bundle" / "index.json"
        if index.exists():
            recorded = (
                (json.loads(index.read_text()).get("locations") or {}).get("dl_dir") or ""
            )
            if recorded and pathlib.Path(recorded).is_dir():
                dl_dir = recorded

    subjects = None
    if skill in SUBJECTS:
        name, key = SUBJECTS[skill]
        source = run_dir / name
        if not source.exists():
            raise SystemExit(
                f"{source} is missing, so there is nothing to ask about. It is written "
                "by an earlier deterministic stage; running this Skill before it would "
                "be asking a model to invent the work list."
            )
        if key.startswith("task:"):
            subjects = _routed(run_dir, key.split(":", 1)[1])
        elif key == "needs_reconciliation":
            subjects = _needs_reconciliation(run_dir, records)
        elif key == "signalled_packages":
            subjects = _signalled_packages(run_dir)
        else:
            subjects = json.loads(source.read_text())[key]

    # What was asked, recorded beside the answer. It is provenance: a proposal is only
    # in scope if the run asked about that record, and it is what the output checks read,
    # so no checker has to know which routing task sends work to which Skill.
    if subjects is not None:
        (run_dir / f"skill-subjects.{skill}.json").write_text(
            json.dumps(
                {
                    "schema": "aaa.skill-subjects/1",
                    "skill": skill,
                    "source": name,
                    "available": len(subjects),
                    "subjects": subjects[: int(limit)] if limit else subjects,
                },
                indent=1,
                sort_keys=True,
            )
            + "\n"
        )

    print(json.dumps({
        "skill": skill,
        "run": run,
        "instructions": pathlib.Path(skill_file).read_text(),
        "context": json.loads(pathlib.Path(context).read_text()),
        "bundle": str(run_dir / "evidence-bundle"),
        "records": records or None,
        "dl_dir": dl_dir or None,
        **(
            {
                "subjects": subjects[: int(limit)] if limit else subjects,
                "subjects_available": len(subjects),
            }
            if subjects is not None
            else {}
        ),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

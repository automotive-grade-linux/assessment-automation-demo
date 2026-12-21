#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Fold what people established into the evidence set, and propose only what completes.

A justification that is `decidable_by: human` needs statements a machine cannot make:
whether anything the product starts reaches the code, whether the product's own boundary
puts the vulnerability out of an adversary's reach. `tools/aaa/record_finding.py` writes
those statements; this reads them beside the run's records and, where a claim's evidence
set is now complete, writes the proposal.

    python -m tools.aaa.human_findings --assessments runs/<id>/proposed.jsonl \\
        --findings corpus/findings --requirements policy/evidence-requirements.yaml \\
        [--proposals runs/<id>/justification-proposals.json] \\
        [--installed-files runs/<id>/installed-files.json] [--build-id <id>] \\
        --out runs/<id>/proposed.jsonl

Deterministic, like everything else under `tools/`. The statements are a file; this reads
them and counts. It decides no status: a complete set produces a *proposal*, and
`tools/aaa/overlay.py` still requires the justification, the full evidence set and a
human's approval before it becomes a statement anybody can read.

Where each half comes from. The ids policy marks `satisfied_by: human_statement` come from
the findings. The rest of a justification's requirements are machine-supplied and come from
the Skill checker's recount (`justification-proposals.json`), because that is where an
evidence id is confirmed against something read rather than asserted. With neither, a claim
stays incomplete and the record says which id is missing and who supplies it - which is an
answer, and the one that tells a reviewer what to do next.

Three ways this does not lower the stated risk:

*an incomplete set changes nothing*. The proposal the gate made stands, and the record
carries what was supplied and what is still missing.

*a contradiction refuses*. A person who looked and found the component **is** started
records `confirmed: false`, and the artefact can contradict them too - a component that
ships a service unit cannot claim its code is never reached, whatever anybody states. A
refused claim is not proposed, so the gate's answer stands and the refusal is on the
record for a reviewer to read.

*a proposal it replaces is kept*. `superseded_proposal` holds what the gate said, because
"the gate said affected and a person argues the code is not reached" is the case a reviewer
has to see whole.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

import yaml

from ..sbom import spdxio
from . import justification_proposals

SCHEMA = "aaa.human-findings/1"


def read_findings(directory: pathlib.Path) -> dict[str, list[dict]]:
    """Every recorded statement, by component, in the order they were recorded."""
    out: dict[str, list[dict]] = {}
    if not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.yaml")):
        document = yaml.safe_load(path.read_text()) or {}
        component = document.get("component") or path.stem
        out.setdefault(component, []).extend(document.get("findings") or [])
    return out


def current(findings: list[dict], cve: str) -> dict[str, dict]:
    """The statement in force per evidence id: the last one recorded about it.

    A person who changes their mind records another finding rather than editing one, so the
    file is the history and this is the reading of it.
    """
    out: dict[str, dict] = {}
    for finding in findings:
        if finding.get("cve") == cve and finding.get("evidence_id"):
            out[finding["evidence_id"]] = finding
    return out


def machine_confirmed(proposals: dict, cve: str) -> set[str]:
    """Evidence ids the Skill checker confirmed against something read, for this CVE."""
    for entry in proposals.get("accepted") or []:
        if entry.get("cve") == cve:
            return set(entry.get("confirmed") or [])
    return set()


def units_of(installed: dict, component: str) -> list[str]:
    return list(((installed.get("components") or {}).get(component) or {})
                .get("service_units") or [])


def assess(record: dict, statements: dict[str, dict], policy: dict, proposals: dict,
           installed: dict, build_id: str | None) -> dict | None:
    """What the statements about this record add up to, or None if there are none.

    One claim at a time: the findings name the justification they argue for, so a person
    who supplies evidence has said which case they are making. Deriving the claim from the
    ids instead would let an answer to one question complete an argument nobody made.
    """
    if not statements:
        return None
    component = record["component"]["name"]
    cve = record.get("cve") or ""
    claims = {}
    for evidence_id, finding in statements.items():
        claims.setdefault(finding.get("for_justification"), {})[evidence_id] = finding

    out = []
    for justification, supplied in sorted(claims.items()):
        rule = (policy.get("justifications") or {}).get(justification) or {}
        required = list(rule.get("requires") or [])
        human = [
            name for name in required
            if justification_proposals.semantics(policy, name)["satisfied_by"]
            == "human_statement"
        ]
        confirmed = {name for name, finding in supplied.items()
                     if name in required and finding.get("confirmed") is True}
        contradicting = sorted(
            name for name, finding in supplied.items()
            if name in required and finding.get("confirmed") is not True
        )
        from_artefact = []
        units = units_of(installed, component)
        if "init_unit_evidence" in required and units:
            # The bundle's own contradiction, added whether or not anybody noticed it. The
            # element is `machine_may: contradict_only`: it can refuse this claim and can
            # never support it, because no unit naming a component is not evidence that
            # nothing starts it.
            if "init_unit_evidence" not in contradicting:
                contradicting.append("init_unit_evidence")
            confirmed.discard("init_unit_evidence")
            from_artefact.append({"id": "init_unit_evidence", "service_units": units})
        confirmed |= machine_confirmed(proposals, cve) & set(required)

        stale = sorted(
            name for name, finding in supplied.items()
            if build_id
            and (finding.get("stated_against") or {}).get("build_id") not in (None, build_id)
        )
        out.append(
            {
                "for_justification": justification,
                "required": required,
                "confirmed": sorted(confirmed),
                "still_missing": sorted(set(required) - confirmed),
                "contradicting_the_justification": sorted(set(contradicting)),
                "contradicted_by_the_bundle": from_artefact,
                "supplied_by_a_person": {
                    name: {
                        "by": finding.get("by"),
                        "at": finding.get("at"),
                        "confirmed": finding.get("confirmed"),
                        "statement": finding.get("statement"),
                        "looked_at": finding.get("looked_at"),
                    }
                    for name, finding in sorted(supplied.items())
                },
                "waiting_on_a_person": sorted(set(human) - confirmed - set(contradicting)),
                "stated_against_another_build": stale,
                "refused": bool(contradicting),
                "complete": not contradicting and set(required) <= confirmed,
            }
        )
    return {"schema": SCHEMA, "claims": out}


def apply(records: list[dict], findings: dict[str, list[dict]], policy: dict,
          proposals: dict, installed: dict, build_id: str | None) -> tuple[int, int]:
    """Write the proposals a complete set earns, and the refusals a contradiction forces."""
    proposed = refused = 0
    for record in records:
        component = record["component"]["name"]
        cve = record.get("cve") or ""
        statements = current(findings.get(component) or [], cve)
        summary = assess(record, statements, policy, proposals, installed, build_id)
        if summary is None:
            continue
        record["human_findings"] = summary

        for claim in summary["claims"]:
            justification = claim["for_justification"]
            previous = record.get("proposal") or {}
            if claim["refused"]:
                # Nothing to take back. Every generation re-derives from the gate, so the
                # proposal in front of this is never the one these statements argued for:
                # reversing a statement means the claim is not made again, and the gate's
                # answer stands. The refusal is on the record for a reviewer to read.
                refused += 1
                continue
            if not claim["complete"] or previous.get("status") == "not_affected":
                continue
            if previous:
                record["superseded_proposal"] = previous
            record["proposal"] = {
                "status": "not_affected",
                "justification": justification,
                "evidence_score": {
                    "confirmed": len(claim["required"]),
                    "required": len(claim["required"]),
                },
                "evidence": [
                    f"{name}: {claim['supplied_by_a_person'][name]['statement']} "
                    f"({claim['supplied_by_a_person'][name]['by']})"
                    if name in claim["supplied_by_a_person"]
                    else f"{name}: confirmed by tools/aaa/justification_proposals.py"
                    for name in claim["required"]
                ],
                "proposed_by": "a person, through tools/aaa/human_findings.py",
                # Every proposal does; this one says so for the same reason the others do.
                "requires_human": True,
            }
            proposed += 1
    return proposed, refused


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--findings", default="corpus/findings")
    parser.add_argument("--requirements", default="policy/evidence-requirements.yaml")
    parser.add_argument("--proposals", default=None,
                        help="justification-proposals.json: where the machine-supplied "
                             "half of a requirement is confirmed against something read")
    parser.add_argument("--installed-files", default=None,
                        help="what each component installed, for the contradiction a "
                             "service unit is")
    parser.add_argument("--build-id", default=None,
                        help="this run's build, so a statement made against another is "
                             "flagged rather than assumed to still hold")
    parser.add_argument("--out", required=True, help="a path, or - for stdout")
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    policy = yaml.safe_load(pathlib.Path(args.requirements).read_text())
    findings = read_findings(pathlib.Path(args.findings))
    proposals = (
        spdxio.read_json(args.proposals)
        if args.proposals and pathlib.Path(args.proposals).is_file()
        else {}
    )
    installed = (
        spdxio.read_json(args.installed_files)
        if args.installed_files and pathlib.Path(args.installed_files).is_file()
        else {}
    )

    proposed, refused = apply(records, findings, policy, proposals, installed, args.build_id)

    text = "".join(
        json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
        for record in records
    )
    if args.out == "-":
        sys.stdout.write(text)
    else:
        pathlib.Path(args.out).write_text(text)
        people = sum(1 for record in records if record.get("human_findings"))
        print(f"{args.out}: {people} record(s) carry a person's findings, "
              f"{proposed} complete an evidence set, {refused} refused by a contradiction")
    return 0


if __name__ == "__main__":
    sys.exit(main())

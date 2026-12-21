#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Record one thing a person established by investigating, as an input.

Three of the five justifications in the standard vocabulary are `decidable_by: human`,
and two of those require evidence `policy/evidence-requirements.yaml` marks
`satisfied_by: human_statement`. Nothing could write one, so those justifications were
unreachable: the review pages would list what a person had to establish and offer no way
to say they had established it.

This is that way. It is not a decision and it does not touch a verdict - it writes a
statement into `corpus/findings/<component>.yaml`, which the manifest pins and
`tools/aaa/human_findings.py` reads when the next generation assembles proposals. A
finding changes the manifest digest, which is what makes the next generation different
(invariant 7: corrections are inputs, never edits).

    python -m tools.aaa.record_finding --component openssh --cve CVE-2026-0001 \\
        --evidence-id init_unit_evidence --for-justification vulnerableCodeNotInExecutePath \\
        --confirmed true --statement "the image installs no sshd unit" \\
        --looked-at "installed-files.json, the image manifest" --by a-reviewer \\
        [--build-id <id>] [--registration-digest sha256:...]

Durable on purpose. "Nothing in this product starts sshd" is a fact about the product
rather than about one advisory snapshot, and re-asking it every generation is the cost
`tools/aaa/identity_queue.py` exists to avoid for identity. A finding names the build it
was stated against, so a later build that changed the answer is visible rather than
assumed.

Four refusals, and each is a rule that would otherwise be lost:

*no author*. A statement nobody signed is not a human statement.

*an evidence id the justification does not require*. `justification_proposals.py` drops
those from a Skill's output for the same reason: evidence for a claim nobody is making
counts toward nothing.

*a justification `tools/` decides*. `vulnerableCodeNotPresent` is settled by the gate from
the compiled-source index. A person restating it by hand would be replacing evidence with
prose, in the one direction where that matters.

*an evidence id that is not satisfied by a statement*. `packageconfig_state` is a read of
what the build did. A sentence cannot stand in for it, and accepting one here is how an
Evidence Score stops meaning anything.

`confirmed` is the same field a Skill's evidence item carries and means the same thing:
true supports the justification, false contradicts it. A person who looked and found the
component *is* started records `--confirmed false`, which refuses the justification -
and needs no approval, because refusing never lowers the stated risk (invariant 3).
"""

from __future__ import annotations

import argparse
import datetime as dt
import pathlib
import sys

import yaml

SCHEMA = "aaa.human-findings/1"


def load(path: pathlib.Path) -> dict:
    if path.is_file():
        return yaml.safe_load(path.read_text()) or {}
    return {}


def refusal(policy: dict, evidence_id: str, justification: str) -> str | None:
    """Why this finding must not be recorded, or None."""
    rule = (policy.get("justifications") or {}).get(justification)
    if rule is None:
        return (
            f"{justification!r} is not a justification in the standard vocabulary: "
            f"{', '.join(sorted(policy.get('justifications') or {}))}"
        )
    if rule.get("decidable_by") != "human":
        return (
            f"{justification!r} is decided by tools/ ({rule.get('decidable_by')}). A "
            "statement cannot stand in for the evidence a program reads"
        )
    required = list(rule.get("requires") or [])
    if evidence_id not in required:
        return (
            f"{justification!r} does not require {evidence_id!r}. It requires "
            f"{', '.join(required)}"
        )
    semantics = (policy.get("evidence_ids") or {}).get(evidence_id) or {}
    if semantics.get("satisfied_by") != "human_statement":
        return (
            f"{evidence_id!r} is satisfied by "
            f"{semantics.get('satisfied_by') or 'a brokered read'}, not by a statement. "
            "Recording prose here would count it into an Evidence Score"
        )
    return None


def add(document: dict, component: str, finding: dict) -> dict:
    """The finding appended, with the document's shape filled in if it is new.

    Appended rather than replacing an earlier statement about the same id: a person who
    changes their mind after new evidence is the expected case, and the earlier statement
    is part of the record. `tools/aaa/human_findings.py` reads the latest per evidence id.
    """
    body = {
        "schema": SCHEMA,
        "component": component,
        "findings": list(document.get("findings") or []),
    }
    body["findings"].append(finding)
    return body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings", default="corpus/findings",
                        help="the directory of per-component findings")
    parser.add_argument("--requirements", default="policy/evidence-requirements.yaml")
    parser.add_argument("--component", required=True)
    parser.add_argument("--cve", required=True)
    parser.add_argument("--evidence-id", required=True)
    parser.add_argument("--for-justification", required=True,
                        help="the claim this statement is evidence for")
    parser.add_argument("--confirmed", required=True, choices=("true", "false"),
                        help="true supports the justification, false contradicts it")
    parser.add_argument("--statement", required=True, help="what was established")
    parser.add_argument("--looked-at", default="", help="where the person looked")
    parser.add_argument("--by", required=True, help="no default: a statement is signed")
    parser.add_argument("--build-id", default=None,
                        help="the build this was established against")
    parser.add_argument("--registration-digest", default=None)
    args = parser.parse_args(argv)

    if not args.by.strip() or not args.statement.strip():
        parser.error("a finding needs an author and a statement")

    policy = yaml.safe_load(pathlib.Path(args.requirements).read_text())
    why = refusal(policy, args.evidence_id, args.for_justification)
    if why:
        print(why, file=sys.stderr)
        return 1

    directory = pathlib.Path(args.findings)
    if "/" in args.component or args.component.startswith("."):
        # The component names the file, and a correction arrives as text on both review
        # surfaces. Refused where the path is built.
        print(f"{args.component!r} would not name a file inside {directory}",
              file=sys.stderr)
        return 1
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{args.component}.yaml"

    finding = {
        "cve": args.cve,
        "evidence_id": args.evidence_id,
        "for_justification": args.for_justification,
        "confirmed": args.confirmed == "true",
        "statement": args.statement.strip(),
        "looked_at": args.looked_at.strip() or None,
        "by": args.by.strip(),
        "at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stated_against": {
            "build_id": args.build_id,
            "registration_digest": args.registration_digest,
        },
    }
    document = add(load(path), args.component, finding)
    path.write_text(yaml.safe_dump(document, sort_keys=True, allow_unicode=True))

    direction = "supports" if finding["confirmed"] else "contradicts"
    print(f"{path}: {args.evidence_id} {direction} {args.for_justification} "
          f"for {args.cve} on {args.component}, stated by {finding['by']}")
    print("This is an input. The next generation reads it; no verdict moved here.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

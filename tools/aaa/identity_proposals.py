# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check what the identity-resolution Skill returned, before anyone reads it.

A Skill proposes identifier candidates with evidence. Two things have to hold before
a proposal is worth a reviewer's attention, and both are mechanical:

    the component was asked about   a candidate for something not in the subject list
                                    is out of scope, and scope is the run's, not the
                                    model's to widen
    the evidence ids are known      the count of confirmed evidence becomes the
                                    Evidence Score, so an id invented in prose cannot
                                    be counted and is not accepted as if it could

A candidate that fails either is dropped and reported. A candidate carrying a version
keeps the identity and loses the version, for the same reason the registry does: the
judgement is identity, and the version comes from the build (docs/content/en/findings/recall.md#identity-not-version).

Nothing here writes to the registry. That happens on approval, through
scripts/update-registry.sh, because an identifier reaching the assessed index is a
claim about the product.

Usage:
    python -m tools.aaa.identity_proposals --output runs/<id>/skill-output.identity-resolution.json \\
        --subjects runs/<id>/identity-subjects.json --out runs/<id>/identity-proposals.json
"""

from __future__ import annotations

import argparse

from ..sbom import spdxio
from .registry_accept import split_version

SCHEMA = "aaa.identity-proposals/1"

# The fixed set from skills/reasoning/identity-resolution/SKILL.md. Restated rather
# than parsed out of the prose: a Skill that renames one of these should fail here.
EVIDENCE_IDS = frozenset(
    {
        "src_uri_host",
        "homepage_match",
        "version_tag_shape",
        "license_match",
        "cpe_dictionary_entry",
        "upstream_release_artifact_name",
        "maintainer_match",
        "distro_source_package_name",
    }
)
USES = ("identity", "lookup")


def check(output: dict, subjects: set[str]) -> dict:
    accepted: list[dict] = []
    dropped: list[dict] = []

    for candidate in output.get("candidates") or []:
        component = candidate.get("component")
        identifier = candidate.get("identifier")
        if component not in subjects:
            dropped.append(
                {
                    "candidate": candidate,
                    "why": "component was not in the subject list; the run defines "
                    "the scope, not the answer",
                }
            )
            continue
        if not identifier:
            dropped.append({"candidate": candidate, "why": "no identifier"})
            continue
        evidence = []
        unknown = []
        for item in candidate.get("evidence") or []:
            name = item.get("id") if isinstance(item, dict) else item
            (evidence if name in EVIDENCE_IDS else unknown).append(name)
        if not evidence:
            dropped.append(
                {
                    "candidate": candidate,
                    "why": "no evidence id from the fixed set; prose cannot be "
                    "counted into an Evidence Score"
                    + (f" (unknown: {', '.join(map(str, unknown))})" if unknown else ""),
                }
            )
            continue
        use = candidate.get("use", "identity")
        if use not in USES:
            dropped.append({"candidate": candidate, "why": f"unknown use {use!r}"})
            continue
        identity, version = split_version(identifier)
        accepted.append(
            {
                "component": component,
                "identifier": identity,
                "use": use,
                "evidence": evidence,
                "unknown_evidence_ids": unknown,
                "version_seen": version,
                "detail": candidate.get("detail"),
                # What a reviewer pastes. Assembled here so the approval and the
                # proposal cannot disagree about what was proposed.
                "approve_with": f"{component} {identity} {','.join(evidence)}"
                + (" lookup" if use == "lookup" else ""),
            }
        )

    unanswered = sorted(
        subjects - {candidate["component"] for candidate in accepted}
    )
    body = {
        "schema": SCHEMA,
        "model": output.get("model"),
        "accepted": accepted,
        "dropped": dropped,
        # Zero candidates is a legitimate answer, and it is worth recording as one:
        # `scripts/update-registry.sh "<component> unresolved <why>"` stops the same
        # question being asked, and paid for, in every later generation.
        "no_candidate": unanswered,
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="the Skill's output")
    parser.add_argument("--subjects", required=True, help="what it was asked about")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    output = spdxio.read_json(args.output)
    subjects = {
        item["component"]
        for item in (spdxio.read_json(args.subjects).get("subjects") or [])
    }
    report = check(output, subjects)
    spdxio.write_json(args.out, report)

    print(
        f"proposals: {len(report['accepted'])} accepted, "
        f"{len(report['dropped'])} dropped, "
        f"{len(report['no_candidate'])} with no candidate"
    )
    for candidate in report["accepted"][:10]:
        print(f"  {candidate['component']:24s} {candidate['identifier']}")
    for entry in report["dropped"][:5]:
        print(f"  dropped: {entry['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

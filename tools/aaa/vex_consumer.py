# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Ask whether a consumer can act on our OpenVEX document, and on how much.

Conformance and usefulness are different questions, and a document can pass the
first and be inert on the second. ``tools/sbom/openvex.py`` answers the first.
This answers the second, and it answers it with a number rather than a tick: the
number can be zero, and a check that reads zero as success reports the hope rather
than the result (AGENTS.md, invariant 4).

Two halves, deliberately unequal.

**Predicted, from the run's own pinned scan.** Deterministic, offline, and about
the same ``scan.json`` the generation cites, so it is re-derivable a year later.
Grype filters a match when the VEX document carries a ``not_affected`` or
``fixed`` statement for that vulnerability *and* one of the statement's product
identifiers equals the matched package's purl. Measured against grype 0.117.0:
that is the only identifier it uses - CPE matching is an unimplemented TODO in
openvex/go-vex (``subcomponentIdentifiersFromMatch``), so a match whose package
carries no purl cannot be filtered by any document whatsoever. On the reference
build none of the 2,976 matches carries one, because every one of them was found
through a CPE. So the honest reading of a zero here is not "our statements
disagree with the scanner" but "this scanner cannot act on any statement about
this build", and the two are recorded separately.

``--vex-add affected`` is measured the same way and is subject to a second
limit: grype's ``AugmentMatches`` walks the *ignored* list, so it can only
promote a match something else already suppressed. With no ignore rules
configured that list is empty and no ``affected`` statement can add anything.

**Observed, from a live grype.** Whether a real consumer accepts the document at
all. Named by ``--grype`` or ``AAA_GRYPE``; a binary that was named and cannot
run is a failure and never a skip, and a binary that was not named is recorded as
not requested rather than as a pass. The database is not pinned by this run, so
this half is marked ``not_rederivable``: it says a consumer read the document
today, not what it will say next week. ``GRYPE_DB_AUTO_UPDATE`` is forced off, so
nothing here reaches the network (invariant 1).

Usage:
    python -m tools.aaa.vex_consumer --document runs/<id>/openvex.json \
        --scan runs/<id>/scan.json --sbom runs/<id>/scan-input.spdx2.json \
        [--grype ./grype] --out runs/<id>/openvex-consumer.json
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import subprocess
import tempfile

from ..sbom import spdxio

SCHEMA = "aaa.openvex-consumer/1"

# What grype does with each status, and the only reason to split them.
FILTERED = ("not_affected", "fixed")
AUGMENTED = ("affected", "under_investigation")

NO_PURL_AT_ALL = (
    "no scan match carries a purl, and grype matches a VEX product against the "
    "matched package's purl only (CPE matching is written and commented out in "
    "openvex/go-vex behind an upstream TODO). So no VEX document whatsoever "
    "could filter a finding on this build, and this zero says nothing about the "
    "document"
)

NOT_NAMED = (
    "matches carry purls, but none of them is a purl our filtering statements "
    "name. This zero is about what we stated, not about the consumer"
)

WHY_NO_AUGMENT = (
    "grype's AugmentMatches walks the ignored list, so --vex-add can only "
    "promote a finding something else already suppressed. No ignore rules are "
    "configured here, that list starts empty, and no affected statement can add "
    "anything to it"
)


def _identifiers(document: dict, statuses) -> dict[str, set[str]]:
    """vulnerability -> every product identifier stated at one of ``statuses``."""
    table: dict[str, set[str]] = collections.defaultdict(set)
    for statement in document.get("statements") or []:
        if statement.get("status") not in statuses:
            continue
        name = statement["vulnerability"]["name"]
        for product in statement.get("products") or []:
            table[name].update(
                value for value in (product.get("identifiers") or {}).values() if value
            )
            if product.get("@id"):
                table[name].add(product["@id"])
    return table


def predict(document: dict, scan: dict) -> dict:
    """What a grype run over this scan's population would do with this document."""
    matches = scan.get("matches") or []
    filterable = _identifiers(document, FILTERED)
    augmentable = _identifiers(document, AUGMENTED)

    with_purl = [m for m in matches if (m.get("artifact") or {}).get("purl")]
    named = [m for m in matches if m["vulnerability"]["id"] in filterable]
    reachable = [
        m
        for m in named
        if (m.get("artifact") or {}).get("purl") in filterable[m["vulnerability"]["id"]]
    ]

    kinds: collections.Counter = collections.Counter(
        kind
        for statement in document.get("statements") or []
        for product in statement.get("products") or []
        for kind in (product.get("identifiers") or {})
    )

    return {
        "scan_matches": len(matches),
        "scan_matches_carrying_a_purl": len(with_purl),
        "statements_that_could_filter": sum(
            1
            for s in document.get("statements") or []
            if s.get("status") in FILTERED
        ),
        "statements_that_could_augment": sum(
            1
            for s in document.get("statements") or []
            if s.get("status") in AUGMENTED
        ),
        "product_identifiers_by_kind": dict(sorted(kinds.items())),
        # The three numbers that matter, and they answer different questions.
        "matches_named_by_a_filtering_statement": len(named),
        "matches_a_consumer_could_filter": len(reachable),
        "why_zero": None
        if reachable
        else (NO_PURL_AT_ALL if not with_purl else NOT_NAMED),
        "cves_stated_as_affected_or_under_investigation": len(augmentable),
        "matches_a_consumer_could_augment": 0,
        "why_no_augment": WHY_NO_AUGMENT,
    }


def _grype(binary: str, sbom: str, document: str) -> dict:
    """Run grype once with the document attached. One run: the ignored list
    starts empty, so its size after the run *is* what the document filtered."""
    environment = {**os.environ, "GRYPE_DB_AUTO_UPDATE": "false"}
    version = subprocess.run(
        [binary, "version", "-o", "json"],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )
    try:
        reported = (json.loads(version.stdout) or {}).get("version")
    except json.JSONDecodeError:
        reported = None

    with tempfile.TemporaryDirectory() as work:
        out = pathlib.Path(work, "grype.json")
        result = subprocess.run(
            [binary, f"sbom:{sbom}", "--vex", document, "-o", "json",
             "--file", str(out)],
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )
        payload = spdxio.read_json(out) if out.is_file() else {}

    ignored = payload.get("ignoredMatches") or []
    record = {
        "requested": True,
        "tool": "anchore/grype",
        "version": reported,
        "binary_sha256": spdxio.sha256_file(binary),
        "guarantee": "not_rederivable",
        "guarantee_note": "grype's vulnerability database is not pinned by this "
        "run, so this half says a consumer read the document today and not what "
        "it will say next week. The predicted half is the re-derivable one.",
        "accepted": result.returncode == 0,
        "exit_status": result.returncode,
        "matches": len(payload.get("matches") or []),
        "filtered": len(ignored),
        "filtered_statements": sorted(
            {
                rule.get("vulnerability")
                for entry in ignored
                for rule in entry.get("appliedIgnoreRules") or []
                if rule.get("namespace") == "vex"
            }
        ),
    }
    if not record["accepted"]:
        record["detail"] = (result.stderr or result.stdout).strip().splitlines()[-3:]
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document", required=True, help="openvex.json")
    parser.add_argument("--scan", required=True, help="the run's pinned scan.json")
    parser.add_argument("--sbom", help="scan-input.spdx2.json; needed for --grype")
    parser.add_argument(
        "--grype",
        default=os.environ.get("AAA_GRYPE"),
        help="a grype binary, or set AAA_GRYPE. Absent means not requested",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    document = spdxio.read_json(args.document)
    predicted = predict(document, spdxio.read_json(args.scan))

    if args.grype:
        if not args.sbom:
            raise SystemExit(
                "--grype needs --sbom: a consumer is asked about a document by "
                "scanning something with it attached"
            )
        if not pathlib.Path(args.grype).is_file():
            raise SystemExit(
                f"{args.grype} is not a file. A named consumer that cannot run is "
                "a failure and not a skip: a run that did not ask must not look "
                "like one that asked and was told yes."
            )
        observed = _grype(args.grype, args.sbom, args.document)
    else:
        observed = {
            "requested": False,
            "note": "no --grype and no AAA_GRYPE. Whether a real consumer accepts "
            "this document was not asked, which is not the same as being told yes.",
        }

    agrees = (
        observed["filtered"] == predicted["matches_a_consumer_could_filter"]
        if observed.get("accepted")
        else None
    )
    record = {
        "schema": SCHEMA,
        "document": {
            "path": pathlib.Path(args.document).name,
            "sha256": spdxio.sha256_file(args.document),
        },
        "scan": {
            "path": pathlib.Path(args.scan).name,
            "sha256": spdxio.sha256_file(args.scan),
        },
        "predicted": predicted,
        "observed": observed,
        "prediction_holds": agrees,
    }
    spdxio.write_json(args.out, record)

    print(
        f"  consumer reach: {predicted['matches_a_consumer_could_filter']} of "
        f"{predicted['scan_matches']} scan matches could be filtered by this "
        f"document"
    )
    print(
        f"    {predicted['statements_that_could_filter']} statement(s) can filter; "
        f"{predicted['matches_named_by_a_filtering_statement']} match(es) name the "
        f"same CVE; {predicted['scan_matches_carrying_a_purl']} match(es) carry a "
        "purl"
    )
    if predicted["why_zero"]:
        print(f"    zero is not a pass: {predicted['why_zero']}")
    if observed["requested"]:
        verdict = "accepted" if observed["accepted"] else "REFUSED"
        print(
            f"  grype {observed['version']}: {verdict} the document, filtered "
            f"{observed.get('filtered')} of {observed.get('matches')} matches"
        )
        if not observed["accepted"]:
            for line in observed.get("detail") or []:
                print(f"    {line}")
            return 1
        if not agrees:
            print(
                "    disagrees with the prediction, so one of the two is wrong "
                "about how this consumer reads the document"
            )
            return 1
    else:
        print(f"  grype: {observed['note']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

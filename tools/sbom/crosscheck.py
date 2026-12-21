# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Take a second scanner's view, and combine it with the primary's without
losing either.

Two subcommands, and the second one is where the design decision lives.

``export`` writes a scanner-readable document from the normalised index, one package
per component carrying every identifier that component has. SPDX 2.3 expresses that
directly, with several ``externalRefs`` on one package.

One package per candidate identifier is the arrangement to avoid, however reasonable
it looks from what a scanner *matches* on: a scanner reports a finding against the
package it matched, so a finding that lands on a CPE-only package carries no purl -
and grype matches a VEX statement's product against the purl of that package. Split
that way on the reference build, every one of 2,976 findings is unreachable by any VEX
document. Identifiers kept together also stop grype guessing a language ecosystem
from a bare name, which manufactures 20 false
positives, 17 of them the recipe ``tar`` read as the npm package ``tar``.

Which identifier matched is still answerable: it is in the scanner's own
``matchDetails.searchedBy``, which is where ``_tier`` reads it from.

CycloneDX 1.6 cannot express it: a component holds one ``purl`` and one ``cpe``.
That is why SPDX 2.3 is the format here.

SPDX 2.3 is generated here rather than converted from 3.0.1. The Go library the
scanners depend on does not read 3.0.1, so a converter would put someone else's
gap on our critical path, and what the scanners actually need is a small, fully
specified subset: packages, external references, and nothing else.

The component-scope view is what gets exported, not the SPDX subset. The subset
keeps recipe and package elements separately so the VEX stays joinable, and
handing that duplication to a scanner is what produced kernel CVEs counted six
times over.

``merge`` combines the primary assessment with the scan. It does **not**
intersect them.

Intersecting is tempting: require both to call something affected and the noise
collapses. The measurement says what it costs. Of 191 CVEs the primary called
Unpatched, a secondary scanner missed 45 - version strings with ``+git``, vendor
spelling, identifiers it could not use. An intersection discards those 45
silently, and in vulnerability triage the expensive error is the one you did not
see. Precision is not the scarce resource here.

The other direction does not work either, because the two do not make comparable
statements. The primary produces reasoned verdicts, with a justification behind
each one. A scanner produces matches. The absence of a match is not an assertion
that something is safe, so there is nothing to AND it against.

What the primary's VEX *is* good for is suppression, and that part of the idea is
right and cheap: applying it removed 303 of 518 unique scanner findings on this
image, about 58%, with no judgement spent at all.

With one restriction. A statement only suppresses if it was established: either
the gate had no opinion, which is every ``Patched`` statement, or it looked and
passed it. Suppressing on a verdict the gate refused would take the scanner's
corroboration out of the queue on the strength of the assertion being doubted,
which is the one direction of error that loses a real finding.

So: union, suppress with the VEX, and label agreement rather than requiring it.
The label then routes, because disagreement in each direction means something
different and both are worth knowing:

    both            the match is corroborated - reachability is still open
    primary_only    keep it; the scanner's silence is not evidence
    secondary_only  the primary's matching missed something, usually because the
                    identifier it had could not reach a database

Usage:
    python -m tools.sbom.crosscheck export --normalized N.json --out scan-input.cdx.json
    python -m tools.sbom.crosscheck merge --normalized N.json \\
        --assessments runs/<id>/assessments.jsonl --scan grype.json \\
        --out runs/<id>/crosschecked.jsonl
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import pathlib
import re

from . import spdxio

SCHEMA = "aaa.crosscheck/1"
_CVE = re.compile(r"CVE-\d{4}-\d+")

SUPPRESSING_STATUSES = frozenset({"Patched", "Ignored"})

# Every label merge can attach. Declared so the vocabulary reference can be checked
# against it rather than against a reading of the code.
LABELS = (
    "both",
    "primary_only",
    "secondary_only",
    "secondary_only_lookup",
    "suppressed_by_primary_vex",
    "corroborated_against_a_refused_verdict",
)


# --------------------------------------------------------------------------
# export
# --------------------------------------------------------------------------

def export_spdx2(normalized: str) -> dict:
    """SPDX 2.3 with one package per component, carrying every identifier it has.

    Every scanner in the ecosystem reads this format. Each package carries the
    originating component name in a comment field, which is where results are
    folded back from.

    One package per component, not one per identifier. Fanning the candidates out
    was how this started - it made visible which identifier a scanner had matched
    on - but that answer comes from the scanner's own `matchDetails` and does not
    need a package each. What the fan-out cost is a VEX statement that can never be
    applied: grype matches a VEX product against the purl of the package the finding
    landed on, and a finding that landed on the CPE-only package has no purl to match.
    Measured: with the identifiers on separate packages, no VEX document whatsoever
    could filter a finding on the reference build; with a purl beside the CPE on one
    package, the statement naming that purl filters it.

    `pkg:yocto` survives this. It reaches no advisory feed, so nothing matches
    through it - but grype keeps it on the package and reports it on the finding,
    which is all a VEX product needs.
    """
    document = spdxio.read_json(normalized)
    packages: list[dict] = []
    relationships: list[dict] = []
    identifiers_emitted = 0

    for entry in document["components"]:
        candidates = [(purl, "PACKAGE-MANAGER", "purl") for purl in entry["purls"]] + [
            (cpe, "SECURITY", "cpe23Type") for cpe in entry["cpes"]
        ]
        if not candidates:
            continue
        identifiers_emitted += len(candidates)
        version = entry["versions"][0] if entry["versions"] else "NOASSERTION"
        spdx_id = f"SPDXRef-{entry['name'].replace('_', '-')}"
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": entry["name"],
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "comment": f"aaa:component={entry['name']} "
                f"aaa:identifiers={len(candidates)}",
                "externalRefs": [
                    {
                        "referenceCategory": category,
                        "referenceType": kind,
                        "referenceLocator": identifier,
                    }
                    for identifier, category, kind in candidates
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": spdx_id,
                "relationshipType": "DESCRIBES",
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "aaa-scan-input",
        "documentNamespace": "https://example.invalid/aaa/scan-input/"
        + (document.get("content_digest", "unknown")[7:23]),
        "creationInfo": {
            "created": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "creators": ["Tool: aaa-crosscheck"],
            "comment": f"{len(packages)} packages from "
            f"{len(document['components'])} components, one package each carrying "
            f"all {identifiers_emitted} of their identifiers. Fold results back on "
            "the aaa:component comment field.",
        },
        "packages": packages,
        "relationships": relationships,
    }


# --------------------------------------------------------------------------
# merge
# --------------------------------------------------------------------------

# How a match was reached, and therefore how far it can be trusted. Derived from
# the scanner's own account of the match rather than asserted by us, because the
# same scan file mixes all of them: on the reference build 2,927 matches came
# through a CPE and 20 through a language ecosystem the component does not belong
# to (`tar` answered out of npm advisories).
#
#   identity   a CPE with a real vendor, or a purl in an ecosystem we asserted
#              deliberately. This is what an evidence-backed identifier buys.
#   weak       the name matched and nothing else did: a CPE with vendor `*`, or a
#              language ecosystem guessed from a bare name. Collisions live here,
#              `cpe:2.3:*:*:sqlite3` reaches the Node.js package of that name.
#   lookup     the component was claimed to be another distro's package, so the
#              answer carries that distro's patch state and not this build's
#              (docs/content/en/findings/recall.md#post-ship-recall). Enough to raise a question, never to settle one.
TIERS = ("identity", "weak", "lookup")


def _tier(detail: dict) -> str:
    searched = detail.get("searchedBy") or {}
    namespace = searched.get("namespace") or ""
    if ":distro:" in namespace:
        return "lookup"
    cpes = searched.get("cpes") or []
    if cpes:
        parts = str(cpes[0]).split(":")
        vendor = parts[3] if len(parts) > 3 else "*"
        return "identity" if vendor not in ("*", "", "-") else "weak"
    if namespace.startswith("github:language:"):
        return "weak"
    return "weak"


def _worst(tiers: set[str]) -> str:
    """The strongest tier that reached this finding.

    A finding reached by both a real CPE and a distro claim is as good as its best
    route; the point of the tier is what may be concluded from it.
    """
    for tier in TIERS:
        if tier in tiers:
            return tier
    return "weak"


def _parse_scan(path: str) -> dict[str, dict[str, dict]]:
    """Read scanner output from a file. See _parse_scan_payload."""
    return _parse_scan_payload(spdxio.read_json(path))


def _parse_scan_payload(raw: dict) -> dict[str, dict[str, dict]]:
    """Scanner output as {component: {cve: {tiers, namespaces}}}.

    Handles Grype JSON and CycloneDX VEX-ish output. Folding is on the
    aaa:component property where present, falling back to the artifact name.
    """
    hits: dict[str, dict[str, dict]] = collections.defaultdict(dict)

    def note(name: str, cve: str, tiers: set[str], namespaces: set[str]) -> None:
        entry = hits[name].setdefault(cve, {"tiers": set(), "namespaces": set()})
        entry["tiers"] |= tiers
        entry["namespaces"] |= namespaces

    for match in raw.get("matches", []) or []:
        cve = (match.get("vulnerability") or {}).get("id", "")
        if not _CVE.fullmatch(cve or ""):
            continue
        artifact = match.get("artifact") or {}
        name = artifact.get("name")
        for prop in artifact.get("properties", []) or []:
            if prop.get("name") == "aaa:component":
                name = prop.get("value")
        details = match.get("matchDetails") or []
        tiers = {_tier(d) for d in details} or {"weak"}
        namespaces = {
            (d.get("searchedBy") or {}).get("namespace")
            for d in details
            if (d.get("searchedBy") or {}).get("namespace")
        }
        if name:
            note(name, cve, tiers, namespaces)

    for vulnerability in raw.get("vulnerabilities", []) or []:
        cve = vulnerability.get("id", "")
        if not _CVE.fullmatch(cve or ""):
            continue
        for affects in vulnerability.get("affects", []) or []:
            ref = affects.get("ref", "")
            name = ref.split("#", 1)[0]
            if name:
                # CycloneDX VEX carries no account of how the match was reached.
                note(name, cve, {"weak"}, {"cyclonedx"})

    return dict(hits)


def _normalise_scan(scan: dict) -> dict[str, dict[str, dict]]:
    """Accept both shapes: {component: {cve}} and {component: {cve: {...}}}.

    A caller that only knows which CVEs were reported still works, and its findings
    are treated as `weak` - the tier says what is known about the match, and "we
    were not told" is not the same claim as "a real vendor matched".
    """
    out: dict[str, dict[str, dict]] = {}
    for component, value in scan.items():
        if isinstance(value, dict):
            out[component] = {
                cve: {
                    "tiers": set(entry.get("tiers") or {"weak"}),
                    "namespaces": set(entry.get("namespaces") or ()),
                }
                for cve, entry in value.items()
            }
        else:
            out[component] = {
                cve: {"tiers": {"weak"}, "namespaces": set()} for cve in value
            }
    return out


def merge(
    records: list[dict],
    scan: dict,
    normalized: dict,
    patched: dict[str, dict[str, list[str]]] | None = None,
) -> tuple[list[dict], dict]:
    scan = _normalise_scan(scan)
    patched = patched or {}
    known = {entry["name"] for entry in normalized["components"]}
    usable = {
        entry["name"]: entry["has_usable_identifier"]
        for entry in normalized["components"]
    }
    # The scope, copied from the index rather than decided here. A record this function
    # invents needs it for the same reason a partitioned one does, and it needs it here
    # because this is where the record is made: a stage that stamped only the partitioned
    # records left every scanner-only finding with no scope, which reads as unknown and is
    # therefore never excluded. The index says whether a component is a build-host tool;
    # what to do about that is the routing policy's business, not this function's.
    native = {
        entry["name"] for entry in normalized["components"] if entry.get("is_native")
    }

    primary: dict[tuple[str, str], dict] = {}
    for record in records:
        if record.get("cve"):
            primary[(record["component"]["name"], record["cve"])] = record

    suppressed = 0
    labels: collections.Counter = collections.Counter()

    # Label what the primary already has.
    def reported(component: str, cve: str) -> dict | None:
        return (scan.get(component) or {}).get(cve)

    def confidence(entry: dict | None) -> dict:
        if not entry:
            return {}
        return {
            "evidence_confidence": _worst(entry["tiers"]),
            "matched_through": sorted(entry["namespaces"]),
        }

    tiers_seen: collections.Counter = collections.Counter()
    patched_here = 0

    def build_patch(component: str, cve: str) -> list[str] | None:
        """The patch files in this build that name that CVE.

        Read from what the build applied, not inferred: a filename is the evidence.
        It settles nothing on its own - whether a patch is complete is a judgement -
        but it is the difference between "unknown" and "we already did something
        about this", and for a candidate that arrives after the build it is often the
        whole answer.
        """
        return ((patched.get(component) or {}).get("cves") or {}).get(cve)

    for (component, cve), record in primary.items():
        entry = reported(component, cve)
        seen_by_scanner = entry is not None
        status = record["upstream"].get("status")

        # A verdict the gate refused, or could not establish, does not get to
        # silence the one independent source that corroborated the finding. The
        # gate runs before this and leaves its result on the record; `None` means
        # it had no opinion, which is the case for every Patched statement.
        gate_result = (record.get("gate") or {}).get("result")
        established = gate_result in (None, "pass", "not_applicable")

        if status in SUPPRESSING_STATUSES and established:
            if seen_by_scanner:
                # The scanner reported something the primary already answered.
                # This is the cheap win: no judgement, just the VEX doing its job.
                suppressed += 1
                record["crosscheck"] = {
                    "label": "suppressed_by_primary_vex",
                    "detail": f"scanner reported it; primary already stated "
                    f"{status.lower()} ({record['upstream'].get('reason_class')})",
                    **confidence(entry),
                }
                labels["suppressed_by_primary_vex"] += 1
            continue

        if status in SUPPRESSING_STATUSES and seen_by_scanner:
            record["crosscheck"] = {
                "label": "corroborated_against_a_refused_verdict",
                "detail": f"the scanner reported it and the primary stated "
                f"{status.lower()}, but the gate returned {gate_result} - "
                "suppressing on a verdict that was not established would remove "
                "the only independent evidence there is",
                **confidence(entry),
            }
            labels["corroborated_against_a_refused_verdict"] += 1
            continue

        label = "both" if seen_by_scanner else "primary_only"
        files = build_patch(component, cve)
        record["crosscheck"] = {
            "label": label,
            **({"build_patch": files} if files else {}),
            "detail": "corroborated by the secondary scanner"
            if seen_by_scanner
            else "the secondary scanner did not report it; silence is not "
            "evidence, so this stays in the queue",
            **confidence(entry),
        }
        if entry:
            tiers_seen[_worst(entry["tiers"])] += 1
        labels[label] += 1

    # Anything the scanner found that the primary never assessed.
    extra: list[dict] = []
    for component, cves in sorted(scan.items()):
        for cve in sorted(cves):
            if (component, cve) in primary:
                continue
            entry = cves[cve]
            tier = _worst(entry["tiers"])
            tiers_seen[tier] += 1
            files = build_patch(component, cve)
            if files:
                patched_here += 1
            labels["secondary_only" if tier != "lookup" else "secondary_only_lookup"] += 1
            extra.append(
                {
                    "schema": "aaa.assessment/1",
                    "run_id": records[0]["run_id"] if records else None,
                    "cve": cve,
                    "component": {"name": component, "element": None},
                    "entry_state": "residual",
                    "product_scope": (
                        "native" if component in native
                        else ("in_product" if component in known else None)
                    ),
                    "upstream": {
                        "status": None,
                        "reason": "not assessed by the primary; found only by the "
                        "secondary scanner",
                        "usable_identifier": usable.get(component),
                    },
                    "crosscheck": {
                        "label": "secondary_only" if tier != "lookup"
                        else "secondary_only_lookup",
                        "evidence_confidence": tier,
                        **({"build_patch": files} if files else {}),
                        "matched_through": sorted(entry["namespaces"]),
                        "detail": (
                            "reached by claiming this component is another distro's "
                            "package, so the match says a CVE exists for that source "
                            "and nothing about this build's patch state: a question, "
                            "not a finding"
                            if tier == "lookup" else
                            "the primary's matching missed this, which is a "
                            "measurement of its coverage rather than a finding about "
                            "the component"
                        )
                        + (
                            ""
                            if usable.get(component)
                            else "; the component has no identifier that can reach "
                            "a database, which is the likely cause"
                        ),
                    },
                    "checks": [],
                    "gate": None,
                    "proposal": None,
                    "decision": {"by": None, "approved": None},
                }
            )
            if component not in known:
                extra[-1]["crosscheck"]["detail"] += (
                    "; component is absent from the normalised SBOM, so the "
                    "scanner may be reporting a name we do not ship"
                )

    combined = records + extra
    summary = {
        "schema": SCHEMA,
        "labels": dict(labels),
        "by_evidence_confidence": dict(tiers_seen),
        "scanner_findings_with_a_build_patch": patched_here,
        "suppressed_by_primary_vex": suppressed,
        "scanner_components": len(scan),
        "scanner_findings": sum(len(v) for v in scan.values()),
        "confidence_note": "identity = a CPE with a real vendor or a purl we "
        "asserted; weak = the name matched and nothing else; lookup = the component "
        "was claimed to be another distro's package. Only identity may support a "
        "conclusion about this build.",
        "note": "Union, not intersection. An intersection would discard the "
        "primary-only findings, and those are the ones nothing else will catch.",
    }
    return combined, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    first = sub.add_parser("export")
    first.add_argument("--normalized", required=True, help="normalized.index.json")
    first.add_argument("--out", required=True)

    second = sub.add_parser("merge")
    second.add_argument("--normalized", required=True)
    second.add_argument(
        "--patched-cves",
        help="patched-cves.json: what this build carries a patch for, so a finding "
        "that was already addressed here says so instead of arriving unexplained",
    )
    second.add_argument(
        "--scan-lookup",
        help="a scan produced by claiming components are another distro's packages "
        "(scripts/scan-lookup.sh). Merged as tier `lookup` whatever its own match "
        "details say, because the claim itself is what limits it",
    )
    second.add_argument("--assessments", required=True)
    second.add_argument("--scan", required=True)
    second.add_argument("--out", required=True)

    args = parser.parse_args(argv)

    if args.command == "export":
        document = export_spdx2(args.normalized)
        spdxio.write_json(args.out, document)
        print(f"spdx2: {len(document['packages'])} package(s), one per component, "
              "carrying every identifier it has")
        return 0

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    normalized = spdxio.read_json(args.normalized)
    patched = (
        (spdxio.read_json(args.patched_cves) or {}).get("components") or {}
        if args.patched_cves
        else {}
    )
    scan = _parse_scan(args.scan)
    if args.scan_lookup:
        lookup = _parse_scan(args.scan_lookup)
        for component, cves in lookup.items():
            target = scan.setdefault(component, {})
            for cve, entry in cves.items():
                # Forced, not merged: every route in that file went through the
                # distro claim, so its own account of the match cannot upgrade it.
                existing = target.setdefault(
                    cve, {"tiers": set(), "namespaces": set()}
                )
                existing["tiers"].add("lookup")
                existing["namespaces"] |= entry["namespaces"]
        summary_extra = {"lookup_scan": args.scan_lookup}
    else:
        summary_extra = {}
    combined, summary = merge(records, scan, normalized, patched)
    summary.update(summary_extra)

    with open(args.out, "w", encoding="utf-8") as handle:
        for record in combined:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")

    print(json.dumps(summary, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

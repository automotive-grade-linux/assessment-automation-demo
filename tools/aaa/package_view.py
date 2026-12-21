# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Aggregate a run into a per-package view.

Everything else in the pipeline works on one (component, CVE) pair. Some things
are only visible a package at a time, and they are the things integrated
judgement is for:

  - thirteen `expat` CVEs with no route to an affected-file set. One component's
    CNA practice, not a property of the ecosystem, and invisible one record at a
    time.
  - a component where every residual CVE is fixed by the same upstream release,
    so the answer is a version bump rather than thirteen triage decisions.
  - a component whose identifiers are unusable, where the right move is one
    registry entry rather than repeated per-CVE identity work.
  - a component whose primary verdicts are all tool-derived and all failing the
    gate, which says something about the build configuration rather than about
    the CVEs.

This tool does the counting. Deciding what a pattern means is the Skill's job, and
it needs the counts in front of it to have anything to reason about.

Usage:
    python -m tools.aaa.package_view --assessments runs/<id>/scored.jsonl \
        --normalized runs/<id>/normalized.index.json \
        --affected-files runs/<id>/affected-files.json \
        --out runs/<id>/packages.json
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

from ..sbom import spdxio

SCHEMA = "aaa.package-view/1"


def build(
    records: list[dict],
    normalized: dict | None,
    affected: dict | None,
) -> dict:
    components = collections.defaultdict(
        lambda: {
            "entry_states": collections.Counter(),
            "upstream_status": collections.Counter(),
            "reason_classes": collections.Counter(),
            "gate": collections.Counter(),
            "proposals": collections.Counter(),
            "crosscheck": collections.Counter(),
            "cves": [],
            "cves_without_affected_files": [],
            "routed_to": collections.Counter(),
        }
    )

    known_files = set((affected or {}).get("affected_files", {}))

    for record in records:
        name = record["component"]["name"]
        entry = components[name]
        entry["entry_states"][record["entry_state"]] += 1
        upstream = record.get("upstream", {})
        if upstream.get("status"):
            entry["upstream_status"][upstream["status"]] += 1
        if upstream.get("reason_class"):
            entry["reason_classes"][upstream["reason_class"]] += 1
        gate = record.get("gate")
        if gate:
            entry["gate"][gate["result"]] += 1
        proposal = record.get("proposal")
        if proposal and proposal.get("status"):
            entry["proposals"][proposal["status"]] += 1
        crosscheck = record.get("crosscheck")
        if crosscheck:
            entry["crosscheck"][crosscheck["label"]] += 1
        routing = record.get("routing")
        if routing:
            entry["routed_to"][routing["layer"]] += 1
        if record.get("cve"):
            entry["cves"].append(record["cve"])
            if (
                record["entry_state"] == "residual"
                and record["cve"] not in known_files
            ):
                entry["cves_without_affected_files"].append(record["cve"])

    identifiers = {}
    if normalized:
        identifiers = {
            component["name"]: {
                "purls": component["purls"],
                "cpes": component["cpes"],
                "has_usable_identifier": component["has_usable_identifier"],
                "versions": component["versions"],
            }
            for component in normalized["components"]
        }

    packages = []
    for name in sorted(components):
        entry = components[name]
        residual = entry["entry_states"].get("residual", 0)
        no_files = len(entry["cves_without_affected_files"])
        identity = identifiers.get(name, {})

        # Patterns worth a Skill's attention, stated as facts rather than as
        # conclusions. Pointing at what to look at needs no judgement; saying what
        # it means does.
        signals = []
        if residual and no_files == residual:
            signals.append(
                "every residual CVE lacks an affected-file set: no route from any "
                "record, so this is one component's CNA practice rather than a "
                "per-CVE problem"
            )
        if residual >= 5:
            signals.append(
                f"{residual} residual CVEs in one component: check whether a "
                "single upstream release closes them together"
            )
        # Only where there is residual work. 287 of 309 unassessed components have
        # no usable identifier, so firing on those restates a global finding once
        # per package, and a signal that fires 80% of the time is not one. The
        # global figure belongs in the report; this field is for what to look at
        # next.
        if identity and not identity.get("has_usable_identifier") and residual:
            signals.append(
                "no identifier that can reach an advisory database: one registry "
                "entry would settle every CVE here, rather than repeated identity "
                "work per record"
            )
        if entry["gate"].get("fail"):
            signals.append(
                f"{entry['gate']['fail']} upstream verdicts failed the "
                "completeness gate: likely a build configuration question rather "
                "than a question about the CVEs"
            )
        if len(entry["reason_classes"]) == 1 and sum(
            entry["reason_classes"].values()
        ) >= 5:
            only = next(iter(entry["reason_classes"]))
            signals.append(
                f"all {sum(entry['reason_classes'].values())} statements carry the "
                f"same reason class ({only}): a single upstream judgement applied "
                "broadly"
            )

        packages.append(
            {
                "component": name,
                "versions": identity.get("versions", []),
                "identifiers": {
                    "purls": identity.get("purls", []),
                    "cpes": identity.get("cpes", []),
                    "usable": identity.get("has_usable_identifier"),
                },
                "counts": {
                    "total": sum(entry["entry_states"].values()),
                    "entry_states": dict(entry["entry_states"]),
                    "upstream_status": dict(entry["upstream_status"]),
                    "gate": dict(entry["gate"]),
                    "proposals": dict(entry["proposals"]),
                    "crosscheck": dict(entry["crosscheck"]),
                    "routed_to": dict(entry["routed_to"]),
                },
                "reason_classes": dict(entry["reason_classes"].most_common()),
                "residual_without_affected_files": sorted(
                    entry["cves_without_affected_files"]
                ),
                "signals": signals,
            }
        )

    # Ordered by how much a person would gain from looking, not alphabetically.
    packages.sort(
        key=lambda p: (
            -p["counts"]["entry_states"].get("residual", 0),
            -len(p["signals"]),
            p["component"],
        )
    )

    body = {
        "schema": SCHEMA,
        "packages": packages,
        "summary": {
            "components": len(packages),
            "with_residual": sum(
                1 for p in packages if p["counts"]["entry_states"].get("residual")
            ),
            "with_signals": sum(1 for p in packages if p["signals"]),
        },
        "note": "Signals name what to look at. What a pattern means is the "
        "integrated-assessment Skill's decision, and it needs this in front of it "
        "to have anything to reason about.",
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--normalized")
    parser.add_argument("--affected-files")
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--top", type=int, default=12, help="how many packages to print"
    )
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    normalized = spdxio.read_json(args.normalized) if args.normalized else None
    affected = spdxio.read_json(args.affected_files) if args.affected_files else None

    view = build(records, normalized, affected)
    spdxio.write_json(args.out, view)

    print(json.dumps(view["summary"], indent=1))
    print("\npackages worth looking at first:")
    for package in view["packages"][: args.top]:
        residual = package["counts"]["entry_states"].get("residual", 0)
        print(f"\n  {package['component']}  residual={residual}")
        for signal in package["signals"]:
            print(f"    - {signal}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

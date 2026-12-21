# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The two deterministic halves of the exploratory lookup scan: what is offered, and what came back.

`export` writes an SPDX 2.3 document containing only the components that carry an
approved `use: lookup` identifier. The version in each purl is the mapping's rather than
ours, because a distro revision is part of the identifier a reviewer approved. Nothing to
offer is a state and not a failure, so it exits 3.

`record` strips the machine-specific parts of Grype's descriptor and writes down the
distro that was claimed, because the claim decides the answer: the same component yields
61 CVEs as rhel:8 and 50 as debian:12. Findings reached this way may raise a record to
under_investigation and may never support a conclusion about this build, which is what
the `role: lookup` marker carries downstream.

Usage:
    python -m tools.aaa.lookup_scan export --normalized corrected.index.json \
        --scan runs/<id>/scan.lookup.json > lookup-input.spdx.json
    python -m tools.aaa.lookup_scan record --scan runs/<id>/scan.lookup.json \
        --distro debian:12
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


def export(args) -> int:
    index = json.loads(pathlib.Path(args.normalized).read_text())
    packages = []
    for component in index["components"]:
        for identifier in component.get("lookup_identifiers") or []:
            if not identifier.startswith("pkg:"):
                continue
            # The version in the purl is the mapping's, not ours: a distro revision is
            # part of the identifier a reviewer approved.
            version = identifier.rsplit("@", 1)[-1] if "@" in identifier else "NOASSERTION"
            packages.append({
                "SPDXID": f"SPDXRef-lookup-{len(packages)}",
                "name": component["name"],
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": identifier,
                }],
                # Folded back on this, as in the identity export.
                "properties": [{"name": "aaa:component", "value": component["name"]}],
                "comment": f"aaa:component={component['name']}",
            })

    if not packages:
        print(
            "no component carries an approved lookup identifier; nothing to scan. "
            "Approve one with scripts/update-registry.sh '<component> <purl> <evidence> "
            "lookup'",
            file=sys.stderr,
        )
        return 3

    print(json.dumps({
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT", "name": "aaa-lookup-export",
        "documentNamespace": "urn:aaa:lookup-export",
        "creationInfo": {"created": "1970-01-01T00:00:00Z",
                         "creators": ["Tool: aaa-crosscheck-lookup"]},
        "packages": packages,
    }, indent=1))
    print(f"offered {len(packages)} lookup identifier(s) as {args.scan}", file=sys.stderr)
    return 0


def record(args) -> int:
    path, distro = args.scan, args.distro
    raw = json.load(open(path))
    descriptor = raw.get("descriptor") or {}
    descriptor.pop("configuration", None)
    status = (descriptor.get("db") or {}).get("status") or {}
    if status.get("path"):
        status["path"] = "<cache>/" + status["path"].rsplit("/", 1)[-1]
    raw["aaa"] = {
        "role": "lookup",
        "distro_claimed": distro,
        "note": "Findings here were reached by claiming each component is that distro's "
                "package. They may raise a record to under_investigation and may never "
                "support a conclusion about this build.",
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(raw, handle, indent=1, sort_keys=True)
        handle.write("\n")

    matches = raw.get("matches") or []
    cves = {
        (m.get("vulnerability") or {}).get("id")
        for m in matches
        if str((m.get("vulnerability") or {}).get("id", "")).startswith("CVE-")
    }
    print(f"matches={len(matches)} cves={len(cves)} distro={distro}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    export_parser = sub.add_parser("export", help="offer the approved lookup identifiers")
    export_parser.add_argument("--normalized", required=True)
    # Where the answers will land. Named in the diagnostic so the offer and the scan
    # it feeds can be read as one step.
    export_parser.add_argument("--scan", required=True)
    export_parser.set_defaults(handler=export)

    record_parser = sub.add_parser("record", help="record the distro claim beside the findings")
    record_parser.add_argument("--scan", required=True)
    record_parser.add_argument("--distro", required=True)
    record_parser.set_defaults(handler=record)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())

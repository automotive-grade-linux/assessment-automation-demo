#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Derive the build-specific half of an advisory snapshot from pinned databases.

Four of the files an assessment needs are not fetched from anywhere. They are
already implied by the registration and by the vulnerability databases the build
resolved, so deriving them keeps them on the build's clock rather than on today's:

    cves.txt        every CVE the primary assessment considered, for severity
    unpatched.json  [[component, cve]] - the residual set, the work queue
    advisories.json {cve: {base, vector}} - CVSS, for ranking only
    cve-records/    the CVE List V5 record per residual CVE, flat by id

No network. The databases are git checkouts inside the build's deploy directory,
at the revisions `extraction.json` records, so what this reads is what the primary
assessment read.

Two decisions worth stating.

The residual set comes from `tools.yocto.partition`, not from a status filter written
here. "Residual" is a definition this repository makes once, and a second copy of
it in a snapshot builder would be a second definition that drifts.

CVSS comes from nvd-fkie rather than from CVE List V5. The List record often
carries no metrics at all - `CVE-2024-30946` has an empty `metrics` there and a
CVSS 3.1 vector in nvd-fkie - and an absent score is recorded as unknown rather
than as zero, because zero sorts the newest CVEs to the bottom of the queue.

Usage:
    scripts/derive-advisories.py --entry registry/builds/<id> \
        --databases <deploy>/sbom-cve-check/databases --out <snapshot-dir>
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tools.sbom import spdxio  # noqa: E402
from tools.yocto import partition  # noqa: E402


def one(entry: pathlib.Path, suffix: str) -> pathlib.Path:
    """The single artefact in a registry entry with this suffix."""
    found = sorted(p for p in entry.iterdir() if p.name.endswith(suffix))
    if len(found) != 1:
        raise SystemExit(
            f"expected exactly one {suffix} in {entry}, found {len(found)}. "
            "A registration carries one image's artefacts."
        )
    return found[0]


def index_by_id(root: pathlib.Path, wanted: set[str]) -> dict[str, pathlib.Path]:
    """Locate records by CVE id in a database whose layout is its own business.

    Both databases bucket records into directories by year and id range, and the
    bucketing rule differs between them and has edge cases for short sequence
    numbers. Walking once and matching on the filename cannot be wrong about a
    layout, which matters more here than the seconds it costs.
    """
    found: dict[str, pathlib.Path] = {}
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            if name.endswith(".json") and name[:-5] in wanted:
                found[name[:-5]] = pathlib.Path(directory) / name
    return found


def cvss_of(record: dict) -> dict | None:
    """Base score and vector, preferring the newest metric version present."""
    metrics = record.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for item in metrics.get(key) or []:
            data = item.get("cvssData") or {}
            if data.get("baseScore") is None:
                continue
            return {
                "base": data["baseScore"],
                "vector": data.get("vectorString"),
                "metric": key,
                "source": item.get("source"),
            }
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entry", required=True, help="registry/builds/<build-id>")
    parser.add_argument("--databases", required=True, help="the pinned checkouts")
    parser.add_argument("--out", required=True, help="snapshot directory")
    args = parser.parse_args()

    entry = pathlib.Path(args.entry)
    databases = pathlib.Path(args.databases)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    build_id = spdxio.read_json(entry / "extraction.json")["build_id"]

    # The same call assess-run.sh makes, so the residual set is one definition.
    with tempfile.TemporaryDirectory() as scratch:
        assessments = pathlib.Path(scratch) / "assessments.jsonl"
        partition.main([
            "--cve-yocto", str(one(entry, ".sbom-cve-check.yocto.json")),
            "--recipe-vex", str(one(entry, ".rootfs.vex.json")),
            "--normalized-index", str(entry / "normalized.index.json"),
            "--run-id", f"snapshot-{build_id}",
            "--out", str(assessments),
        ])
        records = [
            json.loads(line)
            for line in assessments.read_text().splitlines()
            if line.strip()
        ]

    cves = sorted({r["cve"] for r in records if r.get("cve")})
    residual = sorted(
        {(r["component"]["name"], r["cve"]) for r in records
         if r["entry_state"] == "residual" and r.get("cve")}
    )
    # The records the gate will verify: upstream computed a not_affected from a
    # compiled-sources comparison. They need affected files too, and for the opposite
    # reason, not to build a proposal but to check one that already exists. Without
    # them `gate verify` has nothing to compare and every one of these becomes
    # `under_investigation`, which is safe and is also 963 records of human review that
    # nobody asked for (docs/content/en/findings/gate.md#verify-direction-trust).
    verifiable = sorted(
        {(r["component"]["name"], r["cve"]) for r in records
         if r.get("cve")
         and (r.get("upstream") or {}).get("status") == "Ignored"
         and (r.get("upstream") or {}).get("reason_class") == "not-applicable-config"
         and (r.get("upstream") or {}).get("derived_by") == "tool"}
    )

    (out / "cves.txt").write_text("\n".join(cves) + "\n")
    spdxio.write_json(out / "unpatched.json", [[name, cve] for name, cve in residual])
    spdxio.write_json(out / "verifiable.json", [[name, cve] for name, cve in verifiable])
    # One list for the two consumers that want every CVE we might derive files for:
    # the patch corpus and tools/sbom/affected_files.py.
    derivable = sorted(set(residual) | set(verifiable))
    spdxio.write_json(out / "derivable.json", [[name, cve] for name, cve in derivable])

    # CVSS for the whole queue, because severity ranks everything a human might
    # see, not only what is residual today.
    nvd = index_by_id(databases / "nvd-fkie", set(cves))
    advisories = {}
    for cve in cves:
        path = nvd.get(cve)
        if path is None:
            continue
        entry_cvss = cvss_of(spdxio.read_json(path))
        if entry_cvss:
            advisories[cve] = entry_cvss
    spdxio.write_json(out / "advisories.json", advisories)

    # Records for everything we may derive affected files from: the residual set and
    # the set the gate verifies, because both go through the same derivation. Not for
    # all 20,000: copying those would put a database in a snapshot.
    residual_cves = {cve for _, cve in derivable}
    listed = index_by_id(databases / "cvelist" / "cves", residual_cves)
    corpus = out / "cve-records"
    corpus.mkdir(exist_ok=True)
    for cve, path in listed.items():
        shutil.copy2(path, corpus / f"{cve}.json")

    print(f"build={build_id}")
    print(f"cves={len(cves)}")
    print(f"residual={len(residual)}")
    print(f"verifiable={len(verifiable)}")
    print(f"derivable={len(derivable)}")
    print(f"cvss={len(advisories)} of {len(cves)}")
    print(f"records={len(listed)} of {len(residual_cves)}")
    missing = sorted(residual_cves - set(listed))
    if missing:
        print(
            "no CVE List record for: " + ", ".join(missing[:8]),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

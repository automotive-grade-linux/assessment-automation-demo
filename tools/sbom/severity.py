# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Build the frozen severity snapshot: CVSS, EPSS, KEV.

These signals order the human queue. They never affect whether evidence is
sufficient - a low-EPSS vulnerability that applies still needs a verdict - so
they live here, separate from anything the gate reads.

Freezing them is not optional once they are used. EPSS is republished daily and
KEV changes without notice, so a ranking that is not pinned cannot be
reproduced, and a delta between generations becomes impossible to attribute.

The three do not offer the same guarantee, and the snapshot says so per signal
rather than implying one level for all:

    cvss   from the advisory record, so already covered by the CVE List pin
    epss   FIRST publishes a dated file per day and retains them: re-fetchable
    kev    CISA publishes only the current catalogue: our copy is the record

Absence means something different for each, which is the part that is easy to get
wrong:

    epss absent   unknown, not zero. New CVEs lag the model, and scoring an
                  absent value as zero systematically pushes the newest
                  vulnerabilities to the bottom of the queue.
    kev absent    genuinely not known-exploited. Zero is correct.
    cvss absent   unknown. Some records carry no metrics at all.

Usage:
    python -m tools.sbom.severity --cves runs/<id>/cves.txt \
        --epss epss_scores-2026-08-20.csv --kev known_exploited.json \
        --advisories runs/<id>/advisories.json --out runs/<id>/severity.json
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import json
import pathlib
import re

from . import spdxio

SCHEMA = "aaa.severity-snapshot/1"

_CVE = re.compile(r"CVE-\d{4}-\d+")

GUARANTEE = {
    "cvss": "covered_by_advisory_pin",
    "epss": "dated_publication",
    "kev": "mirrored_copy",
}

ABSENCE = {
    "cvss_base": "unknown",
    "epss": "unknown",
    "kev": "false",
}


def _open(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def load_epss(path: str) -> tuple[dict[str, float], dict]:
    """EPSS CSV as published: a comment line with the model date, then rows."""
    scores: dict[str, float] = {}
    meta: dict = {"file": pathlib.Path(path).name}
    with _open(path) as handle:
        first = handle.readline()
        if first.startswith("#"):
            meta["header"] = first.strip().lstrip("#").strip()
        else:
            handle.seek(0)
        for row in csv.DictReader(handle):
            cve = (row.get("cve") or "").strip()
            value = row.get("epss")
            if _CVE.fullmatch(cve) and value:
                try:
                    scores[cve] = float(value)
                except ValueError:
                    continue
    meta["entries"] = len(scores)
    return scores, meta


def load_kev(path: str) -> tuple[set[str], dict]:
    document = spdxio.read_json(path)
    entries = document.get("vulnerabilities", []) or []
    return (
        {
            entry["cveID"]
            for entry in entries
            if _CVE.fullmatch(entry.get("cveID", "") or "")
        },
        {
            "catalog_version": document.get("catalogVersion"),
            "date_released": document.get("dateReleased"),
            "count": document.get("count", len(entries)),
        },
    )


def load_cvss(path: str) -> dict[str, dict]:
    """CVSS from advisory records already pinned by the CVE List revision.

    Accepts a prepared map so this tool does not need to walk a multi-gigabyte
    checkout: {cve: {"base": 7.5, "vector": "CVSS:3.1/..."}}
    """
    return spdxio.read_json(path)


def build(
    cves: list[str],
    epss: dict[str, float],
    epss_meta: dict,
    kev: set[str],
    kev_meta: dict,
    cvss: dict[str, dict],
) -> dict:
    entries: dict[str, dict] = {}
    missing = {"epss": 0, "cvss_base": 0}

    for cve in sorted(set(cves)):
        entry: dict = {}
        if cve in epss:
            entry["epss"] = epss[cve]
        else:
            missing["epss"] += 1
        record = cvss.get(cve) or {}
        if record.get("base") is not None:
            entry["cvss_base"] = record["base"]
            if record.get("vector"):
                entry["cvss_vector"] = record["vector"]
        else:
            missing["cvss_base"] += 1
        # Absence here is a statement, not a gap: not listed means not known to
        # be exploited.
        entry["kev"] = cve in kev
        entries[cve] = entry

    body = {
        "schema": SCHEMA,
        "sources": {
            "epss": {"guarantee": GUARANTEE["epss"], **epss_meta},
            "kev": {"guarantee": GUARANTEE["kev"], **kev_meta},
            "cvss": {
                "guarantee": GUARANTEE["cvss"],
                "note": "read from advisory records pinned by the CVE List "
                "revision in the run manifest",
            },
        },
        "absence_semantics": ABSENCE,
        "coverage": {
            "cves": len(entries),
            "epss_known": len(entries) - missing["epss"],
            "cvss_known": len(entries) - missing["cvss_base"],
            "kev_listed": sum(1 for e in entries.values() if e["kev"]),
        },
        "entries": entries,
    }
    return {
        **body,
        "content_digest": spdxio.sha256_canonical(body),
        "built_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cves", required=True, help="one CVE id per line, or a JSON list"
    )
    parser.add_argument("--epss", required=True, help="dated EPSS csv or csv.gz")
    parser.add_argument("--kev", required=True, help="CISA KEV catalogue json")
    parser.add_argument("--advisories", help='{cve: {"base": ..., "vector": ...}}')
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    raw = pathlib.Path(args.cves).read_text()
    try:
        cves = json.loads(raw)
        if isinstance(cves, dict):
            cves = list(cves)
    except json.JSONDecodeError:
        cves = [line.strip() for line in raw.splitlines() if _CVE.fullmatch(line.strip())]

    epss, epss_meta = load_epss(args.epss)
    kev, kev_meta = load_kev(args.kev)
    cvss = load_cvss(args.advisories) if args.advisories else {}

    snapshot = build(cves, epss, epss_meta, kev, kev_meta, cvss)
    spdxio.write_json(args.out, snapshot)

    coverage = snapshot["coverage"]
    print(f"digest {snapshot['content_digest']}")
    print(f"  cves        {coverage['cves']}")
    print(f"  epss known  {coverage['epss_known']}")
    print(f"  cvss known  {coverage['cvss_known']}")
    print(f"  kev listed  {coverage['kev_listed']}")
    unknown = coverage["cves"] - coverage["epss_known"]
    if unknown:
        print(
            f"\n{unknown} CVEs have no EPSS value. They are recorded as unknown, "
            "not as zero: an absent score usually means the CVE is newer than the "
            "model run, and scoring it zero would push exactly those to the "
            "bottom of the queue."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What to fetch for a run's evidence bundle: component, artefact, digest, URL.

Deterministic and offline. `scripts/fetch-sources.sh` does the network read; this decides
what a correct fetch would be, which is the part that has to be reproducible.

A component with no archive URL is reported with an empty URL rather than dropped: its
sources are a git checkout or a local file, and a caller that silently skipped it would
report success for a source surface it never filled.

Usage:
    python -m tools.yocto.source_plan --bundle runs/<id>/evidence-bundle [--components a b]
    python -m tools.yocto.source_plan --bundle ... --tsv     # for a shell loop
"""

from __future__ import annotations

import argparse
import json
import pathlib

from . import src_uri


def plan(bundle: str, components: list[str] | None = None) -> list[dict]:
    root = pathlib.Path(bundle)
    wanted = set(components or [])
    out: list[dict] = []
    for path in sorted(root.glob("*.json")):
        if path.name == "index.json":
            continue
        record = json.loads(path.read_text())
        recipe = record.get("recipe") or path.stem
        if wanted and recipe not in wanted and not (wanted & set(record.get("components") or [])):
            continue
        expanded = (record.get("recipe_vars") or {}).get("SRC_URI")
        sources = [s for s in record.get("sources") or [] if s.get("kind") == "archive"]
        if not sources:
            out.append({
                "component": recipe,
                "artefact": None,
                "sha256": None,
                "url": None,
                "why": "the bundle records no archive for this component",
                "other_schemes": src_uri.unfetchable(expanded),
            })
            continue
        for source in sources:
            urls = src_uri.archive_urls(expanded, source["artefact"])
            out.append({
                "component": recipe,
                "artefact": source["artefact"],
                "sha256": source["sha256"],
                "url": urls[0] if urls else None,
                "alternates": urls[1:],
                "why": None if urls else "no SRC_URI entry fetches this artefact",
                "other_schemes": src_uri.unfetchable(expanded),
            })
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--components", nargs="*")
    parser.add_argument(
        "--tsv", action="store_true",
        help="component, artefact, sha256, url - one line each, for a shell loop",
    )
    args = parser.parse_args(argv)

    rows = plan(args.bundle, args.components)
    for row in rows:
        if args.tsv:
            print("\t".join([
                row["component"], row["artefact"] or "", row["sha256"] or "",
                row["url"] or "",
            ]))
        else:
            print(json.dumps(row, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

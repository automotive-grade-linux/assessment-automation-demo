# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Extract a compiled-sources index from an assessment SBOM.

The only thing the exclusion analysis needs from ``SPDX_INCLUDE_COMPILED_SOURCES``
is the set of source paths per component. Carrying the full SBOM around to keep
that set is what makes assessment SBOMs undeliverable, so we lift the paths out
into a compact artefact and freeze *that*.

The index also records something the SBOM cannot express: whether compiled
sources were actually enabled for each component. Upstream has no marker for
this, which is exactly why an unchecked source list can masquerade as evidence
that code was not compiled.

Usage:
    python -m tools.yocto.sbom_index --sbom ASSESSMENT.spdx.json \
        --enabled-vars enabled.json --out runs/<id>/compiled-index.json
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import pathlib
import sys

from ..sbom import spdxio
from . import select_recipes
from .paths import document_stem, normalise_source_path

SCHEMA = "aaa.compiled-index/1"

_SOURCE_PURPOSE = "source"


def _collect(sbom: str) -> tuple[dict, dict, dict]:
    """Single pass over the graph.

    Returns (build id -> recipe name, file key -> path, build id -> file keys).
    File ids are keyed by an 8 byte digest; an assessment SBOM holds close to a
    million of them and the raw URLs cost an order of magnitude more memory.
    """
    builds: dict[str, str] = {}
    files: dict[bytes, str] = {}
    inputs: dict[str, set[bytes]] = collections.defaultdict(set)

    for element in spdxio.graph(sbom):
        kind = element.get("type")

        if kind == "build_Build":
            spdx_id = element.get("spdxId", "")
            name = document_stem(spdx_id)
            if name:
                builds[spdx_id] = name

        elif kind == "software_File":
            if element.get("software_primaryPurpose") != _SOURCE_PURPOSE:
                continue
            path = element.get("name")
            spdx_id = element.get("spdxId")
            if path and spdx_id:
                files[spdxio.short_id(spdx_id)] = path

        elif kind == "LifecycleScopedRelationship":
            if element.get("relationshipType") != "hasInput":
                continue
            origin = element.get("from")
            if not origin:
                continue
            inputs[origin].update(
                spdxio.short_id(target) for target in element.get("to", [])
            )

    return builds, files, inputs


def _features(paths: list[str]) -> dict:
    """Shape of a path set, used by the sanity check.

    Kept descriptive on purpose: the thresholds live in policy, not here, so a
    change of threshold does not require re-extracting the index.
    """
    extensions = collections.Counter(
        pathlib.PurePosixPath(path).suffix.lower() for path in paths
    )
    compiled = sum(
        count
        for suffix, count in extensions.items()
        if suffix in spdxio.SOURCE_EXTENSIONS
    )
    headers = sum(
        count
        for suffix, count in extensions.items()
        if suffix in spdxio.HEADER_EXTENSIONS
    )
    depths = [path.count("/") for path in paths]
    return {
        "path_count": len(paths),
        "compiled_extension_count": compiled,
        "header_extension_count": headers,
        "compiled_extension_ratio": round(compiled / len(paths), 4) if paths else 0.0,
        "max_depth": max(depths) if depths else 0,
        "top_extensions": dict(extensions.most_common(8)),
    }


def build_index(sbom: str, enabled: dict | None) -> dict:
    builds, files, inputs = _collect(sbom)
    # The setting can be assigned globally, so a recipe absent from the per-recipe
    # record is not therefore unknown. select_recipes.read_enabled separates the
    # two: the base-configuration value, and what each queried recipe answered.
    default, per_recipe = select_recipes.read_enabled(enabled)

    components: dict[str, dict] = {}
    for build_id, recipe in sorted(builds.items()):
        keys = inputs.get(build_id)
        if not keys:
            continue
        paths = sorted(
            {
                files[key]
                for key in keys
                if key in files and not spdxio.is_excluded_path(files[key])
            }
        )
        if not paths:
            continue

        normalised = sorted({normalise_source_path(path) for path in paths})
        entry = components.setdefault(
            recipe,
            {
                "build_ids": [],
                "compiled_sources_enabled": per_recipe.get(recipe, default),
                "paths": [],
            },
        )
        entry["build_ids"].append(build_id)
        entry["paths"] = sorted(set(entry["paths"]) | set(normalised))

    for recipe, entry in components.items():
        entry["build_ids"].sort()
        entry["features"] = _features(entry["paths"])
        entry["paths_digest"] = spdxio.sha256_canonical(entry["paths"])

    body = {
        "schema": SCHEMA,
        "source_sbom_digest": spdxio.sha256_file(sbom),
        "components": components,
    }
    # generated_at sits outside the digested body so that re-extraction of the
    # same SBOM produces an identical content_digest.
    return {
        **body,
        "content_digest": spdxio.sha256_canonical(body),
        "generated_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True, help="assessment SBOM (SPDX 3.0.1)")
    parser.add_argument(
        "--enabled-vars",
        help='JSON map {"recipe": true|false} captured from '
        "bitbake-getvar SPDX_INCLUDE_COMPILED_SOURCES",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    enabled = spdxio.read_json(args.enabled_vars) if args.enabled_vars else None
    if enabled is None:
        print(
            "warning: no --enabled-vars given; compiled_sources_enabled will be "
            "null and every completeness gate will fail. This is intentional.",
            file=sys.stderr,
        )

    index = build_index(args.sbom, enabled)
    spdxio.write_json(args.out, index)

    total = sum(c["features"]["path_count"] for c in index["components"].values())
    print(
        f"components={len(index['components'])} paths={total} "
        f"content_digest={index['content_digest']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Describe a registered build as a bundle: what it hands over, and what it does not.

A registration says which files it carries, by role and by digest. What it cannot say is
what is *missing*, and that is the half a consumer needs: a producer that supplies no
installed-file inventory and a file that failed to copy look the same from outside. So
this reads an entry and writes the entry document `schema/aaa.bundle.json` describes -
every element with its digest, every absent element with the evidence it leaves
unanswerable, and the source-list kind per component.

Derived, not authored. Nothing here decides anything: the digests come from the
registration, the source-list kinds from the compiled-source index, and the absent list
from `policy/evidence-requirements.yaml` compared against the roles the entry has. Run it
again on the same entry and it writes the same bytes.

    python -m tools.aaa.bundle --entry registry/builds/<id> --out bundle.json
    python -m tools.aaa.bundle --entry registry/builds/<id> --out -      # stdout

Absence is not a to-do list this program invents. Each entry names the evidence ids that
stay out of reach without it, so a reader can see the cost rather than a wish.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from ..sbom import spdxio

SCHEMA = "aaa.bundle/1"

# The role names in registration.json, and the element name the specification uses. The
# specification's names are what a consumer asks for; a file name is where this producer
# happens to keep it.
ELEMENTS = {
    "extraction": ("build_facts", "aaa.extraction/1"),
    "normalized_index": ("component_inventory", "aaa.normalized-sbom/1"),
    "normalized_spdx": ("sbom", None),
    "compiled_index": ("compiled_source_index", "aaa.compiled-index/1"),
    "compiled_sources_enabled": ("source_capture_settings", "aaa.compiled-sources-enabled/1"),
    "evidence_bundle": ("evidence_surface", "aaa.evidence-bundle/1"),
    "patched_cves": ("patch_inventory", "aaa.patched-cves/1"),
    "license_evidence": ("licence_evidence", "aaa.license-evidence/1"),
    "installed_files": ("installed_files", "aaa.installed-files/1"),
    "spdx_validation": ("sbom_validity", "aaa.spdx-validation/1"),
    "large_artefacts": ("artefact_pointers", "aaa.artefact-pointers/1"),
}

# Which evidence ids an element is the only source for. Read when a registration does not
# name that element: the cost of the absence is the point of declaring it, and a reader
# should not have to work out which questions went unanswerable.
EVIDENCE_FROM = {
    "installed_files": ["init_unit_evidence", "entry_point_evidence"],
    "compiled_source_index": [
        "compiled_sources_enabled",
        "index_sanity_pass",
        "no_affected_file_in_index",
    ],
    "evidence_surface": ["affected_files_exist_upstream"],
}

# What the evidence vocabulary asks a machine for and no bundle element supplies yet. The
# evidence ids are `policy/evidence-requirements.yaml`'s, so this list shrinks by supplying an
# element rather than by editing prose. No schema is written for an element nobody supplies:
# a format with no producer is a wish, and the shape of one is decided by the extraction that
# fills it rather than in advance.
ABSENT = {
    "component_artefact_digests": {
        "reason": "no element carries the hash of the packaged artefact per component. The "
                  "CISA 2026 Minimum Elements require a component hash, and the producer states "
                  "none at package level",
        "needed_for": ["component_hash_value", "component_hash_algorithm"],
        "supplier": "the build",
    },
    "runtime_config": {
        "reason": "no element carries the kernel or runtime configuration the product ships "
                  "with, so a mitigation that is switched on cannot be shown to be on",
        "needed_for": ["kernel_or_runtime_config", "mitigation_statement"],
        "supplier": "the build",
    },
}


def source_list_kinds(entry: pathlib.Path, registration: dict) -> dict:
    """What each component's source list actually is, in the specification's words.

    This producer says it two ways - a per-component flag in the index and a settings file
    - and neither is a statement another producer could make. One word per component is.
    """
    role = registration["artefacts"].get("compiled_index")
    if not role or not (entry / role).is_file():
        return {}
    index = spdxio.read_json(entry / role)
    out = {}
    for name, component in (index.get("components") or {}).items():
        enabled = component.get("compiled_sources_enabled")
        features = component.get("features") or {}
        if enabled is None:
            out[name] = "unknown"
        elif not enabled:
            # A list exists and it is not a compiled subset. Whether it is every source or
            # only the fetched archives is what the shape says.
            out[name] = "fetched_only" if features.get("max_depth", 0) < 2 else "all_sources"
        else:
            out[name] = "compiled"
    return out


def build(entry: pathlib.Path) -> dict:
    registration = spdxio.read_json(entry / "registration.json")
    pointers = registration["artefacts"]

    provides, missing = {}, {}
    for role, path in sorted(pointers.items()):
        if role not in ELEMENTS:
            continue
        element, schema = ELEMENTS[role]
        target = entry / path
        if not target.is_file():
            # The registration names the role and the entry does not carry the file. This
            # is the distinction the document exists to make, so it goes under `absent`
            # rather than being claimed as provided with a null digest.
            missing[element] = {
                "reason": f"the registration names {path} and this entry does not carry it. "
                          "Either the registration predates the element or the copy is broken",
                "needed_for": [],
                "supplier": "the build",
            }
            continue
        document = spdxio.read_json(target)
        provides[element] = {
            "path": path,
            "schema": schema or "spdx-3.0.1",
            "sha256": document.get("content_digest") if isinstance(document, dict) else None,
        }

    # An element the specification names and this registration does not point at. Walked
    # from the element list rather than from the pointers, because a consumer asks what a
    # bundle has and an element nobody mentioned is the case the document exists to
    # distinguish: reported as absent, not left out of the answer.
    for element, _ in ELEMENTS.values():
        if element in provides or element in missing:
            continue
        missing[element] = {
            "reason": "this build's registration names no such element. It was not produced, "
                      "rather than produced and lost",
            "needed_for": EVIDENCE_FROM.get(element, []),
            "supplier": "the build",
        }

    extraction = spdxio.read_json(entry / pointers["extraction"])
    return {
        "schema": SCHEMA,
        "bundle_id": registration["build_id"],
        "producer": {
            "kind": "yocto",
            "tool": (extraction.get("tooling") or {}).get("bitbake"),
            "version": (extraction.get("config") or {}).get("DISTRO_VERSION"),
        },
        "root_digest": registration["registration_digest"],
        "provides": provides,
        "absent": {**ABSENT, **missing},
        "source_list_kind": source_list_kinds(entry, registration),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--entry", type=pathlib.Path, required=True,
                        help="a registered build's directory")
    parser.add_argument("--out", required=True, help="a path, or - for stdout")
    args = parser.parse_args(argv)

    document = build(args.entry)
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        pathlib.Path(args.out).write_text(text)
        kinds = document["source_list_kind"]
        print(f"{args.out}: {len(document['provides'])} elements, "
              f"{len(document['absent'])} declared absent, "
              f"{sum(1 for v in kinds.values() if v == 'compiled')} of {len(kinds)} "
              "components with a compiled source list")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Lift the file-level licence evidence out of an image SBOM into a compact artefact.

The reduced document keeps the declared licence of every shipped component, which is what
a policy check reads. Concluding a licence is a different question, and a disjunction is
where it bites: `AFL-2.1 OR GPL-2.0-or-later` says the recipient may choose, and choosing
needs evidence about the files. That evidence is per file, there are 774,706 such
relationships on the reference image, and putting them in a distributable document would
undo the reduction they were removed for.

So it goes where the compiled-source paths went: lifted out, summarised, and frozen beside
the document rather than inside it. What it holds per entry is the distinct licence
expressions with their file counts and a few example paths - enough to conclude a branch,
or to see that the files disagree with the declaration.

What this does not do is conclude anything. A concluded licence is a statement about a
product that somebody has to make; this artefact is what they read before making it.

**Two keys, because there are two questions.** A source file belongs to a recipe, and the
image SBOM attaches it through `build_Build --hasInput-->`; a packaged file belongs to a
package, through `package --contains-->`. So `recipes` holds what the sources say and
`components` holds what shipped says, and the two are not merged: one recipe produces
several packages, and a licence question about `dbus` is not answered by looking at
`libdbus-1-3` alone. `tools/yocto/paths.recipe_of` maps a component's element id back to
its recipe, which is the join.

Reading a recipe name out of a document id is what puts this module in `yocto/` rather
than in `sbom/`: the id shape is this producer's, and the generic layer must not know it.
Two other joins reach nothing and say so with an empty result rather than an error:
`contains` reaches 7,855 packaged files on this image and none of them carries a licence,
and `generates` runs from a package rather than from a build.

Usage:
    python -m tools.yocto.license_evidence --image-sbom IMAGE.spdx.json \
        --out runs/<id>/license-evidence.json
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt

from ..sbom import spdxio
from .paths import document_stem

SCHEMA = "aaa.license-evidence/1"

# Enough to see what a licence looks like in the tree without carrying the tree. Three
# because one example cannot show a pattern and ten is a file list by another name.
EXAMPLES_PER_LICENCE = 3

# SPDX's individuals. A licence relation may point at one instead of at an expression
# element, and 626,493 of this image's file-level relations point at NoneElement, which
# is a statement (this file has no licence), not a missing value. Merging them into an
# empty string, as an unlabelled fallback does, hides the largest single fact in the file.
INDIVIDUALS = {
    "NoneElement": "NONE",
    "NoAssertionElement": "NOASSERTION",
    "NoassertionElement": "NOASSERTION",
}

# Neither is a licence, so neither is a licence the component failed to declare.
NOT_A_LICENCE = frozenset(INDIVIDUALS.values())


def needs_conclusion(expression: str) -> bool:
    """Whether the declared expression leaves a choice open.

    Only a disjunction does. `AND` is a conjunction of obligations, which is a question
    about compatibility rather than a choice between branches.
    """
    return " OR " in f" {expression} "


def _tally(entry: dict, half: str, keys, licences, expressions, quoted, owner) -> None:
    for key in keys:
        expression_key = licences.get(key)
        if expression_key is None:
            continue
        # An unresolved reference is reported as one rather than as an empty licence.
        expression = expressions.get(expression_key) or "(unresolved reference)"
        spec = entry[half].setdefault(expression, {"count": 0, "examples": []})
        spec["count"] += 1
        if len(spec["examples"]) < EXAMPLES_PER_LICENCE:
            spec["examples"].append("")
            quoted[key].append((owner, half, expression))


def _finish(entry: dict, halves: tuple[str, ...]) -> None:
    for half in halves:
        entry[half] = {
            expression: {
                "count": spec["count"],
                "examples": sorted(path for path in spec["examples"] if path),
            }
            for expression, spec in sorted(entry[half].items())
        }


def collect(sbom: str) -> dict:
    """The evidence, by recipe for sources and by component for packaged files."""
    packages: dict[bytes, dict] = {}
    package_ids: set[bytes] = set()
    expressions: dict[bytes, str] = {}
    custom: dict[str, dict] = {}
    builds: dict[bytes, str] = {}
    inputs: dict[bytes, list[bytes]] = collections.defaultdict(list)
    contains: dict[bytes, list[bytes]] = collections.defaultdict(list)
    declared: dict[bytes, list[bytes]] = collections.defaultdict(list)

    for element in spdxio.graph(sbom):
        kind = element.get("type")
        spdx_id = element.get("spdxId") or element.get("@id")
        key = spdxio.short_id(spdx_id) if spdx_id else None

        if kind == "software_Package" and key and element.get("name"):
            packages[key] = {
                "name": element["name"],
                "purpose": element.get("software_primaryPurpose"),
                "recipe": document_stem(spdx_id),
            }
            package_ids.add(key)

        elif kind == "build_Build" and key:
            name = document_stem(spdx_id)
            if name:
                builds[key] = name

        elif kind == "simplelicensing_LicenseExpression" and key:
            expressions[key] = element.get("simplelicensing_licenseExpression") or ""
            for entry in element.get("simplelicensing_customIdToUri") or []:
                if entry.get("key"):
                    custom.setdefault(entry["key"], {})["defined_by"] = entry.get("value")

        elif kind == "simplelicensing_SimpleLicensingText" and spdx_id:
            text = element.get("simplelicensing_licenseText") or ""
            found = spdxio.sha256_canonical(text)
            spec = {"defined_by": spdx_id, "characters": len(text), "text_sha256": found}
            named = False
            for entry in custom.values():
                if entry.get("defined_by") == spdx_id:
                    entry.update(spec)
                    named = True
            if not named:
                custom.setdefault(element.get("name") or spdx_id, {}).update(spec)

        elif kind in ("Relationship", "LifecycleScopedRelationship"):
            relation = element.get("relationshipType")
            origin = element.get("from")
            if not origin:
                continue
            origin_key = spdxio.short_id(origin)
            targets = [spdxio.short_id(target) for target in element.get("to") or []]
            if relation == "hasInput":
                inputs[origin_key].extend(targets)
            elif relation == "contains":
                contains[origin_key].extend(targets)
            elif relation == "hasDeclaredLicense" and targets:
                # Whether the origin is a package or a file is not knowable yet: a
                # relation can precede the element it points at.
                declared[origin_key].extend(targets)

    for individual, label in INDIVIDUALS.items():
        expressions[spdxio.short_id(individual)] = label

    file_licences = {
        key: targets[0] for key, targets in declared.items() if key not in package_ids
    }

    recipes: dict[str, dict] = {}
    components: dict[str, dict] = {}
    quoted: dict[bytes, list[tuple[str, str, str]]] = collections.defaultdict(list)

    for build_key, recipe in builds.items():
        entry = recipes.setdefault(recipe, {"source_files": {}})
        _tally(entry, "source_files", inputs.get(build_key, []), file_licences,
               expressions, quoted, recipe)

    for key, package in packages.items():
        entry = components.setdefault(
            package["name"],
            {
                "recipe": package["recipe"],
                "purposes": [],
                "declared": [],
                "needs_conclusion": False,
                "packaged_files": {},
            },
        )
        if package["purpose"] and package["purpose"] not in entry["purposes"]:
            entry["purposes"].append(package["purpose"])
        for expression_key in declared.get(key, []):
            expression = expressions.get(expression_key)
            if expression and expression not in entry["declared"]:
                entry["declared"].append(expression)
        _tally(entry, "packaged_files", contains.get(key, []), file_licences,
               expressions, quoted, package["name"])

    # Second pass: only the ids that will be quoted.
    if quoted:
        for element in spdxio.graph(sbom):
            if element.get("type") != "software_File":
                continue
            spdx_id = element.get("spdxId") or element.get("@id")
            key = spdxio.short_id(spdx_id) if spdx_id else None
            if key not in quoted:
                continue
            path = element.get("name") or ""
            for owner, half, expression in quoted.pop(key):
                table = recipes if half == "source_files" else components
                examples = table[owner][half][expression]["examples"]
                for index, value in enumerate(examples):
                    if not value:
                        examples[index] = path
                        break
            if not quoted:
                break

    for recipe, entry in recipes.items():
        _finish(entry, ("source_files",))
        entry["distinct_source_licences"] = len(entry["source_files"])
        entry["source_file_count"] = sum(
            spec["count"] for spec in entry["source_files"].values()
        )
    for entry in components.values():
        _finish(entry, ("packaged_files",))
        entry["declared"].sort()
        entry["purposes"].sort()
        entry["needs_conclusion"] = any(needs_conclusion(e) for e in entry["declared"])
        entry["packaged_file_count"] = sum(
            spec["count"] for spec in entry["packaged_files"].values()
        )
        # The question a reviewer asks first: do the recipe's sources carry a licence the
        # component does not declare? Substring rather than parsing: an expression names
        # its terms, and a term absent from every declared expression is the case worth
        # surfacing. Parsing SPDX expressions to decide it would be a licence engine.
        source = recipes.get(entry["recipe"], {}).get("source_files", {})
        entry["source_licences_not_declared"] = sorted(
            expression
            for expression in source
            if expression
            and expression not in NOT_A_LICENCE
            and not any(expression in declared for declared in entry["declared"])
        )

    body = {
        "schema": SCHEMA,
        "source_sbom_digest": spdxio.sha256_file(sbom),
        "note": "File-level licence evidence, summarised. Concluding a licence is a "
        "statement about a product that a person makes; this is what they read first. "
        "The declared licence of every shipped component is in the reduced SPDX "
        "document. `recipes` is what the sources say, reached through the build's "
        "hasInput edges; `components` is what shipped says, through contains. "
        "tools/yocto/paths.recipe_of maps a component back to its recipe.",
        "custom_licences": dict(sorted(custom.items())),
        "recipes": dict(sorted(recipes.items())),
        "components": dict(sorted(components.items())),
    }
    return {
        **body,
        "content_digest": spdxio.sha256_canonical(body),
        # Outside the digested body, like the compiled-sources index: re-extraction of
        # the same SBOM must not change the digest.
        "generated_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def summarise(evidence: dict) -> dict:
    recipes = evidence["recipes"]
    components = evidence["components"]
    return {
        "recipes_with_source_licences": sum(1 for r in recipes.values() if r["source_file_count"]),
        "source_file_licences": sum(r["source_file_count"] for r in recipes.values()),
        "recipes_whose_sources_disagree": sum(
            1 for r in recipes.values() if r["distinct_source_licences"] > 1
        ),
        "components": len(components),
        "components_needing_a_conclusion": sum(
            1 for c in components.values() if c["needs_conclusion"]
        ),
        "components_with_an_undeclared_source_licence": sum(
            1 for c in components.values() if c["source_licences_not_declared"]
        ),
        "source_files_stating_NONE": sum(
            spec["count"]
            for r in recipes.values()
            for expression, spec in r["source_files"].items()
            if expression == "NONE"
        ),
        "packaged_file_licences": sum(c["packaged_file_count"] for c in components.values()),
        "custom_licences": len(evidence["custom_licences"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-sbom", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    evidence = collect(args.image_sbom)
    spdxio.write_json(args.out, evidence)
    print(args.out)
    for key, value in summarise(evidence).items():
        print(f"  {key:44} {value:>9,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

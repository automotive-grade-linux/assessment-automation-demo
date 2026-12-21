# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Normalise an image SBOM to what must be kept and what the loop needs.

Field selection follows the CISA 2026 Minimum Elements (version 2.1, 2026-07-29,
final). Retaining all of them means the reduced document is the distributable
artefact as well as the triage input, so there is no second stripped SBOM to keep
in agreement with the first.

Two outputs.

``normalized.spdx.json`` is SPDX 3.0.1 and a *reduced subset*, not a re-modelling.
Element ids are reused verbatim: a VEX statement points at an spdxId, so minting
one here breaks the join with no error. Staying in the format also keeps the
document readable by sbom-cve-check.

``normalized.index.json`` is ours: the component-scope view, the derived fields the
loop needs, and a per-element coverage report. Derived state does not belong in a
distributed document.

A licence policy check reads the same artefact, so the licence half is kept whole
at package level - the declared licence, the expression it points at, and the text
defining a ``LicenseRef-``. Only per-file licence relationships are dropped,
775,197 of 775,632 on this image. The texts have to stay: a subset is checked for
dangling references, and a ``LicenseRef-`` is a dictionary value rather than a
property, so a missing definition passes validation.

Usage:
    python -m tools.sbom.normalize --image-sbom IMAGE.spdx.json --build-id <id> \
        --out-index normalized.index.json --out-spdx normalized.spdx.json
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

from . import identifiers, sanitize, spdxio

SCHEMA = "aaa.normalized-sbom/1"

# This module authors the reduced document, so the document says so; upstream's
# CreationInfo stays on the package elements, keeping the two authorships apart.
# These four strings go into every document's CreationInfo, so changing one changes
# the bytes and the digest a registered build was frozen with.
#
# Where a build states "this component is a host tool" is producer-specific, so it is
# a default rather than a branch: a project reusing this layer passes its own pair.
# These two are Yocto's, and `sbom_cve_check/sbom/lib_spdx3.py:247` reads the same
# pair, so the two cannot disagree about what is native.
DEFAULT_NATIVE_EXTENSION = "https://rdf.openembedded.org/spdx/3.0/recipe-extension"
DEFAULT_NATIVE_FLAG = "https://rdf.openembedded.org/spdx/3.0/is-native"

PRODUCER = "assessment-automation"
TOOL_NAME = f"{PRODUCER} tools/sbom/normalize.py"
TOOL_VERSION = "0.1"
AUTHOR_NAME = f"{PRODUCER} SBOM normaliser"

# Our own ids live in a namespace of ours. Minting one here is not the thing the
# id rule forbids: that rule protects the join with the separated VEX, which
# points at package ids, and no VEX statement points at a document element.
NAMESPACE = f"urn:{PRODUCER}"

# Retained on each package. The first group is required by the minimum elements;
# the second earns its place by being needed for triage, or by being the closest
# thing available to a producer, which Yocto does not state.
KEEP_PACKAGE_FIELDS = frozenset(
    {
        "type",
        "spdxId",
        "name",                       # Component Name
        "software_packageVersion",    # Component Version
        "externalIdentifier",         # Software Identifiers
        "software_packageUrl",        # Software Identifiers (duplicated by Yocto)
        "verifiedUsing",              # Component Hash
        "suppliedBy",                 # Software Producer, when stated
        "creationInfo",               # SBOM Author, Tool Name, Timestamp
        # Provenance hints. software_sourceInfo carries the recipe filename and
        # the layer name, which is as close to a producer as Yocto gets.
        "software_homePage",
        "software_downloadLocation",
        "software_sourceInfo",
        "software_primaryPurpose",
    }
)

# Dropped from the distributable document. description and summary are prose and a
# large share of what remains once files are gone. `extension` is read into the index
# first, so `is-native` survives as a component field.
DROPPED_PACKAGE_FIELDS = ("description", "summary", "extension", "externalRef")

# Relations between components. hasInput and hasOutput look structural but point
# overwhelmingly at files; the build-to-source edges live in the compiled-sources
# index, where they are used.
KEEP_RELATIONS = frozenset({"contains", "dependsOn"})

LICENSE_RELATIONS = frozenset({"hasDeclaredLicense", "hasConcludedLicense"})

# Retained on a relationship element that travels into the distributable subset.
KEEP_RELATIONSHIP_FIELDS = frozenset(
    {"type", "spdxId", "relationshipType", "from", "to", "scope", "creationInfo"}
)

# Elements a CreationInfo names. An Agent or Tool is an element in its own right,
# so keeping the CreationInfo without them leaves a reference to nothing.
AGENT_TYPES = frozenset({"Agent", "Organization", "Person", "SoftwareAgent", "Tool"})

# Properties whose values are references to other elements. An explicit list,
# because most string-valued properties here are not references: a homepage or a
# download location is a URL that resolves to nothing in this document, and
# following it would report a defect that is not one.
REFERENCE_FIELDS = (
    "creationInfo",
    "createdBy",
    "createdUsing",
    "suppliedBy",
    "from",
    "to",
)


# The lists an element carries are sets: what a package is identified by, what a
# relationship points at. Upstream writes them in whatever order it built them, so
# two documents with the same content can differ in bytes and in digest. Each list
# is put in one order before the document is written.
#
# externalIdentifier: packageUrl first, which is where upstream already writes it,
# so the order a reader knows survives; then by type and identifier; and finally by
# the whole object, so two identifiers that differ only in a comment still have an
# order. to: by id.
IDENTIFIER_TYPE_FIRST = "packageUrl"


def _identifier_key(identifier: Any) -> tuple:
    if not isinstance(identifier, dict):
        return (2, "", str(identifier), "")
    kind = str(identifier.get("externalIdentifierType", ""))
    return (
        0 if kind == IDENTIFIER_TYPE_FIRST else 1,
        kind,
        str(identifier.get("identifier", "")),
        json.dumps(identifier, sort_keys=True, ensure_ascii=False),
    )


def _ordered_lists(element: dict) -> dict:
    """The element with its set-valued lists in the one order this module writes."""
    identifiers = element.get("externalIdentifier")
    targets = element.get("to")
    if not isinstance(identifiers, list) and not isinstance(targets, list):
        return element
    element = dict(element)
    if isinstance(identifiers, list):
        element["externalIdentifier"] = sorted(identifiers, key=_identifier_key)
    if isinstance(targets, list):
        element["to"] = sorted(targets, key=str)
    return element


# The distributable document is written in the layout Prettier 3 gives JSON by
# default, so that a reviewer who formats it in an editor changes nothing, and the
# digest of the file is the digest of what they read. The layout is written here
# rather than by running Prettier, which would add Node.js to every machine that
# normalises, the supplier's included, and would let a Prettier release change the
# bytes. Objects are always expanded, keys sorted; a list of scalars sits on one
# line when it fits in the width, otherwise one item per line. Two kinds of value
# are printed differently by Prettier and by Python - a non-integer number, and a
# list directly inside a list - and neither has been seen in this document, so
# meeting one is a stop rather than a guess.
LAYOUT_WIDTH = 80
LAYOUT_INDENT = 2


def _text_width(text: str) -> int:
    width = 0
    for character in text:
        if unicodedata.combining(character):
            continue
        width += 2 if unicodedata.east_asian_width(character) in ("W", "F") else 1
    return width


def _scalar(value: Any) -> str:
    if isinstance(value, float):
        raise ValueError(
            f"{value!r} is a non-integer number, which this layout does not print the "
            "way Prettier does; the distributable document is not expected to carry one"
        )
    return json.dumps(value, ensure_ascii=False)


def _laid_out(value: Any, indent: int, used: int, after: str) -> str:
    inner = " " * (indent + LAYOUT_INDENT)
    if isinstance(value, dict):
        if not value:
            return "{}"
        keys = sorted(value)
        lines = []
        for position, key in enumerate(keys):
            comma = "," if position < len(keys) - 1 else ""
            head = inner + _scalar(key) + ": "
            text = _laid_out(value[key], indent + LAYOUT_INDENT, _text_width(head), comma)
            lines.append(head + text + comma)
        return "{\n" + "\n".join(lines) + "\n" + " " * indent + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if any(isinstance(item, list) for item in value):
            raise ValueError(
                "a list directly inside a list, which this layout does not print the "
                "way Prettier does; the distributable document is not expected to carry one"
            )
        if not any(isinstance(item, dict) for item in value):
            flat = "[" + ", ".join(_scalar(item) for item in value) + "]"
            if used + _text_width(flat) + _text_width(after) <= LAYOUT_WIDTH:
                return flat
        lines = []
        for position, item in enumerate(value):
            comma = "," if position < len(value) - 1 else ""
            text = _laid_out(item, indent + LAYOUT_INDENT, _text_width(inner), comma)
            lines.append(inner + text + comma)
        return "[\n" + "\n".join(lines) + "\n" + " " * indent + "]"
    return _scalar(value)


def layout(document: Any) -> str:
    """The text of the distributable document, in the layout described above."""
    return _laid_out(document, 0, 0, "") + "\n"


def write_document(path: str | os.PathLike, document: Any) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(layout(document), encoding="utf-8")


def _close(elements: list[dict], available: dict[str, dict]) -> list[dict]:
    """Add every element the kept ones point at, until nothing is missing.

    SPDX 3.0.1 requires each Element to carry a creationInfo, and a CreationInfo
    to name the Agent that created it. Both live elsewhere in the graph, so a
    subset that keeps packages and drops those leaves dangling references - which
    is the first thing a validator refuses, and it refuses the whole document
    rather than the one element.
    """
    kept = {
        element.get("spdxId") or element.get("@id"): element for element in elements
    }
    pending = list(elements)
    while pending:
        element = pending.pop()
        for field in REFERENCE_FIELDS:
            for target in spdxio.as_list(element.get(field)):
                if not isinstance(target, str) or target in kept:
                    continue
                source = available.get(target)
                if source is None:
                    continue
                kept[target] = source
                pending.append(source)
    # CreationInfo first, as upstream writes it, then by type and id. Ordering is
    # fixed rather than incidental: the document is digested.
    return sorted(
        kept.values(),
        key=lambda e: (
            e.get("type") != "CreationInfo",
            e.get("type") or "",
            e.get("spdxId") or e.get("@id") or "",
        ),
    )


def _utc_z(created: str) -> str:
    r"""SPDX 3.0.1 spells a timestamp with a Z, not with an offset.

    The pattern in the schema is ``^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$``, and
    ``extracted_at`` is written by datetime.isoformat(), which produces ``+00:00``.
    Accepting both spellings of UTC and refusing anything else keeps the caller
    from having to know the difference, without quietly reinterpreting a
    timestamp that is not UTC at all.
    """
    text = created.strip()
    if text.endswith("+00:00"):
        text = text[: -len("+00:00")] + "Z"
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", text):
        raise SystemExit(
            f"--created must be a UTC timestamp SPDX accepts, as "
            f"YYYY-MM-DDTHH:MM:SSZ or the same with +00:00. Got {created!r}."
        )
    return text


def _authored(build_id: str | None, created: str, packages: list[dict]) -> list[dict]:
    """The elements that say who produced the reduced document.

    Four SBOM metadata elements are about the artefact in hand rather than about
    the build: Author, Tool Name, Tool Version and Generation Context. Carrying
    only upstream's CreationInfo left all four describing a document nobody
    receives.

    ``created`` is passed in rather than read from the clock, so the output stays
    byte-identical for the same inputs (invariant 1). The caller has a timestamp
    that means something: when the extraction happened.
    """
    root = f"{NAMESPACE}:{build_id or 'unknown'}"
    creation = f"_:aaaCreationInfo"
    agent = f"{root}/agent/normaliser"
    tool = f"{root}/tool/normalize"
    return [
        {
            "type": "CreationInfo",
            "@id": creation,
            "specVersion": "3.0.1",
            "created": _utc_z(created),
            "createdBy": [agent],
            "createdUsing": [tool],
        },
        {
            "type": "SoftwareAgent",
            "spdxId": agent,
            "creationInfo": creation,
            "name": AUTHOR_NAME,
        },
        {
            "type": "Tool",
            "spdxId": tool,
            "creationInfo": creation,
            "name": TOOL_NAME,
            # SPDX 3.0.1's Tool is a Core class with no version property, so the
            # version goes in an identifier rather than into the display name.
            # Yocto puts it in the name ("oe-spdx-creator 1.0"), which leaves a
            # consumer parsing prose to answer SBOM Tool Version.
            "externalIdentifier": [
                {
                    "type": "ExternalIdentifier",
                    "externalIdentifierType": "packageUrl",
                    "identifier": f"pkg:generic/{PRODUCER}@{TOOL_VERSION}",
                }
            ],
        },
        {
            "type": "software_Sbom",
            "spdxId": f"{root}/sbom/1",
            "creationInfo": creation,
            # SPDX's own field for what the 2026 elements call SBOM Generation
            # Context. "build" because the data was produced during the build.
            "software_sbomType": ["build"],
            # SBOM Version. SPDX 3.0.1 has no dedicated field, and the element
            # accepts a serial number or a semantic version from the author.
            "name": f"aaa normalized SBOM for {build_id or 'unknown'}, version 1",
            "rootElement": sorted(
                element["spdxId"] for element in packages if element.get("spdxId")
            ),
        },
    ]


def validate(spdx: dict, source_ids: set[str], coverage: dict, known: list) -> list[str]:
    """Check what the reduced document claims about itself.

    A subset that breaks any of these is still writable, digestible and
    registrable, and reads as SPDX until something tries to resolve it. So the
    claims are checked here rather than left to the module docstring.
    """
    problems: list[str] = []
    graph = spdx["@graph"]
    ids = {
        element.get("spdxId") or element.get("@id")
        for element in graph
        if element.get("spdxId") or element.get("@id")
    }

    # 1. Every reference resolves inside the document. A VEX statement joins on an
    #    spdxId; a reference to an element that is not here cannot be followed.
    dangling: collections.Counter = collections.Counter()
    for element in graph:
        for field in REFERENCE_FIELDS:
            for target in spdxio.as_list(element.get(field)):
                if isinstance(target, str) and target not in ids:
                    dangling[f"{element.get('type')}.{field}"] += 1
    for where, count in sorted(dangling.items()):
        problems.append(f"{count} unresolved reference(s) in {where}")

    # 2. Every Element carries creationInfo. CreationInfo is not an Element and
    #    does not carry one.
    missing = collections.Counter(
        element.get("type")
        for element in graph
        if element.get("type") != "CreationInfo" and not element.get("creationInfo")
    )
    for kind, count in sorted(missing.items()):
        problems.append(f"{count} {kind} element(s) without creationInfo")

    # 3. Ids are reused verbatim. Minting a package or relationship id here breaks
    #    the join with the separated VEX and nothing would report it. Ids we author
    #    stay in our own namespace.
    minted = sorted(ids - source_ids)
    ours = [i for i in minted if i.startswith(NAMESPACE) or i == "_:aaaCreationInfo"]
    foreign = [i for i in minted if i not in set(ours)]
    if foreign:
        problems.append(
            f"{len(foreign)} id(s) neither from the source document nor authored "
            f"here, first: {foreign[0]}"
        )
    joinable = {"software_Package", "Relationship", "LifecycleScopedRelationship"}
    for element in graph:
        identity = element.get("spdxId") or element.get("@id")
        if element.get("type") in joinable and identity in set(ours):
            problems.append(
                f"{element.get('type')} {identity} was minted here; a VEX "
                "statement points at these by id"
            )

    # 4. Every minimum element is either complete or declared a known unknown.
    #    Partial coverage that is neither is the case the distributable claim
    #    depends on, and it is the one nobody looks at.
    declared = {entry["element"] for entry in known}
    for element, detail in coverage.items():
        if not detail.get("of"):
            continue
        if detail["present"] < detail["of"] and element not in declared:
            problems.append(
                f"minimum element {element} is {detail['present']}/{detail['of']} "
                "and is not declared a known unknown"
            )
    return problems


def _identifiers(element: dict) -> tuple[list[str], list[str]]:
    purls, cpes = [], []
    for identifier in element.get("externalIdentifier", []) or []:
        kind = identifier.get("externalIdentifierType")
        value = identifier.get("identifier")
        if not value:
            continue
        if kind == "packageUrl":
            purls.append(value)
        elif kind == "cpe23":
            cpes.append(value)
    direct = element.get("software_packageUrl")
    if direct:
        purls.append(direct)
    return sorted(set(purls)), sorted(set(cpes))


def _is_native(
    element: dict,
    extension_type: str = DEFAULT_NATIVE_EXTENSION,
    flag: str = DEFAULT_NATIVE_FLAG,
) -> bool:
    """Whether an extension on this element says the component is a build-host tool.

    Only the recipe element carries it, so a component is native when any of its elements
    says so. Absence is not native rather than unknown, because the producer writes the
    extension only when the answer is yes - which is also how `sbom-cve-check` reads it.
    """
    for extension in element.get("extension") or []:
        if not isinstance(extension, dict):
            continue
        if extension.get("type") == extension_type:
            return bool(extension.get(flag))
    return False


def _usable(purls: list[str], cpes: list[str]) -> bool:
    """Whether any identifier here can reach an advisory database.

    The rule itself is in `identifiers.py`, because `aaa/registry.py` needs the same
    answer after it applies approved identifiers, and one rule with two copies has two
    answers.
    """
    return identifiers.has_usable_identifier(purls, cpes)


def normalise(
    image_sbom: str, build_id: str | None, created: str
) -> tuple[dict, dict]:
    components: dict[str, dict] = {}
    package_elements: list[dict] = []
    package_ids: set[str] = set()
    creation_infos: dict[str, dict] = {}
    license_expressions: dict[str, dict] = {}
    license_texts: dict[str, dict] = {}
    license_relations: list[dict] = []
    file_ids: set[str] = set()
    dependency_elements: list[dict] = []
    agents: dict[str, dict] = {}
    file_counts: collections.Counter = collections.Counter()
    relations: list[dict] = []
    dropped: collections.Counter = collections.Counter()
    repairs: collections.Counter = collections.Counter()
    seen_licenses: set[str] = set()

    # First pass: the ids of packages and files, and nothing else. A licence
    # relationship can precede the element it describes, so every origin has to be
    # known before the second pass reads the first relationship. Holding the
    # relationships until the end instead costs memory in proportion to them, and
    # an image SBOM carries hundreds of thousands. The repair runs here with state
    # of its own, so the ids are spelled as the second pass will see them and the
    # counts in the index are those of the second pass alone.
    first_pass_seen: set[str] = set()
    first_pass_repairs: collections.Counter = collections.Counter()
    for element in spdxio.graph(image_sbom):
        element = sanitize.repair(element, first_pass_seen, first_pass_repairs)
        if element is None:
            continue
        kind = element.get("type")
        if kind == "software_Package" and element.get("spdxId") and element.get("name"):
            package_ids.add(element["spdxId"])
        elif kind == "software_File" and element.get("spdxId"):
            file_ids.add(element["spdxId"])

    for element in spdxio.graph(image_sbom):
        # Read before the repair, which drops the recipe extension carrying
        # `is-native` so tools-java will read the document. The fact survives as a
        # field on the component.
        native = _is_native(element)
        # Repaired on the way in, so the reduced document is not a faithful copy
        # of an invalid one. Every repair is counted into the index; see
        # tools/sbom/sanitize.py for what each one is and why it is a repair.
        element = sanitize.repair(element, seen_licenses, repairs)
        if element is None:
            continue
        kind = element.get("type")

        if kind == "software_Package":
            spdx_id = element.get("spdxId")
            name = element.get("name")
            if not spdx_id or not name:
                continue
            purls, cpes = _identifiers(element)
            entry = components.setdefault(
                name,
                {
                    "versions": set(),
                    "purposes": set(),
                    "purls": set(),
                    "cpes": set(),
                    "elements": [],
                    "has_hash": False,
                    "supplied_by": None,
                    "producer_hints": set(),
                    "is_native": False,
                },
            )
            if element.get("software_packageVersion"):
                entry["versions"].add(element["software_packageVersion"])
            if element.get("software_primaryPurpose"):
                entry["purposes"].add(element["software_primaryPurpose"])
            entry["purls"].update(purls)
            entry["cpes"].update(cpes)
            entry["elements"].append(spdx_id)
            if element.get("verifiedUsing"):
                entry["has_hash"] = True
            if element.get("suppliedBy"):
                entry["supplied_by"] = str(element["suppliedBy"])
            for hint in ("suppliedBy", "software_homePage"):
                if element.get(hint):
                    entry["producer_hints"].add(str(element[hint]))
            if native:
                entry["is_native"] = True
            for field in DROPPED_PACKAGE_FIELDS:
                if field in element:
                    dropped[f"package_field/{field}"] += 1

            package_elements.append(
                {
                    key: value
                    for key, value in element.items()
                    if key in KEEP_PACKAGE_FIELDS
                }
            )

        elif kind == "CreationInfo":
            spdx_id = element.get("@id") or element.get("spdxId")
            if spdx_id:
                creation_infos[spdx_id] = element

        elif kind == "simplelicensing_LicenseExpression":
            spdx_id = element.get("spdxId") or element.get("@id")
            if spdx_id:
                license_expressions[spdx_id] = element

        elif kind == "simplelicensing_SimpleLicensingText":
            # A `LicenseRef-` names a licence that is not on the SPDX list, and its
            # text lives here. Without it the expression cannot be resolved, and the
            # reduced document is a licence policy check's input as well as triage's.
            spdx_id = element.get("spdxId") or element.get("@id")
            if spdx_id:
                license_texts[spdx_id] = element

        elif kind in AGENT_TYPES:
            spdx_id = element.get("spdxId") or element.get("@id")
            if spdx_id:
                agents[spdx_id] = element

        elif kind == "software_File":
            dropped["software_File"] += 1

        elif kind and kind.startswith("security_"):
            # Status has its own lifecycle: re-derived on every assessment run,
            # so it must not be welded into a document that never changes.
            dropped[kind] += 1

        elif kind in ("Relationship", "LifecycleScopedRelationship"):
            relation = element.get("relationshipType")
            origin = element.get("from")
            targets = element.get("to") or []

            if relation in LICENSE_RELATIONS:
                # Component License is a minimum element, but the overwhelming
                # majority of these relationships are per-file. Keep the ones that
                # describe a package. An origin that is neither a package nor a
                # file is counted apart from the files: folding it into them is how
                # a package's declaration went missing unnoticed.
                if origin in package_ids:
                    license_relations.append(element)
                elif origin in file_ids:
                    dropped[f"relationship/{relation}(file)"] += 1
                else:
                    dropped[f"relationship/{relation}(unclassified)"] += 1
                continue

            if relation not in KEEP_RELATIONS:
                dropped[f"relationship/{relation}"] += 1
                continue

            if relation == "contains":
                file_counts[spdxio.element_name(origin or "")] += len(targets)
                continue

            # Kept as upstream's own element rather than re-derived: Dependency
            # Relationship is a minimum element, and upstream's id and creationInfo
            # say who asserted the edge.
            dependency_elements.append(
                {
                    key: value
                    for key, value in element.items()
                    if key in KEEP_RELATIONSHIP_FIELDS
                }
            )
            for target in targets:
                relations.append(
                    {
                        "from": spdxio.element_name(origin or ""),
                        "to": spdxio.element_name(target),
                        "type": relation,
                    }
                )
        elif kind:
            dropped[kind] += 1

    licensed = {relation.get("from") for relation in license_relations}

    ordered: list[dict] = []
    for name in sorted(components):
        entry = components[name]
        purls = sorted(entry["purls"])
        cpes = sorted(entry["cpes"])
        ordered.append(
            {
                "name": name,
                "versions": sorted(entry["versions"]),
                "purposes": sorted(entry["purposes"]),
                "purls": purls,
                "cpes": cpes,
                "identifier_candidates": len(purls) + len(cpes),
                "has_usable_identifier": _usable(purls, cpes),
                "has_hash": entry["has_hash"],
                # False and unknown are the same value here, and that is the document's
                # doing: oe-core writes the extension only when the recipe is native, so
                # absence is a target recipe. `sbom-cve-check` reads it the same way.
                "is_native": entry["is_native"],
                "supplied_by": entry["supplied_by"] or None,
                "has_license": any(e in licensed for e in entry["elements"]),
                # A hint, and named as one: the element wants the original project
                # or maintaining organisation, and turning a homepage or a layer name
                # into one would be inference.
                "producer_hint": sorted(entry["producer_hints"]) or None,
                # Detail is not gone, only elsewhere. This is what a Skill quotes
                # when it asks the broker for a file list.
                "deferred": {
                    "elements": sorted(entry["elements"]),
                    "file_count": file_counts.get(name, 0),
                },
            }
        )

    known = set(components)
    unique_relations = sorted(
        {
            (r["from"], r["to"], r["type"])
            for r in relations
            if r["from"] in known and r["to"] in known and r["from"] != r["to"]
        }
    )

    # The criterion is one thing: did it install into the image. A recipient should
    # be able to conclude a vulnerability does not affect them if the SBOM does not
    # list the component, so a host compiler that never shipped must not appear.
    # -native and -cross carry no install purpose, so this covers them too and no
    # name-suffix rule is needed.
    shipped = [c for c in ordered if "install" in c["purposes"]]
    build_only = [
        c
        for c in ordered
        if "install" not in c["purposes"] and set(c["purposes"]) - {"source"}
    ]
    archives = [c for c in ordered if not set(c["purposes"]) - {"source"}]
    product = shipped
    total = len(product)
    timestamps = sorted(
        {
            info.get("created")
            for info in creation_infos.values()
            if info.get("created")
        }
    )
    # Named as the 2026 document names them. The 2021 NTIA names (Supplier Name,
    # Other Identifiers, Timestamp, Known Unknowns) are not the current ones, and
    # counting ten elements against a list of seventeen looked like conformance.
    coverage = {
        # --- SBOM metadata (9 elements) ---
        #
        # Denominator 1: these are statements about one document, not about the 161
        # CreationInfo records Yocto merged into it.
        "sbom_author": {
            "present": 1,
            "of": 1,
            "value": AUTHOR_NAME,
            "note": "The author of this document is this tool. Upstream's "
            f"CreationInfo records ({len(creation_infos)} of them) stay on the "
            "package elements, so who stated the component data and who reduced "
            "it remain distinguishable.",
        },
        "sbom_author_signature": {
            "present": 0,
            "of": 1,
            "note": "Nothing here signs. A signing key belongs to whoever "
            "publishes the document, which this repository does not do.",
        },
        "sbom_data_format_name": {"present": 1, "of": 1, "value": "SPDX"},
        "sbom_data_format_version": {"present": 1, "of": 1, "value": "3.0.1"},
        "sbom_generation_context": {
            "present": 1,
            "of": 1,
            "value": "build",
            "note": "Carried in the document as software_sbomType, which is "
            "SPDX's own field for it.",
        },
        "sbom_timestamp": {
            "present": 1,
            "of": 1,
            "note": "The authored CreationInfo carries the extraction time. "
            "Upstream's own timestamps are source dates fixed by reproducible "
            f"builds ({len(creation_infos)} records, values from "
            f"{timestamps[0] if timestamps else 'none'}), which is not what the "
            "element asks for and is why it is not read as one.",
        },
        "sbom_tool_name": {"present": 1, "of": 1, "value": TOOL_NAME},
        "sbom_tool_version": {
            "present": 1,
            "of": 1,
            "value": TOOL_VERSION,
            "note": "SPDX 3.0.1's Tool class has no version property, so it is "
            "carried as a packageUrl identifier on the Tool element. Putting it "
            "in the name, as upstream does, leaves it unparseable.",
        },
        "sbom_version": {
            "present": 1,
            "of": 1,
            "value": "1",
            "note": "SPDX 3.0.1 has no dedicated field. The element accepts a "
            "serial number or a semantic version stated by the author, and it is "
            "carried in the name of the software_Sbom element.",
        },
        # --- component data (8 elements) ---
        "component_name": {"present": total, "of": total},
        "component_version": {
            "present": sum(1 for c in product if c["versions"]),
            "of": total,
        },
        "component_identifiers": {
            "present": sum(1 for c in product if c["identifier_candidates"]),
            "of": total,
            "usable": sum(1 for c in product if c["has_usable_identifier"]),
            "note": "present is not usable. An identifier that reaches no "
            "advisory database satisfies the element and answers nothing.",
        },
        "component_hash_value": {
            "present": sum(1 for c in product if c["has_hash"]),
            "of": total,
        },
        "component_hash_algorithm": {
            "present": sum(1 for c in product if c["has_hash"]),
            "of": total,
            "note": "Value and algorithm are two elements. Yocto records both or "
            "neither, so they move together here - which is a property of this "
            "producer and not of the requirement.",
        },
        "component_license": {
            "present": sum(1 for c in product if c["has_license"]),
            "of": total,
        },
        "component_producer": {
            # suppliedBy means the entity supplying the build's artefacts, which is
            # the distributor. The 2026 element asks for the original project or
            # maintaining organisation instead, and nothing in the SBOM carries that,
            # so this is zero and every component is declared of unknown provenance.
            "present": sum(1 for c in product if c.get("supplied_by")),
            "of": total,
            "hints_available": sum(1 for c in product if c["producer_hint"]),
            "note": "A homepage or a recipe layer is a hint a person could "
            "follow, not the entity name the element asks for. Counting hints "
            "here read as 421 of 435 satisfied when the answer is none.",
        },
        "component_dependency_relationship": {
            "present": len(unique_relations),
            "of": None,
        },
    }

    # Explicitly Identifying Unknown Information, which replaced Known Unknowns and
    # requires saying which is true: unknown to the author, or withheld by the
    # author. Everything below is the first case.
    known_unknowns = []
    for element, declaration in (
        (
            "sbom_author_signature",
            "unknown to the recipient: this document is unsigned, and a key "
            "belongs to whoever publishes it",
        ),
        (
            "component_producer",
            "unknown provenance: the SBOM names no original project or "
            "maintaining organisation, and the homepage hint is not one",
        ),
        ("component_hash_value", "unknown to the author: not stated per package"),
        ("component_hash_algorithm", "unknown to the author: no value to describe"),
        ("component_license", "unknown to the author: not stated"),
    ):
        entry = coverage[element]
        of = entry.get("of")
        if of is None:
            continue
        missing = of - entry["present"]
        if missing:
            known_unknowns.append(
                {
                    "element": element,
                    "components": missing,
                    "of": of,
                    "declaration": declaration,
                    "withheld": False,
                }
            )

    body = {
        "schema": SCHEMA,
        "build_id": build_id,
        # The document's own title, written into a registered artefact. Prose elsewhere
        # says "CISA 2026 Minimum Elements"; respelling it here moves every digest.
        "selection_criterion": "2026 Minimum Elements for a Software Bill of "
        "Materials (CISA/NSA/FBI and international partners, 2026-07-29)",
        "source": {
            "artefact": os.path.basename(image_sbom),
            "sha256": spdxio.sha256_file(image_sbom),
            "note": "Detail removed here is retrievable from this artefact by "
            "digest through tools/aaa/broker.py, which records the request.",
        },
        # Not derivable from the artefact: the SBOM was produced during the
        # build, and only the extraction record knows that.
        "sbom_generation_context": "during_build",
        "components": ordered,
        "component_counts": {
            "shipped": len(shipped),
            "build_only": len(build_only),
            "fetched_source_archives": len(archives),
            "note": "Coverage is computed over components that installed into "
            "the image. Build-only components - host tools, cross compilers, "
            "recipe-level elements with no packaged output - are retained in this "
            "index because a CVE in a build tool is a real question, but they are "
            "not part of the delivered product and do not belong in a "
            "distribution SBOM.",
        },
        "relations": [{"from": a, "to": b, "type": t} for a, b, t in unique_relations],
        "minimum_element_coverage": coverage,
        "known_unknowns": known_unknowns,
        "dropped": dict(dropped.most_common()),
        # What had to be repaired to get a document a validator will read. Recorded
        # rather than applied quietly: these are upstream defects, and a count that
        # stops being zero is the signal to report the next one.
        "upstream_repairs": dict(sorted(repairs.items())),
    }
    index = {
        **body,
        "content_digest": spdxio.sha256_canonical(body),
        "normalised_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }

    # The distributable subset is what shipped. Build-only elements stay in the
    # index for assessment and out of the artefact a customer receives.
    shipped_ids = {
        element for component in shipped for element in component["deferred"]["elements"]
    }
    package_elements = [
        element for element in package_elements if element.get("spdxId") in shipped_ids
    ]
    license_relations = [
        relation for relation in license_relations if relation.get("from") in shipped_ids
    ]
    # Reduced to the subset, endpoint by endpoint: an edge to a build-only package
    # is an edge to an element this document does not contain.
    dependency_elements = [
        {**relation, "to": [t for t in relation.get("to") or [] if t in shipped_ids]}
        for relation in dependency_elements
        if relation.get("from") in shipped_ids
    ]
    dependency_elements = [
        relation for relation in dependency_elements if relation["to"]
    ]

    kept_expressions = {
        target for relation in license_relations for target in relation.get("to") or []
    }
    # `customIdToUri` is a dictionary, not one of REFERENCE_FIELDS, so the closure below
    # cannot see it, and a validator cannot either, which is why this had to be found by
    # reading the licence rather than by a check failing.
    kept_texts = {
        entry.get("value")
        for key in kept_expressions
        if key in license_expressions
        for entry in license_expressions[key].get("simplelicensing_customIdToUri") or []
        if entry.get("value") in license_texts
    }
    graph: list[dict] = [
        *package_elements,
        *license_relations,
        *(
            license_expressions[key]
            for key in sorted(kept_expressions)
            if key in license_expressions
        ),
        *(license_texts[key] for key in sorted(kept_texts)),
        *dependency_elements,
    ]
    graph.extend(_authored(build_id, created, package_elements))
    graph = [_ordered_lists(element) for element in _close(graph, {**creation_infos, **agents})]

    spdx = {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": graph,
    }

    source_ids = (
        package_ids
        | set(creation_infos)
        | set(license_expressions)
        | set(license_texts)
        | set(agents)
        | {
            relation.get("spdxId")
            for relation in license_relations + dependency_elements
            if relation.get("spdxId")
        }
    )
    problems = validate(spdx, source_ids, coverage, known_unknowns)
    if problems:
        raise ValueError(
            "the reduced document does not satisfy what it claims:\n  "
            + "\n  ".join(problems)
        )
    return index, spdx


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-sbom", required=True)
    parser.add_argument("--build-id")
    parser.add_argument(
        "--created",
        required=True,
        help="RFC 3339 timestamp for the document this tool authors. Passed in "
        "rather than read from the clock so the output is byte-identical for the "
        "same inputs; extraction.json's extracted_at is the value that means "
        "something.",
    )
    parser.add_argument(
        "--out-index", required=True, help="component-scope view, ours, not shipped"
    )
    parser.add_argument(
        "--out-spdx", required=True, help="SPDX 3.0.1 reduced subset, distributable"
    )
    args = parser.parse_args(argv)

    index, spdx = normalise(args.image_sbom, args.build_id, args.created)
    spdxio.write_json(args.out_index, index)
    write_document(args.out_spdx, spdx)

    # A warning and not a failure: the relationship is dropped, so the component it
    # names reads as having no declared licence, which the coverage report already
    # declares as unknown. The count is what says the input changed shape.
    for key, count in index["dropped"].items():
        if key.startswith("relationship/") and key.endswith("(unclassified)"):
            print(
                f"warning: {count} licence relationship(s) whose origin is neither a "
                f"package nor a file were dropped; counted in dropped[{key!r}]",
                file=sys.stderr,
            )

    before = os.path.getsize(args.image_sbom)
    index_size = os.path.getsize(args.out_index)
    spdx_size = os.path.getsize(args.out_spdx)

    counts = index["component_counts"]
    print(
        f"components={len(index['components'])} "
        f"(shipped {counts['shipped']}, build-only {counts['build_only']}, "
        f"source archives {counts['fetched_source_archives']}) "
        f"relations={len(index['relations'])}"
    )
    print(
        f"  size {before / 1e6:.1f}MB -> index {index_size / 1e3:.0f}KB "
        f"+ spdx {spdx_size / 1e3:.0f}KB "
        f"({(index_size + spdx_size) / before:.2%})"
    )
    print("\n  2026 minimum element coverage, over shipped components:")
    for element, detail in index["minimum_element_coverage"].items():
        of = detail["of"]
        share = f"{detail['present']}/{of}" if of else str(detail["present"])
        pct = f" ({detail['present'] / of:.0%})" if of else ""
        extra = (
            f"   usable: {detail['usable']}" if "usable" in detail else ""
        )
        print(f"    {element:26s} {share:>10s}{pct}{extra}")
    if index["known_unknowns"]:
        print("\n  to be declared as known unknowns:")
        for unknown in index["known_unknowns"]:
            print(
                f"    {unknown['element']:26s} {unknown['components']:4d}"
                f"/{unknown['of']}  -> {unknown['declaration']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

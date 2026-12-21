# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Classify every CVE candidate by the kind of statement upstream made.

Three entry states, because they are three different kinds of claim and mixing
them is what makes the judgement boundary impossible to draw:

  asserted    Patched or Ignored. A statement with a reason class behind it.
  residual    Unpatched. The version fell in range and nobody wrote a status.
              Not a finding about the software; a work queue.
  unassessed  The component never matched anything, usually because it carries
              no usable identifier. Invisible to every layer above.

For asserted records we also determine *who* made the statement. A reason
written into a recipe by a maintainer and a reason computed by the tool from a
source list are both reported as ``Ignored``, but only the second one can be
wrong because its input was incomplete.

Usage:
    python -m tools.yocto.partition --cve-sbom X.sbom-cve-check.spdx.json \
        --recipe-vex X.vex.json --image-sbom X.spdx.json \
        --run-id <id> --out runs/<id>/assessments.jsonl
"""

from __future__ import annotations

import argparse
import collections
import json
import re

from ..sbom import normalize, spdxio
from . import paths

SCHEMA = "aaa.assessment/1"

# The three kinds of claim a CVE candidate arrives as. Declared for the vocabulary
# reference, and because three states with one name each is the whole partition.
ENTRY_STATES = ("asserted", "residual", "unassessed")

_CVE = re.compile(r"CVE-\d{4}-\d+")

STATUS_BY_TYPE = {
    "security_VexFixedVulnAssessmentRelationship": "Patched",
    "security_VexNotAffectedVulnAssessmentRelationship": "Ignored",
    "security_VexAffectedVulnAssessmentRelationship": "Unpatched",
    "security_VexUnderInvestigationVulnAssessmentRelationship": "UnderInvestigation",
}

ENTRY_STATE = {
    "Patched": "asserted",
    "Ignored": "asserted",
    "Unpatched": "residual",
    "UnderInvestigation": "residual",
}


def _reason_class(status_notes: str | None) -> str:
    return (status_notes or "").split(":", 1)[0].strip()


def _recipe_declared(recipe_vex: str) -> set[tuple[str, str]]:
    """(component, cve) pairs whose status came from the recipe.

    ``vex.json`` is produced by vex.bbclass from CVE_STATUS and detected patch
    files, and holds only Patched and Ignored. Anything present here was
    declared; anything absent was computed by the analysis tool. That is an
    inference from how the two artefacts are generated, and it is recorded in
    each output record as ``derived_by`` so a reviewer can see the basis.
    """
    declared: set[tuple[str, str]] = set()
    document = spdxio.read_json(recipe_vex)
    for package in document.get("package", []):
        name = package.get("name")
        for issue in package.get("issue", []):
            cve = issue.get("id")
            if name and cve:
                declared.add((name, cve))
    return declared


def _image_components(image_sbom: str) -> dict[str, dict]:
    """Component identifier inventory from the image SBOM."""
    components: dict[str, dict] = {}
    for element in spdxio.graph(image_sbom):
        if element.get("type") != "software_Package":
            continue
        name = element.get("name")
        if not name:
            continue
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
        entry = components.setdefault(
            name,
            {
                "purls": set(),
                "cpes": set(),
                "purposes": set(),
                "recipe": paths.recipe_of(element.get("spdxId") or ""),
                "is_native": False,
            },
        )
        entry["purls"].update(purls)
        entry["cpes"].update(cpes)
        # Read from the raw element here, because this path reads the image SBOM directly
        # and normalise is not in it. Same extension, same reading as normalize.py and as
        # sbom-cve-check: one fact, one interpretation.
        for extension in element.get("extension") or []:
            if (
                isinstance(extension, dict)
                and extension.get("type") == normalize.DEFAULT_NATIVE_EXTENSION
                and extension.get(normalize.DEFAULT_NATIVE_FLAG)
            ):
                entry["is_native"] = True
        purpose = element.get("software_primaryPurpose")
        if purpose:
            entry["purposes"].add(purpose)
    return components


def _usable_identifier(entry: dict) -> bool:
    """Whether anything here can actually reach a vulnerability database.

    ``pkg:yocto`` is a registered purl type with no advisory feed behind it, and
    a CPE whose vendor is a wildcard matches by luck. Neither counts.
    """
    for purl in entry["purls"]:
        if not purl.startswith("pkg:yocto/"):
            return True
    for cpe in entry["cpes"]:
        parts = cpe.split(":")
        if len(parts) > 3 and parts[3] not in ("*", "", "-"):
            return True
    return False


# Status strings as they appear in the lightweight sbom-cve-check output, which
# is the same vocabulary the SPDX relationships encode.
_YOCTO_STATUS = {"Patched", "Ignored", "Unpatched", "UnderInvestigation"}

# Reason class to justification, as upstream maps it in cve-check-map.conf. Only
# two classes have one, which is why the lightweight artefact loses nothing that
# cannot be recovered.
_JUSTIFICATION = {
    "not-applicable-config": "vulnerableCodeNotPresent",
    "not-applicable-platform": "vulnerableCodeNotPresent",
}


def _from_yocto_json(path: str, declared, run_id: str) -> tuple[list[dict], set[str]]:
    """Read the lightweight sbom-cve-check output rather than the SPDX form.

    The SPDX assessment SBOM is over a gigabyte and is registered by digest only,
    so requiring it here would mean retrieving a gigabyte to start an assessment -
    against the whole point of a small evidence surface. The 25 MB yocto.json
    travels with the registration and carries status, reason class, link and
    patch file per issue, which is everything the partition needs.

    What it does not carry is the justification type, and that is recoverable:
    upstream maps only two reason classes to one.
    """
    document = spdxio.read_json(path)
    records: list[dict] = []
    seen: set[str] = set()
    for package in document.get("package", []) or []:
        component = package.get("name")
        if not component:
            continue
        seen.add(component)
        for issue in package.get("issue", []) or []:
            status = issue.get("status")
            cve = issue.get("id")
            if status not in _YOCTO_STATUS or not cve:
                continue
            notes = issue.get("detail")
            reason = _reason_class(notes)
            asserted = ENTRY_STATE[status] == "asserted"
            records.append(
                {
                    "schema": SCHEMA,
                    "run_id": run_id,
                    "cve": cve,
                    "component": {"name": component, "element": None},
                    "entry_state": ENTRY_STATE[status],
                    "upstream": {
                        "status": status,
                        "status_notes": notes,
                        "reason_class": reason,
                        "justification": _JUSTIFICATION.get(reason),
                        "action_statement": issue.get("description"),
                        "impact_statement": None,
                        "derived_by": (
                            ("recipe" if (component, cve) in declared else "tool")
                            if asserted
                            else "tool"
                        ),
                    },
                    "checks": [],
                    "gate": None,
                    "proposal": None,
                    "decision": {"by": None, "approved": None},
                }
            )
    return records, seen


def partition(
    cve_sbom: str, recipe_vex: str, image_sbom: str | None, run_id: str
) -> list[dict]:
    declared = _recipe_declared(recipe_vex)
    records: list[dict] = []
    seen_components: set[str] = set()

    for element in spdxio.graph(cve_sbom):
        status = STATUS_BY_TYPE.get(element.get("type", ""))
        if status is None:
            continue
        match = _CVE.search(element.get("from", "") or "")
        if not match:
            continue
        cve = match.group(0)
        notes = element.get("security_statusNotes")
        reason = _reason_class(notes)

        for target in element.get("to", []) or []:
            component = spdxio.element_name(target)
            seen_components.add(component)
            asserted = ENTRY_STATE[status] == "asserted"
            derived_by = (
                ("recipe" if (component, cve) in declared else "tool")
                if asserted
                else "tool"
            )
            records.append(
                {
                    "schema": SCHEMA,
                    "run_id": run_id,
                    "cve": cve,
                    "component": {"name": component, "element": target},
                    "entry_state": ENTRY_STATE[status],
                    "upstream": {
                        "status": status,
                        "status_notes": notes,
                        "reason_class": reason,
                        "justification": element.get("security_justificationType"),
                        "action_statement": element.get("security_actionStatement"),
                        "impact_statement": element.get("security_impactStatement"),
                        "derived_by": derived_by,
                    },
                    "checks": [],
                    "gate": None,
                    "proposal": None,
                    "decision": {"by": None, "approved": None},
                }
            )

    if image_sbom:
        records.extend(
            _unassessed(_image_components(image_sbom), seen_components, run_id)
        )

    records.sort(
        key=lambda r: (r["entry_state"], r["component"]["name"], r["cve"] or "")
    )
    return records


# What a record's scope can be. `native` is a host tool or a cross compiler: it is in the
# SBOM, it can carry a CVE, and it is not in the product. The two are separate questions,
# so the scope is recorded rather than used to delete a record: a triage that silently
# held 206 fewer records could not answer why.
PRODUCT_SCOPE = ("in_product", "native")


def stamp_product_scope(records: list[dict], inventory: dict[str, dict] | None) -> None:
    """Record whether each component is in the product, from the SBOM's own flag.

    Two different questions. "Does this component carry a CVE" is upstream's, asked of
    every recipe a build used. "Is this component in the product" is the recipient's, and
    a host tool or a cross compiler is not, whatever its CVEs say. Triage for a product's
    vulnerability response wants the second.

    The flag comes from the recipe extension oe-core writes, carried into the index by
    `tools/sbom/normalize.py`, which is the same field `sbom-cve-check` reads. The name
    suffix is not used and would have been wrong twice on the reference build:
    `libtool-cross` is not marked native by the document, and `perl-cross-1.6.4.tar.gz` is
    a fetched archive rather than a recipe at all.

    Without an inventory the scope is unknown rather than in_product, because a record
    silently treated as shippable is the direction that loses a finding.

    The join falls back to the element id's recipe, because the two SPDX artefacts spell
    the same recipe differently: the assessment SBOM calls it `glib-2_0` and the image
    SBOM `glib-2.0`. Matching on the name alone left 71 records unscoped.
    `paths.recipe_of` reads the id's namespace, which carries the dotted spelling, rather
    than guessing a character substitution.
    """
    for record in records:
        component = record["component"]
        entry = (inventory or {}).get(component["name"])
        if entry is None and component.get("element"):
            recipe = paths.recipe_of(component["element"])
            if recipe:
                entry = (inventory or {}).get(recipe)
        if entry is None:
            record["product_scope"] = None
            continue
        record["product_scope"] = "native" if entry.get("is_native") else "in_product"


def _index_components(normalized_index: str) -> dict[str, dict]:
    """The same inventory, from the artefact that travels with a registration.

    The image SBOM is a gigabyte and is recorded by digest rather than copied, so
    a run weeks later does not have it. The normalised index does travel and holds
    what this pass needs, which is the difference between asking "did anything
    look at this component" and not asking.
    """
    index = spdxio.read_json(normalized_index)
    inventory = {}
    for component in index["components"]:
        recipe = None
        for element in component.get("deferred", {}).get("elements") or []:
            recipe = paths.recipe_of(element)
            if recipe:
                break
        inventory[component["name"]] = {
            "purls": set(component.get("purls") or []),
            "cpes": set(component.get("cpes") or []),
            "purposes": set(component.get("purposes") or []),
            "recipe": recipe,
            "is_native": bool(component.get("is_native")),
        }
    return inventory


def _inventory(args) -> dict[str, dict] | None:
    """The component inventory, or nothing if neither source was given."""
    if args.normalized_index:
        return _index_components(args.normalized_index)
    if args.image_sbom:
        return _image_components(args.image_sbom)
    return None


def _unassessed(inventory: dict[str, dict], seen: set[str], run_id: str) -> list[dict]:
    """Components with no vulnerability statement of any kind.

    Usually because no identifier could reach a database, which makes silence
    here the opposite of safety.

    Restricted to what installed into the image. A host tool that never shipped
    carries no risk to a recipient, and counting it here would bury the components
    that do.
    """
    out: list[dict] = []
    for name, entry in sorted(inventory.items()):
        if "install" not in entry["purposes"]:
            continue
        # Upstream assesses recipes, and a recipe ships packages under other
        # names. Comparing package names against them reports openssl's libcrypto3
        # as unassessed while openssl was assessed, which buries the components
        # nothing looked at under the ones that were.
        if name in seen or (entry.get("recipe") or name) in seen:
            continue
        out.append(
                {
                    "schema": SCHEMA,
                    "run_id": run_id,
                    "cve": None,
                    "component": {
                        "name": name,
                        "element": None,
                        "purls": sorted(entry["purls"]),
                        "cpes": sorted(entry["cpes"]),
                    },
                    "entry_state": "unassessed",
                    "upstream": {
                        "status": None,
                        "reason": "no vulnerability statement of any kind",
                        "usable_identifier": _usable_identifier(entry),
                    },
                    "checks": [],
                    "gate": None,
                    "proposal": None,
                "decision": {"by": None, "approved": None},
            }
        )
    return out


def summarise(records: list[dict], inventory_read: bool = True) -> dict:
    by_state: collections.Counter = collections.Counter()
    by_status: collections.Counter = collections.Counter()
    tool_derived_not_affected: collections.Counter = collections.Counter()
    no_identifier = 0
    for record in records:
        by_state[record["entry_state"]] += 1
        status = record["upstream"].get("status")
        if status:
            by_status[status] += 1
        if (
            status == "Ignored"
            and record["upstream"].get("derived_by") == "tool"
        ):
            tool_derived_not_affected[record["upstream"]["reason_class"]] += 1
        if record["entry_state"] == "unassessed" and not record["upstream"].get(
            "usable_identifier"
        ):
            no_identifier += 1
    return {
        "by_entry_state": dict(by_state),
        "by_product_scope": dict(
            collections.Counter(r.get("product_scope") for r in records)
        ),
        "by_upstream_status": dict(by_status),
        "tool_derived_not_affected_by_reason": dict(tool_derived_not_affected),
        # A count of zero here reads as "every shipped component was looked at".
        # Without an inventory the question was never put, and saying so is the
        # difference between no unassessed components and no check.
        "unassessed_without_usable_identifier": (
            no_identifier if inventory_read else None
        ),
        "unassessed_check": (
            "ran"
            if inventory_read
            else "NOT RUN: pass --normalized-index (or --image-sbom) to find "
            "components nothing assessed"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--cve-sbom", help="sbom-cve-check SPDX 3.0.1 output (gigabytes)"
    )
    source.add_argument(
        "--cve-yocto",
        help="sbom-cve-check lightweight output. Preferred: it travels with the "
        "registration, so an assessment needs no gigabyte retrieval",
    )
    parser.add_argument("--recipe-vex", required=True)
    inventory = parser.add_argument_group(
        "component inventory",
        "Which components shipped, so that one nobody assessed can be told from "
        "one that came back clean. Without either of these the question is not "
        "asked, and the summary says so rather than reporting a count of zero.",
    )
    inventory.add_argument(
        "--normalized-index",
        help="normalized.index.json. Preferred: it travels with the registration",
    )
    inventory.add_argument("--image-sbom", help="the gigabyte SBOM, if it is to hand")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    inventory = _inventory(args)
    if args.cve_yocto:
        records, seen = _from_yocto_json(
            args.cve_yocto, _recipe_declared(args.recipe_vex), args.run_id
        )
        if inventory is not None:
            records.extend(_unassessed(inventory, seen, args.run_id))
    else:
        records = partition(
            args.cve_sbom, args.recipe_vex, args.image_sbom, args.run_id
        )
        if args.normalized_index and not args.image_sbom:
            seen = {r["component"]["name"] for r in records}
            records.extend(_unassessed(inventory, seen, args.run_id))
    # Stamped once, here, because both readers and both unassessed paths meet at this
    # point. Doing it inside one reader left the other's records unstamped, and an
    # unstamped record reads as "scope unknown" rather than as a bug.
    stamp_product_scope(records, inventory)
    records.sort(
        key=lambda r: (r["entry_state"], r["component"]["name"], r["cve"] or "")
    )
    with open(args.out, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")

    summary = summarise(
        records, inventory_read=bool(args.normalized_index or args.image_sbom)
    )
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

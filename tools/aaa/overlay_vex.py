# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Restate this generation's overlay as an OpenVEX document.

The overlay already uses OpenVEX's status words and identifies products by purl,
so this is a mapping and a completion rather than a second assessment. Nothing
here decides a status: every statement written is one the overlay already
carried, which means invariant 3 was enforced upstream of this program and is not
re-litigated in it. The primary VEX is untouched (invariant 6) and so is the
overlay - this is a third document, derived from the second.

Three things make it more than a rename.

**Product identifiers.** ``tools/aaa/overlay.py`` falls back to
``pkg:yocto/<name>``, a versionless purl it invents when the record carries no
element id. A consumer cannot match on it: it has no version, and it is not what
any scanner saw. What the scanner matched on is in ``normalized.index.json`` -
``pkg:yocto/core/linux-yocto@6.18.39%2Bgit`` and
``cpe:2.3:*:*:linux_kernel:6.18.39:*:*:*:*:*:*:*``. So each product is resolved
against the index, and a component that cannot be resolved is dropped and
counted rather than emitted with the invented form. A statement about a product
nobody can identify is not a weaker statement, it is a different one. An
``identifiers``-only product would be the honest half-measure if we held any
identifier at all - go-vex accepts a product with no ``@id`` - but for an
unresolved component the only thing we hold is a recipe name, and OpenVEX has no
identifier type for that.

Identifiers are fanned out one product entry per candidate, and the reason is this
format's alone - ``tools/sbom/crosscheck.py export`` puts them all on one package for
the opposite reason, so that a finding carries the purl a statement can name.
OpenVEX's ``identifiers`` map holds
one value per type, the index holds up to six CPEs for a component, and a
consumer reads one. A purl is an IRI so it is both ``@id`` and
``identifiers.purl``; a CPE 2.3 formatted string is not an IRI, and ``@id`` is
optional where ``identifiers`` is present, so a CPE entry states only the
identifier. What this buys is worth knowing precisely: grype reads the matched
package's purl and nothing else (CPE matching is commented out in openvex/go-vex
behind an upstream TODO), so the CPEs are carried because they are true and
because other consumers read them, not because they make grype match.

**Justification vocabulary.** ``policy/evidence-requirements.yaml`` names the
camelCase CISA terms; OpenVEX names the snake_case ones. ``JUSTIFICATIONS`` below
is the only place the two meet. A justification that is not in the table is a
refusal: emitting the statement without it would make the document
non-conformant, and - worse - would show a reader an exclusion with no stated
reason. The table is checked against ``openvex.JUSTIFICATIONS`` at import.

**Action statements.** OpenVEX requires one on every ``affected``. We do not have
one per record and must not invent one: our ``status_notes`` says why the record
could not be settled ("no affected-file set available for this CVE"), which is a
statement about our evidence, not about what anyone will do about it. A
remediation is a commitment on behalf of whoever ships the image, and inventing
3,060 of them would put words in their mouth. So one policy-level sentence
arrives as ``--action-statement`` and is repeated on every ``affected``
statement, while the per-record reason stays in ``status_notes``. The two fields
answer different questions and are kept apart.

``--author`` and ``--timestamp`` are required and have no defaults. An invented
author is a false claim about who is speaking, and a wall-clock read would make
the output irreproducible (invariant 1). ``--doc-id`` defaults to
``urn:assessment-automation:openvex:<run-id>:<generation>``: a URN in the namespace
``tools/sbom/normalize.py`` already mints into, so no domain we do not own
appears in an id, and the two values that make a document unique here - which
assessment run, which pass over it - are both already in the overlay. Nothing
about the id has to be remembered or passed in.

The ``aaa`` block on each overlay statement is deliberately not carried over.
This document is for a consumer; the overlay remains the record of how the
statement was reached.

Usage:
    python -m tools.aaa.overlay_vex --overlay runs/<id>/overlay.json \
        --normalized runs/<id>/normalized.index.json \
        --author <IRI or email> --timestamp <RFC3339> \
        --action-statement "<text>" --out runs/<id>/openvex.json
"""

from __future__ import annotations

import argparse
import collections
import json
import sys

from ..sbom import openvex, spdxio

# The namespace our own ids live in, shared with tools/sbom/normalize.py so there
# is one of them rather than one per document type.
NAMESPACE = "urn:assessment-automation"

TOOLING = "assessment-automation tools/aaa/overlay_vex.py"

# policy/evidence-requirements.yaml name -> OpenVEX label.
JUSTIFICATIONS = {
    "componentNotPresent": "component_not_present",
    "vulnerableCodeNotPresent": "vulnerable_code_not_present",
    "vulnerableCodeNotInExecutePath": "vulnerable_code_not_in_execute_path",
    "vulnerableCodeCannotBeControlledByAdversary": (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    ),
    "inlineMitigationsAlreadyExist": "inline_mitigations_already_exist",
}

# A table that disagrees with the vocabulary it maps into is worse than no table:
# every statement would be written and every one rejected downstream.
_unknown = set(JUSTIFICATIONS.values()) - set(openvex.JUSTIFICATIONS)
if _unknown:
    raise ImportError(
        f"JUSTIFICATIONS maps to labels OpenVEX does not define: {sorted(_unknown)}"
    )

INVENTED_PREFIX = "pkg:yocto/"


class Refused(Exception):
    """A statement could not be expressed without weakening it."""


def doc_id(run_id: str, generation: int) -> str:
    return f"{NAMESPACE}:openvex:{run_id}:{generation}"


def _lookup(normalized: dict) -> dict:
    """Every handle an overlay product id can arrive as -> component.

    Two of them, because ``tools/aaa/overlay.py`` writes an SPDX element id when
    the record has one and the invented purl when it does not.
    """
    table: dict[str, dict] = {}
    for component in normalized.get("components") or []:
        table.setdefault(component["name"], component)
        for element in (component.get("deferred") or {}).get("elements") or []:
            table.setdefault(element, component)
    return table


def _products(component: dict) -> list[dict]:
    """One entry per identifier the index holds for this component.

    A purl is an IRI, so it goes in ``@id`` as well as under ``identifiers``. A
    CPE 2.3 formatted string is not one, and ``@id`` is optional as long as
    ``identifiers`` is present, so a CPE is stated only where it is true.
    """
    return [
        {"@id": purl, "identifiers": {"purl": purl}}
        for purl in component.get("purls") or []
    ] + [
        {"identifiers": {"cpe23": cpe}} for cpe in component.get("cpes") or []
    ]


def _sort_key(statement: dict) -> tuple[str, str]:
    product = statement["products"][0]
    return (
        statement["vulnerability"]["name"],
        product.get("@id") or json.dumps(product["identifiers"], sort_keys=True),
    )


def _resolve(product_id: str, table: dict) -> dict | None:
    component = table.get(product_id)
    if component is None and product_id.startswith(INVENTED_PREFIX):
        component = table.get(product_id[len(INVENTED_PREFIX) :])
    if component is None or not _products(component):
        return None
    return component


def build(
    overlay: dict, normalized: dict, action_statement: str
) -> tuple[list[dict], collections.Counter, dict[str, int], dict[str, int]]:
    """Statements, a tally by status, and the overlay product ids either side of
    resolution - which is the count that matters, since a product nobody can
    identify is the one case where a statement is dropped."""
    table = _lookup(normalized)
    statements: list[dict] = []
    tally: collections.Counter = collections.Counter()
    resolved: collections.Counter = collections.Counter()
    unresolved: collections.Counter = collections.Counter()

    for source in overlay.get("statements") or []:
        product_id = source["products"][0]["@id"]
        component = _resolve(product_id, table)
        if component is None:
            unresolved[product_id] += 1
            continue
        resolved[product_id] += 1

        status = source["status"]
        statement = {
            "vulnerability": {"name": source["vulnerability"]["name"]},
            "products": _products(component),
            "status": status,
        }
        if source.get("justification"):
            try:
                statement["justification"] = JUSTIFICATIONS[source["justification"]]
            except KeyError:
                raise Refused(
                    f"{source['vulnerability']['name']} on {product_id} is "
                    f"{status} with justification "
                    f"{source['justification']!r}, which tools/aaa/overlay_vex.py "
                    "has no OpenVEX term for. Emitting it without the "
                    "justification would show a reader an exclusion with no "
                    "stated reason, so add the term to JUSTIFICATIONS instead."
                ) from None
        if status == "affected":
            statement["action_statement"] = action_statement
        if source.get("status_notes"):
            statement["status_notes"] = source["status_notes"]

        statements.append(statement)
        tally[status] += 1

    statements.sort(key=_sort_key)
    return statements, tally, dict(resolved), dict(unresolved)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--overlay", required=True)
    parser.add_argument("--normalized", required=True, help="normalized.index.json")
    parser.add_argument(
        "--author", required=True, help="IRI or email of whoever is speaking"
    )
    parser.add_argument(
        "--timestamp", required=True, help="RFC 3339; a run already records one"
    )
    parser.add_argument(
        "--action-statement",
        required=True,
        help="one policy-level sentence, repeated on every affected statement",
    )
    parser.add_argument("--doc-id", help="default: %s" % doc_id("<run-id>", "<gen>"))
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    overlay = spdxio.read_json(args.overlay)
    normalized = spdxio.read_json(args.normalized)

    try:
        statements, tally, resolved, unresolved = build(
            overlay, normalized, args.action_statement
        )
    except Refused as refusal:
        raise SystemExit(f"refused: {refusal}") from None

    generation = overlay["generation"]
    try:
        document = openvex.document(
            doc_id=args.doc_id or doc_id(overlay["run_id"], generation),
            author=args.author,
            timestamp=args.timestamp,
            version=generation,
            statements=statements,
            tooling=TOOLING,
        )
    except ValueError as problem:
        # openvex.document refuses rather than writing a non-conformant document, and
        # a traceback would bury which field it refused over.
        raise SystemExit(f"refused: {problem}") from None
    spdxio.write_json(args.out, document)

    print(
        json.dumps(
            {
                "document": args.out,
                "doc_id": document["@id"],
                "version": generation,
                "statements": dict(sorted(tally.items())),
                "statements_total": len(statements),
                "components_resolved": len(resolved),
                "components_unresolved": len(unresolved),
                # The fan-out collapses names onto shared identifiers: every
                # kernel-module-* package carries linux-yocto's purl, because that is
                # what the build says about them.
                "distinct_product_identifiers": len(
                    {
                        value
                        for s in statements
                        for p in s["products"]
                        for value in p.get("identifiers", {}).values()
                    }
                ),
                "statements_dropped": sum(unresolved.values()),
            },
            indent=1,
        )
    )
    if unresolved:
        # Not a fallback and not silence: the statement is gone from the document
        # and the reason is on stderr, where the run's log keeps it.
        print(
            f"{sum(unresolved.values())} statement(s) name a product that "
            f"{args.normalized} does not identify, so no product id could be "
            "written for them without inventing one:",
            file=sys.stderr,
        )
        for name, count in sorted(unresolved.items())[:10]:
            print(f"  {name} ({count})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Repair the defects in a Yocto SBOM that stop an SPDX validator reading it.

Measured against spdx/tools-java 2.0.7 on core-image-full-cmdline, poky wrynose.
Validation aborts on the first one, so the list is short by construction and will
grow as each is cleared:

    Object URI .../license/3_28_0/GPL-2_0-only_or_Apache-2_0 already exists.

Two separate defects produce that single line, and only one of them is ours to
work around.

**Yocto emits invalid license expressions.** The recipe's ``LICENSE`` string is
passed through to ``simplelicensing_licenseExpression`` verbatim, so a recipe
written ``GPL-2.0-only or Apache-2.0`` produces that as the expression. The SPDX
license expression grammar spells the operators ``AND``, ``OR`` and ``WITH`` in
upper case; ``or`` is not the operator. Yocto then derives the element IRI from
the same string, so the document ends up carrying two elements for one
expression - ``..._OR_...`` and ``..._or_...`` - with identical meaning.

**tools-java folds IRIs case-insensitively.** IRIs are case-sensitive (RFC 3986
§6.2.2.1), so those two elements are distinct and the document is legal. Folding
them collides, and the collision is reported as a duplicate object.

Canonicalising the operator case fixes the first defect and removes the trigger
for the second: the two elements become one, which is what they always meant.
That makes this a repair rather than a workaround - and it is why the fix belongs
upstream as well. See AGENTS.md, "Contributing findings upstream".

With that cleared, validation reaches the next one:

    Missing type for core object
      {"https://rdf.openembedded.org/spdx/3.0/is-native": true,
       "type": "https://rdf.openembedded.org/spdx/3.0/recipe-extension"}

**tools-java cannot skip an extension it does not know.** SPDX 3.0.1 has an
extension mechanism precisely so a producer can carry vocabulary a consumer has
never seen, and a consumer that meets the spec ignores what it cannot interpret.
Yocto uses it as intended - 100 packages carry `is-native` this way, which is
real information. tools-java treats the unknown class as a missing type and
aborts. Nothing about the document is wrong, so this repair is a workaround for
the validator and is lossy, which is why it is counted separately and why the
finding belongs to tools-java rather than to Yocto.

Nothing here is inference. Each repair is a mechanical rewrite whose input and
output are both stated, and the count of every repair applied is reported so a
silent fix is impossible.

**The pipeline validates the reduced document, never the image SBOM.** This
module's repairs run inside ``tools/sbom/normalize.py`` while it streams, and what
gets validated is what comes out: about two megabytes, eight seconds, and it is
the artefact that leaves the building. Validating the image SBOM instead cost 40
GB of heap and was still running after half an hour on 1.6 million elements, to
say something about a document nobody receives.

So the CLI below is an investigation tool, not a stage. It exists because that is
how the list above was found - repair, validate, read the next abort, repeat -
and how the next entry will be. Do not put it in a workflow.

Usage:
    python -m tools.sbom.sanitize --sbom IMAGE.spdx.json --out IMAGE.repaired.spdx.json
"""

from __future__ import annotations

import argparse
import collections
import json
import re

from . import spdxio

# The SPDX license expression operators, and the only tokens this touches.
OPERATORS = {"or": "OR", "and": "AND", "with": "WITH"}

# In the expression: a whitespace-delimited token, which is the only place an
# operator can appear. Deliberately not a word-boundary match: `\bor\b` also
# matches inside GPL-2.0-or-later, where "or" is part of a licence identifier and
# upper-casing it would invent a licence that does not exist.
_TOKEN = re.compile(r"\S+")

# In the IRI: Yocto substitutes every non-identifier character with `_`, so an
# operator arrives surrounded by underscores. Licence identifiers use hyphens and
# dots, never underscores, so `_or_` in this position was always a separator.
_IRI_OPERATOR = re.compile(r"(?<=_)(or|and|with)(?=_)")

# Only license element IRIs are rewritten. Package and file IRIs must not be
# touched: the separated VEX points at them by id.
LICENSE_IRI = "/license/"


def canonical_expression(text: str) -> str:
    """`GPL-2.0-only or Apache-2.0` -> `GPL-2.0-only OR Apache-2.0`."""
    return _TOKEN.sub(lambda m: OPERATORS.get(m.group().lower(), m.group()), text)


def canonical_license_iri(iri: str) -> str:
    """`.../license/3_28_0/GPL-2_0-only_or_Apache-2_0` -> `..._OR_...`.

    A pure function of the string, which is what lets a single streaming pass fix
    element ids and references to them without building a lookup table.
    """
    if LICENSE_IRI not in iri:
        return iri
    head, _, tail = iri.rpartition("/")
    return f"{head}/{_IRI_OPERATOR.sub(lambda m: m.group().upper(), tail)}"


def _rewrite(value):
    if isinstance(value, str):
        return canonical_license_iri(value)
    if isinstance(value, list):
        return [_rewrite(item) for item in value]
    return value


def repair(element: dict, seen: set[str], repairs: collections.Counter) -> dict | None:
    """One element in, one element out, or None when it is now a duplicate.

    A duplicate is not dropped information: it is the second copy of an
    expression the document already carries, which is the whole defect.
    """
    element = dict(element)

    expression = element.get("simplelicensing_licenseExpression")
    if isinstance(expression, str):
        canonical = canonical_expression(expression)
        if canonical != expression:
            element["simplelicensing_licenseExpression"] = canonical
            repairs["license_expression_operator_case"] += 1

    for field in ("spdxId", "@id", "from", "to"):
        if field not in element:
            continue
        rewritten = _rewrite(element[field])
        if rewritten != element[field]:
            element[field] = rewritten
            repairs[f"license_iri_operator_case/{field}"] += 1

    # A type spelled as a full IRI is vocabulary outside the SPDX context, which
    # is what the extension mechanism is for. Dropped only because the validator
    # stops, and the drop loses what the extension said.
    extensions = element.get("extension")
    if extensions is not None:
        kept = [
            extension
            for extension in spdxio.as_list(extensions)
            if "://" not in str(extension.get("type", ""))
        ]
        dropped = len(spdxio.as_list(extensions)) - len(kept)
        if dropped:
            repairs["unknown_extension_dropped_for_the_validator"] += dropped
            if kept:
                element["extension"] = kept
            else:
                del element["extension"]

    identity = element.get("spdxId") or element.get("@id")
    if identity and element.get("type") == "simplelicensing_LicenseExpression":
        if identity in seen:
            repairs["duplicate_license_expression_merged"] += 1
            return None
        seen.add(identity)

    return element


def sanitise(sbom: str, out: str) -> collections.Counter:
    repairs: collections.Counter = collections.Counter()
    seen: set[str] = set()
    with open(out, "w", encoding="utf-8") as handle:
        handle.write(
            '{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",'
            '\n "@graph": ['
        )
        first = True
        for element in spdxio.graph(sbom):
            repaired = repair(element, seen, repairs)
            if repaired is None:
                continue
            handle.write("\n" if first else ",\n")
            first = False
            json.dump(repaired, handle, sort_keys=True, ensure_ascii=False)
        handle.write("\n ]}\n")
    return repairs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    repairs = sanitise(args.sbom, args.out)
    if not repairs:
        print("nothing to repair")
        return 0
    for name, count in sorted(repairs.items()):
        print(f"  {name}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

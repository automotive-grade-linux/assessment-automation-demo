# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The OpenVEX format: assemble a document that conforms, and check one that claims to.

This module knows the format and nothing else. A caller hands it statements and gets a
document, or hands it a document and gets a list of problems.

Verified against openvex/spec v0.2.0:

    document, required   @context, @id, author, timestamp, version, statements
    document, optional   role, last_updated, tooling
    statement, required  vulnerability, status
    statement, optional  @id, version, timestamp, last_updated, products, supplier,
                         status_notes, justification, impact_statement,
                         action_statement, action_statement_timestamp

and two conditional rules, which are why a structural check is worth having - both
describe a document with every required field that still says nothing:

    not_affected  MUST carry a justification or an impact_statement
    affected      MUST carry an action_statement

**Raising and returning are two different jobs.** ``document()`` validates what it
assembled and raises: a producer writing a non-conformant artefact has nobody to report
to. ``validate()`` returns every problem instead, because its caller is reviewing
somebody else's document and one pass has to name them all.

**Determinism.** No clock: ``timestamp`` is an argument at every level. Statements are
ordered by vulnerability, then products, then status, with canonical JSON as the
tiebreak, and keys are emitted in the specification's order - so the same statements
produce the same bytes.

**The reference implementation cannot corroborate conformance.** Everything above is
our reading of the specification, and openvex/vexctl is the only crosscheck
available. It has no ``validate`` verb, so ``merge`` is the invocation, and measured
against v0.4.4 it accepts a ``not_affected`` with no justification, an ``affected``
with no action statement, an invented status, a missing ``author`` and a missing
``@id``; of six documents each breaking one rule it rejected only the one with a
foreign ``@context``. So ``reference.accepted`` means "a consumer could load this file"
and nothing more, which is why it is recorded apart from ``conformant`` and never
folded into it. What merge is strict about is the Go shape: a ``vulnerability`` or
``products`` entry written as the bare string v0.0.1 allowed stops the document loading
at all, and ``validate()`` reports both.

Exit status:

    0   every check that was asked for passed
    1   the structural check found problems, or a named validator failed or is absent
    2   usage error (argparse)
    3   the document could not be read, or is not JSON

Consulting the reference implementation is optional; failing to consult one that was
named is not. With neither ``--vexctl`` nor ``AAA_VEXCTL`` set the record says
``requested: false``, because "nobody asked" and "it said yes" must not read the same.

Usage:
    python -m tools.sbom.openvex check --document runs/<id>/overlay.json \
        --out runs/<id>/openvex-check.json [--vexctl vexctl-linux-amd64]
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import re
import subprocess
from typing import Any

from . import spdxio

CONTEXT = "https://openvex.dev/ns/v0.2.0"

# Neutral, with no caller's prefix on it. This is the general layer, and an output
# named after one consumer is a coupling written into an artefact.
SCHEMA = "openvex.check/1"

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")

JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

DOCUMENT_REQUIRED = ("@context", "@id", "author", "timestamp", "version", "statements")
DOCUMENT_OPTIONAL = ("role", "last_updated", "tooling")
STATEMENT_REQUIRED = ("vulnerability", "status")
STATEMENT_OPTIONAL = (
    "@id",
    "version",
    "timestamp",
    "last_updated",
    "products",
    "supplier",
    "status_notes",
    "justification",
    "impact_statement",
    "action_statement",
    "action_statement_timestamp",
)

# Emission order. The required fields first in the specification's own order, with the
# optional ones interleaved where they belong, and `statements` last so a document is
# readable from the top: its metadata fits on a screen before the body starts.
DOCUMENT_KEYS = (
    "@context",
    "@id",
    "author",
    "role",
    "timestamp",
    "last_updated",
    "version",
    "tooling",
    "statements",
)
STATEMENT_KEYS = STATEMENT_REQUIRED + STATEMENT_OPTIONAL

# RFC 3339, which is not the same set as ISO 8601: the offset is mandatory, so a naive
# timestamp is rejected rather than read as UTC. Python 3.10's `fromisoformat` accepts
# neither `Z` nor a fractional second, so the shape is matched here and the values are
# then handed to the parser, which is what catches a month of 13.
RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})\Z"
)

REFERENCE_TOOL = "openvex/vexctl"

# The verb that loads a document. Not `list`, which takes a field name and exits 1 on a
# document. A keyword argument rather than a constant, so a caller meeting a version
# with a `validate` verb does not have to edit this file.
REFERENCE_INVOCATION = ("merge",)

# Enough to name the defect, not enough to bury the record it lives in.
KEPT_LINES = 12

CONFORMANT, FAILED, UNREADABLE = 0, 1, 3


# --- the format ------------------------------------------------------------------


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except TypeError:
        return repr(value)


def _text(value: Any) -> bool:
    """A field that has to say something. An empty string is an absent field wearing
    a presence, and both conditional rules below turn on exactly that."""
    return isinstance(value, str) and value.strip() != ""


def _iri(value: Any) -> bool:
    """An IRI, checked to the depth that catches the mistake people make.

    Full RFC 3987 is not the question here; a bare name where an identifier belongs
    is. So: a scheme, something after it, and no whitespace.
    """
    if not _text(value):
        return False
    scheme, _, rest = value.partition(":")
    return bool(scheme) and bool(rest) and not re.search(r"\s", value)


def _rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not RFC3339.match(value):
        return False
    try:
        datetime.datetime.fromisoformat(re.sub(r"[Zz]\Z", "+00:00", value))
    except ValueError:
        return False
    return True


def _integer(value: Any) -> bool:
    """An integer, and `True` is not one of them despite what `isinstance` says."""
    return isinstance(value, int) and not isinstance(value, bool)


def vulnerability_name(statement: Any) -> str:
    """The vulnerability a statement is about, as one string.

    v0.2.0 models this as a struct with `@id` and `name`, while older documents carry
    the bare string v0.0.1 specified. Both are read, so that a checker can say what is
    wrong with an old document instead of failing on it - but `validate` reports the
    string form, because the reference implementation refuses to load it.
    """
    if not isinstance(statement, dict):
        return ""
    value = statement.get("vulnerability")
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("name") or value.get("@id") or "")
    return ""


def _product_key(statement: Any) -> tuple[str, ...]:
    """The products a statement covers, sorted, so ordering does not turn on theirs."""
    if not isinstance(statement, dict):
        return ()
    names = []
    for product in statement.get("products") or []:
        if isinstance(product, str):
            names.append(product)
        elif isinstance(product, dict):
            # A product may identify itself with `identifiers` or `hashes` and no
            # `@id`, and ordering still has to be total, so fall back to its content.
            names.append(str(product.get("@id") or _canonical(product)))
    return tuple(sorted(names))


def _sort_key(statement: Any) -> tuple:
    status = statement.get("status") if isinstance(statement, dict) else None
    return (
        vulnerability_name(statement),
        _product_key(statement),
        str(status or ""),
        _canonical(statement),
    )


def _ordered(mapping: dict, keys: tuple[str, ...]) -> dict:
    """Fixed key order, and no key whose value is None.

    Two jobs, and both are about the bytes. A caller building a statement from a
    record it read has no reason to insert keys in the specification's order, and
    without this the output would depend on that. And `justification=None` has to mean
    the field is absent: a null justification satisfies no conditional rule, so
    writing it would produce a document that claims a field it does not have.
    """
    present = {key: value for key, value in mapping.items() if value is not None}
    return {
        **{key: present[key] for key in keys if key in present},
        **{key: present[key] for key in sorted(present) if key not in keys},
    }


def document(
    *,
    doc_id: str,
    author: str,
    timestamp: str,
    version: int,
    statements: list,
    tooling: str | None = None,
    role: str | None = None,
) -> dict:
    """Assemble an OpenVEX document, or raise rather than write one that is not.

    Nothing is defaulted. An author, an id and a timestamp are the three fields that
    say who is speaking and when, and a document naming the wrong author is worse
    than one that refuses to be built - so there is no fallback for any of them, and
    a missing one arrives here as None and leaves as a raised `ValueError`.
    """
    assembled = _ordered(
        {
            "@context": CONTEXT,
            "@id": doc_id,
            "author": author,
            "role": role,
            "timestamp": timestamp,
            "version": version,
            "tooling": tooling,
            "statements": [
                _ordered(statement, STATEMENT_KEYS) if isinstance(statement, dict) else statement
                for statement in sorted(statements or [], key=_sort_key)
            ],
        },
        DOCUMENT_KEYS,
    )
    problems = validate(assembled)
    if problems:
        raise ValueError(
            f"the assembled document does not conform to OpenVEX {CONTEXT}:\n  "
            + "\n  ".join(problems)
        )
    return assembled


def validate(doc: dict) -> list[str]:
    """Every problem with `doc`, as a list. Empty means conformant.

    Problems are returned and not raised because the caller is reviewing a document
    it did not write: one pass has to name all the faults, or a document with five
    goes through five rounds of review. `document()` is the other half of that pair -
    it raises, because a producer has no fault to report to anybody but itself.
    """
    if not isinstance(doc, dict):
        return ["document: not a JSON object"]

    problems: list[str] = []

    if "@context" not in doc:
        problems.append('document: "@context" is missing')
    elif doc["@context"] != CONTEXT:
        problems.append(
            f'document: "@context" is {_canonical(doc["@context"])}, not "{CONTEXT}"'
        )

    if "@id" not in doc:
        problems.append('document: "@id" is missing')
    elif not _iri(doc["@id"]):
        problems.append(f'document: "@id" is not an IRI: {_canonical(doc["@id"])}')

    if "author" not in doc:
        problems.append('document: "author" is missing')
    elif not _text(doc["author"]):
        problems.append('document: "author" is empty')

    for field in ("timestamp", "last_updated"):
        if field not in doc:
            if field in DOCUMENT_REQUIRED:
                problems.append(f'document: "{field}" is missing')
        elif not _rfc3339(doc[field]):
            problems.append(
                f'document: "{field}" is not an RFC 3339 timestamp: '
                f"{_canonical(doc[field])}"
            )

    if "version" not in doc:
        problems.append('document: "version" is missing')
    elif not _integer(doc["version"]):
        problems.append(
            f'document: "version" is not an integer: {_canonical(doc["version"])}'
        )
    elif doc["version"] < 1:
        problems.append(f'document: "version" is {doc["version"]}, and versions start at 1')

    if "statements" not in doc:
        problems.append('document: "statements" is missing')
    elif not isinstance(doc["statements"], list):
        problems.append('document: "statements" is not a list')
    else:
        for position, statement in enumerate(doc["statements"]):
            problems.extend(_statement_problems(statement, position))

    return problems


def _statement_problems(statement: Any, position: int) -> list[str]:
    """The problems in one statement, labelled by position and by CVE where there is
    one, because a reviewer holding a list of faults needs to know which record each is in."""
    name = vulnerability_name(statement)
    where = f"statements[{position}]" + (f" {name}" if name else "")
    if not isinstance(statement, dict):
        return [f"{where}: not a JSON object"]

    problems: list[str] = []

    if "vulnerability" not in statement:
        problems.append(f'{where}: "vulnerability" is missing')
    elif isinstance(statement["vulnerability"], str):
        # v0.0.1's form. go-vex refuses to load it, so a document written this way
        # reaches no consumer at all; the name belongs in a struct under "name".
        problems.append(
            f'{where}: "vulnerability" is a bare string, which v0.2.0 replaced with a '
            'struct: {"name": ' + _canonical(statement["vulnerability"]) + "}"
        )
    elif not name:
        problems.append(
            f'{where}: "vulnerability" names nothing; a string, or a struct with a '
            '"name" or an "@id"'
        )

    status = statement.get("status")
    if "status" not in statement:
        problems.append(f'{where}: "status" is missing')
    elif status not in STATUSES:
        problems.append(
            f'{where}: "status" is {_canonical(status)}, not one of '
            + ", ".join(STATUSES)
        )

    justification = statement.get("justification")
    if justification is not None and justification not in JUSTIFICATIONS:
        problems.append(
            f'{where}: "justification" is {_canonical(justification)}, not one of '
            + ", ".join(JUSTIFICATIONS)
        )

    # The two conditional rules. Both describe a statement with every required field
    # that still tells a recipient nothing: `not_affected` with no reason to believe
    # it, `affected` with nothing to do about it.
    if status == "not_affected" and not (
        _text(justification) or _text(statement.get("impact_statement"))
    ):
        problems.append(
            f'{where}: "not_affected" carries neither a "justification" nor an '
            '"impact_statement"'
        )
    if status == "affected" and not _text(statement.get("action_statement")):
        problems.append(f'{where}: "affected" carries no "action_statement"')

    # A statement's timestamp overrides the document's, so it is held to the same
    # format. One that does not parse silently hands a reader the document's instead.
    for field in ("timestamp", "last_updated", "action_statement_timestamp"):
        if field in statement and not _rfc3339(statement[field]):
            problems.append(
                f'{where}: "{field}" is not an RFC 3339 timestamp: '
                f"{_canonical(statement[field])}"
            )

    if "@id" in statement and not _iri(statement["@id"]):
        problems.append(f'{where}: "@id" is not an IRI: {_canonical(statement["@id"])}')

    # A Product is a struct, and the reference implementation is strict about exactly
    # this one thing: given `"products": ["pkg:..."]` it refuses to load the document
    # at all. Writing a document go-vex cannot read is a defect whoever consumes it
    # finds first, so it is reported here instead.
    products = statement.get("products")
    if products is not None and not isinstance(products, list):
        problems.append(f'{where}: "products" is not a list')
    else:
        for index, product in enumerate(products or []):
            at = f"{where}: products[{index}]"
            if not isinstance(product, dict):
                problems.append(
                    f'{at} is {_canonical(product)}, not a struct. A purl or other '
                    'IRI goes in "@id"'
                )
                continue
            # `@id` is optional on a Component, so a product may name itself with
            # `identifiers` or `hashes` instead. One of the three has to be there:
            # a product identifying nothing is a statement about nothing.
            if "@id" in product and not _iri(product["@id"]):
                problems.append(f'{at}: "@id" is not an IRI: {_canonical(product["@id"])}')
            elif not any(key in product for key in ("@id", "identifiers", "hashes")):
                problems.append(
                    f'{at} identifies nothing: no "@id", "identifiers" or "hashes"'
                )

    if "version" in statement and not _integer(statement["version"]):
        problems.append(
            f'{where}: "version" is not an integer: {_canonical(statement["version"])}'
        )

    return problems


# --- the reference implementation ------------------------------------------------


def _vexctl(binary: str, *arguments: str) -> tuple[int, list[str], list[str]]:
    """Run the binary once. stdout and stderr stay apart: `merge` writes the merged
    document to stdout, which is not a diagnosis and must not be read as one - a
    document kept as an error message buries the line that says what was wrong."""
    result = subprocess.run(
        [binary, *arguments], capture_output=True, text=True, check=False
    )
    return (
        result.returncode,
        [line.strip() for line in result.stdout.splitlines() if line.strip()],
        [line.strip() for line in result.stderr.splitlines() if line.strip()],
    )


def _statements_read(lines: list[str]) -> int | None:
    """How many statements the reference implementation loaded, or None.

    `merge` writes the merged document to stdout, so this is a real count and not an
    inference from console output. None when the output is not that document, which is
    every case where the load failed. It never decides `accepted`, and a count that
    disagrees with the document is a question for whoever reads the record.
    """
    try:
        merged = json.loads("\n".join(lines))
    except ValueError:
        return None
    if isinstance(merged, dict) and isinstance(merged.get("statements"), list):
        return len(merged["statements"])
    return None


def _version(lines: list[str]) -> str | None:
    """The version out of `vexctl version`, which is not its first line.

    Measured against v0.4.4: six lines of ASCII art, a description, then
    `GitVersion:    v0.4.4` and five more fields. Taking the first line recorded a row
    of pipes and underscores as the validator's version, which is a record that
    identifies nothing.
    """
    for line in lines:
        if line.startswith("GitVersion:"):
            return line.split(":", 1)[1].strip() or None
    return next(iter(lines), None)


def reference(
    path: str | pathlib.Path,
    binary: str | None = None,
    *,
    invocation: tuple[str, ...] = REFERENCE_INVOCATION,
    run=_vexctl,
) -> dict:
    """Whether openvex/vexctl can read the document at `path`, and nothing stronger.

    Three states a caller has to tell apart, which is why `requested` and `available`
    are separate fields and `accepted` may be null: nobody asked, somebody asked and
    the binary is absent (a failure, not a skip), or an answer came back.

    The tool, its version and the digest of the binary sit beside the answer, so the
    same question can be put to the same build later.
    """
    record: dict[str, Any] = {
        "tool": REFERENCE_TOOL,
        "requested": bool(binary),
        "available": False,
        "accepted": None,
        "version": None,
        "binary_sha256": None,
        "statements_read": None,
        "invocation": " ".join((*invocation, "<document>")),
        "detail": "",
    }
    if not binary:
        record["detail"] = (
            "neither --vexctl nor AAA_VEXCTL named a binary, so the reference "
            "implementation was not asked"
        )
        return record
    if not (pathlib.Path(binary).is_file() and os.access(binary, os.X_OK)):
        record["detail"] = (
            f"{binary} is not an executable file. Asking for a crosscheck and not "
            "getting one is not the same as not asking, so this is a failure rather "
            "than a skip. Releases: https://github.com/openvex/vexctl/releases"
        )
        return record

    record["available"] = True
    record["binary_sha256"] = spdxio.sha256_file(binary)
    try:
        _, version, _ = run(binary, "version")
        status, out, err = run(binary, *invocation, str(path))
    except OSError as problem:
        record["available"] = False
        record["detail"] = f"{binary} could not be run: {problem}"
        return record

    record["version"] = _version(version)
    record["accepted"] = status == 0
    record["exit_status"] = status
    if status == 0:
        # Only on success: a load that failed loaded no statements, and a count taken
        # off a failed run would be a number describing nothing.
        record["statements_read"] = _statements_read(out)
        seen = record["statements_read"]
        record["detail"] = (
            f"{' '.join(invocation)} read the document"
            + (f" and reported {seen} statement(s)" if seen is not None else "")
            + ". A parser accepting a document is not a validator passing it"
        )
    else:
        record["detail"] = "; ".join((err or out)[:KEPT_LINES]) or (
            f"exit {status}, and nothing on stderr"
        )
    return record


def check(document: str | pathlib.Path, vexctl: str | None = None) -> dict:
    """Check the document at `document`, structurally and against the reference.

    The two answers stay apart. `structural` is the conformance verdict; `reference`
    is evidence that the reference implementation can read the file, which is weaker.
    Top-level `conformant` is the structural result alone.

    Raises `OSError` or `ValueError` when the document cannot be read or is not JSON,
    which is a different answer from "not conformant".
    """
    doc = spdxio.read_json(document)
    problems = validate(doc)
    return {
        "schema": SCHEMA,
        "document": {
            "path": pathlib.Path(document).name,
            "sha256": spdxio.sha256_file(document),
        },
        "structural": {"conformant": not problems, "problems": problems},
        "reference": reference(document, vexctl),
        "conformant": not problems,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    checker = commands.add_parser(
        "check", help="check a document on disk", description=__doc__
    )
    checker.add_argument("--document", required=True, help="an OpenVEX document")
    checker.add_argument(
        "--vexctl",
        default=os.environ.get("AAA_VEXCTL"),
        help="openvex/vexctl binary, the reference implementation; or set AAA_VEXCTL. "
        "Optional, but a named binary that cannot be run is a failure and not a skip",
    )
    checker.add_argument("--out", required=True, help="write the verdict record here")
    args = parser.parse_args(argv)

    try:
        record = check(args.document, args.vexctl)
    except (OSError, ValueError) as problem:
        # Not the same answer as "not conformant", so not the same status either.
        print(f"cannot check: {problem}")
        return UNREADABLE

    spdxio.write_json(args.out, record)

    structural = record["structural"]
    print(f"document {args.document}")
    if structural["conformant"]:
        print(f"  structural ({CONTEXT}): conformant")
    else:
        print(f"  structural ({CONTEXT}): {len(structural['problems'])} problem(s)")
        for problem in structural["problems"]:
            print(f"    {problem}")

    ref = record["reference"]
    state = (
        "not requested"
        if not ref["requested"]
        else "unavailable"
        if not ref["available"]
        else "read the document"
        if ref["accepted"]
        else "could not read the document"
    )
    named = ref["tool"] + (f" {ref['version']}" if ref["version"] else "")
    print(f"  {named}: {state}")
    print(f"    {ref['detail']}")

    failed = not record["conformant"] or (
        ref["requested"] and not (ref["available"] and ref["accepted"])
    )
    return FAILED if failed else CONFORMANT


if __name__ == "__main__":
    raise SystemExit(main())

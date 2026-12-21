# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Validate the normalised document with an SPDX implementation, not with ours.

``tools/sbom/normalize.py`` checks what it knows to check - references resolve, every
Element carries a creationInfo, no id was minted, minimum elements are complete
or declared. That is our reading of the specification, and our reading is exactly
what a validator is supposed to be independent of. So the reduced document is put
in front of spdx/tools-java before it is registered.

**The reduced document, never the image SBOM.** Two megabytes and three seconds
against a gigabyte, 40 GB of heap and no result after half an hour - and the
reduced document is the one that leaves the building. See AGENTS.md.

Measured behaviour of ``Verify``, because a wrapper that guesses at it is worse
than no wrapper:

    valid document      exit 0, "This SPDX Document is valid."
    invalid document    exit 1, "Analysis exception processing SPDX file: ..."
    missing document    exit 1, "File ... not found."

The status agrees with the verdict in all three. The affirmative line is required
anyway: a validator that exits 0 without saying it verified anything must not be
read as a pass, and that is invariant 4 applied to our own tooling.

What it does not check bounds what this step buys, so it is worth stating.
tools-java 2.0.7 reports a document carrying ``GPL-2.0-only or Apache-2.0`` -
which is not a valid SPDX license expression - as valid; expression syntax is not
verified on the 3.0 JSON-LD path. So the Yocto defect in docs/content/en/sbom/validation.md#what-the-validator-does-not-check is
invisible to this validator and was only found because the IRI derived from the
same string collided. Our checks and this one are not substitutes for each other.

No network: the jar is a pinned input, given by ``--jar`` or
``AAA_SPDX_TOOLS_JAR``, and is recorded by digest so a verdict can be re-derived
against the same validator. A missing jar is a failure and never a skip; a run
that quietly did not validate must not look like one that passed.

Usage:
    python -m tools.sbom.spdx_validate --document runs/<id>/normalized.spdx.json \
        --out runs/<id>/spdx-validation.json [--jar tools-java.jar]
"""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess

from . import spdxio

SCHEMA = "aaa.spdx-validation/1"

VALID = "This SPDX Document is valid."

# tools-java logs one of these per element with a blank spec version, which on an
# invalid document runs to thousands of identical lines. The diagnosis is in what
# is left after they are dropped.
NOISE = "] WARN "

# Enough to name the defect, not enough to bury the record it lives in.
KEPT_LINES = 12


def _java(jar: str, *arguments: str) -> tuple[int, list[str]]:
    result = subprocess.run(
        ["java", "-jar", jar, *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    lines = [
        line.strip()
        for line in (result.stdout + result.stderr).splitlines()
        if line.strip() and NOISE not in line
    ]
    return result.returncode, lines


def validate(document: str, jar: str, java=_java) -> dict:
    """Ask the validator, and believe only the sentence that says yes."""
    _, version = java(jar, "Version")
    status, output = java(jar, "Verify", document, "JSONLD")

    # Order-preserving dedup: tools-java repeats a diagnosis per element, and the
    # sequence of distinct lines is the part a reader needs.
    distinct: list[str] = []
    for line in output:
        if line not in distinct:
            distinct.append(line)

    path = pathlib.Path(document)
    record = {
        "schema": SCHEMA,
        "document": {
            "path": path.name,
            "sha256": spdxio.sha256_file(document) if path.is_file() else None,
            "bytes": path.stat().st_size if path.is_file() else None,
        },
        "validator": {
            "tool": "spdx/tools-java",
            "version": next(iter(version), None),
            "jar_sha256": spdxio.sha256_file(jar),
            "invocation": "Verify <document> JSONLD",
        },
        "valid": VALID in output,
        "exit_status": status,
    }
    if not record["valid"]:
        record["diagnosis"] = distinct[:KEPT_LINES]
        record["diagnosis_lines_total"] = len(distinct)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document", required=True, help="normalized.spdx.json")
    parser.add_argument(
        "--jar",
        default=os.environ.get("AAA_SPDX_TOOLS_JAR"),
        help="spdx/tools-java jar-with-dependencies; or set AAA_SPDX_TOOLS_JAR",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    if not args.jar or not pathlib.Path(args.jar).is_file():
        raise SystemExit(
            "no SPDX validator: pass --jar or set AAA_SPDX_TOOLS_JAR to a "
            "spdx/tools-java jar-with-dependencies.\n"
            "  https://repo1.maven.org/maven2/org/spdx/tools-java/2.0.7/"
            "tools-java-2.0.7-jar-with-dependencies.jar\n"
            "Not validating is not the same as validating, so this is a failure "
            "rather than a skip."
        )

    record = validate(args.document, args.jar)
    spdxio.write_json(args.out, record)

    print(f"{record['validator']['version']}")
    if record["valid"]:
        print(f"  {args.document}: valid")
        return 0
    print(f"  {args.document}: NOT valid (exit {record['exit_status']})")
    for line in record.get("diagnosis", []):
        print(f"    {line}")
    total = record.get("diagnosis_lines_total", 0)
    if total > KEPT_LINES:
        print(f"    ... {total - KEPT_LINES} more distinct line(s)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

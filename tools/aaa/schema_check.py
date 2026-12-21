#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check our artefacts against the schemas in `schema/`.

Every artefact this repository writes carries its own schema identifier in a `schema`
field, so nothing here has to guess which schema applies: the artefact says. That is
also what makes the check worth having. A tool that starts emitting a new field, or
stops emitting one, fails this until the schema is updated, which turns a format change
into a deliberate act rather than something a reader discovers later.

The version is inside the schema, not in its file name: `schema/aaa.compiled-index.json`
declares `aaa.compiled-index/1` in its `$id`, and the tree carries the current version
only. An artefact written against an older version is not silently checked against the
newer one - the mismatch is reported, and the older schema is in the history of this
file.

    python -m tools.aaa.schema_check --bundle registry/builds/a10555c9a3c6b520
    python -m tools.aaa.schema_check --artefact runs/<id>/overlay.json
    python -m tools.aaa.schema_check --bundle registry --json
    python -m tools.aaa.schema_check --as aaa.evidence-bundle-component/1 \
        --artefact registry/builds/<id>/evidence-bundle/acl.json

JSON, JSON lines and YAML: the inputs a person edits by hand - the identifier registry,
the findings - are YAML, and they are the ones most likely to be wrong.

`--as` is for the artefacts that carry no label of their own. Adding the field to them
would be the better fix and it is a change to registered bytes, so it waits for a
version bump rather than being slipped in.

`Checker` and `sweep` are the same two steps the command line takes, callable: load the
schemas once, then walk records. A caller that wants the verdict rather than the
printout uses them instead of running this as a subprocess, which is what the test does.

Exit status, one per meaning:

    0   every artefact conforms
    1   an artefact violates its schema
    3   an artefact names a format, or a version of one, that this tree does not carry

3 is separate because the two need different work. A violation is a disagreement
between a tool and a schema; an undefined identifier is a format nobody has written
down, and `schema/index.json` is where that is tracked.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Iterator

import jsonschema
import referencing
import referencing.exceptions
import referencing.jsonschema
import yaml

from ..sbom import spdxio

SCHEMA_FIELD = "schema"
# The human-edited inputs are YAML - the identifier registry, the findings - and they are
# the ones most likely to be wrong, because a person types them. A checker that only read
# JSON left them out.
SUFFIXES = (".json", ".jsonl", ".yaml", ".yml")
SKIP_DIRS = {"cve-records", "patch-corpus", "delta"}
VERDICTS = ("conforms", "violates", "other_version", "undefined", "unlabelled")


def _unretrievable(uri: str):
    """Refuse to fetch a schema nobody put in the tree.

    jsonschema's default retriever calls `urlopen` for a `$ref` it cannot resolve
    locally, which would put a network fetch inside a program under `tools/`. A typo in
    a `$ref` has to fail, and fail here, rather than reach for the network.
    """
    raise referencing.exceptions.NoSuchResource(ref=uri)


class Checker:
    """Every schema in a directory, keyed by the identifier it declares.

    The identifier comes from each schema's own `$id` rather than from its file name, so
    the version lives in one place. The file name is the identifier without the version,
    which is what makes "the tree carries the current version" checkable: two versions of
    one format cannot both be present.
    """

    def __init__(self, root: pathlib.Path):
        self.by_id: dict[str, dict] = {}
        self._validators: dict[str, jsonschema.Draft202012Validator] = {}
        registry = referencing.Registry(retrieve=_unretrievable)
        for path in sorted(root.rglob("*.json")):
            if path.name == "index.json":
                continue
            document = spdxio.read_json(path)
            identifier = document["$id"].rsplit(":", 1)[1]
            expected = f"{identifier.rsplit('/', 1)[0]}.json"
            if path.name != expected:
                raise SystemExit(
                    f"{path} declares {identifier}, so its file name has to be {expected}"
                )
            self.by_id[identifier] = document
            resource = referencing.Resource.from_contents(
                document, default_specification=referencing.jsonschema.DRAFT202012
            )
            registry = registry.with_resource(document["$id"], resource)
        self.registry = registry
        self._check_references(root)

    def _check_references(self, root: pathlib.Path) -> None:
        """Every `$ref` points at a document in this tree.

        Checked once, at load, because the alternative is finding out per artefact: the
        refusal to retrieve turns an unresolvable reference into a failure while
        validating something, which reads as a problem with the artefact.
        """
        known = {document["$id"] for document in self.by_id.values()}
        for identifier, document in self.by_id.items():
            for ref in _references(document):
                target = ref.split("#", 1)[0]
                if target and target not in known:
                    raise SystemExit(
                        f"{identifier} refers to {target}, which {root}/ does not carry"
                    )

    def validator(self, identifier: str) -> jsonschema.Draft202012Validator:
        """One validator per schema, built once.

        A registry holds a few hundred records against forty schemas, and building a
        validator per record built the same object over and over.
        """
        if identifier not in self._validators:
            self._validators[identifier] = jsonschema.Draft202012Validator(
                self.by_id[identifier],
                registry=self.registry,
                format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
            )
        return self._validators[identifier]

    def check(self, record: dict, assume: str | None = None) -> tuple[str, list[str]]:
        # A fallback rather than an override: an artefact that names its own schema is
        # checked against that one, so pointing --as at a directory of mixed artefacts
        # cannot quietly validate the wrong thing.
        identifier = record.get(SCHEMA_FIELD) or assume
        if not isinstance(identifier, str):
            return "unlabelled", []
        if identifier not in self.by_id:
            name = identifier.rsplit("/", 1)[0]
            here = [known for known in self.by_id if known.rsplit("/", 1)[0] == name]
            if here:
                # The format is known and this is not the version in the tree. Reporting
                # it as "no schema" would send a reader looking for something to write,
                # when what they want is `git log -- schema/<name>.json`.
                return "other_version", [f"the tree carries {here[0]}, not {identifier}"]
            return "undefined", []
        validator = self.validator(identifier)
        problems = []
        for error in sorted(validator.iter_errors(record),
                            key=lambda error: list(error.absolute_path)):
            where = "/".join(str(part) for part in error.absolute_path) or "(root)"
            # Truncated, because jsonschema quotes the offending value and one of ours is
            # a 5,000-entry dependency list. A message that fills the terminal hides the
            # next one.
            message = (error.message if len(error.message) <= 160
                       else error.message[:157] + "...")
            problems.append(f"{where}: {message}")
        return ("conforms" if not problems else "violates"), problems


def _references(node) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from _references(value)
    elif isinstance(node, list):
        for value in node:
            yield from _references(value)


def artefacts_in(directory: pathlib.Path):
    for path in sorted(directory.rglob("*")):
        if path.is_dir() or path.suffix not in SUFFIXES:
            continue
        if SKIP_DIRS & set(path.parts):
            continue
        yield path


def records_of(path: pathlib.Path):
    """One record, or one per line for JSON lines.

    Read through the parser rather than into a string first: the largest artefact here is
    38 MB, and decoding it to text before parsing holds two copies of it.
    """
    if path.suffix in (".yaml", ".yml"):
        document = yaml.safe_load(path.read_text())
        if isinstance(document, dict):
            yield str(path), document
        return
    if path.suffix == ".jsonl":
        with open(path, encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if line.strip():
                    yield f"{path}:{number}", json.loads(line)
        return
    document = spdxio.read_json(path)
    if isinstance(document, dict):
        yield str(path), document


def sweep(paths, checker: Checker, assume: str | None = None) -> tuple[dict, dict]:
    """Every record under `paths`, tallied by verdict, with the problems found."""
    results: dict[str, list[str]] = {verdict: [] for verdict in VERDICTS}
    problems: dict[str, list[str]] = {}
    for path in paths:
        for name, record in records_of(path):
            verdict, found = checker.check(record, assume)
            results[verdict].append(
                name if verdict != "undefined" else f"{name} ({record.get(SCHEMA_FIELD)})"
            )
            if found:
                problems[name] = found
    return results, problems


def status_for(results: dict) -> int:
    if results["violates"]:
        return 1
    if results["undefined"] or results["other_version"]:
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schemas", type=pathlib.Path, default=pathlib.Path("schema"))
    parser.add_argument("--artefact", type=pathlib.Path, action="append", default=[])
    parser.add_argument("--bundle", type=pathlib.Path, action="append", default=[],
                        help="a directory: every labelled artefact under it is checked")
    parser.add_argument("--as", dest="assume", default=None,
                        help="the schema to use for artefacts that carry no label of their "
                             "own. A labelled artefact still uses the one it names")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    checker = Checker(args.schemas)

    paths = list(args.artefact)
    for bundle in args.bundle:
        paths.extend(artefacts_in(bundle))
    if not paths:
        parser.error("nothing to check: pass --artefact or --bundle")

    results, problems = sweep(paths, checker, args.assume)

    if args.as_json:
        print(json.dumps({"schemas": len(checker.by_id), **results,
                          "problems": problems}, indent=1, sort_keys=True))
    else:
        print(f"{len(checker.by_id)} schemas, "
              f"{sum(len(v) for v in results.values())} records checked")
        print(f"  conform    {len(results['conforms'])}")
        print(f"  violate    {len(results['violates'])}")
        print(f"  other ver. {len(results['other_version'])}")
        print(f"  undefined  {len(results['undefined'])}")
        print(f"  unlabelled {len(results['unlabelled'])}")
        for name in results["violates"]:
            print(f"\n{name}")
            for problem in problems[name]:
                print(f"    {problem}")
        for name in results["other_version"]:
            print(f"\n{name}")
            for problem in problems[name]:
                print(f"    {problem}  (the older one is in the history of that file)")
        for name in results["undefined"]:
            print(f"\nno schema defined for {name}")

    return status_for(results)


if __name__ == "__main__":
    sys.exit(main())

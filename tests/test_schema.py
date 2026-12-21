# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The schemas describe what the tools actually write, and the catalogue stays complete.

Five checks. The first earns its keep: it fails when a tool starts emitting a field the
schema does not know, which is exactly when a consumer would otherwise find out by
breaking.

    the tracked registry conforms          a schema is a claim about real artefacts
    every format is catalogued             one nobody wrote down should be visible
    a schema is valid, and filed correctly  the version lives in one place
    a schema exists because something writes it
    the three answers stay apart           different work, different exit status

One test per property rather than one per schema. Twenty schemas × three properties was
sixty test names for three things worth knowing.

The schemas are parsed once for the whole file, and the registry is swept in process
rather than through a subprocess. It is the slowest check here either way: 800,000 path
strings against `{"type": "string"}` is most of the time it takes.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

import jsonschema

from tools.aaa import schema_check

ROOT = pathlib.Path(__file__).parents[1]
SCHEMA_DIR = ROOT / "schema"
CATALOGUE = json.loads((SCHEMA_DIR / "index.json").read_text())
# Read once. Three tests ask different questions of the same forty-one files.
SCHEMAS = {
    path: json.loads(path.read_text())
    for path in sorted(SCHEMA_DIR.rglob("*.json"))
    if path.name != "index.json"
}


def _check(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "tools.aaa.schema_check", *args],
        cwd=ROOT, capture_output=True, text=True,
    )


def test_every_schema_is_valid_and_filed_under_its_own_identifier():
    """The version is declared inside the schema, so a file name could disagree with the
    schema in it. This is what makes that impossible."""
    for path, document in SCHEMAS.items():
        jsonschema.Draft202012Validator.check_schema(document)
        identifier = document["$id"].rsplit(":", 1)[1]
        name, _, version = identifier.rpartition("/")
        assert version.isdigit(), f"{path}: {identifier} has to end in a version"
        assert path.name == f"{name}.json", path
        named = document.get("properties", {}).get("schema", {}).get("const")
        if named is not None:
            assert named == identifier, f"{path}: the const and the $id have to agree"


def test_the_catalogue_lists_every_format_the_tools_emit():
    emitted = set()
    for path in sorted([*(ROOT / "tools").rglob("*.py"), *(ROOT / "scripts").glob("*.py")]):
        # Not only `aaa.*`: openvex.check/1 describes someone else's format and is
        # still ours to write down.
        emitted.update(
            re.findall(r'"([a-z][a-z0-9-]*\.[a-z0-9-]+/[0-9]+)"', path.read_text())
        )
    # The hand-edited inputs declare a schema too, in YAML and without quotes. Scanning
    # only Python is how three policy formats stayed uncatalogued: nothing writes them, so
    # no tool held the string.
    for path in sorted([*(ROOT / "policy").glob("*.yaml"),
                        *(ROOT / "corpus").rglob("*.yaml"),
                        *(ROOT / "skills" / "data").rglob("*.yaml")]):
        emitted.update(
            re.findall(r"^schema: *([a-z][a-z0-9-]*\.[a-z0-9-]+/[0-9]+)", path.read_text(),
                       re.MULTILINE)
        )
    missing = sorted(emitted - set(CATALOGUE["artefacts"]))
    assert not missing, (
        f"schema/index.json does not list {missing}. A new artefact format is a "
        "catalogue entry, defined or not"
    )

    # The directory decides the status: schema/ is the specification, schema/internal/ is
    # our own bookkeeping. A file in the wrong place would put a work queue in a document
    # another producer is meant to implement.
    on_disk = {
        document["$id"].rsplit(":", 1)[1]: path.relative_to(SCHEMA_DIR).as_posix()
        for path, document in SCHEMAS.items()
    }
    for identifier, entry in CATALOGUE["artefacts"].items():
        status = entry["status"]
        if status == "not defined yet":
            assert identifier not in on_disk, f"{identifier} has a schema, so say which kind"
            continue
        assert identifier in on_disk, f"{identifier} is catalogued as {status} but has no file"
        assert entry["file"] == on_disk[identifier], identifier
        in_internal = on_disk[identifier].startswith("internal/")
        assert in_internal == (status == "internal"), (
            f"{identifier} is {status} and sits at {on_disk[identifier]}"
        )

    for identifier in CATALOGUE["groups"]["registration_bundle"]:
        assert CATALOGUE["artefacts"][identifier]["status"] == "defined", (
            f"{identifier} travels to a consumer, so its format has to be written down"
        )

    # The elements a bundle declares absent are named in one place, and they have no schema:
    # a format nobody writes is a wish, and the shape belongs to the extraction that fills it.
    from tools.aaa import bundle
    assert sorted(bundle.ABSENT) == sorted(CATALOGUE["groups"]["declared_absent"]["elements"])
    for entry in bundle.ABSENT.values():
        assert "schema" not in entry, "no schema until something writes one"
        assert entry["needed_for"], "say which evidence stays out of reach"


def test_a_schema_exists_because_something_writes_it():
    """The rule that keeps the specification honest. `aaa.common/1` is the exception: it is
    shared definitions rather than an artefact, so nothing emits its identifier."""
    shared = {"aaa.common/1"}
    for identifier, entry in CATALOGUE["artefacts"].items():
        if identifier in shared:
            assert entry["written_by"] is None
            continue
        assert entry["written_by"], (
            f"{identifier} has a schema but nothing writes it. A format with no producer is a "
            "wish; delete the schema or write the producer"
        )


def test_the_tracked_registry_conforms():
    checker = schema_check.Checker(SCHEMA_DIR)
    results, problems = schema_check.sweep(
        schema_check.artefacts_in(ROOT / "registry"), checker
    )
    assert schema_check.status_for(results) == 0, problems

    # The per-component evidence manifests carry no schema field yet, so the identifier
    # comes from the caller. Same checker: the schemas are loaded once for both sweeps.
    bundles = sorted((ROOT / "registry" / "builds").glob("*/evidence-bundle"))
    if bundles:
        results, problems = schema_check.sweep(
            schema_check.artefacts_in(bundles[0]), checker,
            assume="aaa.evidence-bundle-component/1",
        )
        assert schema_check.status_for(results) == 0, problems


def test_the_three_answers_stay_apart(tmp_path):
    """A violation, a format nobody wrote down, and an older version of one need different
    work. A caller that cannot tell them apart treats the last two as something to fix.

    Through the command line, because the exit status is the contract a caller reads."""
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"schema": "aaa.registration/1", "build_id": "nope"}))
    assert _check("--artefact", str(broken)).returncode == 1

    unknown = tmp_path / "unknown.json"
    unknown.write_text(json.dumps({"schema": "aaa.not-a-format/9"}))
    assert _check("--artefact", str(unknown)).returncode == 3

    older = tmp_path / "older.json"
    older.write_text(json.dumps({"schema": "aaa.registration/9"}))
    done = _check("--artefact", str(older))
    assert done.returncode == 3
    assert "aaa.registration/1" in done.stdout, "say which version the tree carries"

#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""How tools/sbom/normalize.py classifies licence relationships.

The classification has to depend on what the origin is, never on where the
relationship sits in the document. Yocto writes the declared licence of a fetched
source archive before the archive's package element, and reading the origin
against the packages seen so far dropped those declarations as if they were
per-file ones, with no error.
"""

from __future__ import annotations

import json

from tools.sbom import normalize

BASE = "http://spdx.org/spdxdocs/synthetic"
INSTALL = f"{BASE}/zlib/package/zlib"
SOURCE = f"{BASE}/zlib/package/zlib-source"
PATCH = f"{BASE}/zlib/file/0001-fix.patch"
BUILD = f"{BASE}/zlib/build/recipe"
NOWHERE = f"{BASE}/zlib/package/not-in-this-document"
EXPRESSION = f"{BASE}/zlib/license/Zlib"


def _declared(origin: str, name: str) -> dict:
    return {
        "type": "Relationship",
        "spdxId": f"{BASE}/zlib/relationship/{name}",
        "relationshipType": "hasDeclaredLicense",
        "creationInfo": "_:creation",
        "from": origin,
        "to": [EXPRESSION],
    }


def _elements() -> tuple[list[dict], dict[str, dict]]:
    """The non-licence elements in document order, and the relationships by origin."""
    elements = [
        {
            "type": "CreationInfo",
            "@id": "_:creation",
            "created": "2026-10-20T05:19:08Z",
            "createdBy": [f"{BASE}/agent"],
            "createdUsing": [f"{BASE}/tool"],
            "specVersion": "3.0.1",
        },
        {"type": "Organization", "spdxId": f"{BASE}/agent",
         "creationInfo": "_:creation", "name": "synthetic agent"},
        {"type": "Tool", "spdxId": f"{BASE}/tool",
         "creationInfo": "_:creation", "name": "synthetic tool"},
        {"type": "simplelicensing_LicenseExpression", "spdxId": EXPRESSION,
         "creationInfo": "_:creation", "simplelicensing_licenseExpression": "Zlib"},
        {"type": "software_Package", "spdxId": INSTALL, "name": "zlib",
         "creationInfo": "_:creation", "software_packageVersion": "1.3.1",
         "software_primaryPurpose": "install",
         "externalIdentifier": [{"type": "ExternalIdentifier",
                                 "externalIdentifierType": "packageUrl",
                                 "identifier": "pkg:generic/zlib@1.3.1"}]},
        {"type": "software_Package", "spdxId": SOURCE, "name": "zlib-1.3.1.tar.xz",
         "creationInfo": "_:creation", "software_packageVersion": "1.3.1",
         "software_primaryPurpose": "source"},
        {"type": "software_File", "spdxId": PATCH, "name": "0001-fix.patch",
         "creationInfo": "_:creation", "software_primaryPurpose": "patch"},
    ]
    relations = {
        INSTALL: _declared(INSTALL, "install"),
        SOURCE: _declared(SOURCE, "source"),
        PATCH: _declared(PATCH, "patch"),
    }
    return elements, relations


def _graph(order: str) -> list[dict]:
    elements, relations = _elements()
    if order == "before":
        return [*relations.values(), *elements]
    if order == "after":
        return [*elements, *relations.values()]
    # Each relationship directly before its own origin: Yocto's shape for the
    # source archives, applied to every origin.
    graph: list[dict] = []
    for element in elements:
        if element.get("spdxId") in relations:
            graph.append(relations[element["spdxId"]])
        graph.append(element)
    return graph


def _run(tmp_path, name: str, graph: list[dict]) -> tuple[bytes, dict, int]:
    # Same file name in every directory, because the name is part of the index.
    directory = tmp_path / name
    directory.mkdir()
    sbom = directory / "image.spdx.json"
    sbom.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                                "@graph": graph}))
    status = normalize.main([
        "--image-sbom", str(sbom), "--build-id", "0000000000000000",
        "--created", "2026-10-20T05:19:08Z",
        "--out-index", str(directory / "normalized.index.json"),
        "--out-spdx", str(directory / "normalized.spdx.json"),
    ])
    index = json.loads((directory / "normalized.index.json").read_text())
    return (directory / "normalized.spdx.json").read_bytes(), index, status


def _derived(index: dict) -> dict:
    # The input's bytes differ between orders, so its digest does, and the digest
    # over the body with it. Everything derived from the content must not.
    return {key: value for key, value in index.items()
            if key not in ("normalised_at", "content_digest", "source")}


def test_normalize_classification_does_not_depend_on_element_order(tmp_path):
    results = {order: _run(tmp_path, order, _graph(order))
               for order in ("before", "after", "interleaved")}
    spdx, index, status = results["after"]
    assert status == 0
    for order, (other_spdx, other_index, _) in results.items():
        assert other_spdx == spdx, order
        assert _derived(other_index) == _derived(index), order

    licensed = {c["name"]: c["has_license"] for c in index["components"]}
    assert licensed == {"zlib": True, "zlib-1.3.1.tar.xz": True}
    assert index["dropped"]["relationship/hasDeclaredLicense(file)"] == 1
    assert "relationship/hasDeclaredLicense(unclassified)" not in index["dropped"]

    # The distributable document carries the shipped component's declaration only.
    kept = [e for e in json.loads(spdx)["@graph"]
            if e.get("relationshipType") == "hasDeclaredLicense"]
    assert [e["from"] for e in kept] == [INSTALL]


def test_normalize_counts_an_origin_that_is_neither_package_nor_file(tmp_path, capsys):
    graph = _graph("after")
    graph.append({"type": "build_Build", "spdxId": BUILD, "creationInfo": "_:creation",
                  "build_buildType": "synthetic"})
    graph.append(_declared(BUILD, "build"))
    graph.append(_declared(NOWHERE, "nowhere"))
    _, index, status = _run(tmp_path, "unclassified", graph)

    # Counted apart from the files, and a warning rather than a failure.
    assert status == 0
    assert index["dropped"]["relationship/hasDeclaredLicense(unclassified)"] == 2
    assert index["dropped"]["relationship/hasDeclaredLicense(file)"] == 1
    error = capsys.readouterr().err
    assert "warning: 2 licence relationship(s)" in error
    assert "relationship/hasDeclaredLicense(unclassified)" in error


def test_normalize_warns_about_nothing_when_every_origin_is_classified(tmp_path, capsys):
    _, _, status = _run(tmp_path, "clean", _graph("before"))
    assert status == 0
    assert "warning" not in capsys.readouterr().err


def test_normalize_output_is_deterministic(tmp_path):
    graph = _graph("interleaved")
    first_spdx, first, _ = _run(tmp_path, "first", graph)
    second_spdx, second, _ = _run(tmp_path, "second", graph)
    # The distributable document is byte-identical. The index differs only in the
    # wall-clock field, which the content digest leaves out.
    assert first_spdx == second_spdx
    assert first["content_digest"] == second["content_digest"]
    first.pop("normalised_at")
    second.pop("normalised_at")
    assert first == second

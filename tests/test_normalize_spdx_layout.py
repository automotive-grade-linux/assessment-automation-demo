#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The order and layout of the distributable document written by normalize.py.

The digest of normalized.spdx.json is part of the registration, so a document with
the same content has to come out with the same bytes whatever order the input lists
things in. The lists inside an element are sets and are put in one order; the file
is written in the layout Prettier 3 gives JSON by default, so formatting it in an
editor changes nothing.
"""

from __future__ import annotations

import json

import pytest

from tools.sbom import normalize

BASE = "http://spdx.org/spdxdocs/synthetic"
ZLIB = f"{BASE}/zlib/package/libz1"
BAR = f"{BASE}/bar/package/libbar"
FOO = f"{BASE}/foo/package/libfoo"
EXPRESSION = f"{BASE}/license/Zlib"


def _identifier(kind: str, value: str, **more: str) -> dict:
    return {"type": "ExternalIdentifier", "externalIdentifierType": kind,
            "identifier": value, **more}


def _package(spdx_id: str, name: str, identifiers: list[dict]) -> dict:
    return {"type": "software_Package", "spdxId": spdx_id, "name": name,
            "creationInfo": "_:creation", "software_packageVersion": "1.0",
            "software_primaryPurpose": "install", "externalIdentifier": identifiers}


def _declared(origin: str, name: str) -> dict:
    return {"type": "Relationship", "spdxId": f"{BASE}/relationship/{name}",
            "relationshipType": "hasDeclaredLicense", "creationInfo": "_:creation",
            "from": origin, "to": [EXPRESSION]}


def _graph(zlib_identifiers: list[dict], targets: list[str]) -> list[dict]:
    return [
        {"type": "CreationInfo", "@id": "_:creation", "created": "2026-10-20T05:19:08Z",
         "createdBy": [f"{BASE}/agent"], "createdUsing": [f"{BASE}/tool"],
         "specVersion": "3.0.1"},
        {"type": "Organization", "spdxId": f"{BASE}/agent", "creationInfo": "_:creation",
         "name": "synthetic agent"},
        {"type": "Tool", "spdxId": f"{BASE}/tool", "creationInfo": "_:creation",
         "name": "synthetic tool"},
        {"type": "simplelicensing_LicenseExpression", "spdxId": EXPRESSION,
         "creationInfo": "_:creation", "simplelicensing_licenseExpression": "Zlib"},
        _package(ZLIB, "libz1", zlib_identifiers),
        _package(BAR, "libbar", [_identifier("packageUrl", "pkg:generic/bar@1.0")]),
        _package(FOO, "libfoo", [_identifier("packageUrl", "pkg:generic/foo@1.0")]),
        _declared(ZLIB, "zlib"), _declared(BAR, "bar"), _declared(FOO, "foo"),
        {"type": "LifecycleScopedRelationship", "spdxId": f"{BASE}/relationship/depends",
         "relationshipType": "dependsOn", "creationInfo": "_:creation", "scope": "runtime",
         "from": ZLIB, "to": targets},
    ]


PURL = _identifier("packageUrl", "pkg:yocto/core/zlib@1.3.2")
CPE_GNU = _identifier("cpe23", "cpe:2.3:*:gnu:zlib:1.3.2:*:*:*:*:*:*:*")
CPE_ZLIB = _identifier("cpe23", "cpe:2.3:*:zlib:zlib:1.3.2:*:*:*:*:*:*:*")


def _written(tmp_path, name: str, graph: list[dict]) -> bytes:
    # Same file name in every directory, because the name is part of the index.
    directory = tmp_path / name
    directory.mkdir()
    sbom = directory / "image.spdx.json"
    sbom.write_text(json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                                "@graph": graph}))
    assert normalize.main([
        "--image-sbom", str(sbom), "--build-id", "0000000000000000",
        "--created", "2026-10-20T05:19:08Z",
        "--out-index", str(directory / "normalized.index.json"),
        "--out-spdx", str(directory / "normalized.spdx.json"),
    ]) == 0
    return (directory / "normalized.spdx.json").read_bytes()


def _element(document: bytes, spdx_id: str) -> dict:
    return next(e for e in json.loads(document)["@graph"] if e.get("spdxId") == spdx_id)


def test_normalize_writes_set_valued_lists_in_one_order(tmp_path):
    variants = {
        "as-upstream": _graph([PURL, CPE_ZLIB, CPE_GNU], [FOO, BAR]),
        "reversed": _graph([CPE_GNU, CPE_ZLIB, PURL], [BAR, FOO]),
        "elements-reversed": list(reversed(_graph([CPE_ZLIB, PURL, CPE_GNU], [FOO, BAR]))),
    }
    written = {name: _written(tmp_path, name, graph) for name, graph in variants.items()}
    assert len(set(written.values())) == 1

    document = written["as-upstream"]
    identifiers = _element(document, ZLIB)["externalIdentifier"]
    # packageUrl first, where upstream writes it; then type and identifier.
    assert [i["identifier"] for i in identifiers] == [
        PURL["identifier"], CPE_GNU["identifier"], CPE_ZLIB["identifier"]]
    assert _element(document, f"{BASE}/relationship/depends")["to"] == [BAR, FOO]


def test_identifiers_that_differ_only_in_a_comment_still_have_one_order(tmp_path):
    first = _identifier("cpe23", CPE_GNU["identifier"], comment="first")
    second = _identifier("cpe23", CPE_GNU["identifier"], comment="second")
    one = _written(tmp_path, "one", _graph([PURL, first, second], [FOO]))
    other = _written(tmp_path, "other", _graph([second, PURL, first], [FOO]))
    assert one == other


# Formatting this text with Prettier 3 at its defaults leaves it unchanged; the
# width is 80, and the "fit" line is exactly 80 columns with its comma.
PRETTIER_SHAPE = """{
  "empty": [],
  "fit": ["xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"],
  "nested": {
    "k": [1, 2],
    "n": null,
    "t": true
  },
  "nofit": [
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  ],
  "obj": {},
  "objs": [
    {
      "z": 1
    }
  ],
  "short": ["a", "b"],
  "wide": ["日本語"]
}
"""


def test_layout_is_the_shape_prettier_gives_json():
    value = {"short": ["a", "b"], "fit": ["x" * 66], "nofit": ["x" * 65], "empty": [],
             "obj": {}, "nested": {"k": [1, 2], "t": True, "n": None},
             "objs": [{"z": 1}], "wide": ["日本語"]}
    assert normalize.layout(value) == PRETTIER_SHAPE


def test_layout_counts_a_wide_character_as_two_columns():
    # "  \"wide\": " is 10 columns, the brackets and quotes 4, each character 2.
    assert normalize.layout({"wide": ["日" * 33]}).count("\n") == 3
    assert normalize.layout({"wide": ["日" * 34]}).count("\n") == 5


def test_layout_reads_back_as_the_same_value_and_is_stable():
    value = json.loads(PRETTIER_SHAPE)
    assert json.loads(normalize.layout(value)) == value
    assert normalize.layout(json.loads(normalize.layout(value))) == normalize.layout(value)


@pytest.mark.parametrize("value", [{"ratio": 0.5}, {"pairs": [[1, 2]]}])
def test_layout_refuses_a_value_prettier_prints_differently(value):
    with pytest.raises(ValueError):
        normalize.layout(value)

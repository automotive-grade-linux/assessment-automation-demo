# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What `tools/sbom/compare.py` has to answer, and the ways it could answer wrong.

The program exists because a re-derived artefact differs from the registered one in
one wall-clock field, so the checks that matter are: does it call that equivalent,
does it still name a real difference, does it always say what it set aside, does it
read both shapes the repository has, and does its exit status distinguish the three
answers a caller has to tell apart.
"""

import json
import subprocess
import sys

import pytest

from tools.sbom import compare


def write(path, obj):
    path.write_text(json.dumps(obj, indent=1), encoding="utf-8")
    return str(path)


def index_doc(**overrides):
    """A plain-JSON artefact shaped like a normalised index."""
    return {
        "build_id": "254dd66f04c7e6e7",
        "schema": "aaa.normalized-sbom/1",
        "components": [{"name": "acl", "versions": ["2.3.2"]}],
        "normalised_at": "2026-08-28T12:05:23+00:00",
        **overrides,
    }


def spdx_doc(*graph):
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": list(graph)}


def test_a_fresh_wall_clock_alone_is_equivalence(tmp_path):
    """The case the program was written for: re-derivation restamps and nothing else.

    Failure: every re-derivation looks like a content change, and "did anything
    change" goes back to being answered by a hand-written script.
    """
    left = write(tmp_path / "left.json", index_doc())
    right = write(tmp_path / "right.json", index_doc(normalised_at="2026-09-01T00:48:09+00:00"))

    assert left != right  # different files, and their bytes differ
    result = compare.compare(left, right)

    assert result["equivalent"], result["differences"]
    assert result["count"] == 0


def test_the_ignored_field_is_the_only_difference_when_nothing_is_ignored(tmp_path):
    """Setting the field aside must not be hiding anything else.

    Failure: the ignore list silences a real difference and the verdict is trusted
    anyway. Passing an empty list is how a caller checks what the default covered.
    """
    left = write(tmp_path / "left.json", index_doc())
    right = write(tmp_path / "right.json", index_doc(normalised_at="2026-09-01T00:48:09+00:00"))

    result = compare.compare(left, right, ignore=())

    assert result["count"] == 1
    assert result["differences"][0].startswith("normalised_at: ")


def test_a_real_difference_is_named_and_not_merely_counted(tmp_path):
    """A count is not an answer: the field has to appear in the report.

    Failure: the program says two documents differ and the reader still has to
    write the script that says how.
    """
    left = write(tmp_path / "left.json", index_doc())
    right = write(tmp_path / "right.json", index_doc(build_id="fd84f7ea87f5b800"))

    result = compare.compare(left, right)

    assert not result["equivalent"]
    assert result["differences"] == [
        'build_id: "254dd66f04c7e6e7" != "fd84f7ea87f5b800"'
    ]


def test_a_collection_names_what_was_added_and_removed(tmp_path):
    """Lists of unequal length are compared as sets, both directions named."""
    left = write(tmp_path / "left.json", index_doc(components=[{"name": "acl"}, {"name": "at"}]))
    right = write(tmp_path / "right.json", index_doc(components=[{"name": "acl"}]))

    result = compare.compare(left, right)

    assert result["differences"] == ['components: only in left ({"name":"at"})']


def test_an_ignored_field_is_dropped_at_every_depth(tmp_path):
    """`created` sits inside a CreationInfo, not at the top of a document.

    Failure: the field is only ignored where it happens to have been seen first,
    and nesting smuggles a wall-clock back into the verdict.
    """
    left = write(tmp_path / "left.json", index_doc(source={"created": "a", "sha256": "x"}))
    right = write(tmp_path / "right.json", index_doc(source={"created": "b", "sha256": "x"}))

    assert compare.compare(left, right)["equivalent"]


# --- the SPDX shape -------------------------------------------------------------

def test_spdx_elements_are_matched_by_id_and_not_by_position(tmp_path):
    """A graph is a set. Reordering it does not change the document.

    Failure: two documents holding the same elements in a different order are
    reported as wholly different, which is every difference and therefore none.
    """
    a = {"spdxId": "urn:a", "type": "Package", "name": "acl"}
    b = {"spdxId": "urn:b", "type": "Package", "name": "at"}
    left = write(tmp_path / "left.json", spdx_doc(a, b))
    right = write(tmp_path / "right.json", spdx_doc(b, a))

    assert compare.compare(left, right)["equivalent"]


def test_spdx_reports_the_ids_on_one_side_and_the_properties_that_differ(tmp_path):
    left = write(tmp_path / "left.json", spdx_doc(
        {"spdxId": "urn:a", "type": "Package", "name": "acl", "created": "2026-01-01T00:00:00Z"},
        {"spdxId": "urn:gone", "type": "Package", "name": "at"},
    ))
    right = write(tmp_path / "right.json", spdx_doc(
        {"spdxId": "urn:a", "type": "Package", "name": "acl-2", "created": "2026-09-01T00:00:00Z"},
        {"spdxId": "urn:new", "type": "Package", "name": "bc"},
    ))

    result = compare.compare(left, right)

    # Two elements only on one side, one element differing in one property. The
    # `created` values differ too and must not be counted.
    assert result["count"] == 3
    assert result["differences"] == [
        "only in left: urn:gone",
        "only in right: urn:new",
        'urn:a: name: "acl" != "acl-2"',
    ]


def test_a_creation_info_blank_node_has_identity_too(tmp_path):
    """`@id` is the id a CreationInfo carries, and 94 of them are in the real subset."""
    left = write(tmp_path / "left.json", spdx_doc(
        {"@id": "_:CreationInfo0", "type": "CreationInfo", "specVersion": "3.0.1"}
    ))
    right = write(tmp_path / "right.json", spdx_doc(
        {"@id": "_:CreationInfo0", "type": "CreationInfo", "specVersion": "3.0.0"}
    ))

    result = compare.compare(left, right)
    assert result["differences"] == ['_:CreationInfo0: specVersion: "3.0.1" != "3.0.0"']


def test_a_repeated_id_is_not_the_same_document_as_a_single_one(tmp_path):
    """Keying by id collapses a duplicate, so the element count is checked as well.

    Failure: a document stating an element twice compares equal to one stating it
    once, and the difference is invisible to every later digest.
    """
    element = {"spdxId": "urn:a", "type": "Package", "name": "acl"}
    left = write(tmp_path / "left.json", spdx_doc(element, element))
    right = write(tmp_path / "right.json", spdx_doc(element))

    result = compare.compare(left, right)
    assert not result["equivalent"]
    assert "more than once" in result["differences"][0]


def test_the_report_is_the_same_on_every_run(tmp_path):
    """Deterministic, like everything under tools/: same inputs, same bytes out."""
    left = write(tmp_path / "left.json", spdx_doc(
        *({"spdxId": f"urn:{n}", "type": "Package", "name": str(n)} for n in range(30))
    ))
    right = write(tmp_path / "right.json", spdx_doc(
        *({"spdxId": f"urn:{n}", "type": "Package", "name": "x"} for n in range(30))
    ))

    runs = [
        subprocess.run(
            [sys.executable, "-m", "tools.sbom.compare", left, right, "--limit", "4"],
            capture_output=True, text=True, check=False,
        ).stdout
        for _ in range(3)
    ]
    assert runs[0] == runs[1] == runs[2]


# --- exit status ----------------------------------------------------------------

def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "tools.sbom.compare", *arguments],
        capture_output=True, text=True, check=False,
    )


def test_the_exit_status_tells_the_three_answers_apart(tmp_path):
    """Equivalent, differs, could not read. One status each.

    Failure: this repository has already swallowed a digest mismatch because one
    exit status meant two things (AGENTS.md, "One program, one job").
    """
    same_a = write(tmp_path / "a.json", index_doc())
    same_b = write(tmp_path / "b.json", index_doc(normalised_at="2026-09-01T00:00:00+00:00"))
    other = write(tmp_path / "c.json", index_doc(build_id="other"))
    broken = tmp_path / "broken.json"
    broken.write_text("not json", encoding="utf-8")

    assert run(same_a, same_b).returncode == compare.EQUIVALENT == 0
    assert run(same_a, other).returncode == compare.DIFFERS == 1
    assert run(same_a, str(tmp_path / "absent.json")).returncode == compare.UNREADABLE == 3
    assert run(same_a, str(broken)).returncode == compare.UNREADABLE == 3
    # argparse owns 2, so nothing else may mean it.
    assert run(same_a).returncode == 2


@pytest.mark.parametrize("shape", ["json", "spdx"])
def test_an_identical_file_compared_with_itself_is_equivalent(tmp_path, shape):
    document = index_doc() if shape == "json" else spdx_doc(
        {"spdxId": "urn:a", "type": "Package", "name": "acl"}
    )
    path = write(tmp_path / "doc.json", document)
    assert run(path, path).returncode == compare.EQUIVALENT

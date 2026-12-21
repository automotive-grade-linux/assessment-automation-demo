# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What `tools/sbom/openvex.py` has to get right about OpenVEX v0.2.0.

Two halves, and they fail differently. The assembling half must refuse to produce a
document that only looks like OpenVEX, so its failures are raised. The checking half
must name every fault in a document somebody else wrote, so its failures are returned
and the tests count them.

The cases that matter are the ones a required-field list does not cover: a document
with every mandatory field can still hold a `not_affected` with no reason to believe
it, or an `affected` with nothing to do about it. Those two conditional rules are what
makes the difference between a conformance check and a schema.
"""

import json
import subprocess
import sys

import pytest

from tools.sbom import openvex

AUTHOR = "AAA proof of concept"
DOC_ID = "https://example.invalid/vex/aaa-2026-08-31-1"
WHEN = "2026-08-31T09:12:44+00:00"


def statement(**overrides):
    """A conformant `fixed` statement: neither conditional rule applies to it, so it
    is the base a test can break in exactly one way."""
    return {
        "vulnerability": {"name": "CVE-2026-0001"},
        "status": "fixed",
        "products": [{"@id": "pkg:generic/acl@2.3.2"}],
        **overrides,
    }


def build(**overrides):
    arguments = {
        "doc_id": DOC_ID,
        "author": AUTHOR,
        "timestamp": WHEN,
        "version": 1,
        "statements": [statement()],
        **overrides,
    }
    return openvex.document(**arguments)


def fake_vexctl(path, *, status=0, merged=None, message="", version="v0.4.4", argv=None):
    """A stand-in for the reference implementation.

    The suite has to stay green on a machine with no vexctl, and monkeypatching
    `subprocess` would test the mock rather than the wrapper - so the exit status, the
    merged document and the stderr all come from a real process. It is also what makes
    the "named but absent" case testable at all.

    `merged` is what a real `merge` writes to stdout: the document, as JSON. `argv`
    names a file the script appends its arguments to, which is how the invocation gets
    pinned.
    """
    if merged is None:
        merged = {"@context": openvex.CONTEXT, "statements": [{"status": "fixed"}]}
    body = json.dumps(merged).replace("\\", "\\\\").replace('"', '\\"')
    path.write_text(
        "#!/bin/sh\n"
        + (f'echo "$@" >> "{argv}"\n' if argv else "")
        # The real one prints six lines of ASCII art before it says anything useful.
        + f'if [ "$1" = version ]; then echo " _   _ "; echo "GitVersion:    {version}"; exit 0; fi\n'
        + f'echo "{message}" >&2\n'
        # A failed load writes no document on stdout, which is what the real one does.
        + (f"exit {status}\n" if status else f'echo "{body}"\nexit 0\n')
    )
    path.chmod(0o755)
    return str(path)


def run_cli(*arguments):
    """`AAA_VEXCTL` is cleared: whether the machine happens to have vexctl installed
    must not decide what these tests are testing. The one test that is about the
    variable sets it itself."""
    import os

    environment = {key: value for key, value in os.environ.items() if key != "AAA_VEXCTL"}
    return subprocess.run(
        [sys.executable, "-m", "tools.sbom.openvex", *arguments],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )


def check_cli(document, out, *arguments):
    result = run_cli("check", "--document", str(document), "--out", str(out), *arguments)
    return result, json.loads(out.read_text()) if out.exists() else None


# --- assembling -------------------------------------------------------------------


def test_a_minimal_document_conforms_and_says_so_in_its_context():
    """The base case. Failure here means nothing below is testing what it claims."""
    doc = build()

    assert doc["@context"] == openvex.CONTEXT == "https://openvex.dev/ns/v0.2.0"
    assert doc["@id"] == DOC_ID
    assert doc["author"] == AUTHOR
    assert doc["timestamp"] == WHEN
    assert doc["version"] == 1
    assert len(doc["statements"]) == 1
    assert openvex.validate(doc) == []


@pytest.mark.parametrize(
    "field", ["doc_id", "author", "timestamp", "version"]
)
def test_a_missing_required_field_is_refused_rather_than_defaulted(field):
    """Nothing is invented. An author, an id and a timestamp say who is speaking and
    when, and a document naming the wrong one is worse than one that refuses to exist.

    Failure: a document goes out attributed to a default nobody chose.
    """
    with pytest.raises(ValueError) as raised:
        build(**{field: None})

    assert "does not conform" in str(raised.value)


def test_an_unknown_status_is_refused():
    """The status vocabulary is closed. `wont_fix` is a status a reader has to guess at."""
    with pytest.raises(ValueError) as raised:
        build(statements=[statement(status="wont_fix")])

    assert '"status" is "wont_fix"' in str(raised.value)


def test_an_unknown_justification_is_refused():
    with pytest.raises(ValueError) as raised:
        build(
            statements=[
                statement(status="not_affected", justification="not_in_the_build")
            ]
        )

    assert '"justification" is "not_in_the_build"' in str(raised.value)


def test_every_declared_status_and_justification_is_accepted():
    """The constants and the check cannot drift: a value declared and then rejected
    would be a vocabulary that exists only in the docstring."""
    for status in openvex.STATUSES:
        extra = {
            "not_affected": {"justification": openvex.JUSTIFICATIONS[0]},
            "affected": {"action_statement": "upgrade to 2.3.3"},
        }.get(status, {})
        assert openvex.validate(build(statements=[statement(status=status, **extra)])) == []

    for justification in openvex.JUSTIFICATIONS:
        doc = build(
            statements=[statement(status="not_affected", justification=justification)]
        )
        assert openvex.validate(doc) == []


# --- the two conditional rules ----------------------------------------------------


def test_not_affected_with_neither_justification_nor_impact_statement_is_refused():
    """The rule the whole module is worth having for.

    Every required field is present here. What is missing is any reason to believe
    the claim, and a `not_affected` nobody has to justify is the one statement this
    repository must never emit (invariant 3).
    """
    with pytest.raises(ValueError) as raised:
        build(statements=[statement(status="not_affected")])

    assert 'neither a "justification" nor an "impact_statement"' in str(raised.value)


@pytest.mark.parametrize(
    "satisfying",
    [
        {"justification": "vulnerable_code_not_present"},
        {"impact_statement": "the vulnerable parser is not built in this configuration"},
    ],
)
def test_either_one_satisfies_not_affected(satisfying):
    """Either, not both. A justification from the vocabulary and a sentence of prose
    are two ways to say the same thing, and OpenVEX accepts both."""
    assert openvex.validate(
        build(statements=[statement(status="not_affected", **satisfying)])
    ) == []


def test_affected_without_an_action_statement_is_refused():
    """Raising the stated risk is free, but `affected` still has to say what to do."""
    with pytest.raises(ValueError) as raised:
        build(statements=[statement(status="affected")])

    assert 'carries no "action_statement"' in str(raised.value)

    assert openvex.validate(
        build(statements=[statement(status="affected", action_statement="upgrade to 2.3.3")])
    ) == []


def test_a_statement_timestamp_overrides_the_documents_and_is_held_to_the_format():
    """A statement timestamp is the one a reader will use, so it has to parse.

    Failure: an unparseable statement timestamp is skipped and the reader silently
    falls back to the document's, dating the statement to the wrong day.
    """
    later = "2026-09-01T00:48:09Z"
    doc = build(statements=[statement(timestamp=later)])

    assert openvex.validate(doc) == []
    assert doc["timestamp"] == WHEN
    assert doc["statements"][0]["timestamp"] == later

    with pytest.raises(ValueError) as raised:
        build(statements=[statement(timestamp="1 September 2026")])
    assert '"timestamp" is not an RFC 3339 timestamp' in str(raised.value)


def test_a_timestamp_without_an_offset_is_not_rfc_3339():
    """RFC 3339 is not all of ISO 8601: the offset is mandatory, and a naive
    timestamp read as UTC is a guess this module does not make."""
    with pytest.raises(ValueError):
        build(timestamp="2026-08-31T09:12:44")

    with pytest.raises(ValueError):
        build(timestamp="2026-13-31T09:12:44+00:00")  # shape fine, month is not


def test_an_id_has_to_be_an_iri_and_a_version_an_integer():
    with pytest.raises(ValueError) as raised:
        build(doc_id="aaa-2026-08-31-1")
    assert "not an IRI" in str(raised.value)

    with pytest.raises(ValueError) as raised:
        build(version="1")
    assert '"version" is not an integer' in str(raised.value)

    # `True` is an int as far as isinstance is concerned, and is not a version.
    with pytest.raises(ValueError):
        build(version=True)


def test_the_context_of_another_openvex_version_is_reported():
    doc = build()
    doc["@context"] = "https://openvex.dev/ns/v0.0.1"

    assert openvex.validate(doc) == [
        f'document: "@context" is "https://openvex.dev/ns/v0.0.1", not "{openvex.CONTEXT}"'
    ]


def test_repeated_calls_are_byte_identical():
    """The claim the module makes: a document can be re-derived and compared.

    Failure: re-deriving an overlay from the same statements produces different bytes,
    the digest moves, and every entry that cited it becomes unverifiable.
    """
    first = json.dumps(build(), sort_keys=False)
    second = json.dumps(build(), sort_keys=False)

    assert first == second


def test_statement_order_does_not_follow_the_callers():
    """Ordering is by vulnerability, then products, then status. Not by arrival.

    Failure: two runs over the same statements in a different order produce two
    documents, and "did anything change" cannot be answered by comparing them.
    """
    one = statement(vulnerability={"name": "CVE-2026-0001"})
    two = statement(vulnerability={"name": "CVE-2026-0002"})
    three = statement(
        vulnerability={"name": "CVE-2026-0003"}, products=[{"@id": "pkg:generic/at@3.2.5"}]
    )

    forwards = build(statements=[one, two, three])
    backwards = build(statements=[three, two, one])

    assert forwards == backwards
    assert [openvex.vulnerability_name(s) for s in forwards["statements"]] == [
        "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003",
    ]


def test_two_statements_on_the_same_cve_are_ordered_by_product_then_status():
    """Same CVE, two products: the products decide, and never arrival order."""
    later = statement(products=[{"@id": "pkg:generic/b@1"}])
    earlier = statement(products=[{"@id": "pkg:generic/a@1"}])

    doc = build(statements=[later, earlier])

    assert [s["products"] for s in doc["statements"]] == [
        [{"@id": "pkg:generic/a@1"}], [{"@id": "pkg:generic/b@1"}]
    ]


def test_the_key_order_does_not_depend_on_how_the_caller_built_a_statement():
    """A caller assembling a statement from a record it read inserts keys in its own
    order. The bytes must not record that."""
    forwards = {"vulnerability": {"name": "CVE-2026-0001"}, "status": "fixed"}
    backwards = {"status": "fixed", "vulnerability": {"name": "CVE-2026-0001"}}

    assert json.dumps(build(statements=[forwards])) == json.dumps(
        build(statements=[backwards])
    )


# --- the CLI, and the crosscheck ----------------------------------------------
#
# Four states, and the record has to distinguish all four: conformant and read by the
# reference implementation, conformant with nobody asked, conformant with a named
# binary that is not there, and not conformant.


def test_conformant_and_accepted_by_the_reference_implementation(tmp_path):
    """Both checks ran and both passed, and the record says which was which.

    The tool, its version and the digest of the binary are in the record so the same
    question can be put to the same build later.
    """
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))
    binary = fake_vexctl(tmp_path / "vexctl")

    result, record = check_cli(path, tmp_path / "check.json", "--vexctl", binary)

    assert result.returncode == openvex.CONFORMANT, result.stdout
    assert record["schema"] == "openvex.check/1"
    assert record["conformant"] is True
    assert record["structural"] == {"conformant": True, "problems": []}
    assert record["document"]["path"] == "overlay.json"
    assert record["document"]["sha256"].startswith("sha256:")
    assert record["reference"]["tool"] == "openvex/vexctl"
    assert record["reference"]["requested"] is True
    assert record["reference"]["available"] is True
    assert record["reference"]["accepted"] is True
    assert record["reference"]["version"] == "v0.4.4"
    assert record["reference"]["binary_sha256"].startswith("sha256:")
    assert record["reference"]["statements_read"] == 1
    # What that answer is worth is stated where a reader will see it.
    assert "not a validator passing it" in record["reference"]["detail"]


def test_conformant_with_nobody_asked(tmp_path):
    """No --vexctl and no AAA_VEXCTL: the structural check stands alone and says so.

    Failure: "nobody asked" and "it said yes" print the same, and a run that consulted
    nothing looks like one that got an answer.
    """
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))

    result, record = check_cli(path, tmp_path / "check.json")

    assert result.returncode == openvex.CONFORMANT, result.stdout
    assert record["conformant"] is True
    assert record["reference"]["requested"] is False
    assert record["reference"]["available"] is False
    assert record["reference"]["accepted"] is None
    assert record["reference"]["statements_read"] is None
    assert "was not asked" in record["reference"]["detail"]
    assert "not requested" in result.stdout


def test_a_named_binary_that_is_absent_is_a_failure_and_not_a_skip(tmp_path):
    """Asking for a crosscheck and not getting one must not look like a pass.

    The structural check passes here, so the non-zero status comes from the absent
    binary alone - which is the whole point (`spdx_validate.py` takes the same stance
    about its jar).
    """
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))

    result, record = check_cli(
        path, tmp_path / "check.json", "--vexctl", str(tmp_path / "vexctl")
    )

    assert result.returncode == openvex.FAILED
    assert record["conformant"] is True
    assert record["reference"]["requested"] is True
    assert record["reference"]["available"] is False
    assert record["reference"]["accepted"] is None
    assert "not an executable file" in record["reference"]["detail"]


def test_a_file_that_is_not_executable_is_not_a_validator(tmp_path):
    """A path that exists is not a binary that runs."""
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))
    (tmp_path / "vexctl").write_text("not a binary")

    result, record = check_cli(
        path, tmp_path / "check.json", "--vexctl", str(tmp_path / "vexctl")
    )

    assert result.returncode == openvex.FAILED
    assert record["reference"]["available"] is False


def test_not_conformant_lists_every_problem_and_exits_non_zero(tmp_path):
    path = tmp_path / "overlay.json"
    doc = build()
    doc["statements"] = [statement(status="not_affected"), statement(status="affected")]
    del doc["author"]
    path.write_text(json.dumps(doc))

    result, record = check_cli(path, tmp_path / "check.json")

    assert result.returncode == openvex.FAILED
    assert record["conformant"] is False
    assert len(record["structural"]["problems"]) == 3
    assert "3 problem(s)" in result.stdout, result.stdout
    assert '"author" is missing' in result.stdout
    assert 'neither a "justification"' in result.stdout
    assert 'carries no "action_statement"' in result.stdout


def test_a_parse_the_reference_implementation_accepts_does_not_make_it_conformant(tmp_path):
    """The distinction the field names are chosen for.

    go-vex is permissive: it reads a document our checks refuse. `conformant` is the
    structural result alone, so a permissive parse cannot vouch for a document.
    """
    path = tmp_path / "overlay.json"
    doc = build()
    doc["statements"] = [statement(status="not_affected")]
    path.write_text(json.dumps(doc))
    binary = fake_vexctl(tmp_path / "vexctl")

    result, record = check_cli(path, tmp_path / "check.json", "--vexctl", binary)

    assert result.returncode == openvex.FAILED
    assert record["reference"]["accepted"] is True
    assert record["conformant"] is False


def test_an_unreadable_document_is_not_the_same_answer_as_a_bad_one(tmp_path):
    """A caller that cannot tell "could not read it" from "it is not conformant" is
    the swallowed-digest-mismatch failure again."""
    out = tmp_path / "check.json"
    missing = run_cli("check", "--document", str(tmp_path / "nowhere.json"), "--out", str(out))
    assert missing.returncode == openvex.UNREADABLE
    assert "cannot check" in missing.stdout

    garbage = tmp_path / "overlay.json"
    garbage.write_text("this is not JSON")
    result, _ = check_cli(garbage, out)
    assert result.returncode == openvex.UNREADABLE


def test_the_environment_can_name_the_validator(tmp_path):
    """`AAA_VEXCTL`, the same shape as `AAA_SPDX_TOOLS_JAR`."""
    import os

    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))
    out = tmp_path / "check.json"
    binary = fake_vexctl(tmp_path / "vexctl")

    result = subprocess.run(
        [
            sys.executable, "-m", "tools.sbom.openvex", "check",
            "--document", str(path), "--out", str(out),
        ],
        capture_output=True, text=True, check=False,
        env={**os.environ, "AAA_VEXCTL": binary},
    )

    assert result.returncode == openvex.CONFORMANT, result.stdout
    assert json.loads(out.read_text())["reference"]["available"] is True


def test_the_invocation_is_merge_and_the_document_is_its_argument(tmp_path):
    """Pinned, because `list` is not a document verb and coming back would break
    everything quietly.

    Measured against vexctl v0.4.4: `list` prints the valid values of `status` and
    `justification`, takes a field name, and exits 1 on anything else - including a
    conformant document. Wired that way, `accepted` would be false for every document
    this repository will ever produce: a check that always fails, and one that blocks.
    """
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))
    seen = tmp_path / "argv"
    binary = fake_vexctl(tmp_path / "vexctl", argv=seen)

    record = openvex.reference(path, binary)

    assert openvex.REFERENCE_INVOCATION == ("merge",)
    assert record["invocation"] == "merge <document>"
    assert seen.read_text().splitlines() == ["version", f"merge {path}"]


def test_the_merged_document_is_not_read_as_a_diagnosis(tmp_path):
    """`merge` writes the document to stdout. Keeping that as the detail would bury
    the one line on stderr that says what was wrong."""
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))
    binary = fake_vexctl(
        tmp_path / "vexctl",
        status=1,
        message="error loading file: unable to cast context",
    )

    record = openvex.reference(path, binary)

    assert record["accepted"] is False
    assert record["detail"] == "error loading file: unable to cast context"
    assert record["statements_read"] is None


def test_the_real_binary_behaves_the_way_the_docstring_says(tmp_path):
    """The measurements the module is wired against, put to the actual binary.

    Skipped where vexctl is not installed, which is most machines and every CI runner
    here - so the docstring is the record and this is the check on it. What it pins is
    the pair the wiring depends on: `merge` discriminates at all, and it accepts a
    document our own check refuses, which is why `reference.accepted` is not a
    conformance verdict.
    """
    import os
    import shutil

    binary = os.environ.get("AAA_VEXCTL") or shutil.which("vexctl")
    if not binary:
        pytest.skip("no vexctl: set AAA_VEXCTL to the reference implementation")

    good = tmp_path / "good.json"
    good.write_text(json.dumps(build()))
    answer = openvex.reference(good, binary)
    assert answer["accepted"] is True
    assert answer["statements_read"] == 1
    # A version, not the first line of the ASCII art the banner opens with.
    assert answer["version"] and answer["version"].startswith("v"), answer["version"]

    wrong_context = json.loads(good.read_text())
    wrong_context["@context"] = "https://example.invalid/ns/v9"
    other = tmp_path / "other-context.json"
    other.write_text(json.dumps(wrong_context))
    assert openvex.reference(other, binary)["accepted"] is False

    # The finding: every required field present, a rule broken, and go-vex loads it.
    unjustified = json.loads(good.read_text())
    unjustified["statements"][0]["status"] = "not_affected"
    weak = tmp_path / "unjustified.json"
    weak.write_text(json.dumps(unjustified))
    assert openvex.reference(weak, binary)["accepted"] is True
    assert openvex.validate(unjustified) != []


def test_the_statement_count_comes_from_the_merged_document(tmp_path):
    """A real count off `merge`'s stdout, and null when the output is not a document.

    Failure: the count is inferred from console text, and an output format nobody
    measured becomes load-bearing. It never decides `accepted` either way.
    """
    path = tmp_path / "overlay.json"
    path.write_text(json.dumps(build()))

    counted = fake_vexctl(
        tmp_path / "counted",
        merged={"@context": openvex.CONTEXT, "statements": [{}, {}, {}]},
    )
    assert openvex.reference(path, counted)["statements_read"] == 3

    quiet = fake_vexctl(tmp_path / "quiet", merged="not a document")
    assert openvex.reference(path, quiet)["statements_read"] is None
    assert openvex.reference(path, quiet)["accepted"] is True

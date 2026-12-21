# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What `tools/aaa/overlay_vex.py` has to get right, and the ways it could get it wrong.

The program restates the overlay in a second vocabulary, which is where meaning goes
missing quietly: a justification that does not translate, a product id that looks like
an identifier and is not, a required field filled in with something plausible. So the
checks below are all about refusals - the cases where the honest answer is to write
less rather than to write something.

`tools/aaa/vex_consumer.py` is checked here too, on the one thing that could break
without anyone noticing: the arithmetic of what a consumer could act on. Grype's own
behaviour is not re-tested (the binary and a 2 GB database would be needed to learn
what upstream already documents); what is tested is that our prediction says one when
a finding is reachable and zero when it is not, because a prediction that can only say
zero is what makes a zero unreadable.
"""

import json
import subprocess
import sys

import pytest

from tools.aaa import overlay_vex, vex_consumer
from tools.sbom import openvex


def write(path, obj):
    path.write_text(json.dumps(obj, indent=1), encoding="utf-8")
    return str(path)


def overlay(*statements, generation=1):
    return {
        "schema": "aaa.overlay/1",
        "generation": generation,
        "run_id": "254dd66f04c7e6e7-gen1",
        "statements": list(statements),
    }


def statement(status="affected", justification=None, product="pkg:yocto/curl", **rest):
    return {
        "vulnerability": {"name": "CVE-2026-11001"},
        "products": [{"@id": product}],
        "status": status,
        "justification": justification,
        "status_notes": rest.get("status_notes"),
        "aaa": {"proposed_by": "tools/aaa/gate.py"},
    }


def normalized(*components):
    return {"schema": "aaa.normalized-sbom/1", "components": list(components)}


CURL = {
    "name": "curl",
    "purls": ["pkg:yocto/core/curl@8.19.0"],
    "cpes": ["cpe:2.3:*:curl:curl:8.19.0:*:*:*:*:*:*:*"],
    "deferred": {"elements": ["http://spdx.org/spdxdocs/curl-abc/def/recipe/curl"]},
}

ACTION = "Under triage; no remediation has been decided."


def build(over, norm=None):
    return overlay_vex.build(over, norm or normalized(CURL), ACTION)


# --- the vocabulary -------------------------------------------------------------


def test_every_policy_justification_has_an_openvex_term():
    """The table maps the whole vocabulary, and maps it into the real one.

    Failure: a justification the policy allows produces a refusal at write time, or -
    worse - a term OpenVEX does not define, which every consumer rejects.
    """
    import yaml

    policy = yaml.safe_load(open("policy/evidence-requirements.yaml"))
    assert set(policy["justifications"]) == set(overlay_vex.JUSTIFICATIONS)
    assert set(overlay_vex.JUSTIFICATIONS.values()) <= set(openvex.JUSTIFICATIONS)


def test_a_justification_is_translated_and_not_passed_through():
    """camelCase in, snake_case out.

    Failure: the document carries `vulnerableCodeNotPresent`, which is not an OpenVEX
    justification, so the exclusion is rejected by the consumer it was written for.
    """
    statements, tally, resolved, unresolved = build(
        overlay(
            statement(status="not_affected", justification="vulnerableCodeNotPresent")
        )
    )
    assert statements[0]["justification"] == "vulnerable_code_not_present"
    assert tally == {"not_affected": 1}
    assert (resolved, unresolved) == ({"pkg:yocto/curl": 1}, {})


def test_an_unmapped_justification_is_refused_rather_than_dropped():
    """A justification with no term stops the document.

    Failure is the quiet one: the statement is written without the justification, the
    document is non-conformant, and a reader sees an exclusion with no stated reason -
    which is the most dangerous thing this repository could publish.
    """
    with pytest.raises(overlay_vex.Refused) as refusal:
        build(overlay(statement(status="not_affected", justification="cpe-incorrect")))
    assert "cpe-incorrect" in str(refusal.value)
    assert "JUSTIFICATIONS" in str(refusal.value)


# --- the products ---------------------------------------------------------------


def test_the_invented_purl_is_replaced_by_what_the_scanner_matched_on():
    """`pkg:yocto/curl` in the overlay becomes the index's versioned purl and its CPE.

    Failure: the document carries a versionless purl nobody matched on, so a consumer
    accepts it and then matches nothing against it.
    """
    statements, _, _, _ = build(overlay(statement()))
    products = statements[0]["products"]
    assert products[0]["@id"] == "pkg:yocto/core/curl@8.19.0"
    assert products[0]["identifiers"] == {"purl": "pkg:yocto/core/curl@8.19.0"}
    # A CPE is not an IRI, and `@id` is optional where `identifiers` is present.
    assert products[1] == {
        "identifiers": {"cpe23": "cpe:2.3:*:curl:curl:8.19.0:*:*:*:*:*:*:*"}
    }
    assert all(json.dumps(p) for p in products)


def test_an_spdx_element_id_resolves_too():
    """The overlay writes an element id when the record has one, and the invented purl
    when it does not. Both are handles onto the same component.

    Failure: half the statements resolve and half are dropped, depending on which
    branch of tools/aaa/overlay.py wrote them.
    """
    statements, _, resolved, unresolved = build(
        overlay(statement(product=CURL["deferred"]["elements"][0]))
    )
    assert statements[0]["products"][0]["@id"] == "pkg:yocto/core/curl@8.19.0"
    assert unresolved == {} and sum(resolved.values()) == 1


def test_a_component_that_cannot_be_resolved_is_dropped_and_counted():
    """No fallback to the invented form, and no silence about it.

    Failure: `pkg:yocto/openssl` reaches a consumer as a product identifier. It has no
    version, nothing matched on it, and the statement it carries reads as though
    something did.
    """
    statements, tally, resolved, unresolved = build(
        overlay(statement(product="pkg:yocto/openssl"), statement())
    )
    assert unresolved == {"pkg:yocto/openssl": 1}
    assert [s["products"][0]["@id"] for s in statements] == [
        "pkg:yocto/core/curl@8.19.0"
    ]
    assert tally == {"affected": 1} and resolved == {"pkg:yocto/curl": 1}


def test_a_component_the_index_holds_no_identifier_for_is_not_resolved():
    """Resolving a name is not the same as finding an identifier.

    Failure: a product with an empty identifier set is written, which validates and
    says nothing.
    """
    _, _, _, unresolved = build(
        overlay(statement(product="pkg:yocto/base-files")),
        normalized({"name": "base-files", "purls": [], "cpes": []}),
    )
    assert unresolved == {"pkg:yocto/base-files": 1}


# --- the fields we do not have --------------------------------------------------


def test_affected_carries_the_policy_sentence_and_keeps_its_own_reason():
    """OpenVEX wants an action statement; we have a per-record reason. Both, apart.

    Failure: `status_notes` is promoted to `action_statement`, and a note about our
    evidence is published as a remediation commitment.
    """
    statements, _, _, _ = build(
        overlay(statement(status_notes="no affected-file set available for this CVE"))
    )
    assert statements[0]["action_statement"] == ACTION
    assert statements[0]["status_notes"] == "no affected-file set available for this CVE"


def test_under_investigation_gets_neither(tmp_path):
    """Only `affected` requires an action statement, and only `not_affected` a
    justification. Adding either elsewhere would state something we were not asked."""
    statements, _, _, _ = build(overlay(statement(status="under_investigation")))
    assert "action_statement" not in statements[0]
    assert "justification" not in statements[0]


def test_the_document_id_is_derived_from_the_run_and_the_generation():
    """Deterministic, in our own namespace, and not a domain we do not own."""
    assert (
        overlay_vex.doc_id("254dd66f04c7e6e7-gen1", 2)
        == "urn:assessment-automation:openvex:254dd66f04c7e6e7-gen1:2"
    )


# --- the command line -----------------------------------------------------------


def run(*arguments):
    return subprocess.run(
        [sys.executable, "-m", "tools.aaa.overlay_vex", *arguments],
        capture_output=True,
        text=True,
    )


def fixture(tmp_path, **rest):
    return [
        "--overlay",
        write(tmp_path / "overlay.json", overlay(statement(**rest))),
        "--normalized",
        write(tmp_path / "normalized.index.json", normalized(CURL)),
        "--out",
        str(tmp_path / "openvex.json"),
    ]


@pytest.mark.parametrize(
    "missing", ["--author", "--timestamp", "--action-statement"]
)
def test_the_three_claims_have_no_defaults(tmp_path, missing):
    """An author, a timestamp and an action statement are all claims about something
    outside this program, so none of them may be defaulted.

    Failure: an invented author says the wrong entity is speaking, a wall-clock read
    makes the output irreproducible, and a made-up remediation commits whoever ships
    the image to work they never agreed to.
    """
    given = {
        "--author": "mailto:someone@example.invalid",
        "--timestamp": "2026-09-01T00:48:57+00:00",
        "--action-statement": ACTION,
    }
    del given[missing]
    result = run(*fixture(tmp_path), *[v for kv in given.items() for v in kv])
    assert result.returncode == 2
    assert missing in result.stderr


def test_the_same_inputs_produce_the_same_bytes(tmp_path):
    """Invariant 1, on the artefact a consumer receives.

    Failure: a re-derived document differs from the registered one and nothing can
    tell an actual change from a re-run.
    """
    arguments = [
        *fixture(tmp_path),
        "--author",
        "mailto:someone@example.invalid",
        "--timestamp",
        "2026-09-01T00:48:57+00:00",
        "--action-statement",
        ACTION,
    ]
    assert run(*arguments).returncode == 0
    first = (tmp_path / "openvex.json").read_bytes()
    assert run(*arguments).returncode == 0
    assert (tmp_path / "openvex.json").read_bytes() == first
    assert openvex.validate(json.loads(first)) == []


def test_a_refusal_leaves_no_document(tmp_path):
    """The refusal is the whole point: a document that could not be written honestly
    must not exist as a half-written one."""
    result = run(
        *fixture(tmp_path, status="not_affected", justification="disputed"),
        "--author",
        "mailto:someone@example.invalid",
        "--timestamp",
        "2026-09-01T00:48:57+00:00",
        "--action-statement",
        ACTION,
    )
    assert result.returncode == 1
    assert "refused" in result.stderr
    assert not (tmp_path / "openvex.json").exists()


# --- what a consumer could act on -----------------------------------------------


def scan(*matches):
    return {"matches": list(matches)}


def match(cve, name, purl=""):
    return {
        "vulnerability": {"id": cve},
        "artifact": {"name": name, "purl": purl, "cpes": []},
    }


def document(status, purl):
    return {
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-11001"},
                "products": [{"@id": purl, "identifiers": {"purl": purl}}],
                "status": status,
            }
        ]
    }


def test_a_finding_a_statement_names_by_purl_is_reachable():
    """The arithmetic, in the case where it should say one.

    Failure: the prediction can only ever return zero, and the zero this build
    actually produces becomes unreadable - there is no way to tell "nothing overlaps"
    from "the check is broken".
    """
    predicted = vex_consumer.predict(
        document("not_affected", "pkg:yocto/core/curl@8.19.0"),
        scan(match("CVE-2026-11001", "curl", "pkg:yocto/core/curl@8.19.0")),
    )
    assert predicted["matches_a_consumer_could_filter"] == 1
    assert predicted["why_zero"] is None


def test_a_purl_less_finding_is_unreachable_and_says_why():
    """Grype matches a VEX product against the package purl and nothing else, so a
    finding with no purl cannot be filtered by any document at all.

    Failure: a zero here reads as a defect in the document, and someone spends a day
    on the wrong problem - or, worse, reads it as success.
    """
    predicted = vex_consumer.predict(
        document("not_affected", "pkg:yocto/core/curl@8.19.0"),
        scan(match("CVE-2026-11001", "curl")),
    )
    assert predicted["matches_a_consumer_could_filter"] == 0
    assert predicted["matches_named_by_a_filtering_statement"] == 1
    assert predicted["why_zero"] == vex_consumer.NO_PURL_AT_ALL


def test_a_statement_that_names_nothing_in_the_scan_says_so_differently():
    """The other zero, and it is about us rather than about the consumer."""
    predicted = vex_consumer.predict(
        document("not_affected", "pkg:yocto/core/curl@8.19.0"),
        scan(match("CVE-2026-11001", "openssl", "pkg:yocto/core/openssl@3.6.0")),
    )
    assert predicted["why_zero"] == vex_consumer.NOT_NAMED


def test_affected_statements_are_counted_apart_from_filtering_ones():
    """`affected` cannot filter and, in our invocation, cannot augment either: grype
    promotes only from the ignored list, which starts empty."""
    predicted = vex_consumer.predict(
        document("affected", "pkg:yocto/core/curl@8.19.0"),
        scan(match("CVE-2026-11001", "curl", "pkg:yocto/core/curl@8.19.0")),
    )
    assert predicted["statements_that_could_filter"] == 0
    assert predicted["cves_stated_as_affected_or_under_investigation"] == 1
    assert predicted["matches_a_consumer_could_augment"] == 0

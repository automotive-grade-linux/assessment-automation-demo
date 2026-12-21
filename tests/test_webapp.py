# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What the review application has to get right, given that it can write.

Three of the four invariants that govern it are testable from the outside, and each
test below is one of them. It must not decide a status, so the write path has to be
the three existing programs and nothing else - asserted on the calls, because a
web page that grew its own copy of the corpus format is exactly the failure this
application was built to avoid. It must respect the asymmetry, so an approval for a
statement `tools/aaa/overlay.py` would drop has to be refused with what is missing
rather than accepted and quietly dropped. And it must not offer a generation a
second time, because two surfaces writing one approval is two answers about one
human act.

The fourth, that it edits nothing in place, is a property of calling those three
programs rather than something this file can observe, so it is checked here as the
absence of any other write: the fixture's registry and run are compared before and
after a refused approval.

The fixture is synthetic and deliberately small, because `runs/` is untracked and a
test that needed the reference build would not run in CI. It carries one record of
each kind the queue distinguishes: one that needs nobody, one routed to L4, one
proposed `under_investigation`, one `not_affected` with its evidence complete, and
one `not_affected` three conditions short.
"""

from __future__ import annotations

import ast
import html
import json
import pathlib
import re
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from webapp import approve, compare, correct, data, finding, glossary, i18n, render, server

BUILD = "abcdef0123456789"
RUN_ID = f"{BUILD}-gen1"
MANIFEST_DIGEST = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
REGISTRATION_DIGEST = "sha256:2222222222222222222222222222222222222222222222222222222222222222"

COMPLETE_CVE = "CVE-2026-0001"
SHORT_CVE = "CVE-2026-0002"
UNDER_INVESTIGATION_CVE = "CVE-2026-0003"
L4_CVE = "CVE-2026-0004"
QUIET_CVE = "CVE-2026-0005"


def _record(cve, *, layer="L1", proposal=None, checks=(), component="curl"):
    return {
        "schema": "aaa.assessment/1",
        "run_id": RUN_ID,
        "cve": cve,
        "component": {"name": component, "element": None},
        "entry_state": "residual",
        "checks": list(checks),
        "crosscheck": {"label": "primary_only", "detail": "the secondary scanner did not report it"},
        "decision": {"by": None, "approved": None},
        "gate": None,
        "proposal": proposal,
        "routing": {"layer": layer, "tasks": [], "why": f"routed to {layer} for the test"},
        "score": {
            "schema": "aaa.score/1",
            "applicability_score": 0.5,
            "priority_score": 0.25,
            "priority_incomplete": cve == SHORT_CVE,
            "priority_unknown_signals": ["cvss_base"] if cve == SHORT_CVE else [],
            "calibration_state": "uncalibrated",
            "weights_digest": None,
            "detail": {
                "applicability": {
                    "evidence_coverage": 0.8,
                    "score": 0.5,
                    "signals_used": ["identifier_strength"],
                    "signals_absent": ["llm_self_confidence"],
                    "signals_present_but_unweighted": [],
                },
                "priority": {
                    "evidence_coverage": 1.0,
                    "score": 0.25,
                    "signals_used": ["epss", "kev"],
                    "signals_absent": [],
                    "signals_present_but_unweighted": [],
                },
            },
            "vector": {
                "epss": {"group": "priority", "value": 0.25, "basis": "epss from the frozen severity snapshot"},
            },
        },
        "upstream": {
            "status": "Unpatched",
            "status_notes": "version-in-range",
            "reason_class": "version-in-range",
            "derived_by": "tool",
            "justification": None,
            "impact_statement": None,
            "action_statement": None,
        },
    }


def _check(name, result):
    return {"id": name, "result": result, "detail": f"{name} was {result}"}


CONDITIONS = (
    "gate.compiled_sources_enabled",
    "gate.index_sanity",
    "gate.affected_files_known",
    "gate.affected_files_exist_upstream",
    "gate.no_affected_file_in_index",
)


def _records() -> list[dict]:
    complete = [_check(name, "pass") for name in CONDITIONS]
    short = [_check(name, "pass") for name in CONDITIONS[:2]] + [
        _check(name, "fail") for name in CONDITIONS[2:]
    ]
    return [
        # Needs nobody: a proposal that raises the stated risk, settled at L1.
        _record(QUIET_CVE, proposal={"status": "affected", "proposed_by": "tools/aaa/gate.py"}),
        _record(L4_CVE, layer="L4"),
        _record(
            UNDER_INVESTIGATION_CVE,
            proposal={
                "status": "under_investigation",
                "justification": None,
                "reason": "a patch in this build names this CVE",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
                "evidence_score": {"confirmed": 2, "required": 5},
            },
        ),
        _record(
            COMPLETE_CVE,
            checks=complete,
            proposal={
                "status": "not_affected",
                "justification": "vulnerableCodeNotPresent",
                "evidence_score": {"confirmed": 5, "required": 5},
                "evidence": [check["detail"] for check in complete],
                "affected_files_source": "cvelist_v5.programFiles",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            },
        ),
        _record(
            SHORT_CVE,
            checks=short,
            proposal={
                "status": "not_affected",
                "justification": "vulnerableCodeNotPresent",
                "evidence_score": {"confirmed": 2, "required": 5},
                "evidence": [check["detail"] for check in short],
                "affected_files_source": "cvelist_v5.programFiles",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            },
        ),
    ]


def _write(path: pathlib.Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def _statement(cve, status, justification=None):
    return {
        "vulnerability": {"name": cve},
        "products": [{"@id": "pkg:yocto/curl", "identifiers": {"purl": "pkg:yocto/curl"}}],
        "status": status,
        "justification": justification,
        "status_notes": "for the test",
    }


@pytest.fixture
def surface(tmp_path, monkeypatch):
    """A registry and a run, and the environment pointing the application at them."""
    registry = tmp_path / "registry"
    runs = tmp_path / "runs"
    run = runs / RUN_ID

    records = _records()
    (run).mkdir(parents=True)
    (run / "scored.jsonl").write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records)
    )
    _write(run / "manifest.json", {
        "schema": "aaa.freeze/1",
        "run_id": RUN_ID,
        "content_digest": MANIFEST_DIGEST,
        "frozen_at": "2026-09-01T00:00:00+00:00",
        "trigger": "new_build",
        "inputs": {"assessment_sbom": {"sha256": "sha256:aaaa", "guarantee": "checksum"}},
    })
    _write(run / "registration.json", {
        "schema": "aaa.registration/1",
        "build_id": BUILD,
        "registration_digest": REGISTRATION_DIGEST,
        "artefacts": {},
    })
    _write(run / "overlay.json", {
        "schema": "aaa.overlay/1",
        "generation": 1,
        "run_id": RUN_ID,
        "manifest_digest": MANIFEST_DIGEST,
        "content_digest": "sha256:3333",
        "statements": [_statement(COMPLETE_CVE, "not_affected", "vulnerableCodeNotPresent")],
    })
    _write(run / "openvex.json", {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:assessment-automation:openvex:{RUN_ID}:1",
        "author": "reviewer@example.com",
        "timestamp": "2026-09-01T00:00:00+00:00",
        "version": 1,
        "tooling": "assessment-automation tools/aaa/overlay_vex.py",
        "statements": [
            _statement(COMPLETE_CVE, "not_affected", "vulnerable_code_not_present"),
            _statement(UNDER_INVESTIGATION_CVE, "under_investigation"),
            _statement(QUIET_CVE, "affected"),
        ],
    })
    _write(run / "openvex-check.json", {
        "schema": "openvex.check/1",
        "conformant": True,
        "document": {"path": "openvex.json", "sha256": "sha256:4444"},
        "structural": {"conformant": True, "problems": []},
        "reference": {
            "tool": "openvex/vexctl",
            "version": "v0.4.4",
            "invocation": "merge <document>",
            "exit_status": 0,
            "detail": "merge read the document and reported 3 statement(s). A parser "
            "accepting a document is not a validator passing it",
            "binary_sha256": "sha256:5555",
        },
    })
    _write(run / "openvex-consumer.json", {
        "schema": "aaa.openvex-consumer/1",
        "prediction_holds": True,
        "observed": {
            "tool": "anchore/grype",
            "version": "0.117.0",
            "guarantee": "not_rederivable",
            "guarantee_note": "grype's vulnerability database is not pinned by this run",
            "matches": 3,
            "filtered": 0,
        },
        "predicted": {
            "statements_that_could_filter": 1,
            "matches_a_consumer_could_filter": 0,
            "matches_a_consumer_could_augment": 0,
            "why_zero": "matches carry purls, but none of them is a purl our statements name",
            "why_no_augment": "no ignore rules are configured here",
        },
    })
    _write(run / "metrics.json", {"run_id": RUN_ID, "manifest_digest": MANIFEST_DIGEST})
    _write(run / "normalized.index.json", {
        "schema": "aaa.normalized-sbom/1",
        "build_id": BUILD,
        "content_digest": "sha256:6666",
        "selection_criterion": "2026 Minimum Elements for a Software Bill of Materials",
        "sbom_generation_context": "during_build",
        "source": {"artefact": "image.spdx.json", "sha256": "sha256:7777"},
        "component_counts": {"shipped": 1, "build_only": 0, "fetched_source_archives": 1,
                             "note": "Coverage is computed over components that installed."},
        "minimum_element_coverage": {
            "component_name": {"present": 2, "of": 2},
            "component_hash_value": {"present": 0, "of": 2},
            "component_identifiers": {"present": 2, "of": 2, "usable": 1,
                                      "note": "present is not usable"},
        },
        "known_unknowns": [
            {"element": "component_hash_value", "components": 2, "of": 2,
             "withheld": False, "declaration": "unknown to the author: not stated per package"}
        ],
        "upstream_repairs": {},
        "components": [
            {"name": "curl", "versions": ["8.19.0"], "purposes": ["install"],
             "purls": ["pkg:yocto/curl@8.19.0"], "cpes": [], "identifier_candidates": 1,
             "has_usable_identifier": True, "has_license": True, "has_hash": False,
             "producer_hint": None, "deferred": {"elements": [], "file_count": 0}},
            {"name": "curl-8.19.0.tar.xz", "versions": [], "purposes": ["source"],
             "purls": [], "cpes": [], "identifier_candidates": 0,
             "has_usable_identifier": False, "has_license": False, "has_hash": True,
             "producer_hint": None, "deferred": {"elements": [], "file_count": 0}},
        ],
    })
    # The version strings a page reads come from the documents, so the fixture states
    # them the way the artefacts do: `@context` for OpenVEX, `specVersion` on a
    # CreationInfo for SPDX. A constant in the application would not be read at all.
    _write(run / "normalized.spdx.json", {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"@id": "_:CreationInfo0", "type": "CreationInfo", "specVersion": "3.0.1",
             "created": "2026-09-01T00:00:00Z"},
        ],
    })
    _write(run / "spdx-validation.json", {
        "schema": "aaa.spdx-validation/1",
        "valid": True,
        "exit_status": 0,
        "document": {"path": "normalized.spdx.json", "bytes": 321, "sha256": "sha256:cccc"},
        "validator": {
            "tool": "spdx/tools-java",
            "version": "SPDX Tool Version: 2.0.7; Specification Version: 3.0.1",
            "invocation": "Verify <document> JSONLD",
            "jar_sha256": "sha256:dddd",
        },
    })
    _write(run / "severity.json", {
        "schema": "aaa.severity/1",
        "content_digest": "sha256:8888",
        "entries": {
            COMPLETE_CVE: {"cvss_base": 7.5, "cvss_vector": "AV:N/AC:L", "epss": 0.25, "kev": False},
            SHORT_CVE: {"epss": 0.25, "kev": True},
        },
    })
    _write(run / "affected-files.json", {
        "schema": "aaa.affected-files/1",
        "affected_files": {COMPLETE_CVE: ["lib/vtls/openssl.c"]},
        "provenance": {COMPLETE_CVE: "cvelist_v5.programFiles"},
        "strength": {COMPLETE_CVE: "strong"},
        "notes": {SHORT_CVE: "no programFiles and no patch-tagged reference"},
    })
    _write(run / "package-view.json", {
        "schema": "aaa.package-view/1",
        "content_digest": "sha256:9999",
        "note": "Signals name what to look at.",
        "summary": {"components": 1, "with_residual": 1, "with_signals": 1},
        "packages": [{
            "component": "curl",
            "versions": ["8.19.0"],
            "identifiers": {"purls": ["pkg:yocto/curl@8.19.0"], "cpes": [], "usable": True},
            "counts": {"total": 5, "entry_states": {"residual": 5},
                       "proposals": {"affected": 1, "not_affected": 2,
                                     "under_investigation": 1},
                       "routed_to": {"L1": 4, "L4": 1}, "gate": {"pass": 5},
                       "crosscheck": {"primary_only": 5}, "upstream_status": {"Unpatched": 5}},
            "reason_classes": {"version-in-range": 5},
            "residual_without_affected_files": [L4_CVE],
            "signals": ["5 residual CVEs in one component: check whether a single "
                        "upstream release closes them together"],
        }],
    })
    # The delta is what a reviewer was shown, so it carries the one statement whose
    # evidence is complete and nothing else. `tools/aaa/overlay.py` never wrote the
    # short one, which is the whole point of the asymmetry being enforced at write time.
    _write(run / "delta" / f"{COMPLETE_CVE}__curl.json", {
        "change": "added",
        "statement": _statement(COMPLETE_CVE, "not_affected", "vulnerableCodeNotPresent"),
    })

    entry = registry / "builds" / BUILD
    # The frozen copies. The SPDX document is byte-identical to the run's, which is the
    # reviewer's question; the index differs the way the identifier registry makes it
    # differ, so the comparison has something true to report on both pairs.
    (entry).mkdir(parents=True, exist_ok=True)
    (entry / "normalized.spdx.json").write_text((run / "normalized.spdx.json").read_text())
    registered_index = json.loads((run / "normalized.index.json").read_text())
    registered_index["content_digest"] = "sha256:6666-as-registered"
    _write(entry / "normalized.index.json", registered_index)
    _write(entry / "registration.json", {
        "schema": "aaa.registration/1",
        "build_id": BUILD,
        "registration_digest": REGISTRATION_DIGEST,
    })
    (registry / "builds" / "index.jsonl").write_text(
        json.dumps({
            "schema": "aaa.registry-entry/1",
            "build_id": BUILD,
            "image": "core-image-full-cmdline",
            "machine": "genericx86-64",
            "registered_at": "2026-09-01T00:00:00+00:00",
            "extracted_at": "2026-08-31T00:00:00+00:00",
            "registration_digest": REGISTRATION_DIGEST,
            "content_digest": "sha256:aaaa",
            "components": {"shipped": 1, "build_only": 0, "fetched_source_archives": 1,
                           "note": "for the test"},
            "database_revisions": {"cvelist": "add4ed9"},
            "minimum_element_gaps": ["component_hash_value"],
        }, sort_keys=True) + "\n"
    )

    monkeypatch.setenv("AAA_REGISTRY", str(registry))
    monkeypatch.setenv("AAA_RUNS", str(runs))
    data._cached_run.cache_clear()
    data._parsed_records.cache_clear()
    yield {"registry": registry, "runs": runs, "run": run, "records": records}
    data._cached_run.cache_clear()
    data._parsed_records.cache_clear()


def approve_the_generation(surface, generation=1, by="a-reviewer"):
    """Write the approval a GitHub merge would have written, without running it."""
    vex = surface["registry"] / "builds" / BUILD / "vex"
    vex.mkdir(parents=True, exist_ok=True)
    (vex / "index.jsonl").write_text(
        json.dumps({
            "build_id": BUILD,
            "generation": generation,
            "run_id": RUN_ID,
            "path": f"gen{generation}",
            "document_sha256": "sha256:4444",
            "content_digest": "sha256:bbbb",
            "approved_by": by,
            "approved_at": "2026-09-01T05:00:00+00:00",
        }, sort_keys=True) + "\n"
    )
    # No cache_clear. Reading the registry is not cached, and a helper that cleared it
    # here would hide exactly the staleness the tests below are for.


@pytest.fixture
def client(surface):
    """The real server on a real socket, because "every route answers" is about HTTP."""
    httpd = server.serve("127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]

    def get(path, cookie=None):
        request = urllib.request.Request(f"http://{host}:{port}{path}")
        if cookie:
            request.add_header("Cookie", cookie)
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode()

    def post(path, fields, cookie=None):
        body = urllib.parse.urlencode(fields, doseq=True).encode()
        request = urllib.request.Request(f"http://{host}:{port}{path}", data=body)
        if cookie:
            request.add_header("Cookie", cookie)
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode()

    def head(path):
        """The response headers, for the questions that are about a header."""
        with urllib.request.urlopen(f"http://{host}:{port}{path}") as response:
            response.read()
            return dict(response.headers)

    get.post = post
    get.head = head
    try:
        yield get
    finally:
        httpd.shutdown()
        httpd.server_close()


ROUTES = [
    "/",
    "/glossary",
    f"/run/{RUN_ID}/sbom",
    f"/run/{RUN_ID}/sbom?purpose=all",
    f"/run/{RUN_ID}/vex",
    f"/run/{RUN_ID}/vex?status=all",
    f"/run/{RUN_ID}/vex-conformance",
    f"/run/{RUN_ID}/spdx-validation",
    f"/run/{RUN_ID}/compare",
    f"/run/{RUN_ID}/queue",
    f"/run/{RUN_ID}/packages",
    f"/run/{RUN_ID}/packages?component=curl",
    f"/run/{RUN_ID}/record/curl/{COMPLETE_CVE}",
    f"/run/{RUN_ID}/record/curl/{SHORT_CVE}",
    f"/run/{RUN_ID}/record/curl/{UNDER_INVESTIGATION_CVE}",
    f"/run/{RUN_ID}/record/curl/{L4_CVE}",
    f"/run/{RUN_ID}/normalized.spdx.json",
    f"/run/{RUN_ID}/openvex.json",
]


def test_every_route_answers(client):
    for path in ROUTES:
        status, body = client(path)
        assert status == 200, path
        assert body, path


def test_a_run_that_does_not_exist_is_a_404_and_not_a_traceback(client):
    for path in ("/run/nosuchrun/queue", "/run/../../etc/queue", "/nothing"):
        with pytest.raises(urllib.error.HTTPError) as raised:
            client(path)
        assert raised.value.code == 404


def test_a_route_serves_only_the_artefacts_it_names(client):
    """`scored.jsonl` and `manifest.json` are different questions from "any file"."""
    with pytest.raises(urllib.error.HTTPError):
        client(f"/run/{RUN_ID}/severity.entries.json")


def test_a_page_carries_the_run_id_and_the_manifest_digest(client):
    """AGENTS.md's "Reporting numbers" applies to a screen too.

    The glossary is about the vocabulary rather than about a run, so it has no run to
    carry. Every page that reports a figure does.
    """
    for path in [p for p in ROUTES if not p.endswith(".json") and p != "/glossary"]:
        _, body = client(path)
        assert RUN_ID in body, path
        assert MANIFEST_DIGEST in body, path


def test_the_default_bind_address_is_loopback(monkeypatch):
    """It reads a registry and it writes approvals. 0.0.0.0 would publish both.

    Checked through `main` and not only against the constant, because a default that
    the flag does not use is a constant and not a default.
    """
    assert server.DEFAULT_BIND == "127.0.0.1"
    bound = []
    monkeypatch.setattr(server, "serve", lambda bind, port: bound.append((bind, port)))
    with pytest.raises(AttributeError):
        # `serve` is stubbed to return None, so main fails the moment it would listen,
        # after the address has been decided, which is what this test is about.
        server.main([])
    assert bound == [("127.0.0.1", server.DEFAULT_PORT)]


def test_the_queue_is_exactly_what_the_artefacts_say(surface):
    """Counted independently, from the records rather than through the application."""
    records = surface["records"]
    expected_l4 = {r["cve"] for r in records if r["routing"]["layer"] == "L4"}
    expected_under = {
        r["cve"]
        for r in records
        if (r.get("proposal") or {}).get("status") == "under_investigation"
    }
    expected_toward = {
        r["cve"]
        for r in records
        if (r.get("proposal") or {}).get("status") == "not_affected"
    }
    expected = expected_l4 | expected_under | expected_toward

    current = data.run(RUN_ID)
    assert {r["cve"] for r in current.queue} == expected
    assert current.queue_counts["routed_to_L4"] == len(expected_l4)
    assert current.queue_counts["under_investigation"] == len(expected_under)
    assert current.queue_counts["toward_not_affected"] == len(expected_toward)
    assert current.queue_counts["union"] == len(expected)
    assert current.queue_counts["needs_nobody"] == len(records) - len(expected)
    # And the one that needs nobody is out of it, rather than merely uncounted.
    assert QUIET_CVE not in {r["cve"] for r in current.queue}


def test_the_queue_page_states_its_denominator(client, surface):
    _, body = client(f"/run/{RUN_ID}/queue")
    assert f"{len(surface['records'])} records" in body


def test_approving_calls_the_three_programs_and_writes_nothing_itself(
    client, surface, monkeypatch
):
    """The write path is three existing programs, in the order the merge runs them."""
    calls = []

    class Completed:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def record(command, **kwargs):
        calls.append((command, kwargs))
        return Completed()

    monkeypatch.setattr(approve.subprocess, "run", record)

    status, body = client.post(
        f"/run/{RUN_ID}/approve",
        {"statement": [f"curl|{COMPLETE_CVE}"], "approved_by": "a-reviewer"},
    )
    assert status == 200
    assert "Approved" in body

    assert len(calls) == 3, [c[0] for c in calls]
    first, second, third = (c[0] for c in calls)
    assert first[1:3] == ["-m", "tools.aaa.record_approval"]
    assert "--approved-by" in first and "a-reviewer" in first
    assert second[1:4] == ["-m", "tools.aaa.regress", "record"]
    assert second[-1] == "corpus/decisions.jsonl"
    assert third[0] == "./scripts/register-vex.sh"
    assert third[-1] == "a-reviewer"
    # Every one of them runs from the repository root, which is where the programs and
    # the corpus path they are given resolve from.
    assert all(kwargs["cwd"] == data.REPO for _, kwargs in calls)


def test_an_approval_with_no_named_approver_is_refused(client, monkeypatch):
    monkeypatch.setattr(
        approve.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(
        f"/run/{RUN_ID}/approve",
        {"statement": [f"curl|{COMPLETE_CVE}"], "approved_by": ""},
    )
    assert "Refused" in body
    assert "Nobody is named as the approver" in body


def test_a_not_affected_whose_evidence_is_short_is_refused_with_what_is_missing(
    client, surface, monkeypatch
):
    """Invariant 3, and the writer's own wording for why.

    `tools/aaa/overlay.py` drops such a statement at write time, so an interface that
    accepted the click would tell a reviewer they approved something the document
    omits.
    """
    monkeypatch.setattr(
        approve.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(
        f"/run/{RUN_ID}/approve",
        {"statement": [f"curl|{SHORT_CVE}"], "approved_by": "a-reviewer"},
    )
    assert "Refused" in body
    assert SHORT_CVE in body
    assert "2/5" in body, body[body.find("Refused"):][:800]


def test_the_short_statement_is_never_offered_in_the_first_place(client):
    _, body = client(f"/run/{RUN_ID}/queue")
    assert f'value="curl|{COMPLETE_CVE}"' in body
    assert f'value="curl|{SHORT_CVE}"' not in body


def test_the_record_page_names_the_requirements_and_the_conditions_that_failed(client):
    _, body = client(f"/run/{RUN_ID}/record/curl/{SHORT_CVE}")
    assert "This moves toward not_affected" in body
    # The requirement list comes from policy, not from a copy of it here.
    for requirement in data.justification_requirement("vulnerableCodeNotPresent")["requires"]:
        assert requirement in body
    assert "Conditions that did not pass" in body
    assert "gate.no_affected_file_in_index" in body
    # Named rather than "no button": a glossary term's `?` is one, and so is the control
    # for routing a correction. The absence that matters is the approval control, and the
    # two are told apart by the form they sit in rather than by being the only form.
    assert 'class="approve"' not in body
    assert f"/run/{RUN_ID}/approve" not in body


def test_raising_the_stated_risk_is_offered_no_approval_control(client):
    """The other half of the asymmetry: toward more risk, nobody's signature."""
    _, body = client(f"/run/{RUN_ID}/record/curl/{UNDER_INVESTIGATION_CVE}")
    assert "No approval needed" in body
    assert "always free (invariant 3)" in body
    # As above: the correction control is offered on every record, because disagreeing
    # with a verdict is free in both directions. Approving is what is absent here.
    assert 'class="approve"' not in body
    assert f"/run/{RUN_ID}/approve" not in body


class _Ran:
    """A stand-in for subprocess.run that records what it was asked to run."""

    def __init__(self, statuses=()):
        self.calls = []
        self.statuses = list(statuses)

    def __call__(self, command, **kwargs):
        self.calls.append((command, kwargs))
        status = self.statuses.pop(0) if self.statuses else 0

        class Completed:
            returncode = status
            stdout = "ok"
            stderr = ""

        return Completed()


def test_a_correction_runs_the_programs_an_improve_comment_runs(client, monkeypatch):
    """Disagreeing is the other half of reviewing, and it is the same write path as the
    comment on the GitHub surface: classify, the script for the target, the regression
    guard. A second implementation would send one complaint to two artefacts."""
    ran = _Ran()
    monkeypatch.setattr(correct.subprocess, "run", ran)

    status, body = client.post(
        f"/run/{RUN_ID}/correct",
        {
            "component": "curl",
            "cve": COMPLETE_CVE,
            "target": "identifier_registry",
            "detail": "curl cpe:2.3:a:haxx:curl src_uri_host",
            "by": "a-reviewer",
        },
    )
    assert status == 200
    assert "Routed, and the named artefact changed." in body

    commands = [command for command, _ in ran.calls]
    assert len(commands) == 3, commands
    assert commands[0][0] == "./scripts/classify-improvement.sh"
    assert commands[0][1] == "improve: identifier_registry: curl cpe:2.3:a:haxx:curl src_uri_host"
    assert commands[1][0] == "./scripts/update-registry.sh"
    assert commands[1][-1] == "a-reviewer", "the correction is attributed to a person"
    assert commands[2][0] == "./scripts/skill-regression.sh"
    assert commands[2][-1] == "corpus/decisions.jsonl"
    assert all(kwargs["cwd"] == data.REPO for _, kwargs in ran.calls)

    # No status was set and no verdict was rewritten: the page still shows the record's
    # own proposal, and what changed is the artefact that produced it.
    assert f"/run/{RUN_ID}/approve" not in body


def test_a_correction_with_nobody_named_runs_nothing(client, monkeypatch):
    monkeypatch.setattr(
        correct.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(
        f"/run/{RUN_ID}/correct",
        {"component": "curl", "cve": COMPLETE_CVE, "target": "identifier_registry",
         "detail": "curl unresolved nothing in the bundle supported a candidate", "by": ""},
    )
    assert "Not routed." in body
    assert "Nobody is named as the reviewer" in body


def test_a_correction_recorded_without_being_applied_is_not_a_failure(client, monkeypatch):
    """`update-skill.sh` exits 2: the request is recorded and nothing is applied, because
    rewriting instructions in prose is inference. Reported as an outcome, and the rest of
    the sequence still runs - the request is a file in the run and the guard reads it."""
    ran = _Ran([0, 2, 0])
    monkeypatch.setattr(correct.subprocess, "run", ran)

    _, body = client.post(
        f"/run/{RUN_ID}/correct",
        {"component": "curl", "cve": COMPLETE_CVE, "target": "reasoning_skill",
         "detail": "justification-proposal cited a component nobody asked about",
         "by": "a-reviewer"},
    )
    assert "Routed. Nothing was applied, which is an answer." in body
    assert "Not routed." not in body
    assert [command[0] for command, _ in ran.calls] == [
        "./scripts/classify-improvement.sh",
        "./scripts/update-skill.sh",
        "./scripts/skill-regression.sh",
    ]
    assert ran.calls[1][0][1] == "reasoning", "the family comes from the target"


def test_a_correction_that_belongs_upstream_changes_nothing_here(client, monkeypatch):
    """The strongest correction leaves the repository: as a CVE_STATUS entry it stops
    appearing in every future delta, ours and every other Yocto user's. Only the
    classifier runs, and it says so in its own words."""
    ran = _Ran()
    monkeypatch.setattr(correct.subprocess, "run", ran)

    _, body = client.post(
        f"/run/{RUN_ID}/correct",
        {"component": "curl", "cve": COMPLETE_CVE, "target": "upstream_cve_status",
         "detail": "CVE_STATUS[CVE-2026-0001] = not-applicable-config", "by": "a-reviewer"},
    )
    assert "Routed. Nothing was applied, which is an answer." in body
    assert [command[0] for command, _ in ran.calls] == ["./scripts/classify-improvement.sh"]


def test_a_component_name_cannot_write_outside_the_registry(tmp_path):
    """The detail reaches a script that builds a path out of the component name, and on
    this surface the detail arrives from a browser form. Refused where the path is built,
    so the pull-request surface is covered by the same check."""
    import subprocess

    done = subprocess.run(
        ["./scripts/update-registry.sh", "../../../../tmp/escaped cpe:2.3:a:x:x src_uri_host",
         "a-reviewer"],
        cwd=data.REPO, capture_output=True, text=True,
    )
    assert done.returncode == 1, done.stdout
    assert "would not name a file inside" in done.stderr
    assert not (pathlib.Path("/tmp") / "escaped.yaml").exists()


def test_a_finding_is_recorded_through_the_program_that_owns_the_rules(client, monkeypatch):
    """The two justifications that need a person were unreachable because nothing could
    write a statement. This is the write path, and it is one existing program: the refusals
    are its rules, so the page does not restate them."""
    ran = _Ran()
    monkeypatch.setattr(finding.subprocess, "run", ran)

    status, body = client.post(
        f"/run/{RUN_ID}/finding",
        {
            "component": "curl",
            "cve": COMPLETE_CVE,
            "pair": "vulnerableCodeNotInExecutePath|init_unit_evidence",
            "confirmed": "true",
            "statement": "no unit in the image names curl",
            "looked_at": "installed-files.json",
            "by": "a-reviewer",
        },
    )
    assert status == 200
    assert "Recorded" in body

    assert len(ran.calls) == 1, [command for command, _ in ran.calls]
    command, kwargs = ran.calls[0]
    assert command[1:3] == ["-m", "tools.aaa.record_finding"]
    assert "--evidence-id" in command and "init_unit_evidence" in command
    assert "vulnerableCodeNotInExecutePath" in command
    assert command[command.index("--confirmed") + 1] == "true"
    assert command[command.index("--by") + 1] == "a-reviewer"
    # What it was established against, so a later build that changed the answer is visible.
    assert command[command.index("--build-id") + 1] == BUILD
    assert command[command.index("--registration-digest") + 1] == REGISTRATION_DIGEST
    assert kwargs["cwd"] == data.REPO

    # Nothing moved: a finding is an input, and the next generation is where it lands.
    assert f"/run/{RUN_ID}/approve" not in body


def test_a_finding_nobody_signed_or_stated_runs_nothing(client, monkeypatch):
    monkeypatch.setattr(
        finding.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(
        f"/run/{RUN_ID}/finding",
        {"component": "curl", "cve": COMPLETE_CVE,
         "pair": "vulnerableCodeNotInExecutePath|init_unit_evidence",
         "confirmed": "true", "statement": "no unit names curl", "by": ""},
    )
    assert "Not recorded." in body and "Nobody is named" in body

    _, body = client.post(
        f"/run/{RUN_ID}/finding",
        {"component": "curl", "cve": COMPLETE_CVE,
         "pair": "vulnerableCodeNotInExecutePath|init_unit_evidence",
         "confirmed": "true", "statement": "   ", "by": "a-reviewer"},
    )
    assert "There is no statement" in body


def test_only_a_statement_policy_accepts_is_offered_or_taken(client, monkeypatch):
    """An id settled by a read cannot be settled by a sentence, and the form offers exactly
    the pairs policy allows: a justification `decidable_by: human` and, inside it, the ids
    marked `satisfied_by: human_statement`."""
    pairs = data.human_statement_pairs()
    assert pairs, "policy names no statement a person may make"

    _, body = client(f"/run/{RUN_ID}/record/curl/{COMPLETE_CVE}")
    for justification, evidence_id in pairs:
        assert f'value="{justification}|{evidence_id}"' in body, (justification, evidence_id)
    # The machine-supplied half of the same justification is not offered.
    assert 'value="vulnerableCodeNotInExecutePath|packageconfig_state"' not in body

    monkeypatch.setattr(
        finding.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(
        f"/run/{RUN_ID}/finding",
        {"component": "curl", "cve": COMPLETE_CVE,
         "pair": "vulnerableCodeNotInExecutePath|packageconfig_state",
         "confirmed": "true", "statement": "PACKAGECONFIG has no ssl", "by": "a-reviewer"},
    )
    assert "Not recorded." in body


def test_the_generations_page_reads_the_delta_the_overlay_wrote(client, surface):
    """Statement by statement, from `delta/`. Not recomputed here: the delta is what the
    document says changed, and a second comparison could disagree with the one being
    approved."""
    status, body = client(f"/run/{RUN_ID}/generations")
    assert status == 200
    assert COMPLETE_CVE in body, "the statement the delta carries"
    assert SHORT_CVE not in body, (
        "overlay.py never wrote the short statement, so nothing moved for it"
    )
    assert "added" in body

    # The page is a reading of the files, so it says the same as the files.
    current = data.run(RUN_ID)
    assert len(current.delta) == 1
    assert current.delta[0]["change"] == "added"


def test_the_targets_offered_are_the_policy_s(client):
    """A target this page offered and `classify-improvement.sh` rejected would be a
    control that cannot work, and which target a correction went to is what the
    recurrence measurement is about."""
    _, body = client(f"/run/{RUN_ID}/record/curl/{COMPLETE_CVE}")
    targets = data.improvement_targets()
    assert targets, "policy/triage-policy.yaml lists no improvement target"
    for target in targets:
        assert f'value="{target}"' in body, target


def test_a_generation_already_approved_is_not_offered_again(client, surface, monkeypatch):
    """One surface or the other. Both writing one generation would be two answers."""
    approve_the_generation(surface, by="somebody-on-github")

    _, body = client(f"/run/{RUN_ID}/queue")
    assert "somebody-on-github" in body
    # Not "no button": every glossary term carries a `?` that is one. The absence
    # that matters is the approval control, so it is named.
    assert 'type="submit"' not in body
    assert 'class="approve"' not in body
    assert 'class="approve"' not in body

    monkeypatch.setattr(
        approve.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, refusal = client.post(
        f"/run/{RUN_ID}/approve",
        {"statement": [f"curl|{COMPLETE_CVE}"], "approved_by": "a-reviewer"},
    )
    assert "Refused" in refusal
    assert "already approved by somebody-on-github" in refusal


def test_a_refused_approval_changes_no_file(client, surface, monkeypatch):
    """Invariant 7 from the outside: a refusal is not a partial write."""
    def snapshot(root):
        return {
            path.relative_to(root): path.stat().st_mtime_ns
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    before = (snapshot(surface["registry"]), snapshot(surface["run"]))
    monkeypatch.setattr(
        approve.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    client.post(
        f"/run/{RUN_ID}/approve",
        {"statement": [f"curl|{SHORT_CVE}"], "approved_by": "a-reviewer"},
    )
    assert (snapshot(surface["registry"]), snapshot(surface["run"])) == before


def test_a_page_that_is_not_showing_the_delta_is_refused(client, monkeypatch):
    """What an approval covers is read from the delta by the program that records it."""
    monkeypatch.setattr(
        approve.subprocess, "run", lambda *a, **k: pytest.fail("nothing should run")
    )
    _, body = client.post(f"/run/{RUN_ID}/approve", {"approved_by": "a-reviewer"})
    assert "Refused" in body
    assert "delta carries" in body
    assert "the run has moved underneath it" in body


def test_the_three_checks_are_shown_as_three_different_claims(client):
    """Ours is conformance, vexctl's is that a parser loaded it, a consumer's is reach.

    They live on the conformance page, which is a page of its own for that reason:
    the distinction is the subject rather than a section.
    """
    _, body = client(f"/run/{RUN_ID}/vex-conformance")
    assert "A parser accepting a document is not a validator passing it" in body
    assert "not_rederivable" in body
    assert "grype&#x27;s vulnerability database is not pinned by this run" in body
    assert "Complete and uncorroborated" in body


def test_compare_answers_the_reviewers_question_for_real(client):
    """No stub: the registered SPDX document and the run's are the same artefact."""
    _, body = client(f"/run/{RUN_ID}/compare?pair=spdx-vs-registered")
    assert "equivalent, once the ignored fields are set aside" in body
    assert "exited 0" in body
    # compare.py prints what it set aside on every run, match or no match.
    assert "normalised_at" in body


def test_compare_reports_a_real_difference_as_a_difference(client):
    """The index differs where the identifier registry applied, and the page said so."""
    _, body = client(f"/run/{RUN_ID}/compare?pair=index-vs-registered")
    assert "they differ, and the differences are named below" in body
    assert "content_digest" in body
    assert "differ where the identifier registry applied" in body


def test_compare_refuses_a_pair_it_does_not_offer(client):
    _, body = client(f"/run/{RUN_ID}/compare?pair=../../etc/passwd")
    assert "is not a comparison this run offers" in body


def test_an_approval_landing_in_the_registry_is_seen_without_a_run_touched(client, surface):
    """The either/or check reads the registry, which no run stamp covers.

    A merge on GitHub changes `registry/` and nothing under `runs/`. If the answer to
    "has this generation been approved" were cached on the run, this surface would go
    on offering an approval that the other one had already recorded.
    """
    _, before = client(f"/run/{RUN_ID}/queue")
    assert 'class="approve"' in before

    approve_the_generation(surface, by="somebody-on-github")

    _, after = client(f"/run/{RUN_ID}/queue")
    assert "somebody-on-github" in after
    assert 'class="approve"' not in after


def _string_constants(tree):
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def _webapp_sources():
    return {
        path.name: ast.parse(path.read_text())
        for path in sorted((data.REPO / "webapp").glob("*.py"))
    }


def _t_arguments(tree):
    """Every literal handed to `t()` or `i18n.t()`, whatever the call spelling."""
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        name = (
            function.id
            if isinstance(function, ast.Name)
            else getattr(function, "attr", "")
        )
        if name != "t":
            continue
        for argument in node.args:
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                found.add(argument.value)
    return found


def test_every_string_the_pages_ask_for_has_japanese():
    """A `t()` with no entry renders English on a Japanese page, and says nothing.

    Static rather than by rendering, because a page reached by no test would not be
    covered otherwise - and the failure is invisible either way: `t()` falls back
    rather than raising, which is right for a reader and useless for a reviewer.
    """
    asked = set()
    for tree in _webapp_sources().values():
        asked |= _t_arguments(tree)
    # The three queue reasons live in data.py as data and are translated where they are
    # rendered, so they are asked for without appearing as a `t()` argument anywhere.
    asked |= set(data.QUEUE_REASONS.values())
    asked |= set(compare.VERDICTS.values())
    missing = sorted(text for text in asked if text not in i18n.JA)
    assert not missing, "no Japanese for:\n  " + "\n  ".join(missing)


def test_every_page_answers_in_both_languages(client):
    for path in [p for p in ROUTES if not p.endswith(".json")]:
        for lang in ("en", "ja"):
            joiner = "&" if "?" in path else "?"
            status, body = client(f"{path}{joiner}lang={lang}")
            assert status == 200, (path, lang)
            assert f'<html lang="{lang}"' in body, (path, lang)


def test_text_quoted_from_an_artefact_stays_in_the_artefact_s_words(client):
    """A reviewer approves what the artefact says, not a paraphrase of it.

    `guarantee_note` is written by `tools/aaa/vex_consumer.py` into the run and read
    back onto the page. Translating it would ask for approval of the translation.
    """
    quoted = "grype's vulnerability database is not pinned by this run"
    for lang in ("en", "ja"):
        _, body = client(f"/run/{RUN_ID}/vex-conformance?lang={lang}")
        # Unescaped, because the page escapes what it quotes: the apostrophe reaches
        # the browser as `&#x27;` and reaches the reader as an apostrophe.
        assert quoted in html.unescape(body)
    # And the Japanese page says once that this is what it is doing.
    _, japanese = client(f"/run/{RUN_ID}/vex-conformance?lang=ja")
    assert "成果物から引用した文" in japanese


def test_the_form_language_is_not_a_channel_for_anything_else(client, monkeypatch):
    """A POST reads its language from the URL. The form carries an approval only."""
    calls = []
    monkeypatch.setattr(approve, "approve", lambda *a, **k: calls.append(a) or {
        "approved": False, "why": "stubbed", "steps": []
    })
    status, body = client.post(
        f"/run/{RUN_ID}/approve?lang=ja",
        {"approved_by": "someone", "statement": [f"curl|{COMPLETE_CVE}"], "lang": "en"},
    )
    assert status == 200
    assert '<html lang="ja"' in body


# --------------------------------------------------------------------- glossary


def test_the_glossary_reads_the_policy_instead_of_restating_it():
    """What a popup demands and what the writer demands cannot be allowed to differ.

    `vulnerableCodeNotPresent` is the justification the gate exists for, so its
    requirement list is the one a reviewer acts on. Written out here it would be a
    second claim about `policy/evidence-requirements.yaml`.
    """
    requirement = data.justification_requirement("vulnerableCodeNotPresent")
    body = glossary.explanation("vulnerableCodeNotPresent")
    for name in requirement["requires"]:
        assert name in body
    assert str(requirement["decidable_by"]) in body
    # And both spellings of the term, because "are these the same thing" is the
    # question a reader has when the record says one and the document says the other.
    assert "vulnerable_code_not_present" in body


def test_every_term_is_defined_in_both_languages_and_says_where():
    for term, (english, japanese, where) in glossary.TERMS.items():
        assert len(english.split()) >= 8, term
        assert len(japanese) >= 20, term
        assert where, term
        # Japanese, not English with a full stop swapped in.
        assert any("぀" <= character <= "ヿ" for character in japanese), term



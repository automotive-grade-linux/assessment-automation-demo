# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What `tools/aaa/register_vex.py` has to get right about an approved document.

The registry is what an audit re-derives a verdict from, so the failure modes here are
all about a record that says something untrue: a document nothing attests, a
generation that quietly changed meaning, a conformance verdict borrowed from a
different document, or an overlay that has been re-run underneath the document a human
approved. Every check below is one of those.

The last test is the one that would be easiest to lose: adding files under a registry
entry must not move the entry's own `registration_digest`. That digest is the freeze of
a build, and the whole reason the approval carries a second chain of its own.
"""

import json
import pathlib

import pytest

from tools.aaa import register, register_vex
from tools.sbom import openvex, spdxio

BUILD = "1234abcd5678ef00"
FROZEN = "2026-09-01T04:23:21+00:00"
AUTHOR = "reviewer@example.com"
ACTION = "Under triage; no remediation has been decided."

CURL = {
    "name": "curl",
    "purls": ["pkg:yocto/core/curl@8.19.0"],
    "cpes": ["cpe:2.3:*:curl:curl:8.19.0:*:*:*:*:*:*:*"],
    "deferred": {"elements": []},
}


def _statement(cve="CVE-2026-11001", status="affected"):
    return {
        "vulnerability": {"name": cve},
        "products": [{"@id": "pkg:yocto/curl"}],
        "status": status,
        "status_notes": "no affected-file set available for this CVE",
    }


def make_registry(root: pathlib.Path) -> pathlib.Path:
    """A registry entry with the files `register.digest_for` covers, and nothing else."""
    registry = root / "registry"
    entry = registry / "builds" / BUILD
    entry.mkdir(parents=True)
    spdxio.write_json(entry / "extraction.json", {"content_digest": "sha256:extraction"})
    spdxio.write_json(
        entry / "normalized.index.json", {"content_digest": "sha256:index"}
    )
    spdxio.write_json(entry / "normalized.spdx.json", {"@graph": []})
    spdxio.write_json(
        entry / "registration.json",
        {
            "schema": "aaa.registration/1",
            "build_id": BUILD,
            "registration_digest": "sha256:registration",
        },
    )
    return registry


def make_run(root: pathlib.Path, *, generation=1, statements=None, author=AUTHOR):
    """A run directory holding exactly what an approval is established from.

    The document is produced the way the pipeline produces it - through
    `overlay_vex.build` and `openvex.document` - because a hand-written one would
    not be the thing re-derivation is meant to reproduce.
    """
    from tools.aaa import overlay_vex

    run = root / f"{BUILD}-gen{generation}"
    run.mkdir()
    overlay = {
        "schema": "aaa.overlay/1",
        "generation": generation,
        "run_id": f"{BUILD}-gen{generation}",
        "manifest_digest": "sha256:manifest",
        "content_digest": "sha256:overlay",
        "statements": list(statements or [_statement()]),
    }
    normalized = {"schema": "aaa.normalized-sbom/1", "components": [CURL]}
    spdxio.write_json(run / "overlay.json", overlay)
    spdxio.write_json(run / "normalized.index.json", normalized)
    spdxio.write_json(
        run / "manifest.json",
        {
            "schema": "aaa.freeze/1",
            "run_id": overlay["run_id"],
            "frozen_at": FROZEN,
            "content_digest": "sha256:manifest",
        },
    )
    spdxio.write_json(
        run / "registration.json",
        {
            "schema": "aaa.registration/1",
            "build_id": BUILD,
            "registration_digest": "sha256:registration",
        },
    )
    built, _, _, _ = overlay_vex.build(overlay, normalized, ACTION)
    spdxio.write_json(
        run / "openvex.json",
        openvex.document(
            doc_id=overlay_vex.doc_id(overlay["run_id"], generation),
            author=author,
            timestamp=FROZEN,
            version=generation,
            statements=built,
            tooling=overlay_vex.TOOLING,
        ),
    )
    recheck(run)
    return run


def recheck(run: pathlib.Path) -> None:
    """Re-run the conformance check over whatever the run's document now says."""
    spdxio.write_json(run / "openvex-check.json", openvex.check(run / "openvex.json"))


def setup(tmp_path, **kwargs):
    return make_run(tmp_path, **kwargs), make_registry(tmp_path)


# --- the layout, and what attests it --------------------------------------------


def test_an_approved_generation_lands_under_the_build_it_belongs_to(tmp_path):
    run, registry = setup(tmp_path)
    result = register_vex.record(run, registry, "reviewer-a")
    assert result["action"] == "recorded"

    vex = registry / "builds" / BUILD / "vex"
    assert (vex / "gen1" / "openvex.json").exists()
    assert (vex / "gen1" / "approval.json").exists()
    catalogue = [json.loads(line) for line in (vex / "index.jsonl").read_text().splitlines()]
    assert [(line["generation"], line["build_id"]) for line in catalogue] == [(1, BUILD)]

    approval = spdxio.read_json(vex / "gen1" / "approval.json")
    assert approval["schema"] == "aaa.vex-approval/1"
    assert approval["approved_by"] == "reviewer-a"
    assert approval["cites"] == {
        "registration_digest": "sha256:registration",
        "overlay_digest": "sha256:overlay",
        "manifest_digest": "sha256:manifest",
    }
    assert approval["document"]["statements"] == {"affected": 1}
    assert approval["document"]["id"].endswith(f"{BUILD}-gen1:1")


def test_the_document_is_recorded_byte_for_byte(tmp_path):
    """What a consumer reads has to be what the reviewer approved, and
    `document.sha256` has to describe it. Re-serialising the JSON would produce a
    file with the same meaning and a different digest."""
    run, registry = setup(tmp_path)
    register_vex.record(run, registry, "reviewer-a")
    landed = registry / "builds" / BUILD / "vex" / "gen1" / "openvex.json"
    assert landed.read_bytes() == (run / "openvex.json").read_bytes()
    approval = spdxio.read_json(landed.parent / "approval.json")
    assert approval["document"]["sha256"] == spdxio.sha256_file(landed)
    assert approval["content_digest"] == register_vex.approval_digest(approval)


def test_who_approved_is_inside_the_digest_and_when_is_not(tmp_path):
    """Two fields, two reasons. An identical approval recorded twice must be a
    no-op, so the wall clock stays out; who approved is part of the claim, so it
    stays in."""
    run, registry = setup(tmp_path)
    record = register_vex.build_approval(run, registry, "reviewer-a")
    assert register_vex.approval_digest(
        {**record, "approved_at": "1999-01-01T00:00:00+00:00"}
    ) == record["content_digest"]
    assert (
        register_vex.approval_digest({**record, "approved_by": "someone-else"})
        != record["content_digest"]
    )


def test_the_approver_has_no_default(tmp_path):
    """An invented approver is a false claim about a human act."""
    run, registry = setup(tmp_path)
    with pytest.raises(SystemExit):
        register_vex.main(["--run", str(run), "--registry", str(registry)])


# --- immutable per generation ---------------------------------------------------


def test_recording_the_same_approval_twice_is_a_no_op(tmp_path):
    run, registry = setup(tmp_path)
    register_vex.record(run, registry, "reviewer-a")
    assert register_vex.record(run, registry, "reviewer-a")["action"] == "noop"
    assert register_vex.main(
        ["--run", str(run), "--registry", str(registry), "--approved-by", "reviewer-a"]
    ) == 0
    lines = (registry / "builds" / BUILD / "vex" / "index.jsonl").read_text().splitlines()
    assert len(lines) == 1


def test_a_different_document_under_the_same_generation_is_refused(tmp_path):
    """Invariant 7. The change here is one re-derivation cannot see: the author,
    not a statement - so it reaches the immutability check, which is the one that
    has to name what differs."""
    run, registry = setup(tmp_path)
    register_vex.record(run, registry, "reviewer-a")

    document = spdxio.read_json(run / "openvex.json")
    document["author"] = "somebody-else@example.com"
    spdxio.write_json(run / "openvex.json", document)
    recheck(run)

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "document.sha256" in str(refusal.value)
    assert "immutable" in str(refusal.value)


def test_a_different_approver_under_the_same_generation_is_refused(tmp_path):
    run, registry = setup(tmp_path)
    register_vex.record(run, registry, "reviewer-a")
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-b")
    message = str(refusal.value)
    assert "approved_by" in message
    # Not named, because it differs on every re-recording and is not part of the claim.
    assert "approved_at" not in message


def test_deleting_the_directory_does_not_un_approve_the_generation(tmp_path):
    """The same lesson `register.py._in_catalogue` was written for: a check that
    looks only at the directory lets a conflicting record be laundered by deleting
    it, and the catalogue then says two things about one generation."""
    run, registry = setup(tmp_path)
    register_vex.record(run, registry, "reviewer-a")
    for path in sorted((registry / "builds" / BUILD / "vex" / "gen1").iterdir()):
        path.unlink()
    (registry / "builds" / BUILD / "vex" / "gen1").rmdir()

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-b")
    assert "catalogue is the record" in str(refusal.value)
    lines = (registry / "builds" / BUILD / "vex" / "index.jsonl").read_text().splitlines()
    assert len(lines) == 1


def test_a_later_generation_is_a_new_entry_beside_the_first(tmp_path):
    """A correction reaches the registry as generation N+1, which is why
    immutability is per generation rather than per build."""
    run1, registry = setup(tmp_path)
    register_vex.record(run1, registry, "reviewer-a")
    run2 = make_run(tmp_path, generation=2, statements=[_statement("CVE-2026-11002")])
    register_vex.record(run2, registry, "reviewer-a")
    vex = registry / "builds" / BUILD / "vex"
    assert sorted(p.name for p in vex.iterdir()) == ["gen1", "gen2", "index.jsonl"]
    generations = [
        json.loads(line)["generation"] for line in (vex / "index.jsonl").read_text().splitlines()
    ]
    assert generations == [1, 2]


# --- what has to be true before a document is called approved -------------------


def test_a_non_conformant_document_is_refused(tmp_path):
    """The registry must not carry a non-conformant document as an approved one.
    `affected` with no action statement is the case OpenVEX names and the reference
    implementation accepts anyway."""
    run, registry = setup(tmp_path)
    document = spdxio.read_json(run / "openvex.json")
    del document["statements"][0]["action_statement"]
    spdxio.write_json(run / "openvex.json", document)
    recheck(run)
    assert not spdxio.read_json(run / "openvex-check.json")["conformant"]

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "non-conformant" in str(refusal.value)
    assert not (registry / "builds" / BUILD / "vex").exists()


def test_a_verdict_about_another_document_cannot_vouch_for_this_one(tmp_path):
    """A check file left behind by an earlier document says `conformant` about
    bytes nobody is registering."""
    run, registry = setup(tmp_path)
    document = spdxio.read_json(run / "openvex.json")
    document["author"] = "somebody-else@example.com"
    spdxio.write_json(run / "openvex.json", document)  # and no recheck

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "different document" in str(refusal.value)


def test_a_hand_edited_verdict_does_not_launder_a_bad_document(tmp_path):
    """`openvex-check.json` is an ordinary file in a run directory, so the
    structural check is asked again rather than taken on trust."""
    run, registry = setup(tmp_path)
    document = spdxio.read_json(run / "openvex.json")
    document["statements"][0]["status"] = "wont_fix"
    spdxio.write_json(run / "openvex.json", document)
    check = spdxio.read_json(run / "openvex-check.json")
    check["document"]["sha256"] = spdxio.sha256_file(run / "openvex.json")
    spdxio.write_json(run / "openvex-check.json", check)

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "disagrees now" in str(refusal.value)


def test_an_overlay_re_run_underneath_the_document_is_refused(tmp_path):
    """The document is derived from the overlay. If the overlay now says something
    else, the pair is not what was reviewed - and nothing in the document names the
    overlay, so this is established by re-deriving the statements."""
    run, registry = setup(tmp_path)
    overlay = spdxio.read_json(run / "overlay.json")
    overlay["statements"] = [_statement("CVE-2026-99999")]
    spdxio.write_json(run / "overlay.json", overlay)

    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "re-run underneath" in str(refusal.value)


def test_a_document_from_another_generation_is_refused(tmp_path):
    run, registry = setup(tmp_path)
    overlay = spdxio.read_json(run / "overlay.json")
    overlay["generation"] = 2
    spdxio.write_json(run / "overlay.json", overlay)
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "not from the same pass" in str(refusal.value)


def test_a_manifest_re_frozen_under_the_overlay_is_refused(tmp_path):
    run, registry = setup(tmp_path)
    manifest = spdxio.read_json(run / "manifest.json")
    manifest["content_digest"] = "sha256:re-frozen"
    spdxio.write_json(run / "manifest.json", manifest)
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "re-frozen" in str(refusal.value)


def test_the_cited_registration_has_to_be_the_registered_one(tmp_path):
    """The approval cites the registration to tie itself to the build's freeze. A
    citation nobody checked is decoration."""
    run, registry = setup(tmp_path)
    registration = spdxio.read_json(run / "registration.json")
    registration["registration_digest"] = "sha256:something-else"
    spdxio.write_json(run / "registration.json", registration)
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "not the one in the registry" in str(refusal.value)


def test_an_unregistered_build_has_nothing_to_attach_an_approval_to(tmp_path):
    run, registry = setup(tmp_path)
    (registry / "builds" / BUILD / "registration.json").unlink()
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "no entry at" in str(refusal.value)


def test_a_missing_run_artefact_is_named_rather_than_traced(tmp_path):
    run, registry = setup(tmp_path)
    (run / "normalized.index.json").unlink()
    with pytest.raises(SystemExit) as refusal:
        register_vex.record(run, registry, "reviewer-a")
    assert "normalized.index.json" in str(refusal.value)


# --- the trap -------------------------------------------------------------------


def test_recording_an_approval_does_not_move_the_registration_digest(tmp_path):
    """`registration_digest` is the freeze of a build, taken before any triage ran,
    and it covers eight named files. Adding `vex/` under the entry must leave it
    exactly where it was - otherwise every assessment that cited the old value
    becomes unverifiable, and that is the reason the approval carries its own chain
    instead of being folded into this one."""
    run, registry = setup(tmp_path)
    entry = registry / "builds" / BUILD
    before = register.digest_for(entry)
    register_vex.record(run, registry, "reviewer-a")
    assert (entry / "vex" / "gen1" / "approval.json").exists()
    assert register.digest_for(entry) == before

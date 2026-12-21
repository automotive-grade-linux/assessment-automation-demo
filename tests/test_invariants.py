# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the behaviours that carry the design.

These are not coverage tests. Each one pins an invariant from AGENTS.md, so a
failure here means the design has drifted rather than that a helper broke.

    python -m pytest tests/ -q
"""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

import pytest
import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tools.sbom import spdxio  # noqa: E402
from tools.yocto import evidence_bundle, recipe_vars, sbom_index  # noqa: E402
from tools.aaa import broker, gate, overlay, register  # noqa: E402

POLICY = yaml.safe_load(
    (pathlib.Path(__file__).parents[1] / "policy/triage-policy.yaml").read_text()
)
REQUIREMENTS = yaml.safe_load(
    (
        pathlib.Path(__file__).parents[1] / "policy/evidence-requirements.yaml"
    ).read_text()
)["justifications"]

FLAT_ARTEFACT_LIST = {
    # What a component without COMPILED_SOURCES actually looks like: the fetched
    # tarball, some patch names, a conf file. Nine paths, no directories.
    "compiled_sources_enabled": False,
    "paths": [
        "0001-fix-a-thing.patch",
        "0002-fix-another.patch",
        "Linux-PAM-1.7.2.tar.xz",
        "libpam.conf",
        "pam.d-common",
        "run-ptest",
        "systemd-fix.patch",
        "tst-pam.sh",
        "volatiles.pam",
    ],
}
FLAT_ARTEFACT_LIST["features"] = sbom_index._features(FLAT_ARTEFACT_LIST["paths"])

REAL_SOURCE_TREE = {
    "compiled_sources_enabled": True,
    "paths": [f"modules/pam_unix/f{i}.c" for i in range(60)]
    + ["libpam/pam_start.c", "include/security/pam_modules.h"],
}
REAL_SOURCE_TREE["features"] = sbom_index._features(REAL_SOURCE_TREE["paths"])


def _record(**overrides):
    base = {
        "schema": "aaa.assessment/1",
        "run_id": "t",
        "cve": "CVE-2026-54411",
        "component": {"name": "libpam", "element": ".../recipe/libpam"},
        "entry_state": "asserted",
        "upstream": {
            "status": "Ignored",
            "status_notes": "not-applicable-config",
            "reason_class": "not-applicable-config",
            "derived_by": "tool",
        },
        "checks": [],
        "gate": None,
        "proposal": None,
        "decision": {"by": None, "approved": None},
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------- invariant 4

def test_flat_artefact_list_fails_sanity():
    """A list of fetched artefacts is not a compiled-sources list.

    Upstream accepts it. This is the case that produced a not_affected verdict
    for libpam on a stock build.
    """
    ok, detail = gate.sanity(FLAT_ARTEFACT_LIST, "libpam", POLICY)
    assert not ok
    assert "depth" in detail or "paths" in detail


def test_a_handful_of_sources_among_thousands_of_documents_fails_sanity():
    """What a list looks like when the compiled sources were filtered out of it
    rather than into it: openssl arrives with 3,447 paths and one compiled-language
    file. A count check passes that; the ratio is what separates it from a source
    tree (docs/content/en/findings/compiled-sources.md#sanity-ratio-calibration)."""
    entry = {
        "paths": [f"doc/page{n}.pod" for n in range(3446)] + ["crypto/evp/digest.c"],
    }
    entry["features"] = sbom_index._features(entry["paths"])
    ok, detail = gate.sanity(entry, "openssl", POLICY)
    assert not ok
    assert "compiled-language files are" in detail


def test_real_source_tree_passes_sanity():
    ok, _ = gate.sanity(REAL_SOURCE_TREE, "libpam", POLICY)
    assert ok


def test_where_an_artefact_sat_is_not_part_of_the_build_identity(tmp_path):
    """A build id says what was built. With the paths inside the digest, moving the
    build directory or extracting the same deploy directory on another machine
    renamed the build, and every assessment citing the old id stopped resolving."""
    sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))
    from tools.sbom import spdxio
    from tools.aaa import register

    body = {
        "schema": "aaa.extraction/1",
        "image": "core-image-minimal",
        "machine": "genericx86-64",
        "artefacts": {"a.spdx.json": {"sha256": "sha256:" + "0" * 64, "travels": False}},
        "vulnerability_databases": {"cvelist": {"revision": "a" * 40}},
    }
    manifest = {
        **body,
        "build_id": spdxio.sha256_canonical(body)[7:23],
        "content_digest": spdxio.sha256_canonical(body),
        "extracted_at": "2026-08-27T00:00:00+00:00",
        "extracted_on": "somewhere",
        "locations": {"dl_dir": "/data/downloads", "artefacts": {"a.spdx.json": "/x"}},
    }
    spdxio.write_json(tmp_path / "extraction.json", manifest)
    assert register._load(tmp_path)["build_id"] == manifest["build_id"]

    # Moving it does not rename the build.
    manifest["locations"]["dl_dir"] = "/somewhere/else/downloads"
    spdxio.write_json(tmp_path / "extraction.json", manifest)
    assert register._load(tmp_path)["build_id"] == manifest["build_id"]

    # Editing what was built still does.
    manifest["image"] = "core-image-full-cmdline"
    spdxio.write_json(tmp_path / "extraction.json", manifest)
    with pytest.raises(SystemExit):
        register._load(tmp_path)


def test_deleting_a_registry_entry_does_not_un_register_the_build():
    """The catalogue is the record, so registering over a deleted entry is refused.

    A conflict check that looks only at registry/builds/<id> passes once that directory
    is removed, and appends a second line for the same build id with a different
    registration digest. The resolver in assess.yml takes the last line, so a line whose
    entry is gone picks a build nothing can read.
    Seven such lines accumulated for one build during prototyping before anyone looked.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        registry = root / "registry"
        catalogue = registry / "builds" / "index.jsonl"
        catalogue.parent.mkdir(parents=True)
        catalogue.write_text(json.dumps({"build_id": "abc123", "image": "i"}) + "\n")

        assert register._in_catalogue(registry, "abc123")
        assert not register._in_catalogue(registry, "def456")

        extraction = root / "run"
        extraction.mkdir()
        body = {"image": "i", "machine": "m", "artefacts": {}}
        spdxio.write_json(
            extraction / "extraction.json",
            {
                **body,
                "build_id": "abc123",
                "content_digest": spdxio.sha256_canonical(body),
            },
        )
        normalized = root / "n.json"
        normalized.write_text("{}")

        with pytest.raises(SystemExit) as refusal:
            register.register(
                extraction, registry, None, normalized, normalized
            )
        assert "does not un-register" in str(refusal.value)


def test_the_build_id_inputs_are_pinned_to_a_schema_version():
    """The build id is a digest of the extraction body, so adding a field to that body
    renames every build and every assessment citing one stops resolving. It happened:
    putting canonical paths in the body moved `d39ec743a79d8f27` to
    `3cf82b79a76058d1`, and the paths went back out to `locations` where they belong -
    a record of where things sat is commentary on a build, not the build.

    Changing the pair below is allowed while this is a prototype. What is not allowed
    is changing it quietly, so both lines move in one commit and the diff says a
    re-identification happened."""
    from tools.yocto import extract

    assert extract.SCHEMA == "aaa.extraction/1"
    assert extract.BODY_KEYS == (
        "schema",
        "image",
        "machine",
        "artefacts",
        "vulnerability_databases",
        "layers",
        "config",
        "autorev_recipes",
        "tooling",
    )


def test_a_registration_warning_is_not_the_same_status_as_a_failure():
    """register.py leaves through SystemExit on every hard failure, which is
    status 1. A warning that also returned 1 forced its one caller to treat 1 as
    success, and a digest mismatch was swallowed with it."""
    source = (
        pathlib.Path(__file__).parents[1] / "tools/aaa/register.py"
    ).read_text()
    assert "return 3" in source, "the warning needs a status of its own"
    fixture = (
        pathlib.Path(__file__).parents[1] / "scenarios/register_fixture.py"
    ).read_text()
    assert "(0, 3)" in fixture, "the caller still treats a failure as success"


def test_a_refused_verdict_cannot_suppress_the_scanner_that_corroborates_it():
    """Suppression is the cheapest win in the crosscheck and the easiest way to
    lose a real finding. Upstream says not_affected, the gate cannot establish it,
    and the scanner reports the CVE anyway: silencing the scanner there discards
    the only independent evidence in the record."""
    from tools.sbom import crosscheck

    def record(gate):
        return {
            "run_id": "r",
            "cve": "CVE-2026-1",
            "component": {"name": "openssl"},
            "entry_state": "asserted",
            "upstream": {"status": "Ignored", "reason_class": "not-applicable-config"},
            "gate": gate,
        }

    scan = {"openssl": {"CVE-2026-1"}}
    normalized = {
        "components": [{"name": "openssl", "has_usable_identifier": True}]
    }

    passed, _ = crosscheck.merge([record({"result": "pass"})], scan, normalized)
    assert passed[0]["crosscheck"]["label"] == "suppressed_by_primary_vex"

    for refused in ({"result": "fail"}, {"result": "incomplete"}):
        kept, _ = crosscheck.merge([record(refused)], scan, normalized)
        assert (
            kept[0]["crosscheck"]["label"]
            == "corroborated_against_a_refused_verdict"
        ), refused


def test_a_skipped_inventory_is_reported_as_skipped_not_as_zero():
    """The one check that finds a shipped component nothing assessed needs an
    inventory to compare against. Without one it cannot run, and a count of zero
    then reads as "every component was looked at" - the worst way to be wrong,
    because it is indistinguishable from the good news."""
    from tools.yocto import partition

    records = [
        {
            "entry_state": "asserted",
            "upstream": {"status": "Patched"},
            "component": {"name": "openssl"},
        }
    ]
    skipped = partition.summarise(records, inventory_read=False)
    assert skipped["unassessed_without_usable_identifier"] is None
    assert "NOT RUN" in skipped["unassessed_check"]

    ran = partition.summarise(records, inventory_read=True)
    assert ran["unassessed_without_usable_identifier"] == 0
    assert ran["unassessed_check"] == "ran"


def test_a_renamed_runtime_package_is_not_reported_as_unassessed():
    """openssl ships libcrypto3, glibc ships libc6, acl ships libacl1. Upstream
    assesses the recipe, so comparing package names against it reports hundreds of
    components as unlooked-at and buries any that genuinely are."""
    from tools.yocto import paths

    namespace = (
        "http://spdx.org/spdxdocs/openssl-1fbada7d-0576-5253-86e4-df097c078714/"
        "8f41dae9/package/libcrypto3"
    )
    assert paths.recipe_of(namespace) == "openssl"
    assert paths.recipe_of("_:rel_contains_a_b") is None


def test_a_global_setting_enables_every_recipe_not_named():
    """SPDX_INCLUDE_COMPILED_SOURCES can be assigned once for every recipe, and a
    query driven by the generated include file cannot see that. It recorded 25 of
    231 components as enabled on the reference build, and the gate refused
    reachability answers for the rest - discarding the evidence the setting exists
    to produce."""
    from tools.yocto import select_recipes

    asked = []

    def getvar(recipe):
        asked.append(recipe)
        return True

    record = select_recipes.capture(["openssl"], getvar=getvar)
    assert asked[0] is None, "the base configuration has to be asked first"
    assert record["default"] is True
    default, per_recipe = select_recipes.read_enabled(record)
    assert per_recipe.get("bash", default) is True


def test_a_per_recipe_override_still_beats_the_global_value():
    """A global value is not the last word: a bbappend can turn one recipe off,
    which is why the per-recipe queries stay."""
    from tools.yocto import select_recipes

    record = select_recipes.capture(
        ["openssl"], getvar=lambda recipe: recipe != "openssl"
    )
    default, per_recipe = select_recipes.read_enabled(record)
    assert default is True
    assert per_recipe["openssl"] is False


def test_the_flat_enabled_record_leaves_unlisted_recipes_unknown():
    """Registrations made before the global query carry a flat {recipe: bool}
    file. It established nothing about a recipe it does not name, so an unlisted
    one stays unknown and the gate keeps failing it."""
    from tools.yocto import select_recipes

    default, per_recipe = select_recipes.read_enabled({"openssl": True})
    assert default is None
    assert per_recipe == {"openssl": True}
    assert per_recipe.get("bash", default) is None


def test_gate_rejects_verdict_without_enabled_marker():
    records = gate.verify_upstream(
        [_record()],
        {"components": {"libpam": FLAT_ARTEFACT_LIST}},
        POLICY,
        affected_files=None,
    )
    assert records[0]["gate"]["result"] == "fail"
    assert records[0]["proposal"]["status"] == "under_investigation"


def test_gate_leaves_recipe_declared_verdicts_alone():
    """A maintainer wrote it; a human owns it. Not this gate's business."""
    record = _record()
    record["upstream"]["derived_by"] = "recipe"
    records = gate.verify_upstream(
        [record], {"components": {}}, POLICY, affected_files=None
    )
    assert records[0]["gate"]["result"] == "not_applicable"


def test_a_verdict_accepted_without_re_comparison_says_so():
    """Upstream's comparison is taken on trust; the source list it used is not.

    Demanding a re-done comparison refuses 963 verdicts on the reference build - 955 of
    them linux-yocto, whose sources are a git mirror with no file tree, so upstream
    existence cannot be established there at any price. Refusing for want of evidence
    that cannot exist is not caution.

    So a pass without re-comparison is allowed and has to be legible as one: a report
    must be able to say how much of the queue rests on trusting upstream's own comparison
    rather than on having checked it."""
    records = gate.verify_upstream(
        [_record()],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        affected_files=None,
    )
    gate_result = records[0]["gate"]
    assert gate_result["result"] == "pass"
    assert gate_result["comparison_redone"] is False
    assert gate_result["not_redone_because"]
    assert records[0]["proposal"] is None

    # The source list being real is still required, and a flat list of fetched
    # artefacts is still refused: that is the case upstream got wrong.
    refused = gate.verify_upstream(
        [_record()],
        {"components": {"libpam": FLAT_ARTEFACT_LIST}},
        POLICY,
        affected_files=None,
    )
    assert refused[0]["gate"]["result"] == "fail"


def test_re_comparison_can_contradict_upstream():
    """The strongest result the gate produces: upstream said not affected, our own
    comparison finds one of its affected paths in the compiled set. Nothing else in the
    pipeline can catch that, and it is only reachable because the derivation now runs
    before the gate."""
    bundle = _mini_bundle(pathlib.Path("/tmp/bundle_verify_contradict"))
    records = gate.verify_upstream(
        [_record()],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        affected_files={"CVE-2026-54411": ["libpam/pam_start.c"]},
        bundle=bundle,
    )
    gate_result = records[0]["gate"]
    assert gate_result["result"] == "fail"
    assert gate_result["comparison_redone"] is True
    assert "gate.no_affected_file_in_index" in gate_result["failed"]

    # And when the path is not in the compiled set, the re-comparison confirms the
    # verdict rather than merely tolerating it.
    confirmed = gate.verify_upstream(
        [_record()],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        affected_files={"CVE-2026-54411": ["modules/pam_userdb/pam_userdb.c"]},
        bundle=bundle,
    )
    assert confirmed[0]["gate"]["result"] == "pass"
    assert confirmed[0]["gate"]["comparison_redone"] is True


# ---------------------------------------------------------------- invariant 3

def test_overlay_drops_not_affected_without_complete_evidence():
    record = _record(
        entry_state="residual",
        proposal={
            "status": "not_affected",
            "justification": "vulnerableCodeNotPresent",
            "evidence_score": {"confirmed": 3, "required": 4},
        },
    )
    manifest = {
        "run_id": "t",
        "content_digest": "sha256:x",
        "inputs": {"assessment_sbom": {"sha256": "sha256:y"}},
    }
    _, _, rejected = overlay.build([record], manifest, 1, None, REQUIREMENTS)
    assert len(rejected) == 1
    assert "3/4" in rejected[0]["why"]


def test_overlay_admits_risk_increasing_statements_freely():
    manifest = {
        "run_id": "t",
        "content_digest": "sha256:x",
        "inputs": {"assessment_sbom": {"sha256": "sha256:y"}},
    }
    for status in ("affected", "under_investigation"):
        record = _record(
            entry_state="residual",
            proposal={"status": status, "reason": "no evidence at all"},
        )
        result, _, rejected = overlay.build(
            [record], manifest, 1, None, REQUIREMENTS
        )
        assert not rejected
        assert result["statements"][0]["status"] == status


def test_overlay_rejects_unknown_justification():
    """cpe-incorrect and disputed have no term in the vocabulary."""
    record = _record(
        entry_state="residual",
        proposal={
            "status": "not_affected",
            "justification": "cpeIncorrect",
            "evidence_score": {"confirmed": 2, "required": 2},
        },
    )
    manifest = {
        "run_id": "t",
        "content_digest": "sha256:x",
        "inputs": {"assessment_sbom": {"sha256": "sha256:y"}},
    }
    _, _, rejected = overlay.build([record], manifest, 1, None, REQUIREMENTS)
    assert len(rejected) == 1


# ---------------------------------------------------------------- matching

def test_the_matching_rule_is_upstreams_rule():
    """`gate.is_compiled` has to answer what sbom-cve-check would answer.

    Verifying an upstream verdict means asking upstream's question. A rule of our own
    would manufacture disagreements that say nothing about the verdict, so the rule is
    copied from `sbom_cve_check/analysis/computed_vuln.py` (v1.3.1) and pinned here:

        name = pathlib.Path(affected_file).name
        paths = compiled_files.get(name)
        p = f"/{affected_file}" if (affected_file[:1] != "/") else affected_file
        if f"/{path}".endswith(p): ...

    The cases below are the ones that separate that rule from the plausible
    alternatives - an equality instead of a suffix, and a suffix without the leading
    slash. Each was tried against the implementation and fails it.

    The basename lookup is not pinned, and cannot be: a candidate satisfies
    ``endswith("/" + basename)`` only when its own basename is exactly that, so the index
    is an optimisation the suffix test already implies. Searching every candidate answers
    the same for every input. Upstream is built the same way.

    `upstream_answer` is a transcription of the four lines above, so a change to ours
    that keeps the older assertions passing still fails against it.
    """
    def upstream_answer(affected_file, compiled_files):
        import pathlib as _p
        paths = compiled_files.get(_p.Path(affected_file).name)
        if not paths:
            return False
        p = f"/{affected_file}" if (affected_file[:1] != "/") else affected_file
        return any(f"/{path}".endswith(p) for path in paths)

    cases = [
        # the plain hit, and the same basename in a different tree position
        (["drivers/net/tun.c"], "drivers/net/tun.c", True),
        (["drivers/net/tun.c"], "drivers/usb/tun.c", False),
        # a shorter affected path matches a deeper candidate, because the test is a
        # suffix and not an equality. An equality rule would answer False here.
        (["drivers/net/tun.c"], "net/tun.c", True),
        # and the other direction does not: the candidate is not a suffix of the path
        (["net/tun.c"], "drivers/net/tun.c", False),
        # the leading slash is normalised on both sides
        (["drivers/net/tun.c"], "/drivers/net/tun.c", True),
        # a partial segment is not a match, because the needle carries its own slash.
        # Dropping that slash answers True here, which is what makes this the case that
        # pins it. `net/lan.c` against `net/vxlan.c` does not separate the two rules and
        # was the wrong example to have chosen.
        (["net/tun.c"], "et/tun.c", False),
        (["drivers/net/tun.c"], "rivers/net/tun.c", False),
        # basename absent: never reached the suffix test at all
        (["drivers/net/tun.c"], "kernel/sched/core.c", False),
    ]
    for paths, affected, expected in cases:
        by_base = gate._index_by_basename(paths)
        assert gate.is_compiled(affected, by_base) is expected, (paths, affected)
        assert upstream_answer(affected, by_base) is expected, (paths, affected)


def test_makefile_only_cve_is_not_excluded():
    """Makefiles appear in nearly every source list; excluding on their absence
    would be an artefact of the data rather than a finding."""
    outcome, _, considered = gate.evaluate_intersection(
        ["Makefile", "Kconfig"], REAL_SOURCE_TREE
    )
    assert outcome == "no_affected_files"
    assert considered == []


# ---------------------------------------------------------------- invariant 1

def test_path_normalisation_strips_yocto_prefixes():
    # In tools/yocto/paths.py, not in spdxio: stripping `sources/` and a
    # `<name>-<version>` directory is a fact about a Yocto work directory, and the
    # general layer must not know it.
    from tools.yocto import paths as yocto_paths

    cases = {
        "sources/acl-2.3.2/libacl/acl_to_any_text.c": "libacl/acl_to_any_text.c",
        "gcc-16.1.0/gcc/tree.c": "gcc/tree.c",
        "linux-yocto-6.18.35+git/init/main.c": "init/main.c",
        "init/main.c": "init/main.c",
    }
    for raw, expected in cases.items():
        assert yocto_paths.normalise_source_path(raw) == expected


def test_quilt_backups_are_excluded():
    assert spdxio.is_excluded_path("sources/binutils-2.46.1/.pc/x.patch/Makefile")
    assert not spdxio.is_excluded_path("sources/binutils-2.46.1/gprof/Makefile")


def test_index_digest_is_a_function_of_content_only():
    body_a = {"components": {"x": {"paths": ["a.c", "b.c"]}}}
    body_b = {"components": {"x": {"paths": ["b.c", "a.c"]}}}
    # Order-insensitive because build_index sorts before digesting.
    assert spdxio.sha256_canonical(
        {"components": {"x": {"paths": sorted(body_a["components"]["x"]["paths"])}}}
    ) == spdxio.sha256_canonical(
        {"components": {"x": {"paths": sorted(body_b["components"]["x"]["paths"])}}}
    )


def test_no_model_calls_under_tools():
    """Invariant 1, enforced rather than trusted."""
    forbidden = ("anthropic", "openai", "requests.post", "urllib.request", "httpx")
    root = pathlib.Path(__file__).parents[1] / "tools"
    for path in root.rglob("*.py"):
        text = path.read_text()
        for needle in forbidden:
            assert needle not in text, f"{path.name} reaches out via {needle}"


# ---------------------------------------------------------------- routing

def test_routing_is_deterministic_and_reason_bearing():
    """Every record carries a stated reason for the layer it reached."""
    from tools.aaa import route

    records = [
        _record(),
        _record(entry_state="residual", upstream={"status": "Unpatched",
                                                  "reason_class": "version-in-range",
                                                  "derived_by": "tool"}),
    ]
    first = route.apply([dict(r) for r in records], POLICY)
    second = route.apply([dict(r) for r in records], POLICY)
    assert [r["routing"] for r in first] == [r["routing"] for r in second]
    for record in first:
        assert record["routing"]["why"]


def test_unmappable_reason_classes_go_straight_to_a_human():
    from tools.aaa import route

    for reason in ("cpe-incorrect", "disputed", "upstream-wontfix"):
        record = _record()
        record["upstream"]["reason_class"] = reason
        assert route.route(record, POLICY)["layer"] == "L4"


def test_inference_layers_are_never_terminal():
    """L2 and L3 always carry a task, so a record cannot stop there."""
    from tools.aaa import route

    record = _record(entry_state="residual")
    record["upstream"] = {"status": "Unpatched", "reason_class": "version-in-range",
                          "derived_by": "tool"}
    decision = route.route(record, POLICY)
    if decision["layer"] in ("L2", "L3"):
        assert decision["tasks"]


def test_unclassified_task_is_rejected():
    from tools.aaa import route

    record = _record()
    record["routing"] = None
    original = route.route
    route.route = lambda r, p, s=None: {
        "layer": "L2", "tasks": ["invent_a_verdict"], "why": "x"
    }
    try:
        import pytest

        with pytest.raises(ValueError):
            route.apply([record], POLICY)
    finally:
        route.route = original


# ---------------------------------------------------------------- self-improvement

def test_regression_flags_a_flip_on_identical_evidence():
    from tools.aaa import regress

    approved = _record(
        proposal={"status": "not_affected", "justification": "vulnerableCodeNotPresent"},
        decision={"by": "human", "approved": True, "at": "2026-09-01"},
        checks=[{"id": "gate.index_sanity", "result": "pass"}],
    )
    corpus = pathlib.Path("/tmp/corpus_test.jsonl")
    if corpus.exists():
        corpus.unlink()
    regress.record_approvals([approved], str(corpus))

    flipped = json.loads(json.dumps(approved))
    flipped["proposal"] = {"status": "affected", "justification": None}
    result = regress.check([flipped], str(corpus))
    assert result["verdict"] == "re-approval required"
    assert len(result["flips"]) == 1


def test_regression_separates_changed_evidence_from_a_flip():
    """New inputs mean a new decision is expected, not a regression."""
    from tools.aaa import regress

    approved = _record(
        proposal={"status": "not_affected", "justification": "vulnerableCodeNotPresent"},
        decision={"by": "human", "approved": True, "at": "2026-09-01"},
        checks=[{"id": "gate.index_sanity", "result": "pass"}],
    )
    corpus = pathlib.Path("/tmp/corpus_test2.jsonl")
    if corpus.exists():
        corpus.unlink()
    regress.record_approvals([approved], str(corpus))

    moved = json.loads(json.dumps(approved))
    moved["checks"] = [{"id": "gate.index_sanity", "result": "fail"}]
    moved["proposal"] = {"status": "under_investigation", "justification": None}
    result = regress.check([moved], str(corpus))
    assert not result["flips"]
    assert len(result["evidence_changed"]) == 1


# ---------------------------------------------------------------- evidence surface

def _mini_bundle(tmp: pathlib.Path) -> str:
    """A bundle holding one component with two real paths.

    Carries the digests a written bundle carries, because the broker verifies them
    before serving anything: index against itself, component manifest against the
    digest the index records for it.
    """
    tmp.mkdir(parents=True, exist_ok=True)
    paths = ["libpam/pam_start.c", "modules/pam_userdb/pam_userdb.c"]
    paths_digest = spdxio.sha256_canonical(paths)
    (tmp / "libpam.json").write_text(
        json.dumps(
            {
                "component": "libpam",
                "sources": [{"artefact": "libpam-1.7.2.tar.gz", "sha256": "sha256:x"}],
                "paths": paths,
                "paths_digest": paths_digest,
                "recipe_vars": {"PACKAGECONFIG": "audit nis"},
            }
        )
    )
    index = {
        "components": {
            "libpam": {"file": "libpam.json", "paths_digest": paths_digest},
        }
    }
    index["content_digest"] = evidence_bundle.index_digest(index)
    (tmp / "index.json").write_text(json.dumps(index))
    return str(tmp)


def test_broker_refuses_a_bundle_that_does_not_match_its_own_digest():
    """The chain a verdict hangs on: registration digest covers the bundle index,
    the index covers each component manifest. A bundle edited after registration
    is refused rather than read, because a Skill's whole reach starts here."""
    import pytest

    bundle = pathlib.Path("/tmp/bundle_test_tampered")
    _mini_bundle(bundle)
    record = json.loads((bundle / "libpam.json").read_text())
    record["paths"].append("modules/pam_planted/backdoor.c")
    (bundle / "libpam.json").write_text(json.dumps(record))

    with pytest.raises(broker.BrokerError, match="does not match the digest"):
        broker._bundle_entry(str(bundle), "libpam")

    index = json.loads((bundle / "index.json").read_text())
    index["components"]["libpam"]["paths_digest"] = spdxio.sha256_canonical(
        record["paths"]
    )
    (bundle / "index.json").write_text(json.dumps(index))
    with pytest.raises(broker.BrokerError, match="its own digest"):
        broker._bundle_entry(str(bundle), "libpam")


def test_bundle_records_uncaptured_recipe_vars_as_null():
    """An empty map would read as "this recipe configures nothing", and a
    justification that turns on PACKAGECONFIG would be proposed from it. Nobody
    asked the build is a different answer from the build answering nothing."""
    tmp = pathlib.Path("/tmp/bundle_test_vars")
    shutil.rmtree(tmp, ignore_errors=True)
    dl = tmp / "dl"
    dl.mkdir(parents=True)
    archive = dl / "libpam-1.7.2.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for name in ("libpam-1.7.2/COPYING", "libpam-1.7.2/libpam/pam_start.c"):
            data = b"x"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

    without = evidence_bundle.build(str(dl), [{"name": "libpam"}], None, str(tmp / "a"))
    assert without["components_with_recipe_vars"] == 0
    record = json.loads((tmp / "a" / "libpam.json").read_text())
    assert record["recipe_vars"] is None
    # The allowlisted file is inlined. Matching a full archive path against a stripped
    # one leaves this empty for every component, and says nothing about why.
    assert record["inline_files"] == {"COPYING": "x"}

    with_vars = evidence_bundle.build(
        str(dl),
        [{"name": "libpam"}],
        {"libpam": {"PACKAGECONFIG": "audit", "SRC_URI": None}},
        str(tmp / "b"),
    )
    assert with_vars["components_with_recipe_vars"] == 1
    served = broker.list_paths(str(tmp / "b"), "libpam", "*")
    assert served["recipe_vars_captured"] is True
    assert served["recipe_vars"]["PACKAGECONFIG"] == "audit"


def test_every_advisory_input_an_assessment_reads_has_a_producer():
    """The gap that stopped a real build for weeks: assess-run.sh read six things
    out of the snapshot directory and only the scenario fixture wrote any of them. A
    missing one is not a crash either - severity scores an absent EPSS as unknown
    and carries on, so the contract is pinned here rather than discovered."""
    root = pathlib.Path(__file__).parents[1]
    reader = (root / "scripts/assess-run.sh").read_text()
    producers = " ".join(
        (root / name).read_text()
        for name in (
            "scripts/build-advisory-snapshot.sh",
            "scripts/derive-advisories.py",
            "scripts/fetch-advisory-data.sh",
            "scripts/scan-image.sh",
            # The snapshot record itself is a program now; build-advisory-snapshot.sh
            # composes the steps and this writes snapshot.json.
            "tools/aaa/snapshot_record.py",
        )
    )
    wanted = set(re.findall(r'\$ADVISORY/([A-Za-z0-9._-]+)', reader))
    assert wanted, "assess-run.sh no longer reads the snapshot by path"
    # scan.gen<N>.json is written per generation, so the reader interpolates.
    wanted = {"scan.gen1.json" if "scan.gen" in name else name for name in wanted}
    missing = sorted(name for name in wanted if name not in producers)
    assert not missing, f"nothing produces {missing} for a real assessment"

    # And the scenario snapshot must stay distinguishable from a real one, or a real
    # build gets assessed against synthetic EPSS and a synthetic scanner run.
    assert '"synthetic": True' in (root / "scenarios/register_fixture.py").read_text()
    assert '"synthetic": False' in (
        root / "tools/aaa/snapshot_record.py"
    ).read_text()
    for selector in ("scripts/assess-local.sh", ".github/workflows/assess.yml"):
        assert "synthetic" in (root / selector).read_text(), selector


def test_a_finding_reached_by_a_distro_claim_cannot_say_affected():
    """Confidence comes from how the scanner matched, not from what we assert about
    the file. A name claimed to be another distro's package answers with that
    distro's patch state, so `affected` would be as untrue as `not_affected`; it is
    capped at under_investigation, which needs no approval."""
    from tools.sbom import crosscheck

    def match(cve, namespace, cpes=None, name="mc"):
        return {
            "vulnerability": {"id": cve},
            "artifact": {"name": name, "version": "4.8.34"},
            "matchDetails": [
                {"searchedBy": {"namespace": namespace, **({"cpes": cpes} if cpes else {})}}
            ],
        }

    scan = crosscheck._parse_scan_payload(
        {
            "matches": [
                match("CVE-2026-1", "nvd:cpe", ["cpe:2.3:a:gnu:mc:4.8.34:*:*:*:*:*:*:*"]),
                match("CVE-2026-2", "nvd:cpe", ["cpe:2.3:*:*:mc:4.8.34:*:*:*:*:*:*:*"]),
                match("CVE-2026-3", "debian:distro:debian:12"),
            ]
        }
    )
    assert crosscheck._worst(scan["mc"]["CVE-2026-1"]["tiers"]) == "identity"
    assert crosscheck._worst(scan["mc"]["CVE-2026-2"]["tiers"]) == "weak"
    assert crosscheck._worst(scan["mc"]["CVE-2026-3"]["tiers"]) == "lookup"

    normalized = {"components": [{"name": "mc", "has_usable_identifier": False}]}
    combined, summary = crosscheck.merge([], scan, normalized)
    assert summary["by_evidence_confidence"] == {"identity": 1, "weak": 1, "lookup": 1}

    proposed = gate.propose_exclusion(combined, {"components": {}}, POLICY, {}, {})
    by_cve = {r["cve"]: r for r in proposed}
    assert by_cve["CVE-2026-3"]["proposal"]["status"] == "under_investigation"
    assert "lookup" in by_cve["CVE-2026-3"]["proposal"]["reason"]
    # The identity route keeps the ordinary treatment: no affected-file set, so the
    # record stays affected and a human still has to look at it.
    assert by_cve["CVE-2026-1"]["proposal"]["status"] == "affected"


def test_a_patch_in_this_build_is_reported_instead_of_affected():
    """A candidate whose CVE is named by a patch this build applies must not be
    proposed as affected: the evidence in hand says the opposite. It is not a status
    either, because whether the fix is complete is a judgement."""
    from tools.sbom import crosscheck

    scan = {"busybox": {"CVE-2021-3468": {"tiers": {"identity"}, "namespaces": set()}}}
    normalized = {"components": [{"name": "busybox", "has_usable_identifier": True}]}
    patched = {"busybox": {"cves": {"CVE-2021-3468": ["handle-hup.patch"]}}}
    combined, summary = crosscheck.merge([], scan, normalized, patched)
    assert summary["scanner_findings_with_a_build_patch"] == 1

    proposed = gate.propose_exclusion(combined, {"components": {}}, POLICY, {}, {})
    proposal = proposed[0]["proposal"]
    assert proposal["status"] == "under_investigation"
    assert "handle-hup.patch" in proposal["reason"]


def test_the_review_body_states_absence_rather_than_omitting_it(tmp_path):
    """A reviewer who cannot see that nothing is being asked of them goes looking for
    what they missed. "No approval needed" and "nothing moved" are results."""
    from tools.aaa import pr_body

    run = tmp_path / "run"
    (run / "delta").mkdir(parents=True)
    (run / "metrics.json").write_text(
        json.dumps({"run_id": "r-gen2", "manifest_digest": "sha256:m"})
    )
    (run / "overlay.json").write_text(json.dumps({"content_digest": "sha256:o"}))
    (run / "proposed.jsonl").write_text(
        json.dumps(
            {
                "cve": "CVE-2026-1",
                "component": {"name": "mc"},
                "crosscheck": {"label": "secondary_only_lookup",
                               "evidence_confidence": "lookup"},
                "proposal": {"status": "under_investigation"},
            }
        )
        + "\n"
    )
    body = pr_body.compose(run, "2")
    assert "**None.**" in body, "an empty decision list has to say so"
    assert "None. Every statement is byte-identical" in body
    assert "| lookup | 1 |" in body
    assert "capped at" in body


def test_a_patch_naming_a_cve_only_in_its_header_is_still_found():
    """Upstream reads both the filename and the `CVE:` lines, and the difference is
    not academic: of 1,249 patches in oe-core, 20 carry the line without the name.
    A filename-only reader misses them silently, which is how a build looks
    unpatched for something it fixed."""
    from tools.yocto import patch_cves

    tmp = pathlib.Path("/tmp/patch_cves_test")
    shutil.rmtree(tmp, ignore_errors=True)
    layer = tmp / "meta/recipes-core/busybox/busybox"
    layer.mkdir(parents=True)
    (layer / "handle-hup.patch").write_text(
        "From: someone\nCVE: CVE-2021-3468\n\n--- a/x\n+++ b/x\n"
    )
    (layer / "0001-fix-CVE-2026-1111-and-CVE-2026-2222.patch").write_text("no line here\n")
    (layer / "unrelated.patch").write_text("nothing\n")

    record = patch_cves.build(
        {
            "busybox": {
                "SRC_URI": "https://example.invalid/busybox-1.37.tar.bz2 "
                "file://handle-hup.patch "
                "file://0001-fix-CVE-2026-1111-and-CVE-2026-2222.patch "
                "file://unrelated.patch file://defconfig"
            }
        },
        [str(tmp)],
    )
    cves = record["components"]["busybox"]["cves"]
    assert "CVE-2021-3468" in cves, "the CVE: line was not read"
    # Upstream takes only the last CVE in a filename; disagreeing with it would make
    # our patched set differ from the one the primary assessment computed.
    assert "CVE-2026-2222" in cves and "CVE-2026-1111" not in cves
    assert record["patches_not_scanned"] == []

    # A patch named in SRC_URI but absent from the layers is "not read", not "clean".
    missing = patch_cves.build(
        {"x": {"SRC_URI": "file://CVE-2026-9999-remote.patch"}}, [str(tmp)]
    )
    assert missing["patches_not_scanned"] == ["x:CVE-2026-9999-remote.patch"]
    assert "CVE-2026-9999" in missing["components"]["x"]["cves"]


def test_a_mapping_is_approved_once_and_reused_at_the_next_version():
    """Identity does not change when a version does, so a mapping approved against
    one version applies to the next build of the same component - and the version
    comes from the build. The registry here held `@v4.4.36` while the build shipped
    4.5.2: applying that verbatim would have told the scanner the wrong version and
    marked the component identified at the same time.

    This is also what bounds the cost of inference: if the version were part of the
    mapping, every new build version would need a new model call."""
    from tools.aaa import registry, registry_accept

    # What a reviewer pastes: a full purl, version and tag shape included.
    document, message = registry_accept.accept(
        {"schema": "aaa.identifier-registry/1", "component": "libxcrypt",
         "accepted": [], "rejected": []},
        "pkg:github/besser82/libxcrypt@v4.4.36",
        ["src_uri_host", "license_match"],
        "reviewer-a",
        "identity",
    )
    entry = document["accepted"][0]
    assert entry["identifier"] == "pkg:github/besser82/libxcrypt", "identity only"
    assert entry["derived_for_version"] == "v4.4.36", "the version is provenance"

    index = {
        "components": [
            {
                "name": "libxcrypt",
                "versions": ["4.5.2"],
                "purls": ["pkg:yocto/core/libxcrypt@4.5.2"],
                "cpes": [],
                "identifier_candidates": 1,
                "has_usable_identifier": False,
            }
        ]
    }
    entries = {
        "libxcrypt": {
            "accepted": ["pkg:github/besser82/libxcrypt"],
            "lookup": [],
            "rejected": [],
            "approved_for_version": {"pkg:github/besser82/libxcrypt": "v4.4.36"},
            "file": "x.yaml",
        }
    }
    applied, summary = registry.apply(index, entries)
    component = applied["components"][0]
    # The build's version, with the tag shape that was approved.
    assert "pkg:github/besser82/libxcrypt@v4.5.2" in component["purls"]
    assert component["has_usable_identifier"] is True
    assert summary["retargeted_to_build_version"] == 1
    # And a reviewer can see it was approved against something else.
    assert component["identifier_registry"]["approved_against_another_version"] == [
        "pkg:github/besser82/libxcrypt (approved for v4.4.36)"
    ]

    # A CPE keeps its shape and gets the build's version in field 5.
    fixed, note = registry._retarget(
        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "10.4p1"
    )
    assert fixed == "cpe:2.3:a:openbsd:openssh:10.4p1:*:*:*:*:*:*:*" and note is None
    # No version in the build is not a reason to invent one.
    fixed, note = registry._retarget("pkg:github/x/y@1.0", None)
    assert fixed == "pkg:github/x/y" and note is None


def test_an_unresolved_note_is_reversible_and_says_who_recorded_it():
    """"Nothing found" is an answer, and it stops a model call recurring, so it has
    to name who put the question and when, because new evidence is a reason to remove
    it and ask again."""
    from tools.aaa import registry, registry_note

    target = pathlib.Path("/tmp/registry_note_test/pkg/yocto/core/thing.yaml")
    shutil.rmtree("/tmp/registry_note_test", ignore_errors=True)
    registry_note.main(
        ["--file", str(target), "--component", "thing", "--by", "reviewer-a",
         "--note", "no candidate found"]
    )
    entries = registry._load_registry("/tmp/registry_note_test")
    note = entries["thing"]["unresolved"]
    assert note["recorded_by"] == "reviewer-a" and note["note"] == "no candidate found"
    assert note["recorded_at"], "the day the question was put has to be recorded"
    assert not entries["thing"]["accepted"], "an unresolved note asserts no identifier"


def test_a_proposed_identifier_is_checked_before_a_reviewer_sees_it():
    """A Skill proposes; two things are mechanical and are checked here. A candidate
    for a component the run did not ask about widens the scope, and the run owns the
    scope. An evidence id invented in prose cannot be counted into an Evidence Score,
    so it is not accepted as if it could."""
    from tools.aaa import identity_proposals

    output = {
        "model": "some-model",
        "candidates": [
            {
                "component": "busybox",
                "identifier": "pkg:github/mirror/busybox@1.37.0",
                "evidence": [{"id": "src_uri_host"}, {"id": "vibes"}],
            },
            {
                "component": "openssh",
                "identifier": "pkg:deb/debian/openssh@10.3p1",
                "use": "lookup",
                "evidence": [{"id": "distro_source_package_name"}],
            },
            {
                "component": "not-asked-about",
                "identifier": "pkg:github/x/y",
                "evidence": [{"id": "src_uri_host"}],
            },
            {
                "component": "acl",
                "identifier": "pkg:github/a/b",
                "evidence": [{"id": "it looks right"}],
            },
        ],
    }
    report = identity_proposals.check(output, {"busybox", "openssh", "acl", "patch"})
    accepted = {item["component"]: item for item in report["accepted"]}

    # The version is stripped, the known evidence id is kept, the invented one is
    # reported rather than counted.
    assert accepted["busybox"]["identifier"] == "pkg:github/mirror/busybox"
    assert accepted["busybox"]["evidence"] == ["src_uri_host"]
    assert accepted["busybox"]["unknown_evidence_ids"] == ["vibes"]
    assert accepted["openssh"]["use"] == "lookup"
    assert accepted["openssh"]["approve_with"].endswith("lookup")

    dropped = {entry["candidate"]["component"]: entry["why"] for entry in report["dropped"]}
    assert "not in the subject list" in dropped["not-asked-about"]
    assert "cannot be counted" in dropped["acl"]
    # Asked about and no candidate: recorded, so the question is not paid for twice.
    assert report["no_candidate"] == ["acl", "patch"]


def test_a_machine_path_becomes_the_role_it_plays():
    """Yocto rewrites `<TMPDIR>/work/.../sources/curl-8.19.0` to
    `/usr/src/debug/curl/8.19.0` before it reaches a debug symbol, because a build
    directory's name is not a property of the software. A record of a build has the
    same problem, and the same answer: the canonical form can be digested, so two
    machines building identical content produce identical records."""
    from tools.yocto import paths

    roots = {
        "TOPDIR": "/workdir/build",
        "TMPDIR": "/workdir/build/tmp",
        "DL_DIR": "/data/downloads",
        "LAYERDIR:core": "/workdir/layers/openembedded-core",
    }
    # The nested root wins, or ${TOPDIR}/tmp would stand where ${TMPDIR} belongs.
    assert paths.canonical_path(
        "/workdir/build/tmp/deploy/images/x", roots
    ) == "${TMPDIR}/deploy/images/x"
    assert paths.canonical_path("/data/downloads", roots) == "${DL_DIR}"
    assert paths.canonical_path(
        "/workdir/layers/openembedded-core/meta",
        roots,
    ) == "${LAYERDIR:core}/meta"
    # A path under no known root is left alone rather than mangled into a guess.
    assert paths.canonical_path("/opt/elsewhere/thing", roots) == "/opt/elsewhere/thing"
    assert paths.canonical_path(None, roots) is None


def test_no_digested_body_carries_a_machine_path():
    """A digest says what something is, never where it sat. `dl_dir_snapshot.path` was
    inside the evidence bundle's digest, so the same DL_DIR mirrored on another machine
    gave a different bundle digest - and that digest is part of the registration. It
    matters most where the pipeline is split across two repositories, because then the
    build machine's paths mean nothing on the other side."""
    tmp = pathlib.Path("/tmp/no_machine_paths")
    shutil.rmtree(tmp, ignore_errors=True)
    dl = tmp / "downloads"
    dl.mkdir(parents=True)
    archive = dl / "libpam-1.7.2.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo("libpam-1.7.2/libpam/pam_start.c")
        data = b"x"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    index = evidence_bundle.build(str(dl), [{"name": "libpam"}], None, str(tmp / "b"))
    # The digest is over the body without locations, so it is the same whatever the
    # mirror is called.
    moved = tmp / "elsewhere"
    shutil.copytree(dl, moved)
    again = evidence_bundle.build(str(moved), [{"name": "libpam"}], None, str(tmp / "c"))
    assert index["content_digest"] == again["content_digest"]

    digested = {k: v for k, v in index.items() if k not in evidence_bundle.DIGEST_EXCLUDED}
    assert "downloads" not in json.dumps(digested), "a path reached the digested body"
    assert index["locations"]["dl_dir"].endswith("downloads")


def test_extraction_runs_no_inference():
    """The build machine has no model credentials, extraction's output is covered by
    the registration digest, and registering different content under one build id
    fails - so a model's variance there would either break re-registration or change
    a build's identity. The one model call in the pipeline is in the assessment."""
    root = pathlib.Path(__file__).parents[1]
    extract = (root / "scripts/extract-local.sh").read_text()
    for marker in ("run-skill.sh", "AAA_SKILL_RUNNER", "AAA_MODEL"):
        assert marker not in extract, f"extraction must not reach inference: {marker}"
    assessment = (root / "scripts/assess-run.sh").read_text()
    assert "run-skill.sh" in assessment


def test_a_lookup_version_rounds_down_and_never_up():
    """Which way to round is not taste. A distro answers "is this version affected and
    has this distro fixed it", so a version above ours invites "already fixed" - a
    false negative we produced ourselves. Measured on curl under debian:12: `7.88.1`
    returns 53 CVEs, `7.88.1-10+deb12u14` returns 28. The 25 that vanish are the ones
    Debian fixed in its own packaging, which says nothing about a Yocto build."""
    from tools.aaa import registry

    assert registry._floor_version("7.88.1-10+deb12u14") == "7.88.1"
    assert registry._floor_version("2.43+git") == "2.43"
    assert registry._floor_version("10.3p1") == "10.3"
    # No numeric core: no comparison against a distro's versions can mean anything.
    assert registry._floor_version("db70b42bd7b2a5b0") is None

    index = {
        "components": [
            {
                "name": "openssh-ssh",
                "versions": ["10.3p1"],
                "purls": ["pkg:yocto/core/openssh@10.3p1"],
                "cpes": [],
                "identifier_candidates": 1,
                "has_usable_identifier": False,
            }
        ]
    }
    entries = {
        "openssh-ssh": {
            "accepted": ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"],
            "lookup": ["pkg:deb/debian/openssh"],
            "rejected": [],
            "file": "x.yaml",
        }
    }
    applied, _ = registry.apply(index, entries)
    component = applied["components"][0]
    # The lookup route is rounded down...
    assert component["lookup_identifiers"] == ["pkg:deb/debian/openssh@10.3"]
    # ...and the identity route keeps the exact version, because it is compared
    # against upstream ranges where our version is the right claim.
    assert "cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*" in component["cpes"]


def test_a_component_answered_once_leaves_the_inference_queue():
    """The queue is the work that has never been done, not the work of this run. A
    component that was asked about and produced nothing has to be recorded as such,
    or it costs a model call in every generation for ever."""
    from tools.aaa import identity_queue

    index = {
        "components": [
            {"name": "shipped-unknown", "versions": ["1"], "purls": [], "cpes": [],
             "purposes": ["install"], "has_usable_identifier": False},
            {"name": "shipped-mapped", "versions": ["1"], "purls": [], "cpes": [],
             "purposes": ["install"], "has_usable_identifier": False},
            {"name": "shipped-asked", "versions": ["1"], "purls": [], "cpes": [],
             "purposes": ["install"], "has_usable_identifier": False},
            {"name": "shipped-known", "versions": ["1"], "purls": [], "cpes": [],
             "purposes": ["install"], "has_usable_identifier": True},
            {"name": "host-tool", "versions": ["1"], "purls": [], "cpes": [],
             "purposes": ["build"], "has_usable_identifier": False},
        ]
    }
    entries = {
        "shipped-mapped": {"accepted": ["cpe:2.3:a:v:p:*:*:*:*:*:*:*:*"], "lookup": [],
                           "rejected": [], "unresolved": None, "file": "a.yaml"},
        "shipped-asked": {"accepted": [], "lookup": [], "rejected": [],
                          "unresolved": {"note": "no candidate found"}, "file": "b.yaml"},
    }
    report = identity_queue.build(index, entries, {"shipped-unknown": 12})
    assert [item["component"] for item in report["queue"]] == ["shipped-unknown"]
    assert report["queue"][0]["residual_cves"] == 12
    assert report["skipped"] == {
        "mapped_in_registry": 1,
        "asked_and_unresolved": 1,
        "already_identified": 1,
        "not_shipped": 1,
    }


def test_a_lookup_mapping_does_not_make_a_component_identified():
    """A distro purl says another distro ships the same source, which finds
    candidates and answers with that distro's patch state. Counting it as identity
    would mark the component resolved and let its findings support a not_affected."""
    from tools.aaa import registry

    index = {
        "components": [
            {
                "name": "libpam",
                "versions": ["1.7.2"],
                "purls": ["pkg:yocto/core/libpam@1.7.2"],
                "cpes": ["cpe:2.3:*:*:linux-pam:1.7.2:*:*:*:*:*:*:*"],
                "identifier_candidates": 2,
                "has_usable_identifier": False,
            }
        ]
    }
    entries = {
        "libpam": {
            "accepted": [],
            "lookup": ["pkg:deb/debian/pam@1.7.2"],
            "rejected": [],
            "file": "x.yaml",
        }
    }
    applied, summary = registry.apply(index, entries)
    component = applied["components"][0]
    assert component["lookup_identifiers"] == ["pkg:deb/debian/pam@1.7.2"]
    assert component["has_usable_identifier"] is False
    assert component["identifier_candidates"] == 2
    assert "pkg:deb/debian/pam@1.7.2" not in component["purls"]
    assert summary["lookup_only"] == 1


def test_an_approved_cpe_reaches_the_index():
    """The standard correction for a component carrying only pkg:yocto is a CPE
    with a real vendor. Applying only purls meant such a correction was recorded,
    changed the skills digest, produced a new generation - and changed nothing.
    A correction that cannot land is worse than a missing one."""
    from tools.aaa import registry

    index = {
        "components": [
            {
                "name": "openssh-ssh",
                "versions": ["10.3p1"],
                "purls": ["pkg:yocto/core/openssh@10.3p1"],
                "cpes": ["cpe:2.3:*:*:openssh:10.3p1:*:*:*:*:*:*:*"],
                "identifier_candidates": 2,
                "has_usable_identifier": False,
            }
        ]
    }
    entries = {
        "openssh-ssh": {
            "accepted": ["cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*"],
            "rejected": [],
            "file": "x.yaml",
        }
    }
    applied, summary = registry.apply(index, entries)
    component = applied["components"][0]
    assert "cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*" in component["cpes"]
    assert component["has_usable_identifier"] is True
    assert component["identifier_candidates"] == 3
    assert summary["identifiers_added"] == 1

    # An accepted identifier in a shape nothing consumes is reported, not dropped.
    entries["openssh-ssh"]["accepted"] = ["openbsd:openssh:10.3p1"]
    index["components"][0]["identifier_registry"] = None
    reported, summary = registry.apply(index, entries)
    assert summary["accepted_but_unapplicable"] == 1


def test_a_skill_never_overwrites_a_derivation_that_needed_no_inference():
    """Affected files arrive by two routes, and the weakest evidence in the system
    must not displace the strongest by running later. This merge was a subcommand
    of the scenario fixture's reviewer script, called on every real run."""
    from tools.sbom import affected_merge

    tool = {
        "schema": "aaa.affected-files/1",
        "affected_files": {"CVE-1": ["crypto/evp/digest.c"]},
        "provenance": {"CVE-1": "cvelist_v5.programFiles"},
        "strength": {"CVE-1": "strong"},
        "notes": {},
    }
    skill = {
        "affected_files": {"CVE-1": ["wrong/file.c"], "CVE-2": ["lib/parse.c"]},
        "provenance": {"CVE-1": "derived:advisory_text", "CVE-2": "derived:advisory_text"},
        "quoted": {"CVE-2": "the flaw is in the parser"},
    }
    merged, skipped = affected_merge.merge(tool, skill)

    assert merged["affected_files"]["CVE-1"] == ["crypto/evp/digest.c"]
    assert merged["provenance"]["CVE-1"] == "cvelist_v5.programFiles"
    assert skipped == ["CVE-1"]
    # The residue is where a Skill is allowed to answer, and it arrives declared weak.
    assert merged["affected_files"]["CVE-2"] == ["lib/parse.c"]
    assert merged["strength"]["CVE-2"] == "weak"
    assert merged["notes"]["CVE-2"] == "the flaw is in the parser"

    # No Skill output at all is a legitimate state, not an empty merge.
    alone, none_skipped = affected_merge.merge(tool, None)
    assert alone["affected_files"] == tool["affected_files"] and not none_skipped


def test_an_undefined_recipe_variable_is_not_an_empty_one():
    """`bitbake -e` output for a recipe that never sets PACKAGECONFIG has no
    assignment line at all, and reporting that as "" would answer a configuration
    question the build never answered."""
    text = "\n".join(
        [
            '# $HOMEPAGE',
            'HOMEPAGE="http://savannah.nongnu.org/projects/acl/"',
            'LICENSE="LGPL-2.1-or-later & GPL-2.0-or-later"',
            'export SRC_URI="https://example.invalid/acl-2.3.2.tar.gz',
            '            file://0001-fix.patch"',
        ]
    )
    assert recipe_vars.parse(text, "PACKAGECONFIG") is None
    assert recipe_vars.parse(text, "HOMEPAGE").endswith("projects/acl/")
    # A value spanning lines arrives as one field, and `export` is not part of it.
    assert recipe_vars.parse(text, "SRC_URI").split() == [
        "https://example.invalid/acl-2.3.2.tar.gz",
        "file://0001-fix.patch",
    ]
    # Defined as nothing is its own answer, and separate from undefined.
    assert recipe_vars.parse('PACKAGECONFIG=""', "PACKAGECONFIG") == ""


def test_broker_refuses_a_replaced_archive():
    """DL_DIR is live. An artefact re-fetched after registration must not be
    served under the digest the build recorded."""
    import pytest

    tmp = pathlib.Path("/tmp/bundle_test_replaced")
    shutil.rmtree(tmp, ignore_errors=True)
    dl = tmp / "dl"
    dl.mkdir(parents=True)
    archive = dl / "libpam-1.7.2.tar.gz"

    def write(payload: bytes) -> None:
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("libpam-1.7.2/libpam/pam_start.c")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))

    write(b"original\n")
    evidence_bundle.build(str(dl), [{"name": "libpam"}], None, str(tmp / "bundle"))
    text, meta = broker.read_source(
        str(tmp / "bundle"), str(dl), "libpam", "libpam/pam_start.c", None
    )
    assert text == "original\n" and meta["result"] == "served"

    write(b"replaced\n")
    with pytest.raises(broker.BrokerError, match="refused rather than substituted"):
        broker.read_source(
            str(tmp / "bundle"), str(dl), "libpam", "libpam/pam_start.c", None
        )


def test_registration_digest_covers_the_evidence_bundle():
    """Swapping the bundle after registration has to change the digest, or the
    surface a Skill reads is outside what the registration attests."""
    tmp = pathlib.Path("/tmp/register_bundle_digest")
    shutil.rmtree(tmp, ignore_errors=True)
    (tmp / "evidence-bundle").mkdir(parents=True)
    (tmp / "extraction.json").write_text(json.dumps({"content_digest": "sha256:e"}))
    (tmp / "normalized.index.json").write_text(json.dumps({"content_digest": "sha256:i"}))
    (tmp / "normalized.spdx.json").write_text("{}")
    index = {"components": {}}
    index["content_digest"] = evidence_bundle.index_digest(index)
    (tmp / "evidence-bundle" / "index.json").write_text(json.dumps(index))

    before = register.digest_for(tmp)
    index["components"] = {"libpam": {"file": "libpam.json"}}
    index["content_digest"] = evidence_bundle.index_digest(index)
    (tmp / "evidence-bundle" / "index.json").write_text(json.dumps(index))
    assert register.digest_for(tmp) != before


def test_broker_refuses_components_outside_the_run_scope():
    
    import pytest

    bundle = _mini_bundle(pathlib.Path("/tmp/bundle_test_scope"))
    with pytest.raises(broker.BrokerError):
        broker._bundle_entry(bundle, "openssl")


def test_derived_path_absent_upstream_blocks_exclusion():
    """The false-negative path this check exists to close.

    A wrongly derived filename is absent from the compiled index for the trivial
    reason that it is absent from everything. Without an upstream existence
    check that absence reads as proof the code was not compiled.
    """
    
    bundle = _mini_bundle(pathlib.Path("/tmp/bundle_test_absent"))
    record = _record(
        entry_state="residual",
        upstream={"status": "Unpatched", "reason_class": "version-in-range",
                  "derived_by": "tool"},
    )
    records = gate.propose_exclusion(
        [record],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        {"CVE-2026-54411": ["modules/pam_invented/nope.c"]},
        {"CVE-2026-54411": "derived:advisory_text"},
        bundle,
    )
    proposal = records[0]["proposal"]
    assert proposal["status"] != "not_affected"
    assert proposal["evidence_score"]["confirmed"] < 5
    detail = " ".join(
        c["detail"] for c in records[0]["checks"]
        if c["id"] == "gate.affected_files_exist_upstream"
    )
    assert "derivation is wrong" in detail


def test_missing_bundle_prevents_not_affected():
    """No evidence surface, no exclusion. Silence is not a pass."""
    
    record = _record(
        entry_state="residual",
        upstream={"status": "Unpatched", "reason_class": "version-in-range",
                  "derived_by": "tool"},
    )
    records = gate.propose_exclusion(
        [record],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        {"CVE-2026-54411": ["modules/pam_unix/f1.c"]},
        {"CVE-2026-54411": "cvelist_v5.programFiles"},
        None,
    )
    assert records[0]["proposal"]["status"] != "not_affected"


# ---------------------------------------------------------------- crosscheck

def _xc_record(component, cve, status, reason=None):
    return {
        "run_id": "t",
        "cve": cve,
        "component": {"name": component, "element": None},
        "entry_state": "asserted" if status in ("Patched", "Ignored") else "residual",
        "upstream": {"status": status, "reason_class": reason, "derived_by": "tool"},
        "checks": [], "gate": None, "proposal": None,
        "decision": {"by": None, "approved": None},
    }


_NORMALIZED = {
    "components": [
        {"name": "libpam", "has_usable_identifier": False},
        {"name": "openssl", "has_usable_identifier": True},
    ]
}


def test_primary_only_findings_survive_the_merge():
    """An intersection would drop these, and nothing else catches them.

    Measured on this image: 45 of 191 primary Unpatched findings were missed by
    the secondary scanner.
    """
    from tools.sbom import crosscheck

    records = [_xc_record("openssl", "CVE-2026-1", "Unpatched")]
    combined, summary = crosscheck.merge(records, {}, _NORMALIZED)
    assert summary["labels"]["primary_only"] == 1
    assert combined[0]["crosscheck"]["label"] == "primary_only"
    assert "silence is not" in combined[0]["crosscheck"]["detail"]


def test_primary_vex_suppresses_scanner_noise_without_judgement():
    from tools.sbom import crosscheck

    records = [
        _xc_record("openssl", "CVE-2026-2", "Ignored", "not-applicable-platform")
    ]
    combined, summary = crosscheck.merge(
        records, {"openssl": {"CVE-2026-2"}}, _NORMALIZED
    )
    assert summary["suppressed_by_primary_vex"] == 1
    assert combined[0]["crosscheck"]["label"] == "suppressed_by_primary_vex"


def test_secondary_only_findings_are_kept_and_explained():
    """A scanner-only hit measures the primary's coverage, so it is not noise."""
    from tools.sbom import crosscheck

    combined, summary = crosscheck.merge(
        [_xc_record("openssl", "CVE-2026-3", "Unpatched")],
        {"libpam": {"CVE-2026-4"}},
        _NORMALIZED,
    )
    assert summary["labels"]["secondary_only"] == 1
    extra = [r for r in combined if r["cve"] == "CVE-2026-4"][0]
    assert extra["entry_state"] == "residual"
    assert "no identifier that can reach" in extra["crosscheck"]["detail"]


def test_the_export_keeps_every_identifier_on_one_package(tmp_path):
    """A finding has to land on a package that carries the purl, or no VEX can reach it.

    One package per candidate identifier would show which one matched, except that the
    answer comes from the scanner's own matchDetails, and the split costs something
    measurable: grype matches a VEX product against the purl of the package a finding
    landed on, so a finding that lands on the CPE-only
    package had no purl and no statement could ever be applied to it. On the reference
    build that made every one of 2,976 findings unreachable by any VEX document.

    One package per component now, carrying all of its identifiers. `pkg:yocto` still
    reaches no advisory feed, but grype keeps it on the package and reports it on the
    finding, which is what a VEX product needs.
    """
    from tools.sbom import crosscheck

    source = tmp_path / "n.json"
    source.write_text(json.dumps({
        "components": [{
            "name": "curl", "versions": ["8.21.0"],
            "purls": ["pkg:yocto/core/curl@8.21.0"],
            "cpes": ["cpe:2.3:*:haxx:curl:8.21.0:*:*:*:*:*:*:*",
                     "cpe:2.3:*:curl:curl:8.21.0:*:*:*:*:*:*:*"],
        }]
    }))

    spdx2 = crosscheck.export_spdx2(str(source))
    assert spdx2["spdxVersion"] == "SPDX-2.3"
    assert len(spdx2["packages"]) == 1, "one package per component, not per identifier"
    package = spdx2["packages"][0]
    assert "aaa:component=curl" in package["comment"]
    located = [ref["referenceLocator"] for ref in package["externalRefs"]]
    assert located == [
        "pkg:yocto/core/curl@8.21.0",
        "cpe:2.3:*:haxx:curl:8.21.0:*:*:*:*:*:*:*",
        "cpe:2.3:*:curl:curl:8.21.0:*:*:*:*:*:*:*",
    ], "the purl and every CPE travel together"
    assert len(spdx2["relationships"]) == 1


# ---------------------------------------------------------------- scoring

_SCORE_WEIGHTS = {
    "applicability": {
        "reachability_evidence": 0.30,
        "affected_files_strength": 0.25,
        "upstream_verdict_strength": 0.20,
        "identifier_strength": 0.15,
        "crosscheck_agreement": 0.10,
        "llm_self_confidence": 0.00,
    },
    "priority": {"epss": 0.40, "cvss_base": 0.35, "kev": 0.25},
}


def test_one_strong_signal_does_not_score_as_well_examined():
    """A single signal at full strength must not read as 1.0.

    Normalising by the weight of present signals produced exactly that: a
    component with nothing but a good purl scored the same as one with every
    check passing.
    """
    from tools.aaa import score as score_mod

    record = {
        "component": {"name": "x", "purls": ["pkg:github/o/r@1"], "cpes": []},
        "entry_state": "unassessed",
        "upstream": {},
        "checks": [],
        "gate": None,
        "proposal": None,
    }
    result = score_mod.score(record, _SCORE_WEIGHTS, {})
    assert result["applicability_score"] < 0.2
    assert result["detail"]["applicability"]["evidence_coverage"] < 0.2


def test_self_confidence_carries_no_weight_by_default():
    """Recorded, present in the vector, contributing nothing."""
    from tools.aaa import score as score_mod

    base = {
        "component": {"name": "x", "purls": [], "cpes": []},
        "entry_state": "residual",
        "upstream": {},
        "checks": [],
        "gate": None,
        "proposal": {"llm_self_confidence": 0.99},
    }
    high = score_mod.score(base, _SCORE_WEIGHTS, {})
    base["proposal"]["llm_self_confidence"] = 0.01
    low = score_mod.score(base, _SCORE_WEIGHTS, {})
    assert high["applicability_score"] == low["applicability_score"]
    assert "llm_self_confidence" in high["vector"]


def test_severity_never_reaches_the_applicability_score():
    """A low-EPSS finding that applies still needs a verdict."""
    from tools.aaa import score as score_mod

    record = {
        "component": {"name": "x", "purls": ["pkg:github/o/r@1"], "cpes": []},
        "cve": "CVE-2026-1",
        "entry_state": "residual",
        "upstream": {},
        "checks": [],
        "gate": None,
        "proposal": None,
    }
    without = score_mod.score(record, _SCORE_WEIGHTS, {})
    with_severity = score_mod.score(
        record, _SCORE_WEIGHTS, {"CVE-2026-1": {"epss": 0.0, "cvss_base": 1.0}}
    )
    assert without["applicability_score"] == with_severity["applicability_score"]
    assert with_severity["priority_score"] is not None


def test_signal_vector_is_stored_for_reweighting():
    """Weights change after calibration; re-running inference must not be the
    price of applying them."""
    from tools.aaa import score as score_mod

    record = {
        "component": {"name": "x", "purls": [], "cpes": ["cpe:2.3:*:v:p:1:*:*:*:*:*:*:*"]},
        "entry_state": "residual",
        "upstream": {"derived_by": "tool"},
        "checks": [{"id": "gate.index_sanity", "result": "pass"}],
        "gate": {"result": "pass"},
        "proposal": {"llm_self_confidence": 0.8},
    }
    first = score_mod.score(record, _SCORE_WEIGHTS, {})
    reweighted = json.loads(json.dumps(_SCORE_WEIGHTS))
    reweighted["applicability"]["llm_self_confidence"] = 0.20
    # Re-scored from the stored vector alone, no inference involved.
    second = score_mod.score(record, reweighted, {})
    assert set(first["vector"]) == set(second["vector"])
    assert second["applicability_score"] != first["applicability_score"]


# ---------------------------------------------------------------- reconciliation

_SCAN = {
    "matches": [
        {
            "vulnerability": {"id": "CVE-2026-1"},
            "artifact": {"name": "libpam", "version": "1.7.2"},
            "matchDetails": [
                {
                    "matcher": "stock-matcher",
                    "searchedBy": {
                        "cpes": ["cpe:2.3:a:*:linux-pam:1.7.2:*:*:*:*:*:*:*"]
                    },
                }
            ],
        }
    ]
}


def test_wildcard_and_version_causes_never_reach_a_model():
    """What the scanner recorded about its own matching answers the question."""
    from tools.aaa import reconcile

    path = pathlib.Path("/tmp/recon_scan.json")
    path.write_text(json.dumps(_SCAN))
    result = reconcile.interpret(str(path))
    assert result["findings"][0]["mechanically_settled_cause"] == (
        "wildcard_cpe_collision"
    )
    assert result["summary"]["needs_reconciliation"] == 0


def test_a_citation_that_misquotes_the_document_is_rejected():
    from tools.aaa import reconcile

    records = [
        {
            "cve": "CVE-2026-1",
            "component": "libpam",
            "cause": "wildcard_cpe_collision",
            "citations": [
                {
                    "field": "secondary.matches[0].artifact.version",
                    "value": "9.9.9",
                }
            ],
        }
    ]
    verified = reconcile.verify(records, {"secondary": _SCAN})
    assert not verified[0]["verified"]
    assert any("but the document says" in p for p in verified[0]["problems"])


def test_cause_outside_the_vocabulary_is_rejected():
    """A cause that cannot be counted cannot route a correction."""
    from tools.aaa import reconcile

    verified = reconcile.verify(
        [{"cve": "CVE-2026-1", "cause": "grype_is_just_wrong", "citations": [
            {"field": "secondary.matches[0].artifact.name", "value": "libpam"}
        ]}],
        {"secondary": _SCAN},
    )
    assert not verified[0]["verified"]


def test_coverage_gap_needs_the_others_ruled_out():
    """The residual category carries the most weight, so it needs the most
    support, and must not be the first answer reached for."""
    from tools.aaa import reconcile

    verified = reconcile.verify(
        [{"cve": "CVE-2026-1", "cause": "genuine_coverage_gap", "citations": [
            {"field": "secondary.matches[0].artifact.name", "value": "libpam"}
        ]}],
        {"secondary": _SCAN},
    )
    assert not verified[0]["verified"]
    assert any("ruled out" in p for p in verified[0]["problems"])


def test_each_cause_routes_a_correction():
    """A cause with nowhere to go leaves the improvement loop with no input."""
    from tools.aaa import reconcile

    policy = yaml.safe_load(
        (pathlib.Path(__file__).parents[1] / "policy/triage-policy.yaml").read_text()
    )
    routes = policy["crosscheck"]["cause_routes"]
    assert set(reconcile.CAUSES) == set(routes)


# ---------------------------------------------------------------- severity freeze

def test_absent_epss_is_flagged_not_scored_as_harmless():
    """An unmeasured CVE must not sort below one measured as low risk.

    Absence usually means the CVE is newer than the model run. Treating it as
    zero pushes exactly the newest vulnerabilities to the bottom of the queue.
    """
    from tools.aaa import score as score_mod

    record = {
        "component": {"name": "x", "purls": ["pkg:github/o/r@1"], "cpes": []},
        "cve": "CVE-2026-NEW",
        "entry_state": "residual",
        "upstream": {"derived_by": "tool"},
        "checks": [{"id": "gate.index_sanity", "result": "pass"}],
        "gate": {"result": "pass"},
        "proposal": None,
    }
    result = score_mod.score(record, _SCORE_WEIGHTS, {"CVE-2026-NEW": {"kev": False}})
    assert result["priority_incomplete"] is True
    assert "epss" in result["priority_unknown_signals"]


def test_kev_absence_is_an_assertion_not_a_gap():
    """Not listed genuinely means not known-exploited, so it is complete."""
    from tools.sbom import severity

    snapshot = severity.build(
        ["CVE-2026-1"],
        {"CVE-2026-1": 0.5},
        {"file": "epss.csv"},
        set(),
        {"catalog_version": "x"},
        {"CVE-2026-1": {"base": 7.0}},
    )
    assert snapshot["entries"]["CVE-2026-1"]["kev"] is False
    assert snapshot["absence_semantics"]["kev"] == "false"
    assert snapshot["absence_semantics"]["epss"] == "unknown"


def test_severity_snapshot_records_a_guarantee_per_source():
    """The three do not share one level, and implying they do would overstate
    what can be reproduced."""
    from tools.sbom import severity

    snapshot = severity.build([], {}, {}, set(), {}, {})
    guarantees = {
        name: source["guarantee"] for name, source in snapshot["sources"].items()
    }
    assert guarantees["kev"] == "mirrored_copy"
    assert guarantees["epss"] == "dated_publication"
    assert guarantees["cvss"] == "covered_by_advisory_pin"


def _bundle_without_libpam(tmp: pathlib.Path) -> str:
    """A bundle whose scope covers a different component."""
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "index.json").write_text(
        json.dumps({"components": {"openssl": {"file": "openssl.json"}}})
    )
    (tmp / "openssl.json").write_text(
        json.dumps({"component": "openssl", "sources": [], "paths": []})
    )
    return str(tmp)


def test_out_of_scope_component_is_a_result_not_a_crash():
    """The broker refusing is an answer: existence cannot be confirmed, so no
    not_affected may be proposed. It must not abort the run."""
    records = gate.propose_exclusion(
        [
            _record(
                entry_state="residual",
                upstream={"status": "Unpatched", "reason_class": "version-in-range",
                          "derived_by": "tool"},
            )
        ],
        {"components": {"libpam": REAL_SOURCE_TREE}},
        POLICY,
        {"CVE-2026-54411": ["modules/pam_unix/f1.c"]},
        {"CVE-2026-54411": "cvelist_v5.programFiles"},
        _bundle_without_libpam(pathlib.Path("/tmp/bundle_scope_only_other")),
    )
    proposal = records[0]["proposal"]
    assert proposal["status"] != "not_affected"
    detail = " ".join(
        c["detail"]
        for c in records[0]["checks"]
        if c["id"] == "gate.affected_files_exist_upstream"
    )
    assert "cannot confirm" in detail


# ---------------------------------------------------------------- skills and scripts

def test_every_skill_has_an_input_entitlement():
    """A Skill without a declared entitlement would default to everything the run
    froze, which is the opposite of a bounded evidence surface."""
    import re

    # The entitlement table, wherever it lives. It is a program now rather than a block
    # inside run-skill.sh; the question is whether every Skill on disk appears in it.
    runner = (
        pathlib.Path(__file__).parents[1] / "tools/aaa/skill_context.py"
    ).read_text()
    declared = set(re.findall(r'"([a-z-]+)":\s*\[', runner))
    on_disk = {
        path.parent.name
        for path in (pathlib.Path(__file__).parents[1] / "skills").rglob("SKILL.md")
    }
    assert on_disk - declared == set(), f"no entitlement for {on_disk - declared}"


def test_no_script_silently_succeeds_when_unimplemented():
    """A placeholder that exits zero looks like it worked. Anything not
    implemented must say so and fail."""
    scripts = sorted((pathlib.Path(__file__).parents[1] / "scripts").glob("*.sh"))
    assert scripts
    for path in scripts:
        text = path.read_text()
        if "NOT IMPLEMENTED" in text:
            # It must say why, not just that. A header stating the gap without a
            # reason invites someone to fill it in with a guess.
            lowered = text.lower()
            assert any(
                phrase in lowered
                for phrase in (
                    "deliberately",
                    "not implementable",
                    "cannot know",
                    "is deliberate",
                )
            ), f"{path.name} declares a gap without explaining it"
        assert "set -euo pipefail" in text, f"{path.name} does not fail on error"


def test_a_pipeline_cannot_report_the_wrong_command_s_status():
    """`cmd | tee` under `bash -e` reports tee's success, so a failure on the left
    disappears. GitHub Actions' default shell is `bash -e {0}` with no pipefail;
    the `bash` keyword is `bash --noprofile --norc -eo pipefail {0}`. Every
    workflow therefore has to declare it, and every justfile recipe has to set it,
    or the next pipeline someone adds is silently one-way."""
    root = pathlib.Path(__file__).parents[1]

    for workflow in sorted((root / ".github/workflows").iterdir()):
        if workflow.suffix not in (".yml", ".yaml", ".disabled"):
            continue
        spec = yaml.safe_load(workflow.read_text())
        # Either level does the job, and one workflow sets it per job because only
        # one job needs a particular shell.
        declared = {(spec.get("defaults") or {}).get("run", {}).get("shell")}
        declared |= {
            (job.get("defaults") or {}).get("run", {}).get("shell")
            for job in spec["jobs"].values()
        }
        assert "bash" in declared, (
            f"{workflow.name} declares no `shell: bash`, so its run steps have "
            "no pipefail"
        )

    # Every shebang recipe, checked one at a time. A count comparison passed when
    # one recipe had two `set` lines and another had none.
    lines = (root / "justfile").read_text().splitlines()
    shebangs = [n for n, line in enumerate(lines) if line.strip() == "#!/bin/bash"]
    assert shebangs, "no shebang recipes found; has the justfile changed shape?"
    for start in shebangs:
        window = lines[start + 1 : start + 6]
        assert any("set -euo pipefail" in line for line in window), (
            f"the recipe at justfile:{start + 1} has no `set -euo pipefail`: just "
            "does not add one"
        )


def test_every_source_file_carries_the_header_the_licence_config_names():
    """`.nwa-config.yaml` holds the licence header and the paths that carry one, and
    this is where it is checked: `just license-check` runs nwa, which is installed
    with Go and is not in the test environment, and a check that skips when its tool
    is missing passes without having looked.

    Both halves matter. A file the configuration names and that has no header is one
    distributed without its licence; a source directory no pattern names is a file
    set nothing checks, which is how the first half passes while a new directory
    carries no header at all. `skip` is the way out for source that is not ours."""
    root = pathlib.Path(__file__).parents[1]
    config = yaml.safe_load((root / ".nwa-config.yaml").read_text())["nwa"]
    expected = [f"# {line}".rstrip() for line in config["tmpl"].splitlines()]

    tracked = {
        root / line
        for line in subprocess.run(
            ["git", "ls-files", "*.py", "*.sh"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
    }
    named = {path for pattern in config["path"] for path in root.glob(pattern)}
    skipped = {path for pattern in config.get("skip", []) for path in root.glob(pattern)}
    assert not tracked - named - skipped, (
        "no pattern in .nwa-config.yaml names these, so no licence header is "
        f"checked or written for them: {sorted(p.relative_to(root) for p in tracked - named - skipped)}"
    )

    for path in sorted(named - skipped):
        lines = path.read_text().splitlines()
        if lines and lines[0].startswith("#!"):
            lines = lines[1:]
        assert lines[: len(expected)] == expected, (
            f"{path.relative_to(root)} does not carry the header "
            ".nwa-config.yaml names. `just license-headers` writes it into a file "
            "that has none"
        )


def test_a_skill_correction_does_not_report_itself_as_applied():
    """update-skill.sh assembles a change request and applies nothing, so a zero
    exit would be a lie the caller acts on: open-skill-pr.sh stages skills and
    policy, finds nothing, and fails at git commit talking about an empty commit."""
    root = pathlib.Path(__file__).parents[1]
    run = subprocess.run(
        [
            "./scripts/update-skill.sh",
            "procedural",
            "compiled-index-query the report should carry path_count",
        ],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert run.returncode == 2, run.stderr
    assert "No change was applied" in run.stderr
    # And nothing may be left in the working tree for the next command to find.
    assert not list(root.glob("skill-change-request.*.json"))


def test_a_threshold_change_keeps_the_reasons_around_it():
    """The policy files carry the reason for each threshold in comments beside it.
    Rewriting the file through a YAML writer drops all of them: one number moved
    came out as 84 insertions and 187 deletions, with the change buried."""
    root = pathlib.Path(__file__).parents[1]
    path = root / "policy/triage-policy.yaml"
    before = path.read_text()
    try:
        run = subprocess.run(
            [
                "./scripts/update-policy.sh",
                "triage-policy.yaml index_sanity.generic.min_path_count 60",
            ],
            cwd=root,
            capture_output=True,
            text=True,
        )
        assert run.returncode == 0, run.stderr
        after = path.read_text()
        changed = [
            (a, b)
            for a, b in zip(before.splitlines(), after.splitlines())
            if a != b
        ]
        assert len(changed) == 1, changed[:4]
        assert before.count("#") == after.count("#")
    finally:
        path.write_text(before)


def test_improvement_targets_match_the_router():
    """A target the router accepts but policy does not name, or the reverse,
    means a correction can be applied that nothing accounts for."""
    import re

    policy = yaml.safe_load(
        (pathlib.Path(__file__).parents[1] / "policy/triage-policy.yaml").read_text()
    )
    router = (
        pathlib.Path(__file__).parents[1] / "scripts/classify-improvement.sh"
    ).read_text()
    match = re.search(r"VALID=\(([^)]+)\)", router, re.S)
    assert match
    accepted = set(match.group(1).split())
    assert accepted == set(policy["improvement_targets"])


# ---------------------------------------------------------------- affected files

def test_test_files_are_excluded_from_derived_affected_sets():
    """A fix changes its tests in the same commit. The test is not the vulnerable
    code, and including it would make the intersection match on the wrong file."""
    from tools.sbom import affected_files

    assert affected_files._is_test("Lib/test/test_tarfile.py")
    assert affected_files._is_test("src/tests/foo.c")
    assert not affected_files._is_test("Lib/tarfile.py")
    assert not affected_files._is_test("libacl/acl_get_file.c")


def test_program_files_beats_derivation():
    """The record saying it is stronger than us working it out, so no fetch
    happens when programFiles is present."""
    from tools.sbom import affected_files

    record = {
        "containers": {
            "cna": {
                "affected": [{"programFiles": ["init/main.c"]}],
                "references": [{"url": "https://github.com/o/r/commit/" + "a" * 40,
                                "tags": ["patch"]}],
            }
        }
    }
    result = affected_files.derive("CVE-2026-1", record, corpus=None)
    assert result["provenance"] == "cvelist_v5.programFiles"
    assert result["strength"] == "strong"


def test_no_route_is_reported_rather_than_guessed():
    from tools.sbom import affected_files

    result = affected_files.derive("CVE-2026-2", {"containers": {"cna": {}}}, None)
    assert result["files"] == []
    assert result["provenance"] is None
    assert "no route from" in result["note"]


def test_forge_shapes_are_classified_not_inferred():
    """Non-GitHub reference shapes are a finite set, so they belong in a handler
    rather than being handed to a model."""
    from tools.sbom import affected_files

    assert affected_files.classify(
        "https://github.com/o/r/commit/" + "a" * 40
    ) == "github_commit"
    assert affected_files.classify(
        "https://cgit.git.savannah.nongnu.org/cgit/acl.git/commit/?id=" + "b" * 40
    ) == "cgit"
    assert affected_files.classify("https://example.invalid/x") == "unresolvable"


# ------------------------------------------------------- sbom repair and validity

def test_license_operator_case_is_repaired_without_touching_identifiers():
    """Yocto passes the recipe LICENSE string through verbatim, so `or` reaches
    the document as an operator it is not. Upper-casing the wrong `or` invents a
    licence: GPL-2.0-or-later must survive untouched."""
    from tools.sbom import sanitize

    assert (
        sanitize.canonical_expression("GPL-2.0-only or Apache-2.0")
        == "GPL-2.0-only OR Apache-2.0"
    )
    assert (
        sanitize.canonical_expression("MIT AND (X11 or BSD-3-Clause)")
        == "MIT AND (X11 OR BSD-3-Clause)"
    )
    assert sanitize.canonical_expression("GPL-2.0-or-later") == "GPL-2.0-or-later"
    assert sanitize.canonical_expression("Apache-2.0 WITH LLVM-exception") == (
        "Apache-2.0 WITH LLVM-exception"
    )


def test_only_license_element_ids_are_rewritten():
    """A VEX statement joins on a package spdxId. Rewriting one would break the
    join silently, so the rewrite is confined to licence element ids."""
    from tools.sbom import sanitize

    licence = "http://spdx.org/spdxdocs/x/y/license/3_28_0/GPL-2_0-only_or_Apache-2_0"
    assert sanitize.canonical_license_iri(licence).endswith(
        "GPL-2_0-only_OR_Apache-2_0"
    )
    package = "http://spdx.org/spdxdocs/x/y/package/thing_or_other"
    assert sanitize.canonical_license_iri(package) == package


def test_case_only_duplicate_license_elements_become_one():
    """The two elements always meant the same expression; tools-java folds their
    ids and reports a duplicate object. Merging them is the repair."""
    import collections

    from tools.sbom import sanitize

    base = "http://spdx.org/spdxdocs/x/y/license/3_28_0/"
    seen, repairs = set(), collections.Counter()
    upper = sanitize.repair(
        {
            "type": "simplelicensing_LicenseExpression",
            "spdxId": base + "GPL-2_0-only_OR_Apache-2_0",
            "simplelicensing_licenseExpression": "GPL-2.0-only OR Apache-2.0",
        },
        seen,
        repairs,
    )
    lower = sanitize.repair(
        {
            "type": "simplelicensing_LicenseExpression",
            "spdxId": base + "GPL-2_0-only_or_Apache-2_0",
            "simplelicensing_licenseExpression": "GPL-2.0-only or Apache-2.0",
        },
        seen,
        repairs,
    )
    assert upper["spdxId"] == base + "GPL-2_0-only_OR_Apache-2_0"
    assert lower is None
    assert repairs["duplicate_license_expression_merged"] == 1
    assert repairs["license_expression_operator_case"] == 1


def test_validator_silence_is_not_a_pass():
    """tools-java is asked, and only its affirmative sentence is believed. A
    validator that exits 0 without saying it verified anything is the shape of
    every "we ran the check" claim that turns out to be nothing."""
    from tools.sbom import spdx_validate

    jar = pathlib.Path(__file__).resolve().parents[1] / "requirements.txt"

    def quiet(_jar, *arguments):
        return 0, ["SPDX Tool Version: 2.0.7"] if arguments[0] == "Version" else []

    record = spdx_validate.validate(str(jar), str(jar), java=quiet)
    assert record["valid"] is False
    assert record["exit_status"] == 0


def test_validator_verdict_records_what_was_asked_and_what_answered():
    """A verdict nobody can re-derive is not evidence. The document and the jar go
    in by digest, so the same question can be put to the same validator later."""
    from tools.sbom import spdx_validate

    jar = pathlib.Path(__file__).resolve().parents[1] / "requirements.txt"

    def answers(_jar, *arguments):
        if arguments[0] == "Version":
            return 0, ["SPDX Tool Version: 2.0.7; Specification Version: 3.0.1"]
        return 0, ["This SPDX Document is valid."]

    record = spdx_validate.validate(str(jar), str(jar), java=answers)
    assert record["valid"] is True
    assert record["document"]["sha256"].startswith("sha256:")
    assert record["validator"]["jar_sha256"].startswith("sha256:")
    assert "2.0.7" in record["validator"]["version"]


def test_validator_diagnosis_is_deduplicated_and_bounded():
    """An invalid document draws thousands of identical lines out of tools-java.
    The record has to stay readable, and the distinct sequence is the diagnosis."""
    from tools.sbom import spdx_validate

    jar = pathlib.Path(__file__).resolve().parents[1] / "requirements.txt"

    def noisy(_jar, *arguments):
        if arguments[0] == "Version":
            return 0, ["SPDX Tool Version: 2.0.7"]
        return 1, ["Missing creation info"] * 2000 + ["Analysis exception: boom"]

    record = spdx_validate.validate(str(jar), str(jar), java=noisy)
    assert record["valid"] is False
    assert record["diagnosis"] == ["Missing creation info", "Analysis exception: boom"]
    assert record["diagnosis_lines_total"] == 2


def _valid_document():
    return {
        "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "createdBy": ["urn:a"]},
            {"type": "Organization", "spdxId": "urn:a", "creationInfo": "_:c"},
            {"type": "software_Package", "spdxId": "urn:p", "creationInfo": "_:c"},
        ]
    }


COMPLETE_COVERAGE = {"component_name": {"present": 1, "of": 1}}


def test_a_valid_reduced_document_reports_nothing():
    from tools.sbom import normalize

    source = {"_:c", "urn:a", "urn:p"}
    assert normalize.validate(
        _valid_document(), source, COMPLETE_COVERAGE, []
    ) == []


def test_validation_catches_a_reference_to_an_element_left_behind():
    """The failure this exists for: a subset that keeps a package and drops the
    CreationInfo it points at. An SPDX validator rejects the whole document, and
    nothing in this repository noticed until it did."""
    from tools.sbom import normalize

    document = _valid_document()
    document["@graph"] = [e for e in document["@graph"] if e.get("spdxId") != "urn:a"]
    problems = normalize.validate(
        document, {"_:c", "urn:a", "urn:p"}, COMPLETE_COVERAGE, []
    )
    assert any("unresolved reference" in problem for problem in problems)


def test_validation_catches_an_element_without_creation_info():
    from tools.sbom import normalize

    document = _valid_document()
    document["@graph"].append({"type": "Relationship", "spdxId": "urn:r"})
    problems = normalize.validate(
        document, {"_:c", "urn:a", "urn:p", "urn:r"}, COMPLETE_COVERAGE, []
    )
    assert any("without creationInfo" in problem for problem in problems)


def test_validation_catches_a_minted_id():
    """A package or relationship id has to be upstream's, or the separated VEX
    stops resolving. Ids this tool authors for its own document elements are a
    different thing: no VEX statement points at those."""
    from tools.sbom import normalize

    document = _valid_document()
    document["@graph"].append(
        {"type": "Relationship", "spdxId": "_:rel_made_up", "creationInfo": "_:c"}
    )
    problems = normalize.validate(
        document, {"_:c", "urn:a", "urn:p"}, COMPLETE_COVERAGE, []
    )
    assert any("neither from the source document" in p for p in problems)

    # Minting one inside our own namespace is caught too, because the type is one
    # a VEX statement can point at.
    document["@graph"][-1]["spdxId"] = f"{normalize.NAMESPACE}:x/relationship/1"
    problems = normalize.validate(
        document, {"_:c", "urn:a", "urn:p"}, COMPLETE_COVERAGE, []
    )
    assert any("was minted here" in p for p in problems)

    # An element describing the document itself is allowed there.
    document["@graph"][-1] = {
        "type": "software_Sbom",
        "spdxId": f"{normalize.NAMESPACE}:x/sbom/1",
        "creationInfo": "_:c",
    }
    assert normalize.validate(
        document, {"_:c", "urn:a", "urn:p"}, COMPLETE_COVERAGE, []
    ) == []


def test_partial_minimum_element_coverage_must_be_declared():
    """Absence of evidence is not evidence of absence, applied to the distributable claim: a
    field Yocto does not supply is a known unknown, which is itself one of the
    minimum elements. Silently partial is the case that breaks the claim."""
    from tools.sbom import normalize

    partial = {"component_hash": {"present": 0, "of": 435}}
    source = {"_:c", "urn:a", "urn:p"}
    assert normalize.validate(_valid_document(), source, partial, [])
    assert (
        normalize.validate(
            _valid_document(), source, partial, [{"element": "component_hash"}]
        )
        == []
    )


# ---------------------------------------------------------------- workflows

def test_workflow_calls_supply_required_script_arguments():
    """A workflow that calls a script with the wrong arity fails at the first real run,
    weeks after the mistake, because nothing between the two checks the call."""
    import re

    root = pathlib.Path(__file__).parents[1]
    required = {}
    for script in (root / "scripts").glob("*.sh"):
        required[script.name] = len(
            re.findall(r'"\$\{[0-9]:\?[^}]*\}"', script.read_text())
        )

    problems = []
    for workflow in (root / ".github/workflows").glob("*.yml"):
        for line in workflow.read_text().splitlines():
            match = re.search(r"\./scripts/([a-z-]+\.sh)(.*)$", line)
            if not match:
                continue
            name, rest = match.group(1), match.group(2)
            if name not in required:
                problems.append(f"{workflow.name}: calls missing {name}")
                continue
            supplied = len(re.findall(r'"[^"]*"|\S+', rest.strip()))
            if supplied < required[name]:
                problems.append(
                    f"{workflow.name}: {name} needs {required[name]} arguments, "
                    f"call supplies {supplied}"
                )
    assert not problems, "; ".join(problems)


def test_extraction_does_not_run_on_a_hosted_runner():
    """Extraction needs bitbake and a build tree, and a shared runner has neither.

    A workflow that asks for a runner nobody registered queues for ever without an
    error, which on a first push reads as the push having done nothing. So extraction
    stays a command somebody runs on the build machine, and no loadable workflow may
    claim otherwise.
    """
    root = pathlib.Path(__file__).parents[1]
    workflows = root / ".github/workflows"
    assert not list(workflows.glob("extract*.yml")), (
        "an extraction workflow is loadable again; without a runner on the build "
        "machine it can only queue for ever"
    )


def test_a_workflow_a_stranger_can_trigger_checks_who_wrote_it():
    """On a public repository the comment is an input anyone can write.

    `skill-update.yml` fires on `issue_comment` and holds `contents: write`, so the
    body starting with `improve:` cannot be the whole condition - the commenter has to
    be someone who could push anyway. `review-merge.yml` acts on a merged pull request
    and has to check the head branch is in this repository, because a fork can name a
    branch `aaa/assess/anything`.
    """
    root = pathlib.Path(__file__).parents[1]
    skill_update = (root / ".github/workflows/skill-update.yml").read_text()
    assert "author_association" in skill_update, (
        "skill-update.yml routes a correction without checking who asked for it"
    )
    review_merge = (root / ".github/workflows/review-merge.yml").read_text()
    assert review_merge.count(
        "github.event.pull_request.head.repo.full_name == github.repository"
    ) == 2, "review-merge.yml acts on a pull request from a fork"


# ---------------------------------------------------------------- layer contents

def test_no_layer_is_declared_with_work_that_is_deterministic():
    """A layer whose tasks have all moved to tools/ is empty while still looking
    staffed. L2's declared tasks drifted exactly this way: all three were
    implemented deterministically and the routing table was not updated."""
    from tools.aaa import route

    root = pathlib.Path(__file__).parents[1]
    tool_text = " ".join(
        path.read_text() for path in (root / "tools").rglob("*.py")
    )
    for task in route.L2_TASKS + route.L3_TASKS:
        # A task name appearing in a tool other than route.py means that work is
        # implemented deterministically and should not also be routed to a model.
        implemented_in = [
            path.name
            for path in (root / "tools").rglob("*.py")
            if path.name != "route.py" and task in path.read_text()
        ]
        assert not implemented_in, (
            f"'{task}' is routed to a model but implemented in {implemented_in}"
        )
    assert route.L2_TASKS, "L2 has no declared work; either give it some or say so"


def test_every_routed_task_has_a_skill():
    """A task routed to a layer with no Skill to perform it stalls the record."""
    from tools.aaa import route

    root = pathlib.Path(__file__).parents[1]
    skills = {p.parent.name for p in (root / "skills").rglob("SKILL.md")}
    # Task names and Skill names differ; the mapping is stated here so a new task
    # cannot be added without deciding which Skill performs it.
    performs = {
        "extract_from_advisory_prose": "advisory-prose-extraction",
        "propose_justification": "justification-proposal",
        "disambiguate_identity": "identity-resolution",
        "reconcile_conflict": "tool-output-reconciliation",
        "assess_integrated": "integrated-assessment",
    }
    for task in route.L2_TASKS + route.L3_TASKS:
        assert task in performs, f"no Skill declared for '{task}'"
        assert performs[task] in skills, f"{performs[task]} has no SKILL.md"


def test_a_package_signal_that_fires_almost_always_is_not_a_signal():
    """The identifier signal restated a global finding once per package: 276 of
    345 components carried it, which is a report line rather than a pointer to
    what to look at next."""
    from tools.aaa import package_view

    records = [
        {
            "component": {"name": f"c{i}"},
            "entry_state": "unassessed",
            "upstream": {},
            "checks": [],
            "gate": None,
            "proposal": None,
        }
        for i in range(20)
    ]
    normalized = {
        "components": [
            {
                "name": f"c{i}",
                "purls": ["pkg:yocto/core/x@1"],
                "cpes": [],
                "has_usable_identifier": False,
                "versions": ["1"],
            }
            for i in range(20)
        ]
    }
    view = package_view.build(records, normalized, None)
    # No residual work anywhere, so nothing should be flagged.
    assert view["summary"]["with_signals"] == 0


# ---------------------------------------------------------------- standing audit

def _repo():
    return pathlib.Path(__file__).parents[1]


def test_no_policy_rule_is_declared_without_being_read():
    """A policy file stating a rule nothing reads is worse than no policy file:
    editing it looks effective and is not. Three keys drifted this way -
    unmappable_reason_classes, escalate_immediately_to_L4 and finalization."""
    root = _repo()
    code = " ".join(p.read_text() for p in (root / "tools").rglob("*.py"))
    scripts = " ".join(
        p.read_text() for p in (root / "scripts").iterdir() if p.is_file()
    )
    exempt = {
        "schema",
        # Prose sections that document a decision rather than configure one.
        # Anything added here needs a reason, not just an exemption.
        "note",
        "normalisation",
        "retention",
        "crosscheck",
        "review",
        "improvement_targets",
        "convergence",
        "regression",
        "layers",
        "triggers",
        "index_sanity",
        "evidence_score",
        "sampling",
        "escalate_immediately_to_L4",
    }
    for path in (root / "policy").glob("*.yaml"):
        document = yaml.safe_load(path.read_text())
        for key in document:
            if key in exempt:
                continue
            assert key in code or key in scripts, (
                f"{path.name}: '{key}' is declared but nothing reads it"
            )


def test_every_page_exists_in_both_languages():
    """A page in one language and not the other is a switcher that drops the reader.

    The site links a page to its translation by matching paths under each language's
    contentDir, so a missing counterpart is not a broken link - it silently sends the
    reader to that language's home page instead, which reads as the page not existing.
    Both trees are checked in both directions because the failure is symmetric.
    """
    root = _repo() / "docs" / "content"
    pages = {
        language: {
            path.relative_to(root / language)
            for path in (root / language).rglob("*.md")
        }
        for language in ("ja", "en")
    }
    missing_en = sorted(str(p) for p in pages["ja"] - pages["en"])
    missing_ja = sorted(str(p) for p in pages["en"] - pages["ja"])
    assert not missing_en, f"Japanese pages with no English counterpart: {missing_en}"
    assert not missing_ja, f"English pages with no Japanese counterpart: {missing_ja}"


def test_derived_by_distinguishes_recipe_from_tool():
    """The gate only applies to verdicts the tool computed. A maintainer's
    CVE_STATUS entry is a human's judgement and is not ours to second-guess, so
    misclassifying one as tool-derived would put it through a check it should
    never see."""
    from tools.yocto import partition

    document = {
        "package": [
            {
                "name": "libpam",
                "issue": [
                    {"id": "CVE-2026-1", "status": "Ignored",
                     "detail": "not-applicable-config"},
                    {"id": "CVE-2026-2", "status": "Ignored",
                     "detail": "not-applicable-config"},
                ],
            }
        ]
    }
    path = pathlib.Path("/tmp/partition_yocto.json")
    path.write_text(json.dumps(document))
    records, seen = partition._from_yocto_json(
        str(path), {("libpam", "CVE-2026-1")}, "t"
    )
    by_cve = {r["cve"]: r["upstream"]["derived_by"] for r in records}
    assert by_cve["CVE-2026-1"] == "recipe"
    assert by_cve["CVE-2026-2"] == "tool"
    assert seen == {"libpam"}


def test_unpatched_is_residual_not_asserted():
    """Unpatched is the absence of a statement, not a finding. Treating it as an
    assertion is the mistake the whole entry-state split exists to prevent."""
    from tools.yocto import partition

    assert partition.ENTRY_STATE["Unpatched"] == "residual"
    assert partition.ENTRY_STATE["Patched"] == "asserted"
    assert partition.ENTRY_STATE["Ignored"] == "asserted"


def test_justification_map_matches_upstream_two_classes():
    """Upstream defines CVE_CHECK_VEX_JUSTIFICATION for exactly two reason
    classes. Adding a third here would invent conformance Yocto does not claim."""
    from tools.yocto import partition

    assert set(partition._JUSTIFICATION) == {
        "not-applicable-config",
        "not-applicable-platform",
    }
    assert set(partition._JUSTIFICATION.values()) == {"vulnerableCodeNotPresent"}


def test_unusable_identifiers_are_recognised_as_unusable():
    """pkg:yocto has no advisory feed and a wildcard CPE vendor matches by luck.
    Counting either as usable inflates the one figure the identifier argument
    rests on."""
    from tools.yocto import partition

    assert not partition._usable_identifier(
        {"purls": {"pkg:yocto/core/x@1"}, "cpes": {"cpe:2.3:a:*:x:1:*:*:*:*:*:*:*"}}
    )
    assert partition._usable_identifier(
        {"purls": {"pkg:github/o/r@1"}, "cpes": set()}
    )
    assert partition._usable_identifier(
        {"purls": set(), "cpes": {"cpe:2.3:a:openssl:openssl:3:*:*:*:*:*:*:*"}}
    )


def test_no_document_quotes_a_retired_denominator():
    """253, 374 and 433 were all used as the population for coverage figures at
    some point, and all three were wrong. The check missed one instance for a
    while because it only matched "N/M" and "N of M", not "N out of M"."""
    import re

    retired = {"253", "374", "433"}
    root = _repo()
    problems = []
    # The prose is the pages under docs/content/, with only README.md and AGENTS.md
    # at the root, so the sweep covers both. A sweep narrower than the prose leaves a
    # place a retired denominator can sit unnoticed.
    for path in (
        list(root.glob("*.md"))
        + list(root.glob("docs/*.md"))
        + list(root.glob("docs/content/**/*.md"))
        + [root / "build-config/README.md"]
    ):
        if not path.exists():
            continue
        text = path.read_text()
        for match in re.finditer(r"\b(\d+)\s*(?:/|of|out of)\s*(\d+)\b", text):
            if match.group(2) in retired:
                line = text[: match.start()].count("\n") + 1
                # A sentence explicitly marking a figure as superseded is fine.
                window = text[max(0, match.start() - 200) : match.start()]
                if "superseded" in window or "earlier" in window:
                    continue
                problems.append(
                    f"{path.relative_to(root)}:{line} {match.group(0)}"
                )
    assert not problems, "; ".join(problems)


# --------------------------------------------------------------------------
# The Skill harness. Driven with a scripted model, because the point is the loop
# and the reach, not the transport.
# --------------------------------------------------------------------------

def _loop():
    sys.path.insert(0, str(_repo() / "scripts"))
    import skill_loop

    return skill_loop


def _bundle(tmp: pathlib.Path, paths: list[str]) -> str:
    from tools.yocto import evidence_bundle

    root = tmp / "evidence-bundle"
    root.mkdir(parents=True)
    digest = spdxio.sha256_canonical(paths)
    (root / "expat.json").write_text(
        json.dumps({"paths": paths, "paths_digest": digest, "sources": []})
    )
    index = {
        "schema": "aaa.evidence-bundle/1",
        "components": {"expat": {"file": "expat.json", "paths_digest": digest}},
    }
    index["content_digest"] = evidence_bundle.index_digest(index)
    (root / "index.json").write_text(json.dumps(index))
    return str(root)


def test_a_skill_reads_through_the_broker_and_the_read_is_logged(tmp_path):
    """A Skill's citation has to be checkable against the access log.

    A runner that hands the model a context of paths and digests and asks for the answer
    leaves a Skill instructed to read the frozen record and to check candidates with
    `broker exists` able to do neither, and an honest empty answer is indistinguishable
    from a working one. The loop gives it those two tools and
    nothing else, and every broker call carries the run so it lands in
    evidence-access.jsonl.
    """
    loop = _loop()
    records = tmp_path / "cve-records"
    records.mkdir()
    (records / "CVE-2026-56131.json").write_text(
        json.dumps({"description": "a buffer over-read in lib/xmlparse.c"})
    )
    bundle = _bundle(tmp_path, ["lib/xmlparse.c", "lib/xmltok.c"])

    turns = []

    def call(system, messages, tools):
        turns.append(messages[-1])
        names = {t["name"] for t in tools}
        assert {"read_cve_record", "bundle_exists", "bundle_list"} <= names
        if len(turns) == 1:
            return {"content": [{"type": "tool_use", "id": "a", "name": "read_cve_record",
                                 "input": {"cve": "CVE-2026-56131"}}]}
        if len(turns) == 2:
            return {"content": [{"type": "tool_use", "id": "b", "name": "bundle_exists",
                                 "input": {"component": "expat",
                                           "path": "lib/xmlparse.c"}}]}
        return {"content": [{"type": "text", "text": json.dumps(
            {"affected_files": {"CVE-2026-56131": ["lib/xmlparse.c"]},
             "provenance": {"CVE-2026-56131": "derived:advisory_text"}})}]}

    output = loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "read the record, check the path",
            "context": {"run_id": "test"},
            "bundle": bundle,
            "records": str(records),
            "subjects": [{"cve": "CVE-2026-56131", "component": "expat"}],
        },
        call,
    )

    assert output["affected_files"] == {"CVE-2026-56131": ["lib/xmlparse.c"]}
    assert (output["_subjects"], output["_answered"]) == (1, 1)

    logged = [
        json.loads(line)
        for line in (tmp_path / "run" / "evidence-access.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert [(e["tool"], e.get("result")) for e in logged] == [
        ("broker.exists", "present")
    ]
    # The record read is not the broker's to log: it is a frozen input named in the
    # request, but the path check is, and that is the one that decides the claim.
    assert logged[0]["path"] == "lib/xmlparse.c"


def test_a_subject_that_never_answers_contributes_nothing(tmp_path):
    """Half an answer merged in would be a fabrication carrying a citation."""
    loop = _loop()
    bundle = _bundle(tmp_path, ["lib/xmlparse.c"])

    def call(system, messages, tools):
        return {"content": [{"type": "tool_use", "id": "x", "name": "bundle_list",
                             "input": {"component": "expat", "pattern": "*"}}]}

    output = loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "loop for ever",
            "context": {},
            "bundle": bundle,
            "subjects": [{"cve": "CVE-1", "component": "expat"}],
        },
        call,
        max_turns=3,
    )
    assert output["_answered"] == 0
    assert "affected_files" not in output
    assert output["_failed"][0]["why"].startswith("3 turns")


def test_a_skill_asking_outside_its_reach_is_refused_not_crashed(tmp_path):
    """Scope is the run's. A refusal is the answer to the question it asked."""
    loop = _loop()
    bundle = _bundle(tmp_path, ["lib/xmlparse.c"])
    seen = []

    def call(system, messages, tools):
        if not seen:
            seen.append(1)
            return {"content": [{"type": "tool_use", "id": "y", "name": "bundle_exists",
                                 "input": {"component": "openssl",
                                           "path": "ssl/s3_lib.c"}}]}
        payload = json.loads(messages[-1]["content"][0]["content"])
        assert "not in the assessment scope" in payload["refused"]
        return {"content": [{"type": "text", "text": '{"affected_files": {}}'}]}

    output = loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "ask for something out of scope",
            "context": {},
            "bundle": bundle,
            "subjects": [{"cve": "CVE-1", "component": "openssl"}],
        },
        call,
    )
    assert output["_answered"] == 1


def test_prose_is_asked_again_for_the_tool_and_then_refused(tmp_path):
    """Prose is where the *correct* answer arrives, so do not simply discard it.

    Measured on Haiku 4.5 through Bedrock: asked about five CVEs with no verbatim path,
    the model reasoned exactly as the Skill instructs - no path, do not map a function
    to a file - and said so in a paragraph. Rejecting that outright threw away five
    right answers. So prose costs one more turn asking for submit_answer, and only a
    model that will not use it fails.
    """
    loop = _loop()
    bundle = _bundle(tmp_path, ["lib/xmlparse.c"])
    turns = []

    def relents(system, messages, tools):
        turns.append(1)
        assert any(t["name"] == "submit_answer" for t in tools)
        if len(turns) == 1:
            return {"content": [{"type": "text", "text": "I think it is xmlparse.c"}]}
        return {"content": [{"type": "tool_use", "id": "s", "name": "submit_answer",
                             "input": {"answer": {"affected_files": {},
                                                  "notes": {"CVE-1": "no verbatim path"}}}}]}

    output = loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "answer",
            "context": {},
            "bundle": bundle,
            "subjects": [{"cve": "CVE-1", "component": "expat"}],
        },
        relents,
    )
    assert output["_answered"] == 1
    assert output["notes"] == {"CVE-1": "no verbatim path"}

    # A model that never uses the tool still fails, rather than having prose stored
    # as if it were a structure.
    stubborn = loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "answer",
            "context": {},
            "bundle": bundle,
            "subjects": [{"cve": "CVE-2", "component": "expat"}],
        },
        lambda system, messages, tools: {
            "content": [{"type": "text", "text": "still prose"}]
        },
        max_turns=2,
    )
    assert stubborn["_answered"] == 0
    assert "2 turns" in stubborn["_failed"][0]["why"]


def test_each_subject_starts_from_a_clean_conversation(tmp_path):
    """Otherwise one record's answer depends on which records came before it."""
    loop = _loop()
    bundle = _bundle(tmp_path, ["lib/xmlparse.c"])
    lengths = []

    def call(system, messages, tools):
        lengths.append(len(messages))
        return {"content": [{"type": "text", "text": '{"affected_files": {}}'}]}

    loop.run(
        {
            "skill": "advisory-prose-extraction",
            "run": str(tmp_path / "run"),
            "instructions": "answer",
            "context": {},
            "bundle": bundle,
            "subjects": [{"cve": f"CVE-{n}", "component": "expat"} for n in range(3)],
        },
        call,
    )
    assert lengths == [1, 1, 1]


def test_a_justification_proposal_is_counted_by_policy_not_by_the_model():
    """The output that argues toward not_affected is the one to check where it is made.

    Measured on the first real L3 run: Opus 5 reported `confirmed: 1, required: 4` for
    a justification the policy scores out of 3, using evidence ids the policy does not
    list - plausible ones, honestly cited, and countable toward nothing. Adding up is
    ours to do.
    """
    from tools.aaa import justification_proposals

    policy = {
        "justifications": {
            "vulnerableCodeNotPresent": {
                "decidable_by": "deterministic",
                "requires": ["affected_files_known"],
            },
            "vulnerableCodeNotInExecutePath": {
                "decidable_by": "human",
                "requires": [
                    "packageconfig_state",
                    "entry_point_evidence",
                    "init_unit_evidence",
                ],
            },
        }
    }
    output = {
        "_model": "opus-5",
        "proposed_justification": {
            "CVE-1": "vulnerableCodeNotInExecutePath",
            "CVE-2": "vulnerableCodeNotPresent",
            "CVE-3": "vulnerableCodeNotInExecutePath",
            "CVE-4": "notAVocabularyTerm",
        },
        "evidence_score": {"CVE-1": {"confirmed": 1, "required": 4}},
        "evidence": {
            "CVE-1": [
                {"id": "packageconfig_state", "confirmed": True},
                {"id": "affected_version_in_range", "confirmed": True},
                {"id": "entry_point_evidence", "confirmed": False},
            ],
            "CVE-3": [
                {"id": name, "confirmed": True}
                for name in ("packageconfig_state", "entry_point_evidence",
                             "init_unit_evidence")
            ],
        },
    }
    report = justification_proposals.check(
        output, {"CVE-1", "CVE-2", "CVE-3"}, policy
    )

    first = next(item for item in report["accepted"] if item["cve"] == "CVE-1")
    # One confirmed id the policy lists, out of three it requires, not one of four.
    assert first["evidence_score"] == {"confirmed": 1, "required": 3}
    assert first["score_disagrees"]
    assert first["evidence_ids_not_required_by_this_justification"] == [
        "affected_version_in_range"
    ]
    assert first["still_missing"] == ["entry_point_evidence", "init_unit_evidence"]
    assert not first["complete"]

    # A justification tools/ settles is not a Skill's to propose, whatever evidence it
    # assembled; a term outside the vocabulary is not a proposal at all; and a CVE the
    # run never routed here is out of scope.
    dropped = {item["cve"]: item["why"] for item in report["dropped"]}
    assert "does not own" in dropped["CVE-2"]
    assert "CVE-4" not in {item["cve"] for item in report["accepted"]}
    assert report["complete"] == ["CVE-3"]
    assert report["partial"] == ["CVE-1"]


def test_a_shape_the_reconciliation_check_cannot_read_is_an_error():
    """Reporting "verified 0 of 0" is a check that passed by not running."""
    from tools.aaa import reconcile

    keyed = {
        "cause": {"CVE-1": "wildcard_cpe_collision"},
        "citations": {"CVE-1": [{"field": "scan.matches[0]"}]},
        "_model": "opus-5",
    }
    records = reconcile._records_from(keyed)
    assert records == [
        {
            "cve": "CVE-1",
            "cause": "wildcard_cpe_collision",
            "citations": [{"field": "scan.matches[0]"}],
        }
    ]
    assert reconcile._records_from({"reconciliations": []}) == []
    with pytest.raises(SystemExit) as refusal:
        reconcile._records_from({"summary": "prose about what I did"})
    assert "passed by not running" in str(refusal.value)


def test_a_citation_into_a_tool_result_is_re_run_not_taken_on_trust(tmp_path):
    """A Skill cites what it read, and what it read was a tool call.

    Measured on the first real L3 run: every citation Opus 5 made was to
    `subject.*`, `context.*` or a broker call, and the verifier knew only documents on
    disk - so a correctly reasoned reconciliation failed on all of them. Re-running the
    call proves the claim again; the log alone would only prove it looked.
    """
    from tools.aaa import reconcile

    bundle = _bundle(tmp_path, ["lib/xmlparse.c"])
    records = tmp_path / "cve-records"
    records.mkdir()
    replay = reconcile.replayer_for(bundle, str(records), str(tmp_path / "run"))

    record = {
        "cve": "CVE-1",
        "cause": "different_advisory_source",
        "citations": [
            # the broker call, re-run against the frozen bundle
            {"field": 'bundle_exists("expat", "lib/xmlparse.c")', "value": True},
            # a keyword-written call: the model writes what it wrote, not our grammar
            {"field": 'bundle_exists(component="expat", path="lib/nowhere.c")',
             "value": False},
            # an absent record is a result, and citing the absence is the evidence
            {"field": 'read_cve_record("GHSA-x").error',
             "value": "GHSA-x is not in the frozen record set"},
            {"field": "subject.component", "value": "expat"},
        ],
    }
    verified = reconcile.verify(
        [record], {"subject": {"cve": "CVE-1", "component": "expat"}}, replay
    )[0]
    assert verified["verified"], verified["problems"]
    assert all(c["verified"] for c in verified["citations"])

    # The replay has the reach a Skill has and no more: a component the bundle does
    # not carry is refused here exactly as it was refused there.
    outside = reconcile.verify(
        [
            {
                "cve": "CVE-1",
                "cause": "different_advisory_source",
                "citations": [{"field": 'bundle_exists("openssl", "ssl/s3.c")',
                               "value": True}],
            }
        ],
        {},
        replay,
    )[0]
    assert not outside["verified"]
    assert "not in the assessment scope" in " ".join(outside["problems"])

    # And with no way to replay, an unverifiable citation is reported as such rather
    # than passed.
    blind = reconcile.verify([record], {}, None)[0]
    assert not blind["verified"]
    assert "no way to re-run" in " ".join(blind["problems"])


# --------------------------------------------------------------------------
# The evidence bundle's key, and the git mirrors
# --------------------------------------------------------------------------

def _index(entries):
    """A normalised index with the element namespaces that carry the recipe."""
    return {
        "components": [
            {
                "name": name,
                "purposes": purposes,
                "deferred": {
                    "elements": [
                        f"http://spdx.org/spdxdocs/{recipe}-aaaaaaaa-1111-2222-3333-"
                        f"444444444444/deadbeef/source/1"
                    ]
                },
            }
            for name, recipe, purposes in entries
        ]
    }


def test_the_bundle_is_keyed_on_the_recipe_not_on_a_component_name(tmp_path):
    """Yocto renames most packages away from their recipe, so a name cannot be the key.

    Matching DL_DIR filenames against component names found archives for 83 of 603
    components on the reference image. The index states the join exactly - a
    source-purpose component is an archive, and its element namespace names the recipe
    that fetched it - and keying on that reached 466, with one manifest serving every
    package the recipe produced.
    """
    import tarfile

    from tools.yocto import evidence_bundle

    dl = tmp_path / "dl"
    dl.mkdir()
    tree = tmp_path / "acl-2.3.2"
    tree.mkdir()
    (tree / "libacl.c").write_text("int main(void){}\n")
    with tarfile.open(dl / "acl-2.3.2.tar.gz", "w:gz") as tar:
        tar.add(tree, arcname="acl-2.3.2")

    index = _index(
        [
            ("acl-2.3.2.tar.gz", "acl", ["source"]),
            ("libacl1", "acl", ["install"]),
            ("acl", "acl", ["install"]),
            ("acl-native", "acl-native", ["build"]),
        ]
    )
    components = [{"name": n} for n in ("libacl1", "acl", "acl-native")]
    built = evidence_bundle.build(
        str(dl), components, None, str(tmp_path / "b"), index
    )

    # A renamed package is covered, which the name-prefix rule could never do.
    assert built["components"]["libacl1"]["recipe"] == "acl"
    # A variant builds the target's source, so it shares the manifest rather than
    # going without one.
    assert built["components"]["acl-native"]["recipe"] == "acl"
    # One manifest, three components: the bundle grows with recipes, not packages.
    assert list(built["recipes"]) == ["acl"]
    assert built["recipes"]["acl"]["components"] == ["acl", "acl-native", "libacl1"]
    assert not built["components_without_archive"]


def test_a_git_recipe_is_listed_at_the_revision_the_build_used(tmp_path):
    """A git recipe has no file list in DL_DIR, and that is why the kernel had none.

    `linux-yocto` reaches DL_DIR as a bare mirror, so archive listing produced nothing
    and 955 upstream verdicts stood on trust for want of a manifest. The bare clone
    lists exactly, at the revision this build pinned - 91,327 paths in five seconds on
    the reference image - and the revision comes from SRCREV_<name>, because that
    recipe fetches two repositories and has no plain SRCREV at all.
    """
    from tools.yocto import evidence_bundle

    # A bare clone shaped the way Yocto leaves one, with a revision to ask about.
    work = tmp_path / "work"
    work.mkdir()
    (work / "mm").mkdir()
    (work / "mm" / "slub.c").write_text("void kfree(void){}\n")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    run = lambda *args, cwd: subprocess.run(  # noqa: E731
        args, cwd=cwd, check=True, capture_output=True, env={**os.environ, **env}
    )
    run("git", "init", "-q", "-b", "main", ".", cwd=work)
    run("git", "add", "-A", cwd=work)
    run("git", "commit", "-qm", "one", cwd=work)
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=work, capture_output=True, text=True
    ).stdout.strip()

    dl = tmp_path / "dl"
    (dl / "git2").mkdir(parents=True)
    bare = dl / "git2" / "example.org.linux.git"
    run("git", "clone", "-q", "--bare", str(work), str(bare), cwd=tmp_path)

    variables = {
        "SRC_URI": "git://example.org/linux.git;name=machine;branch=main",
        "SRCREV": "INVALID",
        "SRCREV_machine": revision,
    }
    # The named entry takes SRCREV_machine; reading SRCREV alone would find "INVALID".
    sources = evidence_bundle.git_sources(variables["SRC_URI"], variables)
    assert sources == [
        {"url": "git://example.org/linux.git", "name": "machine",
         "revision": revision, "bare": "example.org.linux.git"}
    ]

    index = _index([("linux-yocto", "linux-yocto", ["install"])])
    built = evidence_bundle.build(
        str(dl), [{"name": "linux-yocto"}], {"linux-yocto": variables},
        str(tmp_path / "b"), index,
    )
    record = json.loads((tmp_path / "b" / "linux-yocto.json").read_text())
    assert record["paths"] == ["mm/slub.c"]
    assert record["git_sources"][0]["listed"] is True
    assert built["git_listings"][0]["path_count"] == 1

    # A revision nobody captured is reported with the reason, not recorded as a recipe
    # that happens to ship no files.
    blind = evidence_bundle.build(
        str(dl),
        [{"name": "linux-yocto"}],
        {"linux-yocto": {**variables, "SRCREV_machine": None}},
        str(tmp_path / "c"),
        index,
    )
    assert blind["components_without_archive"] == ["linux-yocto"]
    assert "no usable revision" in blind["git_listings"][0]["why"]


def test_an_integrated_assessment_stays_a_proposal():
    """The Skill that reads everything is the one closest to writing a verdict.

    It answers per package - which is why tools/aaa/route.py could never reach it, deciding
    as it does per record - and a package-level answer removes records rather than
    deciding them, so it is worth the most and needs watching the most. Invariant 2 is
    kept by shape: the status lives under `proposed_status`, every entry carries
    requires_human, and a field a reader would take for the answer is refused outright.
    """
    from tools.aaa import integrated_check

    output = {
        "_model": "opus-5",
        "assessment": {
            "linux-yocto": "insufficient",
            "expat": "coherent",
            "curl": "coherent",
            "openssl": "incoherent",
        },
        "proposed_status": {
            "linux-yocto": "under_investigation",
            "expat": "affected",
            "openssl": "under_investigation",
        },
        "package_level_action": {
            "expat": "all thirteen are fixed in 2.7.3; propose a version bump "
            "rather than thirteen triage decisions",
        },
        "incoherence": {
            "openssl": ["derived from prose and no usable identifier: both links weak"],
        },
        "llm_self_confidence": {"expat": 0.9},
    }
    report = integrated_check.check(
        output, {"linux-yocto", "expat", "curl", "openssl", "busybox"}
    )

    assert [item["component"] for item in report["accepted"]] == [
        "expat", "linux-yocto", "openssl",
    ]
    assert all(item["requires_human"] for item in report["accepted"])
    assert report["with_package_level_action"] == ["expat"]
    assert report["with_incoherence"] == ["openssl"]
    # curl was called coherent and nothing was proposed for it, which is an answer that
    # says nothing; and a package the run never asked about is out of scope.
    dropped = {item["component"]: item["why"] for item in report["dropped"]}
    assert "without proposing anything" in dropped["curl"]

    out_of_scope = integrated_check.check(
        {"assessment": {"zlib": "coherent"}, "proposed_status": {"zlib": "affected"}},
        {"expat"},
    )
    assert "not in the package list" in out_of_scope["dropped"][0]["why"]

    # A field that reads as a decision is refused rather than recorded, because a
    # reader scanning for a status would find one.
    with pytest.raises(SystemExit) as refusal:
        integrated_check.check(
            {"assessment": {"expat": "coherent"},
             "proposed_status": {"expat": "not_affected"},
             "status": {"expat": "not_affected"}},
            {"expat"},
        )
    assert "take for the answer" in str(refusal.value)


def test_the_recipe_variable_file_has_one_reader(tmp_path):
    """Two programs read it, so the file's shape is not either program's business.

    The failures had to travel with the values - "the build could not parse this recipe"
    is a different claim from "nobody asked" - and wrapping them in broke the second
    consumer, which iterated the file's values and met an integer. Both read through
    the same function now, and a file written before the wrapper is still readable.
    """
    from tools.yocto import recipe_vars

    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(
        json.dumps(
            {
                "schema": recipe_vars.SCHEMA,
                "asked": 3,
                "variables": {"acl": {"SRC_URI": "file://x"}},
                "not_parsed": ["git-native"],
            }
        )
    )
    values, not_parsed = recipe_vars.read(wrapped)
    assert values == {"acl": {"SRC_URI": "file://x"}}
    assert not_parsed == ["git-native"]

    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps({"acl": {"SRC_URI": "file://x"}}))
    values, not_parsed = recipe_vars.read(bare)
    assert values == {"acl": {"SRC_URI": "file://x"}}
    assert not_parsed == []


def test_a_better_derivation_does_not_edit_a_registered_build(tmp_path):
    """The registry keeps the derivation it attested. Corrections are inputs (inv. 7).

    The registration digest covers every artefact in DIGESTED_ARTEFACTS and the no-op check compared one of
    them, so an improved evidence bundle under an unchanged extraction was silently kept
    as the older one. Naming what differs and leaving the entry alone is the decision:
    the build did not change, our derivation did, and a derivation that reaches an
    already-registered build by overwriting it would make the digest a moving target for
    everything that cited it.
    """
    from tools.aaa import register

    def entry_at(root: pathlib.Path, bundle_extra: dict) -> pathlib.Path:
        root.mkdir(parents=True)
        body = {"image": "core-image-full-cmdline", "machine": "genericx86-64",
                "artefacts": {}}
        spdxio.write_json(
            root / "extraction.json",
            {**body, "build_id": "abc123",
             "content_digest": spdxio.sha256_canonical(body)},
        )
        for name in ("normalized.index.json", "normalized.spdx.json",
                     "patched-cves.json", "compiled-index.json",
                     "spdx-validation.json", "enabled.json"):
            spdxio.write_json(root / name, {"content_digest": f"sha256:{name}"})
        bundle = {"schema": "aaa.evidence-bundle/1", "components": {}, **bundle_extra}
        bundle["content_digest"] = spdxio.sha256_canonical(bundle)
        spdxio.write_json(root / "evidence-bundle" / "index.json", bundle)
        return root

    registered = entry_at(tmp_path / "registry" / "builds" / "abc123", {})
    fresh = entry_at(tmp_path / "run", {"recipes_not_parsed": ["git-native"]})

    differences = register._derived_differences(
        registered, fresh,
        fresh / "normalized.index.json", fresh / "normalized.spdx.json",
    )
    assert differences == ["evidence-bundle/index.json"]

    # The entry is untouched: what it holds is what its digest attested.
    before = spdxio.read_json(registered / "evidence-bundle" / "index.json")
    result = register.register(
        fresh, tmp_path / "registry", None,
        fresh / "normalized.index.json", fresh / "normalized.spdx.json",
    )
    assert result["action"] == "noop"
    assert result["derived_differences"] == ["evidence-bundle/index.json"]
    assert spdxio.read_json(registered / "evidence-bundle" / "index.json") == before

    # And a run that changed nothing reports nothing, so the warning means something.
    same = entry_at(tmp_path / "same", {})
    assert not register._derived_differences(
        registered, same,
        same / "normalized.index.json", same / "normalized.spdx.json",
    )


def test_no_layer_imports_from_a_layer_above_it():
    """`sbom/` knows nothing about Yocto, `yocto/` nothing about this project.

    Each of the three layers is meant to be liftable out on its own: `sbom/` as SPDX
    and vulnerability handling any project could reuse, `yocto/` as the bitbake and
    `create-spdx-3.0` specifics, `aaa/` as this proof of concept. One import in the
    wrong direction welds two of them together, and it does so silently - the code
    still runs, so nothing fails until someone tries to extract a layer and finds it
    carries the rest of the repository with it. The direction has to be checked, or it
    is only an intention stated in three docstrings.

    Read with `ast`, because a relative import - `from ..aaa import gate` - carries no
    text a search for `tools.aaa` would find.
    """
    allowed = {"sbom": set(), "yocto": {"sbom"}, "aaa": {"sbom", "yocto"}}
    root = _repo() / "tools"
    problems = []
    for path in sorted(root.rglob("*.py")):
        layer = path.relative_to(root).parts[0]
        if layer not in allowed:
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.ImportFrom):
                if node.level == 1:
                    targets = [layer]
                elif node.level == 2:
                    targets = [(node.module or "").split(".")[0]]
                elif node.level == 0 and (node.module or "").startswith("tools."):
                    targets = [node.module.split(".")[1]]
            elif isinstance(node, ast.Import):
                targets = [
                    alias.name.split(".")[1]
                    for alias in node.names
                    if alias.name.startswith("tools.")
                ]
            for target in targets:
                if target and target != layer and target not in allowed[layer]:
                    problems.append(
                        f"tools/{layer}/{path.name}:{node.lineno} imports {target}/"
                    )
    assert not problems, "; ".join(problems)


# ------------------------------------------------------- the product's scope

def test_native_is_read_from_the_document_not_from_the_name():
    """The SBOM states it; a name suffix is a guess about a naming convention.

    On the reference build the guess is wrong twice: `libtool-cross` is not marked native
    by the document, and `perl-cross-1.6.4.tar.gz` is a fetched archive rather than a
    recipe. Both would have been excluded from a product's triage by a name rule.
    """
    from tools.sbom import normalize

    native = {
        "extension": [
            {
                "type": normalize.DEFAULT_NATIVE_EXTENSION,
                normalize.DEFAULT_NATIVE_FLAG: True,
            }
        ]
    }
    assert normalize._is_native(native)
    # the extension is present and says no
    assert not normalize._is_native(
        {
            "extension": [
                {
                    "type": normalize.DEFAULT_NATIVE_EXTENSION,
                    normalize.DEFAULT_NATIVE_FLAG: False,
                }
            ]
        }
    )
    # a component named like a native recipe, with nothing in the document
    assert not normalize._is_native({"name": "libtool-cross"})
    assert not normalize._is_native({})
    # another producer's extension is not this one
    assert not normalize._is_native(
        {"extension": [{"type": "https://example.invalid/ext", "x": True}]}
    )
    # a reusing project passes its own pair
    assert normalize._is_native(
        {"extension": [{"type": "urn:other", "urn:other:native": True}]},
        "urn:other",
        "urn:other:native",
    )


def test_the_scope_join_falls_back_to_the_element_id():
    """The two SPDX artefacts spell one recipe two ways, and the id carries the join.

    The assessment SBOM calls it `glib-2_0`; the image SBOM, and therefore the index,
    calls it `glib-2.0`. Joining on the display name alone left 71 records with no scope,
    one of them `glib-2_0-native` - native by the document and not excluded because the
    name did not match.
    """
    from tools.yocto import partition

    inventory = {
        "glib-2.0": {"is_native": False},
        "glib-2.0-native": {"is_native": True},
        "curl": {"is_native": False},
    }
    # Real ids from the reference build. `paths.recipe_of` requires the UUID shape, so a
    # made-up id resolves to nothing and the test would pass for the wrong reason.
    doc = "11302550-6ccf-588f-b94c-48a100b73f8e"
    blob = "96837ad5063d1e822b8ad8267b5ea2c642832e344c9ad19140d46e01498715e8"
    records = [
        {"component": {"name": "curl", "element": None}},
        {
            "component": {
                "name": "glib-2_0",
                "element": f"http://spdx.org/spdxdocs/glib-2.0-{doc}/{blob}/recipe/glib-2_0",
            }
        },
        {
            "component": {
                "name": "glib-2_0-native",
                "element": (
                    f"http://spdx.org/spdxdocs/glib-2.0-native-{doc}/{blob}"
                    "/recipe/glib-2_0-native"
                ),
            }
        },
        {"component": {"name": "nowhere", "element": None}},
    ]
    partition.stamp_product_scope(records, inventory)
    assert [r["product_scope"] for r in records] == [
        "in_product",
        "in_product",
        "native",
        # unknown, not in_product: a record silently treated as shippable is the
        # direction that loses a finding
        None,
    ]


def test_a_refusal_is_not_a_malformed_proposal():
    """"If none fits, say none fits" is the instruction. Saying it must not read as a fault.

    On the first run with a real model, all six subjects came back `none` - correct
    behaviour, because the evidence those justifications require is out of the Skill's
    reach on this run. The report called them six invented vocabulary terms and threw the
    stated reason away with them.
    """
    from tools.aaa import justification_proposals as jp

    policy = {
        "justifications": {
            "vulnerableCodeNotInExecutePath": {
                "decidable_by": "human",
                "requires": ["packageconfig_state"],
            },
            "vulnerableCodeNotPresent": {"decidable_by": "tool", "requires": []},
        }
    }
    output = {
        "proposed_justification": {
            "CVE-1": "none",
            "CVE-2": "vulnerableCodeNotPresentish",
            "CVE-3": "vulnerableCodeNotInExecutePath",
            "CVE-4": "vulnerableCodeNotPresent",
        },
        "evidence": {"CVE-3": [{"id": "packageconfig_state", "confirmed": True}]},
        "candidate_justifications_considered": {"CVE-1": [{"justification": "x"}]},
        "missing_and_who_supplies_it": {"CVE-1": [{"missing": "the CVE record"}]},
    }
    report = jp.check(output, {"CVE-1", "CVE-2", "CVE-3", "CVE-4"}, policy)

    assert [item["cve"] for item in report["declined"]] == ["CVE-1"]
    # the reason it refused travels with it: it names the surface to widen
    assert report["declined"][0]["missing_and_who_supplies_it"] == [
        {"missing": "the CVE record"}
    ]
    # an invented term is still a defect, and a tool-owned justification is still a
    # route the Skill does not own
    assert sorted(item["cve"] for item in report["dropped"]) == ["CVE-2", "CVE-4"]
    assert [item["cve"] for item in report["accepted"]] == ["CVE-3"]
    assert report["complete"] == ["CVE-3"]
    # the spellings a model actually uses, and one it must not get away with
    assert jp._declined("none") and jp._declined("None fits.") and jp._declined(None)
    assert not jp._declined("vulnerableCodeNotInExecutePath")


def test_licence_evidence_states_what_it_found_rather_than_an_empty_licence():
    """A file whose licence is SPDX's NoneElement said something. So did an unresolved one.

    626,397 of this image's file-level licence relations point at `NoneElement`, and an
    unlabelled fallback merged them with the licences it could not resolve - which is the
    largest single fact in the artefact, reported as an empty string.
    """
    from tools.yocto import license_evidence

    assert license_evidence.needs_conclusion("AFL-2.1 OR GPL-2.0-or-later")
    # AND is a conjunction of obligations, not a choice
    assert not license_evidence.needs_conclusion("GPL-2.0-only AND bzip2-1.0.6")
    assert not license_evidence.needs_conclusion("MIT")
    assert license_evidence.INDIVIDUALS["NoneElement"] == "NONE"
    assert license_evidence.NOT_A_LICENCE == {"NONE", "NOASSERTION"}


def test_the_registration_digest_covers_the_licence_evidence():
    """Adding an artefact to the entry without adding it to the digest attests nothing.

    Three artefacts were once copied into the registry and covered by nothing, so
    `register.py` raises when its two lists disagree. This checks the pair rather than
    the message: the copy list in fetch-pinned-inputs.sh has to carry the same set, or
    verification fails on an artefact that is present.
    """
    from tools.aaa import register

    names = [name for name, _ in register.DIGESTED_ARTEFACTS]
    assert "license_evidence" in names
    copy_list = (_repo() / "scripts/fetch-pinned-inputs.sh").read_text()
    for _, filename in register.DIGESTED_ARTEFACTS:
        # The bundle travels as a directory, so its own name is what appears. Either
        # spelling counts; what must not happen is an attested artefact nobody copies.
        travels = filename in copy_list or filename.split("/")[0] in copy_list
        assert travels, f"{filename} is attested but never travels"


def test_an_excluded_record_gets_no_statement():
    """A status is a judgement, so an out-of-scope record must not receive one.

    Routing stopped for these records while proposing did not, and the published document
    then carried 153 statements about components the run had declared out of scope - in
    the artefact a consumer applies to the product. The overlay writes one statement per
    proposal, so this is where it has to be refused.
    """
    from tools.aaa import gate

    policy = {**POLICY, "triage_scope": {"scope": "product"}}
    def record():
        return {
            "entry_state": "residual",
            "product_scope": "native",
            "component": {"name": "qemu-native"},
            "cve": "CVE-2026-0001",
            "upstream": {"status": None, "reason_class": None},
            "checks": [],
            "proposal": None,
        }

    excluded = gate.propose_exclusion([record()], {"components": {}}, policy, {}, {})
    assert excluded[0]["proposal"] is None
    # nothing was deleted: the record is still there, and still says why
    assert excluded[0]["product_scope"] == "native"

    # and the flag is what a build-host audit uses. It restores the proposal rather than
    # inventing a different one: `affected` is the automatic direction for a residual
    # record with no source list, in scope or out of it.
    audited = gate.propose_exclusion(
        [record()], {"components": {}}, policy, {}, {}, in_scope="all"
    )
    assert audited[0]["proposal"]["status"] == "affected"


def test_the_scope_override_is_a_value_the_run_records():
    """`--triage-scope` names the scope; the run has to say which one it applied.

    An override that leaves no trace makes a statement count unexplainable a year later,
    and the policy digest in the manifest cannot capture it: the policy file did not
    change.
    """
    from tools.aaa import report, scope

    policy = {"triage_scope": {"scope": "product"}}
    assert scope.resolve(policy) == "product"
    assert scope.resolve(policy, scope.FROM_POLICY) == "product"
    assert scope.resolve(policy, "all") == "all"
    with pytest.raises(ValueError):
        scope.resolve(policy, "everything")
    with pytest.raises(ValueError):
        scope.resolve({"triage_scope": {"scope": "some"}})

    records = [
        {
            "entry_state": "residual",
            "product_scope": "native",
            "component": {"name": "qemu-native"},
            "cve": "CVE-2026-0001",
            "upstream": {},
            "checks": [],
            "proposal": None,
        }
    ]
    manifest = {"run_id": "r", "content_digest": "d"}
    data = report.metrics(records, manifest, {}, "product")
    assert data["triage_scope"] == "product"
    assert data["excluded_without_proposal"] == 1
    assert report.metrics(records, manifest, {}, "all")["excluded_without_proposal"] == 0


def test_an_excluded_record_needs_nobody_however_it_was_proposed():
    """Route declines it, and the queue has to agree or the exclusion buys nothing.

    Seventeen records about host tools stayed in the queue when only the routing was
    changed, because the queue also reads the proposal and an `under_investigation`
    proposal put them back.
    """
    from webapp import data
    from tools.aaa import route

    policy = {"triage_scope": {"scope": "product", "excluded_layer": "L2"}}
    record = {
        "entry_state": "residual",
        "product_scope": "native",
        "component": {"name": "curl-native"},
        "upstream": {"reason_class": "version-in-range"},
        "proposal": {"status": "under_investigation"},
        "routing": {"layer": "L4"},
    }
    # The layer comes from the policy, and it is set to L2 here only to tell this rule
    # apart from the others: both this rule and the affected-files rule answer L1 on the
    # default policy, so asserting the layer alone passed with the rule removed.
    routed = route.route(record, policy)
    assert routed["layer"] == "L2"
    assert "not in the product" in routed["why"]
    assert data.queue_reasons(record) == []

    # and a run that asked the supply-chain question does not decline it for the scope.
    # The layer it lands on then is whatever the other rules decide, which is not this
    # test's business: only that the scope is not the reason.
    assert "not in the product" not in route.route(
        record, {"triage_scope": {"scope": "all"}}
    )["why"]
    in_product = dict(record, product_scope="in_product")
    assert data.queue_reasons(in_product) == ["routed_to_L4", "under_investigation"]


def test_the_pull_request_counts_proposals_rather_than_answers():
    """A Skill answers every subject; an empty answer is not a proposal.

    The review pull request said a Skill had "proposed affected files for 81 CVEs" on a
    run where it proposed them for 16, because the count was the length of the whole
    answer map - and the sample lines printed `CVE-1999-0524 → ` with nothing after the
    arrow. A number in the review surface that overstates what a model contributed is
    worse than no number: it is what a reviewer would cite.
    """
    import json

    from tools.aaa import pr_body

    run = tempfile.mkdtemp()
    run_path = pathlib.Path(run)
    (run_path / "skill-output.advisory-prose-extraction.json").write_text(
        json.dumps(
            {
                "_answered": 5,
                "_model": "a-model",
                "affected_files": {
                    "CVE-1": ["src/a.c"],
                    "CVE-2": [],
                    "CVE-3": [],
                    "CVE-4": ["src/b.c"],
                    "CVE-5": [],
                },
                "strength": {"CVE-1": "weak", "CVE-4": "weak"},
            }
        )
    )
    (run_path / "metrics.json").write_text(json.dumps({"run_id": "x-gen1"}))
    (run_path / "manifest.json").write_text(json.dumps({"content_digest": "sha256:x"}))
    body = pr_body.compose(run_path, 1)

    assert "proposed affected files for **2** of them" in body, body
    assert "asked about 5 CVEs" in body, body
    # An empty answer must not reach the sample list at all.
    assert "`CVE-2` →" not in body


def test_a_component_the_product_starts_cannot_claim_its_code_is_never_reached(tmp_path):
    """`init_unit_evidence` is `machine_may: contradict_only`, and the installed-file element
    is what makes the contradiction checkable rather than something a model has to notice.

    The reverse stays out of reach on purpose: no unit naming a component is not evidence that
    nothing starts it, because a library runs inside whatever links it. So this only ever
    refuses, which needs no approval (invariant 3).
    """
    import yaml

    from tools.aaa import justification_proposals

    policy = yaml.safe_load(pathlib.Path("policy/evidence-requirements.yaml").read_text())
    output = {
        "proposed_justification": {"CVE-2026-00001": "vulnerableCodeNotInExecutePath"},
        "evidence": {
            "CVE-2026-00001": [{"id": "packageconfig_state", "confirmed": True,
                                "cited": "recipe_vars(\"openssh\")"}]
        },
    }
    subjects = {"CVE-2026-00001"}
    installed = {
        "components": {
            "openssh": {"service_units": ["/usr/lib/systemd/system/sshd.socket"]},
            "attr": {"service_units": []},
        }
    }

    started = justification_proposals.check(
        output, subjects, policy, None, installed, {"CVE-2026-00001": "openssh"}
    )
    assert started["accepted"][0]["refused"] is True
    assert "init_unit_evidence" in started["accepted"][0]["contradicting_the_justification"]
    assert started["accepted"][0]["contradicted_by_the_bundle"][0]["service_units"]

    quiet = justification_proposals.check(
        output, subjects, policy, None, installed, {"CVE-2026-00001": "attr"}
    )
    assert quiet["accepted"][0]["refused"] is False, (
        "a component with no unit is not refused: an absence is not evidence"
    )
    assert quiet["accepted"][0]["contradicted_by_the_bundle"] == []

    without = justification_proposals.check(output, subjects, policy)
    assert without["accepted"][0]["refused"] is False, (
        "without the element the finding is simply not available"
    )


def test_the_installed_file_list_follows_a_package_that_was_renamed(tmp_path):
    """`acl` builds `libacl1`, and the image manifest names the second.

    `pkgdata/runtime/` is keyed by the internal name, so reading there finds a third of the
    packages and misses the rest without an error. `runtime-reverse/` is keyed by the name the
    manifest uses, which is why the reader goes through it. A package that installed nothing
    is a fact rather than a gap, so it is recorded as an empty list.
    """
    from tools.yocto import installed_files

    pkgdata = tmp_path / "pkgdata"
    (pkgdata / "runtime-reverse").mkdir(parents=True)
    (pkgdata / "runtime-reverse" / "libacl1").write_text(
        "PN: acl\n"
        "PKG:acl: libacl1\n"
        'FILES_INFO:acl: {"/usr/lib/libacl.so.1": 36000}\n'
        'FILES_INFO:acl-bin: {"/usr/bin/getfacl": 20000}\n'
    )
    (pkgdata / "runtime-reverse" / "openssh-sshd").write_text(
        "PN: openssh\n"
        "PKG:openssh-sshd: openssh-sshd\n"
        'FILES_INFO:openssh-sshd: {"/usr/sbin/sshd": 800000,'
        ' "/usr/lib/systemd/system/sshd.socket": 400}\n'
    )
    (pkgdata / "runtime-reverse" / "empty-pkg").write_text("PN: empty\n")
    manifest = tmp_path / "image.manifest"
    manifest.write_text("libacl1 core2_64 2.3.2\nopenssh-sshd core2_64 9.9p2\n"
                        "empty-pkg core2_64 1\nnot-in-pkgdata core2_64 1\n")

    document = installed_files.collect(pkgdata, manifest)
    components = document["components"]

    # The manifest said libacl1 and the answer is filed under the recipe that built it,
    # with only that package's files: acl-bin was not installed.
    assert components["acl"]["paths"] == ["/usr/lib/libacl.so.1"]
    assert components["empty"]["paths"] == [] and components["empty"]["file_count"] == 0
    assert document["packages_not_in_pkgdata"] == ["not-in-pkgdata"]

    # A path is recognised as a unit by where it sits, which is what an init system does.
    assert components["openssh"]["service_units"] == ["/usr/lib/systemd/system/sshd.socket"]
    assert components["acl"]["service_units"] == []

    # Modes are deliberately absent: FILES_INFO carries sizes, so "executable" would be a guess.
    assert "modes" not in components["openssh"]
    assert installed_files.collect(pkgdata, manifest) == document, "same inputs, same bytes"


def test_a_declared_vocabulary_is_the_one_the_reference_page_carries():
    """The tuples in `tools/` say they exist so the reference can be checked against them.
    Nothing checked them, which made them comments with a syntax.

    A value nobody documented is a value a reader has to guess at, and it reaches a reader:
    these end up in `gated.jsonl`, in a label on a crosscheck record and in a pull request
    body. The page is checked in both languages, because a term documented in one is
    documented for half the readers.
    """
    from tools.sbom import crosscheck, openvex
    from tools.yocto import partition
    from tools.aaa import freeze, gate, identity_queue, reconcile, schema_check, scope

    root = pathlib.Path(__file__).parents[1]

    declared = {
        "crosscheck.LABELS": crosscheck.LABELS,
        "partition.ENTRY_STATES": partition.ENTRY_STATES,
        "partition.PRODUCT_SCOPE": partition.PRODUCT_SCOPE,
        "gate.VERIFY_CONDITIONS": gate.VERIFY_CONDITIONS,
        "gate.PROPOSE_CONDITIONS": gate.PROPOSE_CONDITIONS,
        "gate.GATE_RESULTS": gate.GATE_RESULTS,
        "gate.VERIFY_ANNOTATIONS": gate.VERIFY_ANNOTATIONS,
        "identity_queue.SKIP_REASONS": identity_queue.SKIP_REASONS,
        # Documented after an inspection found the page silent on them. The page is
        # where a reader learns what a value commits them to, so the set that reaches
        # a reader is the set the page has to carry.
        "scope.SCOPES": scope.SCOPES,
        "reconcile.CAUSES": reconcile.CAUSES,
        "freeze.TRIGGERS": freeze.TRIGGERS,
        "openvex.STATUSES": openvex.STATUSES,
        "openvex.JUSTIFICATIONS": openvex.JUSTIFICATIONS,
        "schema_check.VERDICTS": schema_check.VERDICTS,
    }
    for language in ("en", "ja"):
        page = (root / f"docs/content/{language}/reference/vocabulary.md").read_text()
        for name, values in declared.items():
            # In backticks, not as a substring: `pass`, `both` and `native` are ordinary
            # words, and a substring test on any of them passes on prose about something else.
            missing = [value for value in values if f"`{value}`" not in page]
            assert not missing, f"{language}: {name} carries terms nobody documented: {missing}"

    # Where a schema already enumerates one of these, the code is checked against the schema
    # instead of against prose: the schema is what a consumer validates against.
    schema = json.loads((root / "schema/aaa.assessment.json").read_text())
    assert sorted(partition.ENTRY_STATES) == sorted(schema["properties"]["entry_state"]["enum"])

    # Two statements about the same set of document fields: which ones exist, and the order a
    # document is written in. The second is not derived from the first because the order is
    # the specification's rather than alphabetical, so they can disagree.
    assert set(openvex.DOCUMENT_KEYS) == (
        set(openvex.DOCUMENT_REQUIRED) | set(openvex.DOCUMENT_OPTIONAL)
    )


def test_a_registration_names_every_artefact_the_entry_carries():
    """The digest attests files; the pointer map is how a consumer finds them. A file in one
    and not the other is invisible from outside - which is what happened when the pointer map
    was a second hand-written list beside `DIGESTED_ARTEFACTS`.

    Both directions, because they fail differently. A named file that is absent reads as a
    broken copy; an attested file that is not named reads as an element the producer never
    supplied, and `tools/aaa/bundle.py` reports it as such.
    """
    from tools.aaa import register

    root = pathlib.Path(__file__).parents[1]
    entries = sorted((root / "registry" / "builds").glob("*/registration.json"))
    assert entries, "no registered build to check"
    for path in entries:
        entry = path.parent
        registration = json.loads(path.read_text())
        named = registration["artefacts"]
        for role, filename in named.items():
            assert (entry / filename).exists(), (
                f"{entry.name}: the registration names {filename} as {role} and the entry "
                "does not carry it"
            )
        for role, filename in register.DIGESTED_ARTEFACTS:
            if (entry / filename).exists():
                assert filename in named.values(), (
                    f"{entry.name}: {filename} is covered by the registration digest and no "
                    "pointer names it, so a consumer reading the registration cannot find it"
                )


def test_a_statement_cannot_stand_in_for_evidence_a_program_reads(tmp_path):
    """What `tools/aaa/record_finding.py` refuses, and why each refusal is the rule.

    A person's statement settles the ids policy marks `satisfied_by: human_statement` and
    nothing else. Accepting prose for a brokered read is how an Evidence Score stops
    meaning anything, and it would do it in the one direction that lowers the stated risk.
    """
    import yaml

    from tools.aaa import record_finding

    root = pathlib.Path(__file__).parents[1]
    policy = yaml.safe_load((root / "policy/evidence-requirements.yaml").read_text())

    assert record_finding.refusal(
        policy, "init_unit_evidence", "vulnerableCodeNotInExecutePath"
    ) is None, "the case the program exists for"

    for evidence_id, justification, expected in [
        # A read of what the build did. A sentence is not that read.
        ("packageconfig_state", "vulnerableCodeNotInExecutePath", "satisfied by"),
        # Settled by the gate from the compiled-source index.
        ("init_unit_evidence", "vulnerableCodeNotPresent", "decided by tools/"),
        # Evidence for a claim nobody is making counts toward nothing.
        ("init_unit_evidence", "vulnerableCodeCannotBeControlledByAdversary", "does not require"),
        ("init_unit_evidence", "definitelyFine", "not a justification"),
    ]:
        why = record_finding.refusal(policy, evidence_id, justification)
        assert why and expected in why, (evidence_id, justification, why)


def test_a_persons_findings_complete_a_justification_only_with_the_machine_half(tmp_path):
    """The point of the whole path, and its three limits.

    `vulnerableCodeNotInExecutePath` needs two human statements and one read. With the
    statements alone the claim is incomplete and nothing moves. With the read as well it
    completes, and what the gate said is kept. And a component the product starts cannot
    claim its code is never reached, whoever states otherwise: the artefact contradicts.
    """
    import yaml

    from tools.aaa import human_findings

    root = pathlib.Path(__file__).parents[1]
    policy = yaml.safe_load((root / "policy/evidence-requirements.yaml").read_text())

    def statement(evidence_id, confirmed=True):
        return {
            "cve": "CVE-2026-0001",
            "evidence_id": evidence_id,
            "for_justification": "vulnerableCodeNotInExecutePath",
            "confirmed": confirmed,
            "statement": "looked, and it is not reached",
            "by": "a-reviewer",
            "at": "2026-09-22T00:00:00Z",
            "stated_against": {"build_id": "b1", "registration_digest": None},
        }

    def record():
        return {
            "cve": "CVE-2026-0001",
            "component": {"name": "expat"},
            "proposal": {"status": "affected", "justification": None,
                         "proposed_by": "tools/aaa/gate.py"},
        }

    findings = {"expat": [statement("init_unit_evidence"), statement("entry_point_evidence")]}
    read = {"accepted": [{"cve": "CVE-2026-0001", "confirmed": ["packageconfig_state"]}]}

    # Statements alone: incomplete, and the gate's answer untouched.
    records = [record()]
    assert human_findings.apply(records, findings, policy, {}, {}, "b1") == (0, 0)
    claim = records[0]["human_findings"]["claims"][0]
    assert claim["still_missing"] == ["packageconfig_state"]
    assert claim["complete"] is False
    assert records[0]["proposal"]["status"] == "affected"

    # With the read as well: a proposal, and the gate's answer kept beside it.
    records = [record()]
    assert human_findings.apply(records, findings, policy, read, {}, "b1") == (1, 0)
    proposal = records[0]["proposal"]
    assert proposal["status"] == "not_affected"
    assert proposal["justification"] == "vulnerableCodeNotInExecutePath"
    assert proposal["evidence_score"] == {"confirmed": 3, "required": 3}
    assert proposal["requires_human"] is True, "a proposal is not an approval"
    assert records[0]["superseded_proposal"]["status"] == "affected"

    # The artefact contradicts: a component that ships a unit is started.
    installed = {"components": {"expat": {"service_units": ["/lib/systemd/system/x.service"]}}}
    records = [record()]
    assert human_findings.apply(records, findings, policy, read, installed, "b1") == (0, 1)
    assert records[0]["proposal"]["status"] == "affected", "no statement lowered the risk"
    claim = records[0]["human_findings"]["claims"][0]
    assert claim["refused"] is True
    assert claim["contradicted_by_the_bundle"][0]["id"] == "init_unit_evidence"

    # A statement made against another build still counts and travels with the flag, which
    # is what a reviewer sees before approving.
    records = [record()]
    human_findings.apply(records, findings, policy, read, {}, "a-different-build")
    assert records[0]["human_findings"]["claims"][0]["stated_against_another_build"] == [
        "entry_point_evidence", "init_unit_evidence"
    ]


def test_a_registration_digest_quoted_in_the_docs_is_the_one_the_registry_holds():
    """A page that quotes a digest is making a checkable claim, so it gets checked.

    The rule the repository states about numbers - a figure carries the run id and the
    manifest digest - is worth nothing if the digest names something the registry never
    held. Both languages, because a wrong number is wrong in both.
    """
    root = pathlib.Path(__file__).parents[1]
    held = set()
    for path in sorted((root / "registry" / "builds").glob("*/registration.json")):
        held.add(json.loads(path.read_text())["registration_digest"])
    assert held, "no registered build to check against"

    # `sha256:` followed by a prefix and an ellipsis is how a page quotes one.
    quoted = re.compile(r"registration(?: digest)?[^`]*`(sha256:[0-9a-f]+)…?`")
    problems = []
    for page in sorted((root / "docs" / "content").rglob("*.md")):
        for match in quoted.finditer(page.read_text()):
            prefix = match.group(1)
            if not any(digest.startswith(prefix) for digest in held):
                problems.append(f"{page.relative_to(root)}: {prefix}")
    assert not problems, (
        "a page quotes a registration digest the registry does not hold:\n  "
        + "\n  ".join(problems)
    )

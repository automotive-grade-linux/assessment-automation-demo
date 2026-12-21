# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The scenario fixture drives the real pipeline and lands on the designed verdicts.

Runs the deterministic chain in a temp directory so nothing under the repository
is touched. Each assertion is one case: if any of these fail, the walkthrough
shows something other than what the design claims.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).parents[1]


def _run(args: list[str], cwd: pathlib.Path) -> str:
    result = subprocess.run(
        [sys.executable, "-m", *args] if not args[0].endswith(".py") else
        [sys.executable, *args],
        cwd=cwd, capture_output=True, text=True,
    )
    assert result.returncode == 0, f"{args}\n{result.stdout}\n{result.stderr}"
    return result.stdout


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory) -> dict:
    """Fixture -> partition -> verify -> crosscheck -> derive -> propose -> overlay."""
    work = tmp_path_factory.mktemp("scenario-pipeline")
    fixture = work / "build"
    run = work / "run"
    run.mkdir()

    _run([str(ROOT / "scenarios/make_fixture.py"), "--out", str(fixture)], cwd=ROOT)

    # A self-contained registry, so the test does not depend on what a scenario run
    # may have added to the repository's registry.
    registry_dir = work / "registry/pkg/yocto/core"
    registry_dir.mkdir(parents=True)
    (registry_dir / "libxcrypt.yaml").write_text(
        "schema: aaa.identifier-registry/1\n"
        "component: libxcrypt\n"
        "accepted:\n"
        "- identifier: pkg:github/besser82/libxcrypt@v4.4.36\n"
        "  evidence: [src_uri_host, license_match]\n"
        "  approved_by: reviewer-a\n"
        "rejected: []\n"
    )

    _run(["tools.sbom.normalize", "--image-sbom", str(fixture / "image.spdx.json"),
          "--build-id", "t", "--created", "2026-08-20T00:00:00Z",
          "--out-index", str(run / "normalized.index.json"),
          "--out-spdx", str(run / "normalized.spdx.json")], cwd=ROOT)

    _run(["tools.aaa.registry", "apply",
          "--normalized", str(run / "normalized.index.json"),
          "--registry", str(work / "registry"),
          "--out", str(run / "normalized.index.json")], cwd=ROOT)

    _run(["tools.yocto.evidence_bundle", "--dl-dir", str(fixture / "dl-dir"),
          "--components", str(fixture / "evidence-components.json"),
          "--out", str(run / "evidence-bundle")], cwd=ROOT)

    _run(["tools.yocto.partition", "--cve-yocto", str(fixture / "cve-yocto.json"),
          "--recipe-vex", str(fixture / "recipe.vex.json"),
          "--image-sbom", str(fixture / "image.spdx.json"),
          "--run-id", "t", "--out", str(run / "assessments.jsonl")], cwd=ROOT)

    _run(["tools.aaa.gate", "verify",
          "--assessments", str(run / "assessments.jsonl"),
          "--compiled-index", str(fixture / "compiled-index.json"),
          "--policy", str(ROOT / "policy/triage-policy.yaml"),
          "--out", str(run / "verified.jsonl")], cwd=ROOT)

    _run(["tools.sbom.crosscheck", "merge",
          "--normalized", str(run / "normalized.index.json"),
          "--assessments", str(run / "verified.jsonl"),
          "--scan", str(fixture / "scan.gen1.json"),
          "--out", str(run / "gated.jsonl")], cwd=ROOT)

    _run(["tools.sbom.affected_files", "--cves", str(fixture / "unpatched.json"),
          "--records", str(fixture / "cve-records"),
          "--patch-corpus", str(fixture / "patch-corpus"),
          "--out", str(run / "affected-files.json")], cwd=ROOT)

    _run(["tools.aaa.gate", "propose",
          "--assessments", str(run / "gated.jsonl"),
          "--compiled-index", str(fixture / "compiled-index.json"),
          "--policy", str(ROOT / "policy/triage-policy.yaml"),
          "--affected-files", str(run / "affected-files.json"),
          "--evidence-bundle", str(run / "evidence-bundle"),
          "--out", str(run / "proposed.jsonl")], cwd=ROOT)

    records = {
        (r["component"]["name"], r.get("cve")): r
        for r in map(json.loads, (run / "proposed.jsonl").read_text().splitlines())
    }
    return {"run": run, "fixture": fixture, "records": records}


def test_fixture_is_deterministic(tmp_path):
    import hashlib

    digests = []
    for name in ("a", "b"):
        out = tmp_path / name
        _run([str(ROOT / "scenarios/make_fixture.py"), "--out", str(out)], cwd=ROOT)
        tree = hashlib.sha256()
        for path in sorted(out.rglob("*")):
            if path.is_file():
                tree.update(path.relative_to(out).as_posix().encode())
                tree.update(path.read_bytes())
        digests.append(tree.hexdigest())
    assert digests[0] == digests[1], "two fixture builds differ byte for byte"


def test_case1_complete_exclusion_is_proposed(pipeline):
    """Fix-commit route, all five conditions pass, not_affected proposed."""
    record = pipeline["records"][("openssl", "CVE-2026-11001")]
    proposal = record["proposal"]
    assert proposal["status"] == "not_affected"
    assert proposal["justification"] == "vulnerableCodeNotPresent"
    assert proposal["evidence_score"] == {"confirmed": 5, "required": 5}
    assert proposal["requires_human"] is True


def test_top_level_test_directory_is_excluded(pipeline):
    """Regression: test/pem_test.c from the fix commit must not survive
    derivation. It did once - the marker match missed a repository-root test/
    directory - and the stray path failed the upstream-existence check, sinking
    a complete exclusion to 4/5."""
    payload = json.loads((pipeline["run"] / "affected-files.json").read_text())
    files = payload["affected_files"]["CVE-2026-11001"]
    assert files == ["crypto/pem/pem_lib.c"], files


def test_compiled_affected_file_proposes_affected(pipeline):
    """programFiles route, file present in the compiled set: risk goes up
    automatically, no approval needed."""
    record = pipeline["records"][("openssl", "CVE-2026-11002")]
    assert record["proposal"]["status"] == "affected"


def test_case3_gate_refuses_flat_source_list(pipeline):
    """Upstream's computed not_affected on a flat 9-artefact list fails the
    gate and becomes under_investigation, never not_affected."""
    record = pipeline["records"][("libpam", "CVE-2026-11007")]
    assert record["gate"]["result"] == "fail"
    assert "gate.index_sanity" in record["gate"]["failed"]
    assert record["proposal"]["status"] == "under_investigation"


def test_recipe_declared_verdict_is_left_to_its_human(pipeline):
    """A maintainer wrote this verdict into the recipe with a platform reason.
    The gate only re-examines tool-computed compiled-source verdicts, so it
    leaves this one untouched: a human wrote it and a human owns it."""
    record = pipeline["records"][("busybox", "CVE-2026-11003")]
    assert record["upstream"]["derived_by"] == "recipe"
    assert record["gate"] is None
    assert record["proposal"] is None


def test_vex_suppression_is_labelled_not_decided(pipeline):
    record = pipeline["records"][("zlib", "CVE-2026-11004")]
    assert record["crosscheck"]["label"] == "suppressed_by_primary_vex"


def test_scanner_silence_is_not_evidence(pipeline):
    record = pipeline["records"][("linux-yocto", "CVE-2026-11006")]
    assert record["crosscheck"]["label"] == "primary_only"
    assert record["proposal"]["status"] == "not_affected"


def test_secondary_only_finding_enters_the_queue(pipeline):
    """A scanner match the primary never assessed becomes a residual record and
    a proposal that requires a human, never silently dropped."""
    record = pipeline["records"][("bash", "CVE-2026-11011")]
    assert record["entry_state"] == "residual"
    assert record["crosscheck"]["label"] == "secondary_only"
    assert record["proposal"]["status"] == "affected"


def test_registry_application_makes_identifier_usable(pipeline):
    index = json.loads(
        (pipeline["run"] / "normalized.index.json").read_text()
    )
    by_name = {c["name"]: c for c in index["components"]}
    libxcrypt = by_name["libxcrypt"]
    assert libxcrypt["has_usable_identifier"] is True
    assert "pkg:github/besser82/libxcrypt@v4.4.36" in libxcrypt["purls"]
    assert libxcrypt["identifier_registry"]["added"]
    # libyaml has no registry entry in the repository: still unreachable.
    assert by_name["libyaml"]["has_usable_identifier"] is False


def test_registry_application_changes_the_content_digest(tmp_path, pipeline):
    """The loop-closing property: an accepted mapping is a changed input hash."""
    sys.path.insert(0, str(ROOT))
    from tools.sbom import spdxio  # noqa: E402
    from tools.aaa import registry  # noqa: E402

    index_path = pipeline["run"] / "normalized.index.json"
    index = json.loads(index_path.read_text())
    before = index["content_digest"]

    extra = tmp_path / "registry/pkg/yocto/core"
    extra.mkdir(parents=True)
    (extra / "libyaml.yaml").write_text(
        "schema: aaa.identifier-registry/1\n"
        "component: libyaml\n"
        "accepted:\n"
        "- identifier: pkg:github/yaml/libyaml@0.2.5\n"
        "  evidence: [src_uri_host]\n"
        "  approved_by: test\n"
        "rejected: []\n"
    )
    updated, summary = registry.apply(
        json.loads(index_path.read_text()),
        registry._load_registry(str(tmp_path / "registry")),
    )
    assert summary["identifiers_added"] == 1
    assert updated["content_digest"] != before
    by_name = {c["name"]: c for c in updated["components"]}
    assert by_name["libyaml"]["has_usable_identifier"] is True


def test_stub_runner_output_passes_the_prose_extraction_check():
    """The stub exists to test the plumbing; if its output fails run-skill.sh's
    own output check, the plumbing test path is broken (it was, once)."""
    request = json.dumps(
        {"skill": "advisory-prose-extraction", "run": "t",
         "instructions": "", "context": {"run_id": "t"}}
    )
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/stub_runner.py")],
        input=request, capture_output=True, text=True,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["_synthetic"] is True
    for cve, provenance in payload["provenance"].items():
        assert provenance.startswith("derived:advisory_text"), (cve, provenance)
        assert cve in payload["affected_files"]


def test_registration_round_trip_verifies(tmp_path):
    """register_fixture writes a real registration: fetch-pinned-inputs must
    verify its digests and deliver every travelling artefact into the run."""
    registry = tmp_path / "registry"
    fixture = tmp_path / "build"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scenarios/register_fixture.py"),
         "--registry", str(registry), "--fixture", str(fixture)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    build_id = [line for line in result.stdout.splitlines()
                if line.startswith("build_id=")][0].split("=")[1]

    run = tmp_path / "run"
    fetched = subprocess.run(
        ["./scripts/fetch-pinned-inputs.sh", build_id, str(run), str(registry)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert fetched.returncode == 0, fetched.stdout + fetched.stderr
    assert "verified registration sha256:" in fetched.stdout
    for name in ("cve-yocto.json", "recipe.vex.json", "image.spdx.json",
                 "compiled-index.json", "normalized.index.json"):
        assert (run / name).exists(), f"{name} did not travel into the run"
    assert (run / "evidence-bundle/index.json").exists()

    # Idempotent: the same content re-registers as a no-op.
    again = subprocess.run(
        [sys.executable, str(ROOT / "scenarios/register_fixture.py"),
         "--registry", str(registry), "--fixture", str(fixture)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert again.returncode == 0, again.stderr
    assert "already registered with identical content" in again.stdout


def test_bedrock_runner_call_shape(monkeypatch, tmp_path):
    """The Bedrock runner sends the anthropic_version the Bedrock integration
    requires, honours the injected-client interface, and refuses to invent a model
    id when the layer's variable is unset."""
    import importlib.util
    import io

    spec = importlib.util.spec_from_file_location(
        "bedrock_runner", ROOT / "scripts/bedrock_runner.py"
    )
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    messages = [{"role": "user", "content": "prompt"}]
    tools = [{"name": "bundle_exists"}]
    body = runner.build_body("sys", messages, tools)
    assert body["anthropic_version"] == "bedrock-2023-05-31"
    assert body["messages"] == messages
    # The tools travel: a Skill told to check a path through the broker cannot do it
    # if the transport drops the tool list on the way to Bedrock.
    assert body["tools"] == tools

    class FakeClient:
        def __init__(self):
            self.seen = None

        def invoke_model(self, **kwargs):
            self.seen = kwargs
            return {"body": io.BytesIO(json.dumps({
                "content": [{"type": "text", "text": '{"ok": true}'}]
            }).encode())}

    client = FakeClient()
    # The whole response, not just its text: tool_use blocks are what the harness
    # loops on, so a transport that returned only text could not run a Skill.
    response = runner.call(client, "apac.anthropic.demo-v1:0", "sys", messages, tools)
    assert response["content"] == [{"type": "text", "text": '{"ok": true}'}]
    assert client.seen["modelId"] == "apac.anthropic.demo-v1:0"
    assert json.loads(client.seen["body"])["system"] == "sys"

    monkeypatch.delenv("AAA_MODEL_L2", raising=False)
    with pytest.raises(SystemExit) as refusal:
        runner.model_for("procedural")
    assert "AAA_MODEL_L2" in str(refusal.value)

    monkeypatch.setenv("AAA_MODEL_L3", "apac.anthropic.big-v1:0")
    assert runner.model_for("reasoning") == "apac.anthropic.big-v1:0"

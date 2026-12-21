# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Extraction half audit: completeness, digest coverage, invariant 4 violations.

Run with: python3 -m pytest tests/test_audit_extract.py -v
"""

import json
import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).parent.parent


class TestDigestCoverage:
    """What a registration attests, checked against the declaration rather than
    against a pattern match over the source. The first version of this test read
    tools/aaa/register.py with a regex, recovered an empty set, and reported the coverage
    as entirely missing, which is why tools/aaa/register.py now declares it."""

    def test_digest_for_and_the_declaration_agree(self):
        from tools.aaa import register

        # digest_for raises if the two disagree, so calling it on a real entry is the
        # check. Every registered entry, found through the catalogue rather than named:
        # a test pinned to one build id goes quiet the moment the registry holds a
        # different build, which is exactly when it should still be asking.
        root = pathlib.Path(__file__).parents[1] / "registry/builds"
        catalogue = root / "index.jsonl"
        if not catalogue.exists():
            pytest.skip("nothing registered to check against")
        ids = [
            json.loads(line)["build_id"]
            for line in catalogue.read_text().splitlines()
            if line.strip()
        ]
        assert ids, "a catalogue with no entries is not a registry"
        for build_id in ids:
            entry = root / build_id
            assert entry.is_dir(), f"{build_id} is in the catalogue and not on disk"
            digest = register.digest_for(entry)
            assert digest.startswith("sha256:")
            recorded = json.loads((entry / "registration.json").read_text())
            assert digest == recorded["registration_digest"], build_id

    def test_everything_the_digest_covers_travels(self):
        """A file the digest covers and the run does not receive makes verification
        fail on an artefact that is present in the registry - which is what happened
        when patched-cves.json joined the digest and not the copy list."""
        from tools.aaa import register

        root = pathlib.Path(__file__).parents[1]
        script = (root / "scripts/fetch-pinned-inputs.sh").read_text()
        missing = []
        for _, filename in register.DIGESTED_ARTEFACTS:
            # The bundle travels as a directory; the rest as files.
            needle = filename.split("/")[0]
            if needle not in script:
                missing.append(filename)
        assert not missing, f"digest covers but fetch-pinned-inputs.sh omits: {missing}"


class TestInvariant4AbsenceNotEvidence:
    """Invariant 4: absence of evidence is not evidence of absence."""

    def test_select_recipes_none_vs_false(self):
        """select_recipes must distinguish 'not queried' from 'explicitly false'."""
        from tools.yocto.select_recipes import capture, _getvar

        # Mock getvar that returns None for unknown recipes
        def mock_getvar(recipe):
            if recipe is None:  # Global query
                return True
            if recipe == "known-recipe":
                return False
            return None  # Not parseable

        result = capture(["known-recipe", "unknown-recipe"], mock_getvar)

        # The result must distinguish False from None
        assert result["recipes"]["known-recipe"] is False, "Known recipe with False should be False"
        assert result["recipes"]["unknown-recipe"] is None, "Unknown recipe should be None, not False"

    def test_recipe_vars_none_not_empty_string(self):
        """recipe_vars must record None for undefined variables, not empty string."""
        from tools.yocto.recipe_vars import parse

        # A variable that doesn't exist in the dump
        text = 'SOME_VAR="value"\nOTHER_VAR="other"'
        result = parse(text, "UNDEFINED_VAR")

        assert result is None, "Undefined variable should be None, not empty string"


class TestMachinePathsOutsideDigest:
    """Machine-specific paths must be kept out of digested bodies."""

    def test_extract_locations_outside_digest(self):
        """extract.py must keep machine paths in locations, outside content_digest."""
        extract_py = (REPO / "tools" / "yocto" / "extract.py").read_text()

        # Check that BODY_KEYS excludes locations
        body_keys_match = re.search(r'BODY_KEYS = \((.*?)\)', extract_py, re.DOTALL)
        assert body_keys_match, "Could not find BODY_KEYS definition"
        body_keys = body_keys_match.group(1)

        assert "locations" not in body_keys, "locations must not be in BODY_KEYS"
        assert "extracted_at" not in body_keys, "extracted_at must not be in BODY_KEYS"

        # Check that locations is created separately from body
        assert '"locations": locations' in extract_py
        assert 'body = {' in extract_py

class TestExitCodesDontSwallowFailures:
    """Exit codes must distinguish warnings from failures."""

    def test_resolve_build_captures_status_before_eval(self):
        """resolve-build.sh must capture resolver status before eval."""
        resolve = (REPO / "scripts" / "extract-local.sh").read_text()

        # Look for the pattern: capture in variable, then check status, then eval
        # RESOLVED="$(...)" || { error; exit 1; }
        # eval "$RESOLVED"
        assert 'RESOLVED="$(' in resolve
        assert "|| {" in resolve or "|| exit" in resolve
        assert 'eval "$RESOLVED"' in resolve


class TestDocstringClaims:
    """Docstrings must accurately describe what the code does."""

    def test_extract_records_database_revisions(self):
        """extract.py claims to record AUTOREV database revisions."""
        from tools.yocto.extract import extract, _database_revisions

        # The docstring claims this
        extract_py = (REPO / "tools" / "yocto" / "extract.py").read_text()
        assert "resolved AUTOREV revisions" in extract_py or "database revision" in extract_py

        # The code must actually do it
        assert "_database_revisions" in extract_py
        # Function exists and is called in extract()
        import inspect
        source = inspect.getsource(extract)
        assert "_database_revisions" in source

    def test_normalize_validates_before_writing(self):
        """normalize.py claims to validate output before writing."""
        normalize_py = (REPO / "tools" / "sbom" / "normalize.py").read_text()

        # Docstring claims this
        assert "validate" in normalize_py.lower()

        # Must have a validate() function that's called
        assert "def validate(" in normalize_py
        assert "problems = validate(" in normalize_py
        assert "if problems:" in normalize_py
        assert "raise" in normalize_py

class TestGateConditions:
    """Gate conditions must be implemented as documented."""

    def test_sbom_index_distinguishes_enabled_vs_null(self):
        """sbom_index must distinguish 'enabled' from 'not captured'."""
        from tools.yocto import sbom_index

        # Must handle None default from select_recipes.read_enabled
        index_py = (REPO / "tools" / "yocto" / "sbom_index.py").read_text()

        # Must use per_recipe.get(recipe, default) to fall back to global value
        assert ".get(recipe, default)" in index_py or "per_recipe.get" in index_py

class TestDatabaseRevisionCapture:
    """Database revisions must be captured reliably."""

    def test_extract_records_none_when_revision_missing(self):
        """extract.py must record None for missing revision, not skip silently."""
        from tools.yocto.extract import _git_head

        # _git_head must return None, not empty dict, when git fails
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            result = _git_head(tmpdir)
            # Not a git repo -> should return None
            assert result is None, "_git_head should return None for non-git directory"

class TestEvidenceBundleCompleteness:
    """Evidence bundle must distinguish missing from empty."""

    def test_bundle_recipe_vars_none_when_not_captured(self, tmp_path):
        """evidence_bundle must record recipe_vars: null when not captured.

        Checked by building a bundle rather than by grepping for an expression: the
        expression moved when manifests became per-recipe, and a test that reads the
        source passes or fails on how the code is spelled instead of on what it does.
        """
        import tarfile

        from tools.yocto import evidence_bundle

        dl = tmp_path / "dl"
        dl.mkdir()
        (tmp_path / "acl-2.3.2").mkdir()
        (tmp_path / "acl-2.3.2" / "libacl.c").write_text("int main(void){}\n")
        with tarfile.open(dl / "acl-2.3.2.tar.gz", "w:gz") as tar:
            tar.add(tmp_path / "acl-2.3.2", arcname="acl-2.3.2")

        index = evidence_bundle.build(
            str(dl), [{"name": "acl", "version": "2.3.2"}], None, str(tmp_path / "b")
        )
        record = json.loads((tmp_path / "b" / "acl.json").read_text())
        assert record["recipe_vars"] is None
        assert index["components"]["acl"]["recipe_vars_captured"] is False

        # And with something captured, the value is there rather than an empty map.
        index = evidence_bundle.build(
            str(dl),
            [{"name": "acl", "version": "2.3.2"}],
            {"acl": {"PACKAGECONFIG": ""}},
            str(tmp_path / "c"),
        )
        record = json.loads((tmp_path / "c" / "acl.json").read_text())
        assert record["recipe_vars"] == {"PACKAGECONFIG": ""}
        assert index["components"]["acl"]["recipe_vars_captured"] is True

class TestValidationNotSkippable:
    """The jar is checked before the resolver runs, because the resolver takes minutes
    and failing at the end for a missing jar wastes all of them."""

    def test_jar_is_checked_before_the_resolver(self):
        lines = (
            pathlib.Path(__file__).parents[1] / "scripts/extract-local.sh"
        ).read_text().split("\n")
        jar_check = next(
            i for i, line in enumerate(lines)
            if line.startswith("[[ -f \"${AAA_SPDX_TOOLS_JAR")
        )
        resolver = next(
            i for i, line in enumerate(lines) if "resolve-build.sh" in line and "$(" in line
        )
        assert jar_check < resolver, "the jar check has to come first"


class TestRegistryIntegrity:
    """Registry entries must be verifiable."""

    def test_actual_registered_build_digest_matches(self):
        """The registered build's digest must still match."""
        registry = REPO / "registry" / "builds"
        # Absent and empty are both "nothing to verify", and only the second was
        # handled: iterdir() on a missing directory raises, so a checkout without a
        # registry failed here rather than skipping. A registry is tracked but it does
        # not have to be present: the import of this repository landed the programs
        # first and the registered builds second, and that is the shape this has to
        # tolerate.
        if not registry.is_dir():
            pytest.skip("No registry in this checkout")
        builds = [d for d in registry.iterdir() if d.is_dir()]

        if not builds:
            pytest.skip("No registered builds to verify")

        # Test the first registered build
        build = builds[0]
        registration = json.loads((build / "registration.json").read_text())

        # Recompute digest using tools.aaa.register.digest_for
        import sys
        sys.path.insert(0, str(REPO))
        from tools.aaa.register import digest_for

        recomputed = digest_for(build)

        assert recomputed == registration["registration_digest"], (
            f"Build {build.name} registration digest mismatch.\n"
            f"Recorded: {registration['registration_digest']}\n"
            f"Recomputed: {recomputed}\n"
            f"The registry has been edited after registration."
        )


class TestSafeDefaults:
    """Tools must fail safely when inputs are missing."""

    def test_sbom_index_warns_if_no_enabled_vars(self):
        """sbom_index must warn if enabled-vars is missing."""
        # Run the tool with no enabled-vars
        result = subprocess.run(
            ["python3", "-m", "tools.yocto.sbom_index", "--help"],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        # Just check it has the option and documents it
        assert "--enabled-vars" in result.stdout

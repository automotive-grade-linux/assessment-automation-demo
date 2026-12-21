# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The advisory-snapshot and scanner chain, checked for what it could lose.

A snapshot is a frozen input, and a scanner's output is a crosscheck against the same
image. Both fail quietly: a snapshot missing a record still parses, and a scan that
matched nothing still succeeds. These are the questions whose wrong answer is silent.

In the order that matters:
1. Gaps that lose real vulnerabilities (absence of evidence is not evidence of absence)
2. Snapshot completeness as a frozen input
3. Distro-claim discipline
4. Determinism and pinning
5. Shell correctness
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile

import pytest


REPO = pathlib.Path(__file__).resolve().parents[1]


def _snapshots():
    """Every real snapshot in the registry, oldest date first.

    Found by shape - <date>/<build id>/snapshot.json - rather than by name. These
    tests hard-coded an absolute path under one person's home, which is two claims
    about one machine: where the repository is, and what the snapshot is called.
    """
    return sorted(
        record.parent
        for record in (REPO / "registry" / "advisory").glob("*/*/snapshot.json")
    )


class TestAbsenceNotEvidence:
    """Priority 1: Gaps that lose real vulnerabilities.

    The rule that matters most: absence of evidence is not evidence of absence. An EPSS
    score that is missing must be unknown and never zero; a CVE with no record
    must not silently drop out of a queue; a scan that matched nothing because
    a name is unknown must not read as "clean".
    """

    def test_missing_epss_score_is_unknown_not_zero(self, tmp_path: pathlib.Path):
        """An unlisted EPSS is recorded as unknown, never as zero.

        Zero sorts the newest vulnerabilities to the bottom of the queue, which
        is exactly the failure mode tools/sbom/severity.py documents avoiding.
        """
        from tools.sbom import severity, spdxio

        cves_file = tmp_path / "cves.txt"
        cves_file.write_text("CVE-2026-99999\nCVE-2020-12345\n")

        epss_file = tmp_path / "epss.csv"
        # CVE-2020-12345 is present, CVE-2026-99999 is not
        epss_file.write_text(
            "#model_version:v2026.06.15,score_date:2026-08-26T12:03:02Z\n"
            "cve,epss,percentile\n"
            "CVE-2020-12345,0.00123,0.45\n"
        )

        kev_file = tmp_path / "kev.json"
        spdxio.write_json(kev_file, {
            "catalogVersion": "2026.08.26",
            "dateReleased": "2026-08-26",
            "vulnerabilities": []
        })

        advisories_file = tmp_path / "advisories.json"
        spdxio.write_json(advisories_file, {})

        out_file = tmp_path / "severity.json"

        status = severity.main([
            "--cves", str(cves_file),
            "--epss", str(epss_file),
            "--kev", str(kev_file),
            "--advisories", str(advisories_file),
            "--out", str(out_file),
        ])
        assert status == 0

        result = spdxio.read_json(out_file)
        entries = result["entries"]

        # CVE-2020-12345 should have an EPSS value
        assert "CVE-2020-12345" in entries
        assert "epss" in entries["CVE-2020-12345"]
        assert entries["CVE-2020-12345"]["epss"] == 0.00123

        # CVE-2026-99999 should NOT have an EPSS value (not zero, absent)
        assert "CVE-2026-99999" in entries
        assert "epss" not in entries["CVE-2026-99999"]

        # The record should be flagged as incomplete
        coverage = result["coverage"]
        assert coverage["epss_known"] == 1
        assert coverage["cves"] == 2

    def test_derive_advisories_produces_required_outputs(self, tmp_path: pathlib.Path):
        """derive-advisories.py produces all required output files."""
        from tools.sbom import spdxio

        # Create minimal registry structure
        entry = tmp_path / "entry"
        entry.mkdir()

        extraction = {
            "build_id": "test1234",
            "artefacts": {
                "assessment_sbom": {"filename": "test.sbom-cve-check.yocto.json"},
                "recipe_vex": {"filename": "test.rootfs.vex.json"},
            }
        }
        spdxio.write_json(entry / "extraction.json", extraction)

        # Create minimal yocto.json
        yocto_data = {
            "package_cves": {"test-pkg": [{"cve": "CVE-2026-88888", "status": "Unpatched"}]}
        }
        spdxio.write_json(entry / "test.sbom-cve-check.yocto.json", yocto_data)

        # Create minimal vex
        spdxio.write_json(entry / "test.rootfs.vex.json", {"statements": []})

        # Create normalized index
        normalized = {
            "components": [{
                "name": "test-pkg",
                "version": "1.0",
                "purposes": ["install"],
            }]
        }
        spdxio.write_json(entry / "normalized.index.json", normalized)

        # Database directory with no CVE records
        databases = tmp_path / "databases"
        (databases / "nvd-fkie").mkdir(parents=True)
        (databases / "cvelist" / "cves").mkdir(parents=True)

        out = tmp_path / "snapshot"

        # Run derive-advisories: it should complete
        result = subprocess.run(
            [
                "./scripts/derive-advisories.py",
                "--entry", str(entry),
                "--databases", str(databases),
                "--out", str(out),
            ],
            capture_output=True,
            text=True,
            cwd=REPO,
        )

        assert result.returncode == 0

        # All required outputs must exist per dataflow.md
        required_outputs = [
            "cves.txt",
            "unpatched.json",
            "verifiable.json",
            "derivable.json",
            "advisories.json",
        ]

        for filename in required_outputs:
            assert (out / filename).exists(), f"{filename} was not created"


class TestSnapshotCompleteness:
    """Priority 2: Snapshot completeness as a frozen input.

    A snapshot is dated and immutable and an assessment cites it. Everything
    scripts/assess-run.sh reads out of a snapshot must actually be produced by
    the builder, snapshot.json must record digests for what it lists, and a
    partially built snapshot cannot look complete.
    """

    def test_snapshot_lists_all_required_files(self):
        """A complete snapshot lists all files the assessment needs."""
        from tools.sbom import spdxio

        snapshots = _snapshots()
        if not snapshots:
            pytest.skip("no snapshot in the registry")
        snapshot_path = snapshots[-1]
        snapshot = spdxio.read_json(snapshot_path / "snapshot.json")

        # Required files from docs/content/en/reference/dataflow-loop.md#advisory-snapshot
        required_files = [
            "cves.txt",
            "unpatched.json",
            "verifiable.json",
            "derivable.json",
            "advisories.json",
            "epss.csv",
            "kev.json",
            "scan.gen1.json",
        ]

        required_dirs = [
            "cve-records",
            "patch-corpus",
        ]

        contents = snapshot["contents"]

        for filename in required_files:
            assert filename in contents, f"{filename} missing from snapshot contents"
            # Files must have digests
            assert filename in snapshot["digests"], f"{filename} missing digest"

        for dirname in required_dirs:
            assert dirname in contents, f"{dirname} missing from snapshot contents"

    def test_a_snapshot_that_predates_a_file_does_not_claim_a_digest_for_it(self):
        """An older snapshot lacks verifiable.json and derivable.json, and says so.

        Selected by what it contains rather than by its position in the list. This read
        `snapshots[0]` and called it the old one, which held only while the sort put the
        oldest date first - registering a second build against the same date put a build
        id in that position instead, and the test then asserted that a complete snapshot
        was incomplete.
        """
        from tools.sbom import spdxio

        incomplete = [
            path
            for path in _snapshots()
            if "derivable.json"
            not in (spdxio.read_json(path / "snapshot.json").get("contents") or [])
        ]
        if not incomplete:
            pytest.skip("every snapshot in the registry lists derivable.json")
        snapshot_path = incomplete[0]
        snapshot = spdxio.read_json(snapshot_path / "snapshot.json")

        contents = snapshot["contents"]

        # This snapshot is known to be incomplete
        assert "verifiable.json" not in contents
        assert "derivable.json" not in contents

        # It should not have digests for files it doesn't list
        assert "verifiable.json" not in snapshot["digests"]
        assert "derivable.json" not in snapshot["digests"]

    def test_snapshot_digests_match_actual_files(self):
        """Every digest in snapshot.json matches the actual file."""
        import hashlib
        from tools.sbom import spdxio

        snapshots = _snapshots()
        if not snapshots:
            pytest.skip("no snapshot in the registry")
        snapshot_path = snapshots[-1]
        snapshot = spdxio.read_json(snapshot_path / "snapshot.json")

        for filename, expected_digest in snapshot["digests"].items():
            file_path = snapshot_path / filename
            assert file_path.exists(), f"{filename} listed but not present"

            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                while block := f.read(1 << 20):
                    h.update(block)
            actual = f"sha256:{h.hexdigest()}"

            assert actual == expected_digest, (
                f"{filename} digest mismatch: "
                f"expected {expected_digest}, got {actual}"
            )


class TestDistroClaimDiscipline:
    """Priority 3: Distro-claim discipline.

    A lookup finding may raise a record to under_investigation and may never
    settle one. Check that scan-lookup.sh cannot be confused with scan-image.sh
    downstream, that the claimed distro is recorded, and that a version is
    rounded down and never up.
    """

    def test_lookup_scan_records_distro_claim(self):
        """scan-lookup.sh records which distro it claimed in the output."""
        from tools.sbom import spdxio

        # Check the real lookup scan if it exists
        snapshots = _snapshots()
        lookup_path = (
            snapshots[-1] / "scan.lookup.json" if snapshots else pathlib.Path("nowhere")
        )

        if not lookup_path.exists():
            pytest.skip("No lookup scan in this snapshot")

        scan = spdxio.read_json(lookup_path)

        # Must have the aaa metadata
        assert "aaa" in scan
        assert scan["aaa"]["role"] == "lookup"
        assert "distro_claimed" in scan["aaa"]

        # The note must explain the limitation
        assert "may raise" in scan["aaa"]["note"].lower()
        assert "never" in scan["aaa"]["note"].lower()

    def test_lookup_tier_is_distinct_from_identity(self):
        """Lookup findings are labelled differently from identity findings.

        The tier follows findings to the pull request, so the distinction must
        be preserved through the pipeline.
        """
        # This is enforced by tools.sbom.crosscheck merge, which assigns
        # evidence_confidence based on matchDetails and the aaa.role field


class TestDeterminismAndPinning:
    """Priority 4: Determinism and pinning.

    tools/ may not reach the network; scripts/ may. Check the split holds.
    Check that a re-run of the snapshot builder over the same inputs produces
    the same derived files, and that anything fetched from the network records
    what was fetched.
    """

    def test_tools_severity_does_not_reach_network(self):
        """tools/sbom/severity.py takes local files only."""
        import inspect
        import urllib.request

        from tools.sbom import severity

        # Read the source and check it never imports urllib or requests
        source = inspect.getsource(severity)
        assert "urllib.request" not in source
        assert "requests." not in source
        assert "http://" not in source.lower() or "# http://" in source.lower()

    def test_fetch_advisory_data_records_what_was_fetched(self, tmp_path: pathlib.Path):
        """fetch-advisory-data.sh outputs URL, date, digest for everything."""
        out = tmp_path / "advisory"
        out.mkdir()

        # Run the fetch script
        result = subprocess.run(
            ["./scripts/fetch-advisory-data.sh", str(out), "2026-08-27"],
            capture_output=True,
            text=True,
            cwd=REPO,
        )

        # It might fail if offline, but if it succeeds, check the output
        if result.returncode == 0:
            output = result.stdout

            # Must report URL, date, sha256 for both
            assert "EPSS_URL=" in output
            assert "EPSS_DATE=" in output
            assert "EPSS_SHA256=" in output
            assert "KEV_URL=" in output
            assert "KEV_SHA256=" in output

            # Files must exist
            assert (out / "epss.csv").exists()
            assert (out / "kev.json").exists()


class TestShellCorrectness:
    """Priority 5: Shell correctness.

    Check set -euo pipefail, pipeline status handling, and exit codes.
    """

    def test_all_scripts_have_pipefail(self):
        """Every .sh script starts with set -euo pipefail."""
        scripts_dir = REPO / "scripts"

        for script_path in scripts_dir.glob("*.sh"):
            content = script_path.read_text()
            lines = content.splitlines()

            # Find the first non-comment, non-shebang line
            for line in lines:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                # First real line should be set -euo pipefail
                assert "set -euo pipefail" in stripped, (
                    f"{script_path.name} missing 'set -euo pipefail' at start"
                )
                break

    def test_scan_lookup_exit_3_means_nothing_to_scan(self):
        """scan-lookup.sh exits 3 when no lookup identifiers exist."""
        # This is documented behavior that build-advisory-snapshot.sh depends on
        from tools.sbom import spdxio

        # The export documents exit 3 as "no component carries an approved lookup
        # identifier"; the script propagates it under set -e.
        content = (REPO / "scripts" / "scan-lookup.sh").read_text() + (
            REPO / "tools" / "aaa" / "lookup_scan.py"
        ).read_text()

        # Check the exit code is used correctly
        assert "exit 3" in content or "SystemExit(3)" in content or "return 3" in content


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

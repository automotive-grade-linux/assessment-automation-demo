# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Audit tests for the identifier-registry machinery and skill boundary.

Checks for:
1. Model outputs changing status without approval
2. Broker security boundaries
3. Lookup vs identity distinction
4. Review surface accuracy
5. SKILL.md claims vs implementation
"""

import json
import pathlib
import tempfile
import pytest

# Import the modules under test
from tools.sbom import spdxio
from tools.aaa import broker, identity_proposals, identity_queue, pr_body, registry, registry_accept


def test_lookup_identifiers_never_count_toward_identified():
    """A lookup mapping must not make has_usable_identifier true.

    Failure: an identifier claimed to be another distro's package makes a
    component look identified, and conclusions rest on that distro's patch state.
    """
    index = {
        "components": [
            {
                "name": "libpam",
                "versions": ["1.7.2"],
                "purls": ["pkg:yocto/core/libpam@1.7.2"],
                "cpes": ["cpe:2.3:a:*:libpam:1.7.2:*:*:*:*:*:*:*"],
                "purposes": ["install"],
            }
        ]
    }

    # Registry with a lookup mapping only
    registry_data = {
        "libpam": {
            "accepted": [],
            "lookup": ["pkg:deb/debian/pam@1.7.2"],
            "rejected": [],
            "approved_for_version": {},
            "file": "test.yaml",
        }
    }

    updated, summary = registry.apply(index, registry_data)
    component = updated["components"][0]

    # The lookup identifier should be kept separate
    assert "lookup_identifiers" in component
    assert "pkg:deb/debian/pam@1.7.2" in component["lookup_identifiers"]

    # It must NOT make the component look identified
    assert component["has_usable_identifier"] == False, (
        "lookup mapping made component appear identified"
    )

    # It must NOT be added to purls or cpes
    assert "pkg:deb/debian/pam@1.7.2" not in component["purls"]


def test_approved_cpe_does_count_toward_identified():
    """An identity (not lookup) CPE should make has_usable_identifier true."""
    index = {
        "components": [
            {
                "name": "openssh",
                "versions": ["10.3p1"],
                "purls": ["pkg:yocto/core/openssh@10.3p1"],
                "cpes": ["cpe:2.3:a:*:openssh:10.3p1:*:*:*:*:*:*:*"],
                "purposes": ["install"],
            }
        ]
    }

    registry_data = {
        "openssh": {
            "accepted": ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"],
            "lookup": [],
            "rejected": [],
            "approved_for_version": {},
            "file": "test.yaml",
        }
    }

    updated, summary = registry.apply(index, registry_data)
    component = updated["components"][0]

    # The CPE should be added and retargeted to build version
    assert "cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*" in component["cpes"]

    # It SHOULD make the component identified
    assert component["has_usable_identifier"] == True


def test_broker_refuses_component_outside_bundle():
    """Broker must refuse to serve components not in the evidence bundle.

    Failure: broker serves content for a component outside the bundle,
    widening the Skill's reach beyond the frozen assessment scope.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        bundle_dir = pathlib.Path(tmpdir) / "bundle"
        bundle_dir.mkdir()

        # Create a minimal bundle with only one component
        index = {
            "schema": "aaa.evidence-bundle/1",
            "components": {
                "libpam": {
                    "file": "libpam.json",
                    "paths_digest": "sha256:abc123",
                }
            },
            "content_digest": "dummy",
        }
        # Recompute the actual digest
        from tools.yocto import evidence_bundle
        index["content_digest"] = evidence_bundle.index_digest(index)

        (bundle_dir / "index.json").write_text(json.dumps(index))

        # Create the component file
        component_data = {
            "paths": ["pam_unix.c", "pam_env.c"],
            "paths_digest": "sha256:abc123",
            "sources": [],
        }
        # Recompute paths digest
        component_data["paths_digest"] = spdxio.sha256_canonical(component_data["paths"])
        (bundle_dir / "libpam.json").write_text(json.dumps(component_data))

        # Try to access a component NOT in the bundle
        with pytest.raises(broker.BrokerError) as exc:
            broker.exists_upstream(str(bundle_dir), "curl", "lib/url.c")

        assert "not in the assessment scope" in str(exc.value)


def test_an_existence_check_is_logged_like_any_other_read():
    """A read that decides a gate condition has to appear in the access log.

    `exists_upstream` answers "does this path exist upstream", and `gate.verify` turns
    that answer into a pass or a fail. Leaving it out of the log made the broker's
    own docstring - every request is recorded - false about exactly the requests a
    verdict rests on.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        bundle_dir = pathlib.Path(tmpdir) / "bundle"
        bundle_dir.mkdir()
        run_dir = pathlib.Path(tmpdir) / "run"
        run_dir.mkdir()

        # Create properly-digested bundle
        paths = ["pam_unix.c", "pam_env.c"]
        paths_digest = spdxio.sha256_canonical(paths)

        component_data = {
            "paths": paths,
            "paths_digest": paths_digest,
            "sources": [],
        }
        (bundle_dir / "libpam.json").write_text(json.dumps(component_data))

        index = {
            "schema": "aaa.evidence-bundle/1",
            "components": {
                "libpam": {
                    "file": "libpam.json",
                    "paths_digest": paths_digest,
                }
            },
            "content_digest": "dummy",
        }
        from tools.yocto import evidence_bundle
        index["content_digest"] = evidence_bundle.index_digest(index)
        (bundle_dir / "index.json").write_text(json.dumps(index))

        assert broker.exists_upstream(
            str(bundle_dir), "libpam", "pam_unix.c", str(run_dir)
        )
        assert not broker.exists_upstream(
            str(bundle_dir), "libpam", "nowhere.c", str(run_dir)
        )
        broker.list_paths(str(bundle_dir), "libpam", "*.c", str(run_dir))

        logged = [
            json.loads(line)
            for line in (run_dir / "evidence-access.jsonl").read_text().splitlines()
            if line.strip()
        ]
        assert [(e["tool"], e.get("result")) for e in logged] == [
            ("broker.exists", "present"),
            ("broker.exists", "absent"),
            ("broker.list", None),
        ]

        # Without a run there is nowhere to append to, and that must not be a failure:
        # a caller asking a yes/no question outside a run still gets an answer.
        assert broker.exists_upstream(str(bundle_dir), "libpam", "pam_unix.c")


def test_identity_proposals_rejects_out_of_scope_component():
    """identity_proposals must drop candidates for components not in the subject list.

    Failure: a Skill proposes an identifier for a component the run didn't ask about,
    widening scope without authorization.
    """
    output = {
        "candidates": [
            {
                "component": "libpam",
                "identifier": "pkg:github/linux-pam/linux-pam@1.7.2",
                "evidence": [{"id": "src_uri_host", "detail": "github.com/linux-pam"}],
            },
            {
                "component": "not-asked-about",
                "identifier": "pkg:generic/something@1.0",
                "evidence": [{"id": "src_uri_host", "detail": "example.com"}],
            },
        ]
    }

    subjects = {"libpam"}  # Only asked about libpam

    result = identity_proposals.check(output, subjects)

    assert len(result["accepted"]) == 1
    assert result["accepted"][0]["component"] == "libpam"

    assert len(result["dropped"]) == 1
    assert "not in the subject list" in result["dropped"][0]["why"]


def test_identity_proposals_rejects_unknown_evidence_ids():
    """identity_proposals must reject candidates with unrecognized evidence ids.

    Failure: an invented evidence id gets counted into the Evidence Score.
    """
    output = {
        "candidates": [
            {
                "component": "libpam",
                "identifier": "pkg:github/linux-pam/linux-pam",
                "evidence": [
                    {"id": "src_uri_host", "detail": "ok"},
                    {"id": "invented_in_prose", "detail": "not in the fixed set"},
                ],
            }
        ]
    }

    subjects = {"libpam"}
    result = identity_proposals.check(output, subjects)

    # Should be accepted because src_uri_host is valid
    assert len(result["accepted"]) == 1

    # But the unknown evidence id should be reported
    accepted = result["accepted"][0]
    assert "invented_in_prose" in accepted["unknown_evidence_ids"]

    # And only known evidence should count
    assert accepted["evidence"] == ["src_uri_host"]


def test_version_is_stripped_from_accepted_identifier():
    """registry_accept must strip version from identifier, keeping it as provenance.

    Failure: a version gets stored in the registry, turning a durable fact into
    a per-build one that goes stale.
    """
    identifier = "pkg:github/besser82/libxcrypt@v4.4.36"
    identity, version = registry_accept.split_version(identifier)

    assert identity == "pkg:github/besser82/libxcrypt"
    assert version == "v4.4.36"

    # CPE version should become wildcard
    cpe_identifier = "cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*"
    identity, version = registry_accept.split_version(cpe_identifier)

    assert identity == "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    assert version == "10.3p1"


def test_version_is_minted_from_build_when_applying():
    """registry.apply must mint the version from the build, not use the approved one.

    Failure: an old version from the registry reaches the scanner, marking the
    component identified while reporting the wrong version.
    """
    index = {
        "components": [
            {
                "name": "libxcrypt",
                "versions": ["4.5.2"],  # Build has 4.5.2
                "purls": ["pkg:yocto/core/libxcrypt@4.5.2"],
                "cpes": [],
                "purposes": ["install"],
            }
        ]
    }

    # Registry approved for v4.4.36
    registry_data = {
        "libxcrypt": {
            "accepted": ["pkg:github/besser82/libxcrypt"],  # No version
            "lookup": [],
            "rejected": [],
            "approved_for_version": {
                "pkg:github/besser82/libxcrypt": "v4.4.36"  # Approved at this version
            },
            "file": "test.yaml",
        }
    }

    updated, summary = registry.apply(index, registry_data)
    component = updated["components"][0]

    # Should get the build version, with the tag shape preserved
    assert "pkg:github/besser82/libxcrypt@v4.5.2" in component["purls"]

    # Should report that it was approved against a different version
    reg_info = component["identifier_registry"]
    assert len(reg_info["approved_against_another_version"]) > 0


def test_lookup_version_is_floored_not_rounded():
    """Lookup versions must round DOWN to numeric core, never up.

    Failure: rounding up invites false negatives from distro's "already fixed" state.
    """
    from tools.aaa.registry import _floor_version

    # Distro revisions should be dropped
    assert _floor_version("7.88.1-10+deb12u14") == "7.88.1"
    assert _floor_version("10.3p1") == "10.3"
    assert _floor_version("2.43+git") == "2.43"

    # Numeric cores should pass through
    assert _floor_version("1.2.3") == "1.2.3"

    # No numeric core should return None
    assert _floor_version("gitAUTOREV123abc") is None


def test_pr_body_reports_comparison_redone_false():
    """pr_body must make comparison_redone: false visible to the reviewer.

    Failure: a reviewer approves verdicts taken on trust without knowing they are.
    """
    # This test will FAIL if the bug exists, which is expected
    with tempfile.TemporaryDirectory() as tmpdir:
        run_dir = pathlib.Path(tmpdir)

        # Create minimal proposed.jsonl with comparison_redone: false records
        proposed = [
            {
                "cve": "CVE-2026-1",
                "component": {"name": "linux-yocto"},
                "entry_state": "residual",
                "proposal": {"status": "affected"},
                "gate": {
                    # `pass`, because that is what "accepted on trust" means. An
                    # `incomplete` also carries comparison_redone false and is not an
                    # acceptance: a reviewer meets those as under_investigation.
                    "result": "pass",
                    "comparison_redone": False,
                    "not_redone_because": "source is a git mirror with no file tree"
                }
            },
        ] * 10  # 10 such records

        (run_dir / "proposed.jsonl").write_text(
            "\n".join(json.dumps(r) for r in proposed) + "\n"
        )

        # Minimal metrics and overlay
        (run_dir / "metrics.json").write_text(json.dumps({"run_id": "test"}))
        (run_dir / "overlay.json").write_text(json.dumps({"content_digest": "abc"}))
        (run_dir / "manifest.json").write_text(json.dumps({"inputs": {}}))
        (run_dir / "delta").mkdir()

        body = pr_body.compose(run_dir, "1")

        # The pr-body MUST mention comparison_redone: false somewhere
        # This is critical because it means 10 verdicts were taken on trust
        assert "comparison_redone" in body or "taken on trust" in body or "without re-checking" in body, (
            "pr-body does not inform reviewer that verdicts were accepted without "
            "re-comparing affected files. 10 records have comparison_redone: false "
            "but this is not visible in the review surface."
        )


def test_identity_queue_skips_unresolved():
    """identity_queue must skip components with unresolved markers.

    Failure: the same component costs a model call every generation.
    """
    index = {
        "components": [
            {
                "name": "expat",
                "versions": ["2.6.0"],
                "purls": ["pkg:yocto/core/expat@2.6.0"],
                "cpes": ["cpe:2.3:a:*:expat:2.6.0:*:*:*:*:*:*:*"],
                "purposes": ["install"],
                "has_usable_identifier": False,
            },
            {
                "name": "libxml2",
                "versions": ["2.12.0"],
                "purls": ["pkg:yocto/core/libxml2@2.12.0"],
                "cpes": ["cpe:2.3:a:*:libxml2:2.12.0:*:*:*:*:*:*:*"],
                "purposes": ["install"],
                "has_usable_identifier": False,
            },
        ]
    }

    # expat has been answered with "unresolved"
    registry_data = {
        "expat": {
            "accepted": [],
            "lookup": [],
            "rejected": [],
            "unresolved": {
                "note": "no candidate found",
                "recorded_by": "reviewer",
                "recorded_at": "2026-08-28",
            },
            "file": "expat.yaml",
        }
    }

    queue = identity_queue.build(index, registry_data)

    # expat should be skipped
    components_in_queue = {item["component"] for item in queue["queue"]}
    assert "expat" not in components_in_queue
    assert "libxml2" in components_in_queue

    # Should report why it was skipped
    assert queue["skipped"]["asked_and_unresolved"] == 1


def test_skill_runner_checks_output_shape():
    """run-skill.sh must check every Skill output before accepting it.

    The SKILL.md for identity-resolution says output is checked by
    identity_proposals. Verify the script actually does this.
    """
    script_content = pathlib.Path("scripts/run-skill.sh").read_text()

    # For identity-resolution, must call tools.aaa.identity_proposals
    assert "identity-resolution)" in script_content
    assert ".identity_proposals" in script_content

    # For advisory-prose-extraction, must verify provenance. The check is a program
    # the script routes to, so the question is asked of both halves.
    assert "advisory-prose-extraction)" in script_content
    assert ".prose_check" in script_content
    assert "provenance" in pathlib.Path("tools/aaa/prose_check.py").read_text()


def test_the_deny_list_matches_at_the_root_as_well_as_below_it():
    """A deny pattern that needs a parent directory is a deny pattern with a hole.

    `*/.git/config` alone matched `repo/.git/config` and let `.git/config` through,
    because fnmatch's `*` wants at least one character. Both forms are listed now.
    """
    for path in (
        "secrets.key",
        "config/id_rsa",
        "credentials",
        "foo/credentials",
        ".git/config",
        "repo/.git/config",
        "a/b/.git/config",
    ):
        assert broker._denied(path), path
    assert not broker._denied("src/normal.c")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Build the frozen input manifest for one assessment run.

A run is frozen, not a build. The same build is assessed many times as advisory
data, policy and Skills change, so the freeze has to name every input that can
move independently and record how strongly each one can be pinned.

Reproducibility is not uniform across the inputs and the manifest says so
explicitly rather than implying a guarantee we cannot keep:

  git_sha        the upstream repository is the record; re-fetchable
  checksum       upstream publishes a digest; re-fetchable while retained
  self_archived  upstream does not guarantee its own history; only our copy

Usage:
    python -m tools.aaa.freeze --run-id <id> --trigger new_advisory_data \
        --assessment-sbom A --compiled-index I --distribution-sbom D \
        --cvelist-sha SHA --nvd-archive PATH --skills-sha SHA \
        --policy policy/ --out runs/<id>/manifest.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import pathlib
import subprocess

from ..sbom import spdxio

SCHEMA = "aaa.freeze/1"

TRIGGERS = ("new_build", "new_advisory_data", "policy_change", "skill_update",
            "human_finding")

# How well each input can be pinned. Stated per input so that a claim of
# byte-identical re-execution is never made on our behalf.
GUARANTEE = {
    # The build is not re-run and does not need to be reproducible. It is
    # identified by the registry entry created at extraction time, and that entry
    # is content-addressed, so citing it is a stronger claim than promising a
    # rebuild would be.
    "registered_build": "content_addressed_at_registration",
    # The revision the primary assessment used. Resolved from AUTOREV at build
    # time and captured then, because it cannot be recovered afterwards. Fixed
    # forever for this build.
    "primary_assessment_database": "recorded_at_extraction",
    "assessment_sbom": "checksum",
    "compiled_index": "checksum",
    "distribution_sbom": "checksum",
    # Both vulnerability databases are git repositories with full history, so a
    # pinned revision is genuinely re-derivable. Note that the recommended
    # sbom-cve-check fragment overrides the recipes' pinned SRCREV with AUTOREV,
    # so this guarantee holds only if the pin has been restored: see
    # build-config/aaa-assessment.inc.
    "cvelist_v5": "git_sha",
    "nvd_snapshot": "git_sha",
    "osv_snapshot": "mirrored_tarball",
    "secondary_scanner_db": "checksum",
    "secondary_scanner_output": "checksum",
    # Same file kind, different claim: reached by asserting components are another
    # distro's packages, so it is pinned separately and never conflated with the
    # scan of the product's own identity.
    "secondary_scanner_lookup_output": "checksum_exploratory",
    "normalized_index": "checksum",
    "evidence_bundle": "checksum",
    "patched_cves": "checksum",
    # Ranking signals. Frozen because EPSS is republished daily and KEV changes
    # without notice, so an unpinned ranking cannot be reproduced and a delta
    # between generations cannot be attributed. The three do not share a
    # guarantee level; tools/sbom/severity.py records which applies to each.
    "severity_snapshot": "mixed_see_snapshot",
    "skills": "git_sha",
    "policy": "checksum",
    # A person's statement, durable and signed. Not re-derivable by any machine - that is
    # what `satisfied_by: human_statement` means - and diffable, which is the guarantee it
    # can offer: the file says who established it, when, and against which build.
    "human_findings": "human_statement",
    # Inference is replayable, not re-derivable: the same prompt and model do
    # not guarantee the same output. Its outputs are stored in the run so a
    # reviewer can see what was actually produced, and every one of them is
    # re-checked deterministically, so drift surfaces as a changed evidence
    # count rather than as a silently different verdict.
    "inference": "replayable_not_rederivable",
}


def _policy_digest(policy_dir: str) -> str:
    return _directory_digest(policy_dir)


def _directory_digest(directory: str) -> str:
    """Every `.yaml` in a directory, by name and digest.

    The same recipe for `policy/` and for the human findings: both are directories of
    files a person edits, and both decide a verdict, so both have to be named in the
    manifest or a generation could differ for a reason nothing recorded.
    """
    files = sorted(pathlib.Path(directory).glob("*.yaml"))
    return spdxio.sha256_canonical(
        {path.name: spdxio.sha256_file(path) for path in files}
    )


def _git_sha(repo: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", repo, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    return out.stdout.strip()


def build_manifest(args: argparse.Namespace) -> dict:
    inputs: dict[str, dict] = {}

    def record(name: str, **fields) -> None:
        inputs[name] = {"guarantee": GUARANTEE.get(name, "unknown"), **fields}

    record(
        "assessment_sbom",
        path=args.assessment_sbom,
        sha256=spdxio.sha256_file(args.assessment_sbom),
    )
    record(
        "compiled_index",
        path=args.compiled_index,
        sha256=spdxio.sha256_file(args.compiled_index),
        content_digest=spdxio.read_json(args.compiled_index).get("content_digest"),
    )
    if args.distribution_sbom:
        record(
            "distribution_sbom",
            path=args.distribution_sbom,
            sha256=spdxio.sha256_file(args.distribution_sbom),
        )
    if args.cvelist_sha:
        record("cvelist_v5", git_sha=args.cvelist_sha)
    elif args.cvelist_repo:
        record("cvelist_v5", git_sha=_git_sha(args.cvelist_repo))
    if args.nvd_archive:
        record(
            "nvd_snapshot",
            path=args.nvd_archive,
            sha256=spdxio.sha256_file(args.nvd_archive),
            retrieved_at=args.nvd_retrieved_at,
        )
    if args.scanner_db:
        record(
            "secondary_scanner_db",
            tool=args.scanner_tool,
            version=args.scanner_version,
            sha256=spdxio.sha256_file(args.scanner_db),
        )
    if args.scanner_output:
        # The version belongs on the output, not only on the database: a finding is
        # produced by a matcher of a particular version, and --scanner-db is
        # optional (the database is the scanner's own cache, not ours). Without
        # this, the manifest recorded which file the findings came from and not
        # what produced them.
        record(
            "secondary_scanner_output",
            tool=args.scanner_tool,
            version=args.scanner_version,
            path=args.scanner_output,
            sha256=spdxio.sha256_file(args.scanner_output),
        )
    if args.lookup_scan_output:
        raw = spdxio.read_json(args.lookup_scan_output)
        record(
            "secondary_scanner_lookup_output",
            tool=args.scanner_tool,
            version=args.scanner_version,
            path=args.lookup_scan_output,
            sha256=spdxio.sha256_file(args.lookup_scan_output),
            distro_claimed=(raw.get("aaa") or {}).get("distro_claimed"),
        )
    if args.normalized_index:
        # content_digest, not the file hash: the file embeds normalised_at, a
        # metadata timestamp, and a wall-clock read must never reach a digested
        # body (invariant 1). The content digest is the artefact's identity.
        record(
            "normalized_index",
            path=args.normalized_index,
            content_digest=spdxio.read_json(args.normalized_index).get(
                "content_digest"
            ),
        )
    if args.evidence_bundle_index:
        # Same reasoning: built_at lives in the file, identity in the digest.
        record(
            "evidence_bundle",
            path=args.evidence_bundle_index,
            content_digest=spdxio.read_json(args.evidence_bundle_index).get(
                "content_digest"
            ),
        )
    if args.patched_cves:
        # What the build patched, by CVE. Pinned as an input because a later
        # generation reads it as evidence that a candidate is already fixed here,
        # and it cannot be re-derived once the layer checkout is gone.
        record(
            "patched_cves",
            path=args.patched_cves,
            content_digest=spdxio.read_json(args.patched_cves).get("content_digest"),
        )
    if args.build_id:
        record("registered_build", build_id=args.build_id)
    if args.dl_dir_mirror or args.task_signature or args.bb_no_network:
        record(
            "build",
            dl_dir_mirror=args.dl_dir_mirror,
            task_signature=args.task_signature,
            bb_no_network=bool(args.bb_no_network),
        )
    if args.cvelist_srcrev or args.cvelist_pv:
        inputs.setdefault("cvelist_v5", {"guarantee": GUARANTEE["cvelist_v5"]})
        inputs["cvelist_v5"].update(
            recipe="sbom-cve-check-update-cvelist-native",
            pv=args.cvelist_pv,
            srcrev=args.cvelist_srcrev,
        )
    if args.model:
        record(
            "inference",
            model=args.model,
            prompt_digest=args.prompt_digest,
            note="outputs are stored in the run and re-checked by tools/",
        )
    if args.severity_snapshot:
        snapshot = spdxio.read_json(args.severity_snapshot)
        record(
            "severity_snapshot",
            path=args.severity_snapshot,
            content_digest=snapshot.get("content_digest"),
            per_source={
                name: source.get("guarantee")
                for name, source in (snapshot.get("sources") or {}).items()
            },
            coverage=snapshot.get("coverage"),
        )
    record("skills", git_sha=args.skills_sha or _git_sha("."))
    record("policy", path=args.policy, digest=_policy_digest(args.policy))
    # What people established by investigating. Pinned for the reason everything else here
    # is: two justifications cannot complete without these statements, so a verdict rests
    # on them, and a verdict that rests on an unnamed input is not re-derivable. Recording
    # a finding changes this digest, which is what makes the next generation a generation.
    record("human_findings", path=args.findings,
           digest=_directory_digest(args.findings),
           count=len(sorted(pathlib.Path(args.findings).glob("*.yaml")))
           if pathlib.Path(args.findings).is_dir() else 0)

    body = {
        "schema": SCHEMA,
        "run_id": args.run_id,
        "trigger": args.trigger,
        "inputs": inputs,
        "previous_overlay": (
            {"generation": args.previous_generation, "sha256": args.previous_sha256}
            if args.previous_generation is not None
            else None
        ),
    }
    return {
        **body,
        "content_digest": spdxio.sha256_canonical(body),
        "frozen_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--trigger", required=True, choices=TRIGGERS)
    parser.add_argument("--assessment-sbom", required=True)
    parser.add_argument("--compiled-index", required=True)
    parser.add_argument("--distribution-sbom")
    parser.add_argument("--cvelist-sha")
    parser.add_argument("--cvelist-repo")
    parser.add_argument("--nvd-archive")
    parser.add_argument("--nvd-retrieved-at")
    parser.add_argument("--scanner-tool", default="grype")
    parser.add_argument("--scanner-version")
    parser.add_argument("--scanner-db")
    parser.add_argument(
        "--scanner-output",
        help="the secondary scanner's pinned result for this run. Recorded so "
        "the tool-output-reconciliation Skill's entitlement resolves",
    )
    parser.add_argument(
        "--normalized-index",
        help="normalized.index.json. Recorded so Skill entitlements that name "
        "normalized_index resolve to a pinned input",
    )
    parser.add_argument(
        "--evidence-bundle-index",
        help="evidence-bundle/index.json. Recorded so Skill entitlements that "
        "name evidence_bundle resolve to a pinned input",
    )
    parser.add_argument(
        "--lookup-scan-output",
        help="scan.lookup.json: the exploratory scan, whose findings may raise a "
        "record and never settle one",
    )
    parser.add_argument(
        "--patched-cves",
        help="patched-cves.json: which CVEs this build carries a patch for",
    )
    parser.add_argument("--skills-sha")
    parser.add_argument(
        "--build-id",
        help="registry build id; the assessment cites this rather than a path",
    )
    parser.add_argument("--dl-dir-mirror", help="URI or digest of the DL_DIR mirror")
    parser.add_argument(
        "--task-signature", help="signature of do_create_image_sbom_spdx"
    )
    parser.add_argument(
        "--bb-no-network",
        action="store_true",
        help="record that the build ran with BB_NO_NETWORK = 1",
    )
    parser.add_argument("--cvelist-pv", help="PV of the CVE List database recipe")
    parser.add_argument("--cvelist-srcrev")
    parser.add_argument(
        "--severity-snapshot",
        help="frozen CVSS/EPSS/KEV snapshot from tools.sbom.severity; required if "
        "priority scores are reported",
    )
    parser.add_argument("--model", help="inference model identifier, pinned")
    parser.add_argument("--prompt-digest")
    parser.add_argument("--policy", default="policy")
    parser.add_argument("--findings", default="corpus/findings",
                        help="the directory of human findings this run may read")
    parser.add_argument("--previous-generation", type=int)
    parser.add_argument("--previous-sha256")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    manifest = build_manifest(args)
    spdxio.write_json(args.out, manifest)

    weak = [
        name
        for name, entry in manifest["inputs"].items()
        if entry["guarantee"] in ("mirrored_tarball", "replayable_not_rederivable")
    ]
    print(f"run_id={manifest['run_id']} digest={manifest['content_digest']}")
    if weak:
        print(
            "self-archived inputs (upstream does not guarantee history): "
            + ", ".join(sorted(weak))
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Register the SYNTHETIC scenario build into a registry, the real way.

The scenario run enters where the design says it does: **registration is the freeze and
the trigger**. This script builds the fixture, assembles a genuine
extraction manifest (digests verified by ``tools/aaa/register.py`` and later by
``scripts/fetch-pinned-inputs.sh``), normalises, and registers. In CI the
resulting ``registry/`` commit is what starts the assessment workflow; locally,
``scripts/run-scenarios.sh`` calls this and then runs the same downstream scripts the
workflow runs.

The advisory snapshot (CVE records, patch corpus, EPSS/KEV, scanner output)
lands beside the build under ``<registry>/advisory/<snapshot>/<build id>/`` because it
moves on its own clock: a build is registered once, advisory data advances, and
each (build, advisory) pairing is a generation.

The build id is content-derived (``sha256(extraction body)[7:23]``), so the
same fixture always registers under the same id and re-registration is a no-op.

Usage:
    python3 scenarios/register_fixture.py [--registry registry] [--fixture scenarios/build]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tools.sbom import spdxio  # noqa: E402

SYNTH = "SYNTHETIC scenario fixture - not a measurement"
ADVISORY_SNAPSHOT = "scenario-2026-08-20"

ADVISORY_FILES = (
    "unpatched.json", "epss.csv", "kev.json", "advisories.json", "cves.txt",
    "scan.gen1.json", "scan.gen2.json",
)
ADVISORY_DIRS = ("cve-records", "patch-corpus")

# Build artefacts that travel with the registration: the assessment inputs.
TRAVELLING = ("cve-yocto.json", "recipe.vex.json", "compiled-index.json",
              "image.spdx.json")


def build_extraction(fixture: pathlib.Path, out: pathlib.Path) -> dict:
    """An extraction manifest in the exact shape tools/aaa/register.py verifies."""
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    artefacts: dict[str, dict] = {}
    for name in TRAVELLING:
        source = fixture / name
        shutil.copy2(source, out / name)
        artefacts[name] = {
            "location": name,
            "sha256": spdxio.sha256_file(source),
            "bytes": source.stat().st_size,
            "travels": True,
        }
    # The DL_DIR snapshot stays where it is, registered by digest: the same
    # large-artefact posture the real extraction takes. Its path goes to
    # `locations`, outside the digest, for the same reason it does there.
    sat_at: dict[str, str] = {}
    for archive in sorted((fixture / "dl-dir").iterdir()):
        artefacts[archive.name] = {
            "sha256": spdxio.sha256_file(archive),
            "bytes": archive.stat().st_size,
            "travels": False,
        }
        sat_at[archive.name] = str(archive.resolve())

    body = {
        "schema": "aaa.extraction/1",
        "image": "scenario-image",
        "machine": "scenario-machine",
        "artefacts": artefacts,
        "vulnerability_databases": {
            "cvelistV5": {"revision": "0" * 40, "note": SYNTH},
            "nvd": {"revision": "0" * 40, "note": SYNTH},
        },
        "layers": [],
        "config": {"SPDX_INCLUDE_SOURCES": "0",
                   "SPDX_INCLUDE_COMPILED_SOURCES": "1"},
        "autorev_recipes": [],
        "synthetic": True,
        "tooling": {"bitbake": None, "sbom_cve_check": f"0.0-scenario ({SYNTH})"},
    }
    manifest = {
        **body,
        "build_id": spdxio.sha256_canonical(body)[7:23],
        "content_digest": spdxio.sha256_canonical(body),
        # Where things sat, outside the digest: with the fixture's absolute
        # dl-dir inside it, the same fixture produced a different build id from a
        # different working directory, and the comment below claiming determinism
        # was wrong.
        "locations": {
            "dl_dir": str((fixture / "dl-dir").resolve()),
            "artefacts": sat_at,
        },
        # Fixed timestamp: the fixture is deterministic and says so.
        "extracted_at": "2026-08-20T00:00:00+00:00",
    }
    spdxio.write_json(out / "extraction.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", default="registry")
    parser.add_argument("--fixture", default="scenarios/build")
    args = parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parents[1]
    fixture = pathlib.Path(args.fixture)
    registry = pathlib.Path(args.registry)

    subprocess.run(
        [sys.executable, str(root / "scenarios/make_fixture.py"), "--out", str(fixture)],
        check=True,
    )

    extraction = fixture / "extraction"
    manifest = build_extraction(fixture, extraction)
    build_id = manifest["build_id"]

    # The evidence bundle is built at registration, as in extract-and-register.
    subprocess.run(
        [sys.executable, "-m", "tools.yocto.evidence_bundle",
         "--dl-dir", str(fixture / "dl-dir"),
         "--components", str(fixture / "evidence-components.json"),
         "--recipe-vars", str(fixture / "recipe-vars.json"),
         "--out", str(extraction / "evidence-bundle")],
        check=True, cwd=root,
    )

    subprocess.run(
        [sys.executable, "-m", "tools.sbom.normalize",
         "--image-sbom", str(fixture / "image.spdx.json"),
         "--build-id", build_id,
         "--created", manifest["extracted_at"],
         "--out-index", str(fixture / "normalized.index.json"),
         "--out-spdx", str(fixture / "normalized.spdx.json")],
        check=True, cwd=root,
    )

    result = subprocess.run(
        [sys.executable, "-m", "tools.aaa.register",
         "--extraction", str(extraction),
         "--registry", str(registry),
         "--normalized-index", str(fixture / "normalized.index.json"),
         "--normalized-spdx", str(fixture / "normalized.spdx.json")],
        cwd=root,
    )
    # 3 is "registered, with a warning about an uncaptured database revision",
    # which the fixture's pinned revisions never trigger. Anything else non-zero
    # is a failure, and treating it as success here published an advisory snapshot
    # and a build id for a build that was never registered.
    if result.returncode not in (0, 3):
        print(
            f"tools.aaa.register failed with status {result.returncode}; "
            "nothing was registered",
            file=sys.stderr,
        )
        return result.returncode

    # <date>/<build id>, the same shape a real snapshot has: a snapshot belongs to
    # one build, and the fixture is not an exception to that.
    snapshot = registry / "advisory" / ADVISORY_SNAPSHOT / build_id
    if not snapshot.exists():
        snapshot.mkdir(parents=True)
        for name in ADVISORY_FILES:
            shutil.copy2(fixture / name, snapshot / name)
        for name in ADVISORY_DIRS:
            shutil.copytree(fixture / name, snapshot / name)
        spdxio.write_json(snapshot / "snapshot.json", {
            "schema": "aaa.advisory-snapshot/1",
            "snapshot": ADVISORY_SNAPSHOT,
            # Which build the scan and the derived CVE sets in here belong to.
            # scripts/assess-run.sh refuses a snapshot derived for another build,
            # and a snapshot that does not say cannot be checked.
            "derived_for_build": build_id,
            "synthetic": True,
            "note": SYNTH,
            "contents": sorted(ADVISORY_FILES + ADVISORY_DIRS),
        })

    print(f"\nbuild_id={build_id}")
    print(f"advisory_snapshot={ADVISORY_SNAPSHOT}/{build_id}")
    print(f"registry={registry}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

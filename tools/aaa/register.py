# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Register a normalised SBOM into the SBOM management repository.

Registration divides the pipeline. Everything before it needs the build; everything
after it runs off the registry - format conversion, the scanner, and every generation
of the triage loop, none of which touch a build directory. So registration is both the
freeze and the trigger, and it requires the normalised artefacts rather than the
extraction alone: registering a build whose normalised SBOM does not exist would
announce work that cannot be done.

Registration is idempotent. Re-registering the same content is a no-op, and registering
different content under the same build id fails rather than overwriting, because a
build id that changes meaning makes every assessment citing it unverifiable. The
catalogue counts as much as the directory: deleting registry/builds/<id> does not
un-register the build, and registering over the gap is refused.

Large artefacts are recorded by digest with a retrieval location rather than copied, so
the repository stays diffable and can still say which multi-gigabyte document a verdict
came from.

Usage:
    python -m tools.aaa.register --extraction extraction/ --registry ../sbom-registry \
        [--artefact-store s3://bucket/path]
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import shutil
import sys

from ..sbom import spdxio

SCHEMA = "aaa.registry-entry/1"

# What registration_digest covers, and the file each key stands for. Declared because
# the copy list in scripts/fetch-pinned-inputs.sh and the tests both have to agree with
# it, and neither can read it off the digest function. `evidence_bundle` is a directory
# whose index carries the digest of everything under it, so the index is named here.
DIGESTED_ARTEFACTS = (
    ("extraction", "extraction.json"),
    ("normalized_index", "normalized.index.json"),
    ("normalized_spdx", "normalized.spdx.json"),
    ("evidence_bundle", "evidence-bundle/index.json"),
    ("patched_cves", "patched-cves.json"),
    ("compiled_index", "compiled-index.json"),
    ("spdx_validation", "spdx-validation.json"),
    ("enabled", "enabled.json"),
    ("license_evidence", "license-evidence.json"),
    ("installed_files", "installed-files.json"),
)

# Named in every registration, because a registration without them is not written at all.
UNCONDITIONAL = ("extraction", "normalized_index", "normalized_spdx")

# The digest's key for a file, where the pointer map calls it something else. Both names
# are load-bearing: the digest key is inside the digested structure, so renaming it
# invalidates every registration, and the pointer name is what a consumer reads.
POINTER_NAMES = {"enabled": "compiled_sources_enabled"}


def digest_for(entry: pathlib.Path) -> str:
    """The registration digest, recomputed from the files of a registry entry.

    One recipe in one place, and `scripts/fetch-pinned-inputs.sh` verifies against
    this one rather than carrying its own. A second copy drifts the moment an
    artefact joins the covered set, and the verifier reading the stale recipe
    refuses every new registration.
    """
    extraction = spdxio.read_json(entry / "extraction.json")
    index = spdxio.read_json(entry / "normalized.index.json")
    bundle_index = entry / "evidence-bundle" / "index.json"
    patched = entry / "patched-cves.json"
    compiled = entry / "compiled-index.json"
    validation = entry / "spdx-validation.json"
    enabled = entry / "enabled.json"
    licences = entry / "license-evidence.json"
    installed = entry / "installed-files.json"
    covered = {
            "extraction": extraction["content_digest"],
            "normalized_index": index.get("content_digest"),
            "normalized_spdx": spdxio.sha256_file(entry / "normalized.spdx.json"),
            # None rather than a missing key when one is absent, so that "no bundle"
            # and "a bundle" are different digests rather than the same one.
            "evidence_bundle": (
                spdxio.read_json(bundle_index).get("content_digest")
                if bundle_index.exists()
                else None
            ),
            # What the build patched is evidence a later generation reads to answer
            # "already fixed here" for a candidate the primary never saw. Covered for
            # the same reason the bundle is: it is read as evidence, so it has to be
            # the copy the registration attests.
            "patched_cves": (
                spdxio.read_json(patched).get("content_digest")
                if patched.exists()
                else None
            ),
            # The rest of what an assessment reads out of this entry: the gate's
            # ground truth is the compiled-sources index, the SPDX verdict is the claim
            # that an invalid document did not become a registered one, and
            # enabled.json is the only record of which recipes had compiled sources in
            # effect. Copying a file into the registry does not attest it.
            "compiled_index": (
                spdxio.read_json(compiled).get("content_digest")
                if compiled.exists()
                else None
            ),
            "spdx_validation": (
                spdxio.sha256_file(validation) if validation.exists() else None
            ),
            "enabled": spdxio.sha256_file(enabled) if enabled.exists() else None,
            # The licence evidence a conclusion is drawn from. The reduced document
            # carries the declared licence; concluding one where the declaration is a
            # disjunction reads this, so it is attested for the same reason the bundle
            # is: a decision resting on it has to be able to name the copy it read.
            "license_evidence": (
                spdxio.read_json(licences).get("content_digest")
                if licences.exists()
                else None
            ),
            # What each component put into the product. A refusal rests on it - a
            # component that ships a service unit cannot claim its code is never
            # reached - so the copy that refusal cited has to be attested.
            "installed_files": (
                spdxio.read_json(installed).get("content_digest")
                if installed.exists()
                else None
            ),
    }
    if tuple(covered) != tuple(name for name, _ in DIGESTED_ARTEFACTS):
        raise SystemExit(
            "digest_for and DIGESTED_ARTEFACTS disagree about what a registration "
            "attests. Update both, or the copy list in fetch-pinned-inputs.sh will "
            "carry a set that no longer matches the digest and every verification "
            "will fail on an artefact that is present."
        )
    return spdxio.sha256_canonical(covered)


def _load(extraction: pathlib.Path) -> dict:
    manifest_path = extraction / "extraction.json"
    if not manifest_path.exists():
        raise SystemExit(f"no extraction.json under {extraction}")
    manifest = spdxio.read_json(manifest_path)
    body = {
        key: value
        for key, value in manifest.items()
        # locations is excluded with the timestamps and the hostname: it records
        # where artefacts sat, which is the machine's property and not the build's.
        if key
        not in (
            "build_id",
            "content_digest",
            "extracted_at",
            "extracted_on",
            "locations",
        )
    }
    recomputed = spdxio.sha256_canonical(body)
    if recomputed != manifest["content_digest"]:
        raise SystemExit(
            "extraction.json digest does not match its content; it has been "
            "edited after extraction and cannot be registered"
        )
    return manifest


def _in_catalogue(registry: pathlib.Path, build_id: str) -> bool:
    catalogue = registry / "builds" / "index.jsonl"
    if not catalogue.exists():
        return False
    return any(
        json.loads(line)["build_id"] == build_id
        for line in catalogue.read_text().splitlines()
        if line.strip()
    )


def _derived_differences(
    target: pathlib.Path,
    extraction: pathlib.Path,
    normalized_index: pathlib.Path,
    normalized_spdx: pathlib.Path,
) -> list[str]:
    """Which attested artefacts the run produced differently from the registered ones.

    Compared by digest, over the same list the registration digest covers, so this
    cannot drift from what "registered" means.
    """
    fresh = {
        "normalized.index.json": normalized_index,
        "normalized.spdx.json": normalized_spdx,
    }
    def substance(path: pathlib.Path) -> str:
        """What the artefact says, not when it was written.

        By its own content digest where it has one, because these files carry
        timestamps in metadata by design - invariant 1 allows that and forbids it only
        inside a digested body. Comparing raw bytes reported every artefact as changed
        on every run, which is a check that cannot be believed.
        """
        try:
            document = spdxio.read_json(str(path))
        except Exception:
            return spdxio.sha256_file(path)
        recorded = document.get("content_digest")
        if recorded:
            return recorded
        if path.name == "normalized.spdx.json":
            # Every element but the creation timestamp, which comes from when
            # extraction ran rather than from anything the build fixed. Comparing it
            # would report a change on every re-extraction.
            return spdxio.sha256_canonical(
                [
                    {k: v for k, v in element.items() if k != "created"}
                    for element in document.get("@graph", [])
                ]
            )
        if path.name == "spdx-validation.json":
            # The verdict and who gave it. The document digest inside moves with the
            # timestamp above, and re-recording that is not new information.
            return spdxio.sha256_canonical(
                {
                    "valid": document.get("valid"),
                    "validator": document.get("validator"),
                    "exit_status": document.get("exit_status"),
                }
            )
        return spdxio.sha256_file(path)

    differing = []
    for _, filename in DIGESTED_ARTEFACTS:
        registered = target / filename
        candidate = fresh.get(filename, extraction / filename)
        if not registered.exists() or not candidate.exists():
            if registered.exists() != candidate.exists():
                differing.append(filename)
            continue
        if substance(registered) != substance(candidate):
            differing.append(filename)
    return differing


def register(
    extraction: pathlib.Path,
    registry: pathlib.Path,
    store: str | None,
    normalized_index: pathlib.Path,
    normalized_spdx: pathlib.Path,
) -> dict:
    manifest = _load(extraction)
    build_id = manifest["build_id"]
    target = registry / "builds" / build_id

    for path in (normalized_index, normalized_spdx):
        if not path.exists():
            raise SystemExit(
                f"{path} is missing. Registration is the trigger for everything "
                "downstream, so a build is not registered until its normalised "
                "SBOM exists."
            )
    index = spdxio.read_json(normalized_index)

    if target.exists():
        existing = spdxio.read_json(target / "extraction.json")
        if existing["content_digest"] == manifest["content_digest"]:
            print(f"{build_id} already registered with identical content")
            # Identical *extraction* is the build's identity, and the registration
            # attests every artefact in DIGESTED_ARTEFACTS. A derived artefact can change without the build
            # changing: an improved evidence bundle, a re-validated document, so what
            # differs is named here. Keeping the entry or re-registering is a decision,
            # not a default.
            stale = _derived_differences(target, extraction, normalized_index,
                                        normalized_spdx)
            return {
                "build_id": build_id,
                "action": "noop",
                "derived_differences": stale,
            }
        raise SystemExit(
            f"{build_id} is already registered with different content. A build id "
            "must keep meaning the same thing; investigate rather than overwrite."
        )

    # The catalogue as well as the directory: the check above is only as strong as the
    # weaker of the two. Otherwise deleting registry/builds/<id> and registering again
    # leaves one build id with conflicting lines in index.jsonl, and the resolver in
    # assess.yml takes the last line.
    if _in_catalogue(registry, build_id):
        raise SystemExit(
            f"{build_id} is in registry/builds/index.jsonl but its entry is not on "
            "disk. Deleting the entry does not un-register the build; the catalogue "
            "is the record, and appending a second line for the same id makes the "
            "record say two things. Remove the whole registry with "
            "scripts/clean.sh --registry if that is what you meant."
        )

    target.mkdir(parents=True)
    for path in sorted(extraction.iterdir()):
        if path.is_file():
            shutil.copy2(path, target / path.name)
        elif path.is_dir():
            shutil.copytree(path, target / path.name)
    shutil.copy2(normalized_index, target / "normalized.index.json")
    shutil.copy2(normalized_spdx, target / "normalized.spdx.json")

    # Where the large artefacts live, kept separate from the extraction so that
    # moving object storage later does not change the build's identity.
    # Where a non-travelling artefact sat is in `locations`, outside the digest.
    # It belongs in the pointer file, which is allowed to change without changing
    # what was built.
    sat_at = (manifest.get("locations") or {}).get("artefacts") or {}
    def pointer(name: str, entry: dict) -> dict:
        retrieval = (
            f"{store.rstrip('/')}/{build_id}/{name}"
            if store
            else sat_at.get(name) or entry.get("location")
        )
        # Whether this is reachable from anywhere but the build machine. A local path
        # is a legitimate answer for a single-machine setup and a dangling pointer the
        # moment the pipeline is split across two repositories, so the record says which
        # it is instead of leaving the reader to guess from the string.
        local = bool(retrieval) and "://" not in str(retrieval)
        return {
            "sha256": entry["sha256"],
            "bytes": entry["bytes"],
            "retrieval": retrieval,
            "resolvable_from": "the build machine only" if local else "anywhere",
        }

    pointers = {
        name: pointer(name, entry)
        for name, entry in manifest["artefacts"].items()
        if not entry["travels"]
    }
    spdxio.write_json(
        target / "artefacts.json",
        {
            "schema": "aaa.artefact-pointers/1",
            "build_id": build_id,
            "note": "Retrieval locations may change; digests may not. An auditor "
            "asking for one of these gets the document whose digest is recorded "
            "here or nothing.",
            "artefacts": pointers,
        },
    )

    # Two digests, because they answer different questions. build_id says what was
    # built; registration_digest says what was registered and is what downstream
    # verifies against. Computed over what was written into the registry rather than
    # over the run, so it describes the entry an auditor reads: the evidence bundle
    # included, or a bundle swapped after registration would pass every check.
    registration_digest = digest_for(target)

    entry = {
        "schema": SCHEMA,
        "build_id": build_id,
        "registration_digest": registration_digest,
        "image": manifest["image"],
        "machine": manifest["machine"],
        "extracted_at": manifest["extracted_at"],
        "components": index.get("component_counts", {}),
        "minimum_element_gaps": [
            unknown["element"] for unknown in index.get("known_unknowns", [])
        ],
        "registered_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
        "database_revisions": {
            name: db.get("revision")
            for name, db in manifest["vulnerability_databases"].items()
        },
        "content_digest": manifest["content_digest"],
        # Carried into the catalogue so a reader can tell a fixture from a build
        # without opening the extraction record, which the resolver in assess.yml does
        # not read. A synthetic build picked as "the newest registration" produces
        # figures that look like a measurement.
        **({"synthetic": True} if manifest.get("synthetic") else {}),
    }

    catalogue = registry / "builds" / "index.jsonl"
    catalogue.parent.mkdir(parents=True, exist_ok=True)
    with open(catalogue, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")

    # The trigger. Downstream stages watch for this rather than for a schedule:
    # a registered build has everything an assessment needs, and an unregistered
    # one cannot be assessed reproducibly.
    spdxio.write_json(
        target / "registration.json",
        {
            "schema": "aaa.registration/1",
            "build_id": build_id,
            "registration_digest": registration_digest,
            "registered_at": entry["registered_at"],
            "triggers": ["scan_export", "assessment_run"],
            "artefacts": {
                "normalized_index": "normalized.index.json",
                "normalized_spdx": "normalized.spdx.json",
                "extraction": "extraction.json",
                "large_artefacts": "artefacts.json",
                # From the same list the digest covers, so an artefact cannot be
                # attested without being named. A second hand-written list here is how
                # installed-files.json came to be digested and never pointed at, which
                # left the element invisible to a consumer reading the registration.
                **{
                    POINTER_NAMES.get(role, role): filename
                    for role, filename in DIGESTED_ARTEFACTS
                    if role not in UNCONDITIONAL and (target / filename).exists()
                },
            },
            "note": "Nothing downstream reads a build directory. Format "
            "conversion, scanning and every generation of the loop work from "
            "the files listed here.",
        },
    )

    return {"build_id": build_id, "action": "registered", "entry": entry}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extraction", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument(
        "--normalized-index",
        required=True,
        help="normalized.index.json from tools.sbom.normalize",
    )
    parser.add_argument(
        "--normalized-spdx",
        required=True,
        help="normalized.spdx.json from tools.sbom.normalize",
    )
    parser.add_argument(
        "--artefact-store",
        help="base URI for the large artefacts; digests stay authoritative",
    )
    args = parser.parse_args(argv)

    result = register(
        pathlib.Path(args.extraction),
        pathlib.Path(args.registry),
        args.artefact_store,
        pathlib.Path(args.normalized_index),
        pathlib.Path(args.normalized_spdx),
    )
    if result["action"] == "noop":
        stale = result.get("derived_differences") or []
        if not stale:
            return 0
        print(
            "the registry entry keeps its own copy of: " + ", ".join(stale) + "\n"
            "  The build is the same - extraction.json is byte-identical - but these\n"
            "  derived artefacts came out differently this time, and the registration\n"
            "  digest covers them. The entry was left alone. To land the newer\n"
            "  derivation, remove the entry deliberately (scripts/clean.sh --registry)\n"
            "  and register again, or extract under a build whose inputs changed.",
            file=sys.stderr,
        )
        # 3 for the same reason the database warning uses it: registration did not
        # fail, and a caller has to be able to tell that from a failure.
        return 3

    entry = result["entry"]
    print(f"registered build {entry['build_id']}")
    print(f"  image        {entry['image']} / {entry['machine']}")
    print(f"  registration {entry['registration_digest']}")
    counts = entry.get("components") or {}
    if counts:
        print(
            # `shipped`, not `product`: normalize.py counts the population the
            # minimum elements describe, and the key carries that name.
            f"  components   {counts.get('shipped')} shipped, "
            f"{counts.get('build_only')} build-only, "
            f"{counts.get('fetched_source_archives')} fetched source archives"
        )
    for name, revision in entry["database_revisions"].items():
        print(f"  db           {name} @ {revision}")
    if entry.get("minimum_element_gaps"):
        print(
            "  declared as known unknowns: "
            + ", ".join(entry["minimum_element_gaps"])
        )
    print(
        "\nFrozen and triggered. Scanning and triage run from the registry; the "
        "build directory is no longer needed."
    )
    if any(revision is None for revision in entry["database_revisions"].values()):
        print(
            "\nwarning: at least one database revision was not captured. Every "
            "assessment against this build will be unverifiable on that input.",
            file=sys.stderr,
        )
        # 3, not 1. Registration succeeded and the warning matters, so it needs a
        # status a caller can tell apart from failure; every hard failure here leaves
        # through SystemExit, which is 1.
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

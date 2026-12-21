# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Extract everything the assessment will need, from inside the build environment.

This is the only tool that requires a build directory. Everything downstream
runs against what this produces, weeks or months later, when the build tree is
gone. So the rule is simple: if a fact can only be obtained here, it has to be
captured here.

The vulnerability databases are fetched with AUTOREV, which is deliberate: an
assessment wants current advisory data at build time. What matters is recording what it
resolved to, and the deployed database is a git checkout, so it can be asked directly.

That creates an asymmetry which explains deltas that would otherwise look
inexplicable:

    the primary assessment  used the database revision captured here, forever
    our re-assessment       uses whatever revision the current run pins

A generation-to-generation change can therefore come from our side moving while
the primary's stays put. Both revisions are recorded so that a reviewer can tell
which happened.

Usage:
    python -m tools.yocto.extract --deploy-dir tmp/deploy/images/genericx86-64 \
        --image core-image-full-cmdline --machine genericx86-64 \
        --db-dir tmp/deploy/sbom-cve-check-db --dl-dir ../downloads \
        --out extraction/
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import os
import pathlib
import shutil
import subprocess
import sys

from ..sbom import spdxio
from . import paths

SCHEMA = "aaa.extraction/1"

# What the build id is a digest of, in order. Adding or removing a key changes every
# build id, so this tuple and SCHEMA move together and a test pins the pair: a
# re-identification is then announced in a diff rather than discovered by an assessment
# that no longer resolves.
BODY_KEYS = (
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

# Settings that change what the analysis can conclude. Captured as effective
# values, because a local.conf reading is intent and this is what happened.
CONFIG_VARS = (
    "MACHINE",
    "DISTRO",
    "DISTRO_VERSION",
    "SPDX_INCLUDE_VEX",
    "SPDX_INCLUDE_SOURCES",
    "SPDX_INCLUDE_COMPILED_SOURCES",
    "SPDX_INCLUDE_PACKAGECONFIG",
    "SPDX_INCLUDE_BUILD_VARIABLES",
    "SPDX_PRETTY",
    "BB_NO_NETWORK",
    "BB_SRCREV_POLICY",
    "BB_GENERATE_MIRROR_TARBALLS",
    "DL_DIR",
)

# Large artefacts. Recorded by digest and left where they are: copying multiple
# gigabytes into a management repository defeats the point of extracting a small
# bundle in the first place.
BY_DIGEST_ONLY = ("*.rootfs.spdx.json", "*.rootfs.sbom-cve-check.spdx.json")

# Small enough to travel with the extraction.
COPIED = ("*.rootfs.vex.json", "*.rootfs.sbom-cve-check.yocto.json")


def _run(command: list[str]) -> str | None:
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    return result.stdout.strip()


def _git_head(path: str | pathlib.Path) -> dict | None:
    """Revision of a git checkout, plus whether it is dirty.

    Used for layers and for the deployed vulnerability databases. A dirty tree
    is recorded rather than rejected, because refusing would only encourage
    somebody to commit noise to get past the check.
    """
    root = pathlib.Path(path)
    if not root.exists():
        return None
    sha = _run(["git", "-C", str(root), "rev-parse", "HEAD"])
    if sha is None:
        return None
    status = _run(["git", "-C", str(root), "status", "--porcelain"])
    described = _run(["git", "-C", str(root), "describe", "--tags", "--always"])
    committed = _run(["git", "-C", str(root), "log", "-1", "--format=%cI"])
    return {
        "path": str(root),
        "revision": sha,
        "describe": described,
        "head_committed_at": committed,
        "dirty": bool(status),
    }


def _database_revisions(db_dir: str) -> dict:
    """Ask each deployed database what it actually is.

    The recipes unpack straight into the deploy directory, so every database is
    a git checkout. That makes the resolved AUTOREV directly readable, which is
    the point of doing it here rather than reconstructing it later.
    """
    out: dict[str, dict] = {}
    root = pathlib.Path(db_dir)
    if not root.exists():
        return out
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        head = _git_head(child)
        if head is None:
            out[child.name] = {
                "path": str(child),
                "revision": None,
                "note": "not a git checkout; revision could not be captured",
            }
            continue
        head["resolved_from"] = "AUTOREV"
        out[child.name] = head
    return out


def _layers() -> list[dict]:
    listing = _run(["bitbake-layers", "show-layers"])
    if listing is None:
        return []
    found: list[dict] = []
    seen: set[str] = set()
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[1].startswith("/"):
            continue
        # Layers of one repository share a checkout; record each repo once.
        repo = _run(["git", "-C", parts[1], "rev-parse", "--show-toplevel"])
        if repo is None or repo in seen:
            continue
        seen.add(repo)
        head = _git_head(repo)
        if head:
            head["layer"] = parts[0]
            found.append(head)
    return found


def _config() -> dict[str, str | None]:
    values: dict[str, str | None] = {}
    for name in CONFIG_VARS:
        values[name] = _run(["bitbake-getvar", "--value", name])
    return values


def _autorev_recipes(image: str) -> list[str] | None:
    """Every recipe whose revision was resolved rather than pinned.

    Deliberate for the databases; worth knowing about anywhere else, since it
    means the same build cannot be described by a revision list alone.
    """
    dump = _run(["bitbake", "-e", image])
    if dump is None:
        return None
    return sorted(
        {
            line.split("=", 1)[0].strip().removeprefix("SRCREV:pn-")
            for line in dump.splitlines()
            if line.startswith("SRCREV") and "AUTOREV" in line
        }
    )


def extract(args: argparse.Namespace) -> dict:
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    deploy = pathlib.Path(args.deploy_dir)

    artefacts: dict[str, dict] = {}
    for pattern in BY_DIGEST_ONLY:
        for path in sorted(deploy.glob(f"{args.image}-{args.machine}{pattern[1:]}")):
            artefacts[path.name] = {
                "location": str(path.resolve()),
                "sha256": spdxio.sha256_file(path),
                "bytes": path.stat().st_size,
                "travels": False,
            }
    for pattern in COPIED:
        for path in sorted(deploy.glob(f"{args.image}-{args.machine}{pattern[1:]}")):
            shutil.copy2(path, out / path.name)
            artefacts[path.name] = {
                "location": path.name,
                "sha256": spdxio.sha256_file(path),
                "bytes": path.stat().st_size,
                "travels": True,
            }

    if not artefacts:
        print(
            f"no artefacts matched {args.image}-{args.machine} under {deploy}",
            file=sys.stderr,
        )

    databases = _database_revisions(args.db_dir)
    layers = _layers() if not args.no_bitbake else []
    config = _config() if not args.no_bitbake else {}

    # Where each thing sat, kept out of the digested body. A build id says what was
    # built; a path says which machine built it, so with these inside the digest,
    # moving the build directory renames the build. DL_DIR is here for the same reason:
    # what matters is which archives were fetched, which the evidence bundle records by
    # digest.
    raw_layers = {entry["layer"]: entry.pop("path") for entry in layers}
    raw_databases = {name: entry.pop("path") for name, entry in databases.items()}
    raw_dl_dir = str(pathlib.Path(args.dl_dir).resolve()) if args.dl_dir else None
    raw_deploy = str(pathlib.Path(args.deploy_dir).resolve())

    # The roots this build's paths are made of. Named, so a path can be rewritten into
    # the role it plays instead of the machine it sat on: the same move Yocto makes
    # with DEBUG_PREFIX_MAP before a path reaches a debug symbol.
    roots = {
        "DL_DIR": raw_dl_dir,
        "DEPLOY_DIR_IMAGE": raw_deploy,
        "DB_DIR": str(pathlib.Path(args.db_dir).resolve()) if args.db_dir else None,
        **{f"LAYERDIR:{name}": path for name, path in raw_layers.items()},
        "HOME": str(pathlib.Path.home()),
    }
    # TOPDIR and TMPDIR are worth naming even though nothing above is expressed
    # relative to them, because DEPLOY_DIR_IMAGE and DB_DIR usually are.
    deploy_root = pathlib.Path(raw_deploy)
    for parent in deploy_root.parents:
        if parent.name == "tmp":
            roots["TMPDIR"] = str(parent)
            roots["TOPDIR"] = str(parent.parent)
            break

    # Paths are rewritten into the role each one played, as Yocto rewrites a build path
    # before it reaches a debug symbol: `${DL_DIR}` says what the directory was for.
    # Only the artefacts keep a real path, because one registered by digest still has to
    # be retrievable, and `resolvable_from` in artefacts.json says whether that path
    # means anything off this machine.
    #
    # Still outside content_digest: the id is the digest of the body, so improving how a
    # record describes where things sat would rename every build.
    locations = {
        "note": "not covered by content_digest: where things sat. Paths are canonical "
        "(the role each played) so the record says nothing about one machine; only "
        "the artefacts keep a real path, because they have to be retrievable.",
        "dl_dir": paths.canonical_path(raw_dl_dir, roots),
        "artefacts": {
            name: entry.pop("location")
            for name, entry in artefacts.items()
            if not entry["travels"]
        },
        "layers": {
            name: paths.canonical_path(path, roots)
            for name, path in raw_layers.items()
        },
        "vulnerability_databases": {
            name: paths.canonical_path(path, roots)
            for name, path in raw_databases.items()
        },
    }
    config.pop("DL_DIR", None)

    body = {
        "schema": SCHEMA,
        "image": args.image,
        "machine": args.machine,
        "artefacts": artefacts,
        "vulnerability_databases": databases,
        "layers": layers,
        "config": config,
        "autorev_recipes": (
            _autorev_recipes(args.image)
            if args.scan_autorev and not args.no_bitbake
            else None
        ),
        "tooling": {
            "bitbake": _run(["bitbake", "--version"]) if not args.no_bitbake else None,
            "sbom_cve_check": _run(["sbom-cve-check", "--version"]),
        },
    }
    if tuple(body) != BODY_KEYS:
        raise SystemExit(
            "the extraction body changed shape while BODY_KEYS stayed as it was. The "
            "build id is a digest of this body, so a change here renames every build "
            "and every assessment citing one stops resolving. Update BODY_KEYS and "
            "bump SCHEMA in the same commit, so the re-identification is stated."
        )
    manifest = {
        **body,
        # The build identity is a function of what was extracted, so registering
        # it is what freezes the inputs. Nothing before this point is frozen and
        # nothing after it moves.
        "build_id": spdxio.sha256_canonical(body)[7:23],
        "content_digest": spdxio.sha256_canonical(body),
        "locations": locations,
        "extracted_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
        # The hostname is deliberately not recorded. On a developer workstation it
        # is a person's name, the registry is committed, and knowing which machine
        # ran the extraction answers no question the build id does not already
        # answer. Nothing reads it.
    }
    spdxio.write_json(out / "extraction.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy-dir", required=True, help="DEPLOY_DIR_IMAGE")
    parser.add_argument("--image", required=True)
    parser.add_argument("--machine", required=True)
    parser.add_argument(
        "--db-dir",
        default="tmp/deploy/sbom-cve-check-db",
        help="SBOM_CVE_CHECK_DEPLOY_DB_DIR",
    )
    parser.add_argument("--dl-dir")
    parser.add_argument(
        "--scan-autorev",
        action="store_true",
        help="run bitbake -e to list every AUTOREV recipe (slow)",
    )
    parser.add_argument(
        "--no-bitbake",
        action="store_true",
        help="skip anything needing bitbake; for testing only, since the result "
        "will be missing facts that cannot be recovered later",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    manifest = extract(args)
    print(f"build_id={manifest['build_id']} digest={manifest['content_digest']}")
    for name, entry in manifest["vulnerability_databases"].items():
        print(f"  db {name}: {entry.get('revision')} ({entry.get('describe')})")
    travelling = [n for n, a in manifest["artefacts"].items() if a["travels"]]
    staying = [n for n, a in manifest["artefacts"].items() if not a["travels"]]
    print(f"  copied: {len(travelling)}   referenced by digest: {len(staying)}")
    if manifest.get("autorev_recipes"):
        print(f"  AUTOREV recipes: {', '.join(manifest['autorev_recipes'])}")
    dirty = [
        layer["layer"] for layer in manifest["layers"] if layer.get("dirty")
    ]
    if dirty:
        print(f"  uncommitted changes in: {', '.join(dirty)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

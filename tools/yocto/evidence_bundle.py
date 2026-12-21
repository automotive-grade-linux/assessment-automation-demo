# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Build the evidence bundle for one assessment run.

The build does not need to be reproducible for the assessment to be. What has to be
frozen is what an agent may look at, and that is far smaller than a build tree: for
almost every question the answer is a *file list* and a handful of recipe variables.

So the bundle carries derived facts and the payload stays in the snapshot behind
tools/aaa/broker.py. Retention is then megabytes rather than a build tree, and what the
agent can reach is bounded and logged.

This bundle answers a different question from the compiled-sources index:

    bundle  does this path exist upstream at all?
    index   was this path compiled into the image?

A derived affected path that exists upstream but is absent from the index is
evidence the code was not compiled. A path that does not exist upstream is
evidence the derivation was wrong, and must never be read as the first case.

**Keyed on the recipe, not on a component name.** Yocto ships many packages per recipe
and renames most of them - `openssl` ships `libcrypto3`, `acl` ships `libacl1` - so
matching DL_DIR filenames against a component name finds archives for 83 of 603
components against 503 keyed on the recipe. The normalised index states the join: a
source-purpose component carries the archive filename as its name, and its element
namespace names the recipe that fetched it.

**Git-fetched recipes are listed from the mirror.** A tarball has a file list; a git
recipe has a bare clone under `DL_DIR/git2/`, and `git ls-tree -r <revision>` lists it
at the revision this build used - 91,327 paths for `linux-yocto` in five seconds, no
unpacking. Without it the components carrying the most residual CVEs are the ones with
no manifest. The revision comes from the build through `tools/yocto/recipe_vars.py`:
`SRCREV`, or `SRCREV_<name>` per named entry in SRC_URI, because a recipe like
`linux-yocto` fetches two repositories and has no plain SRCREV.

Usage:
    python -m tools.yocto.evidence_bundle --dl-dir DL_DIR --components components.json \
        --recipe-vars vars.json --normalized normalized.index.json \
        --out runs/<id>/evidence-bundle
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import pathlib
import subprocess
import tarfile
import zipfile

from ..sbom import spdxio
from .paths import recipe_of

SCHEMA = "aaa.evidence-bundle/1"

# Small text files whose *content* genuinely decides something: licence
# identification, upstream provenance, build option discovery. Anything outside
# this list stays in the snapshot and is fetched through the broker, where the
# access is recorded.
INLINE_ALLOWLIST = (
    "COPYING",
    "COPYING.LIB",
    "LICENSE",
    "LICENSE.txt",
    "NOTICE",
    "configure.ac",
    "meson_options.txt",
)
INLINE_MAX_BYTES = 64 * 1024

# A recipe extended by BBCLASSEXTEND builds the same source under another name.
VARIANT_SUFFIXES = ("-native", "-nativesdk", "-cross", "-crosssdk", "-initial")

ARCHIVE_SUFFIXES = (
    ".tar.gz",
    ".tar.xz",
    ".tar.bz2",
    ".tar.zst",
    ".tgz",
    ".zip",
)


def archives_for(dl_dir: pathlib.Path, component: str, version: str | None) -> list[pathlib.Path]:
    """Candidate archives in DL_DIR for a component.

    Matching is by filename prefix because DL_DIR is flat and holds artefacts for
    every recipe ever fetched. A component with no match is reported rather than
    guessed at.
    """
    found = []
    for path in sorted(dl_dir.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if not name.lower().endswith(ARCHIVE_SUFFIXES):
            continue
        stem = name.split(".tar")[0].split(".zip")[0]
        if stem == component or stem.startswith(f"{component}-"):
            if version and version not in stem and stem != component:
                continue
            found.append(path)
    return found


def recipe_map(normalized: dict) -> tuple[dict, dict]:
    """`component -> recipe` and `recipe -> [archive filename]`, from the index.

    Both come out of the element namespace rather than out of any name, which is what
    makes the join exact. A source-purpose component *is* an archive: its name is the
    filename Yocto fetched.
    """
    recipe_of_component: dict[str, str] = {}
    archives_of_recipe: dict[str, list[str]] = collections.defaultdict(list)
    for entry in normalized.get("components", []):
        elements = (entry.get("deferred") or {}).get("elements") or []
        recipe = recipe_of(elements[0]) if elements else None
        if not recipe:
            continue
        if "source" in (entry.get("purposes") or []):
            archives_of_recipe[recipe].append(entry["name"])
        else:
            recipe_of_component[entry["name"]] = recipe
    return recipe_of_component, dict(archives_of_recipe)


def git_sources(src_uri: str | None, revisions: dict | None) -> list[dict]:
    """The git repositories a recipe fetches, each with the revision it was pinned to.

    A named SRC_URI entry takes its revision from `SRCREV_<name>`, an unnamed one from
    `SRCREV`. `linux-yocto` has two named entries and no plain SRCREV, so reading only
    SRCREV would have skipped the component this whole path exists for.
    """
    found = []
    for word in (src_uri or "").split():
        if not word.startswith(("git://", "gitsm://")):
            continue
        url, _, options = word.partition(";")
        settings = dict(
            option.split("=", 1) for option in options.split(";") if "=" in option
        )
        name = settings.get("name")
        revision = (revisions or {}).get(f"SRCREV_{name}" if name else "SRCREV")
        # The bare clone's directory name: the URL without its scheme, slashes turned
        # into dots. Yocto's own convention, and the tarball beside it is a mirror of
        # the same thing.
        bare = url.split("://", 1)[-1].replace("/", ".")
        found.append({"url": url, "name": name, "revision": revision, "bare": bare})
    return found


def _list_git(dl_dir: pathlib.Path, source: dict) -> tuple[list[str], dict | None]:
    """Paths at one revision of a bare mirror, or nothing with the reason recorded."""
    repo = dl_dir / "git2" / source["bare"]
    if not repo.is_dir():
        return [], {**source, "listed": False, "why": "no bare clone under DL_DIR/git2"}
    if not source["revision"] or source["revision"] == "INVALID":
        return [], {**source, "listed": False, "why": "no usable revision was captured "
                                                      "for this entry"}
    result = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", source["revision"]],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return [], {**source, "listed": False,
                    "why": f"git ls-tree failed: {result.stderr.strip()[:200]}"}
    paths = [line for line in result.stdout.splitlines() if line]
    return paths, {**source, "listed": True, "path_count": len(paths)}


def _list_archive(path: pathlib.Path) -> list[str]:
    """Paths inside an archive. Contents are not read."""
    entries: list[str] = []
    if path.name.lower().endswith(".zip"):
        with zipfile.ZipFile(path) as archive:
            return [i.filename for i in archive.infolist() if not i.is_dir()]
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            if member.isfile():
                entries.append(member.name)
    return entries


def _strip_root(entries: list[str]) -> list[str]:
    """Drop the single top-level directory an archive usually unpacks into.

    Paths in the bundle are repository-relative for the same reason the index
    normalises them: an affected-file list from a fix commit is written that way,
    and the two have to be comparable.
    """
    roots = {entry.split("/", 1)[0] for entry in entries if "/" in entry}
    if len(roots) != 1:
        return sorted(entries)
    root = roots.pop()
    stripped = []
    for entry in entries:
        stripped.append(entry[len(root) + 1 :] if entry.startswith(root + "/") else entry)
    return sorted(p for p in stripped if p)


def _below_root(name: str) -> str:
    """An archive member's path with the single unpack directory removed.

    Both ends of the allowlist match have to be the same shape. A wanted set built
    from full member names (``acl-2.3.2/COPYING``) and compared against names with the
    root stripped (``COPYING``) matches nothing at all, and the bundle it writes has an
    empty ``inline_files`` that reads as archives with no licence file in them.
    """
    return name.split("/", 1)[-1] if "/" in name else name


def _inline(path: pathlib.Path, entries: list[str]) -> dict[str, str]:
    wanted = {
        _below_root(entry)
        for entry in entries
        if _below_root(entry) in INLINE_ALLOWLIST
    }
    if not wanted or path.name.lower().endswith(".zip"):
        return {}
    out: dict[str, str] = {}
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            if not member.isfile():
                continue
            candidate = _below_root(member.name)
            if candidate not in wanted or member.size > INLINE_MAX_BYTES:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            out[candidate] = handle.read().decode("utf-8", "replace")
    return out


# What a digested body may not contain: a timestamp, and where anything sat. With
# `dl_dir_snapshot.path` inside the digest, the same DL_DIR mirrored on another machine
# produces a different bundle digest and therefore a different registration digest.
# Identity is content; location goes in `locations`, as extraction does it.
DIGEST_EXCLUDED = ("content_digest", "built_at", "locations")


def index_digest(index: dict) -> str:
    """The digest of a bundle index, recomputed from the index itself.

    Written by build() and checked by tools/aaa/broker.py, so that a Skill reading a
    bundle is reading the one whose digest the registration records.
    """
    return spdxio.sha256_canonical(
        {k: v for k, v in index.items() if k not in DIGEST_EXCLUDED}
    )


def build(
    dl_dir: str,
    components: list[dict],
    recipe_vars: dict[str, dict] | None,
    out_dir: str,
    normalized: dict | None = None,
    recipes_not_parsed: list[str] | None = None,
) -> dict:
    root = pathlib.Path(dl_dir)
    target = pathlib.Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)

    recipe_of_component, archives_of_recipe = (
        recipe_map(normalized) if normalized else ({}, {})
    )
    wanted = [c["name"] if isinstance(c, dict) else c for c in components]
    versions = {
        c["name"]: c.get("version") for c in components if isinstance(c, dict)
    }

    # One manifest per recipe, because that is what an archive belongs to: the bundle
    # grows with recipes rather than with the 603 packages they were split into.
    # A variant builds the target's source: `acl-native` and `acl` are one recipe file
    # extended by BBCLASSEXTEND, and the index gives the variant its own namespace with
    # no source component under it, so the variant is folded onto its target.
    def target_of(recipe: str) -> str:
        for suffix in VARIANT_SUFFIXES:
            if recipe.endswith(suffix) and recipe[: -len(suffix)] in archives_of_recipe:
                return recipe[: -len(suffix)]
        return recipe

    by_recipe: dict[str, list[str]] = collections.defaultdict(list)
    for name in wanted:
        by_recipe[target_of(recipe_of_component.get(name) or name)].append(name)

    entries: dict[str, dict] = {}
    manifests: dict[str, dict] = {}
    missing: list[str] = []
    git_report: list[dict] = []

    for recipe, served in sorted(by_recipe.items()):
        archives: list[pathlib.Path] = []
        # A recipe fetches more than archives: patches, a plain file, a signature,
        # and the index names all of them as source components. Only an archive has a
        # file list; the rest are counted so that nothing drops out silently.
        other: list[str] = []
        for filename in archives_of_recipe.get(recipe, []):
            candidate = root / filename
            if not candidate.is_file():
                continue
            if filename.lower().endswith(ARCHIVE_SUFFIXES):
                archives.append(candidate)
            else:
                other.append(filename)
        if not archives:
            # No archive named by the index: fall back to the old name-prefix rule,
            # which still catches a recipe the index says nothing about.
            archives = archives_for(root, recipe, versions.get(recipe))

        variables = (recipe_vars or {}).get(recipe) or {}
        sources: list[dict] = []
        paths: list[str] = []
        inline: dict[str, str] = {}

        for archive in archives:
            if archive.name.startswith("git2_"):
                # The mirror tarball holds a bare repository, not a file tree; the
                # unpacked clone beside it is what can be listed. Recorded as a source
                # either way, because its digest is what the build fetched.
                sources.append(
                    {
                        "artefact": archive.name,
                        "sha256": spdxio.sha256_file(archive),
                        "bytes": archive.stat().st_size,
                        "kind": "git_mirror",
                    }
                )
                continue
            raw = _list_archive(archive)
            paths.extend(_strip_root(raw))
            inline.update(_inline(archive, raw))
            sources.append(
                {
                    "artefact": archive.name,
                    "sha256": spdxio.sha256_file(archive),
                    "bytes": archive.stat().st_size,
                    "kind": "archive",
                }
            )

        git_paths: list[dict] = []
        for source in git_sources(variables.get("SRC_URI"), variables):
            listed, report = _list_git(root, source)
            paths.extend(listed)
            if report:
                git_report.append({"recipe": recipe, **report})
                git_paths.append(report)

        # Covered means there is something to answer with. A git source that could not
        # be listed leaves a recipe with no manifest, and calling that covered turns
        # "nobody could look" into "the file is not there". The reason stays in
        # git_listings either way.
        if not sources and not any(entry.get("listed") for entry in git_paths):
            missing.extend(served)
            continue

        paths = sorted(set(paths))
        record = {
            "recipe": recipe,
            "components": sorted(served),
            "sources": sources,
            "git_sources": git_paths,
            "fetched_but_not_listable": sorted(other),
            # null rather than {} when nothing was captured for this recipe. An
            # empty map reads as "this recipe configures nothing", and a Skill that
            # takes it that way concludes a feature was not built when the truth is
            # that nobody asked. Absence of evidence is not evidence of absence.
            "recipe_vars": (recipe_vars or {}).get(recipe),
            "path_count": len(paths),
            "paths_digest": spdxio.sha256_canonical(paths),
            "paths": paths,
            "inline_files": inline,
        }
        spdxio.write_json(target / f"{recipe}.json", record)
        manifests[recipe] = record
        for name in served:
            entries[name] = {
                "recipe": recipe,
                "file": f"{recipe}.json",
                "path_count": len(paths),
                "paths_digest": record["paths_digest"],
                "artefacts": [source["sha256"] for source in sources],
                "recipe_vars_captured": record["recipe_vars"] is not None,
            }

    body = {
        "schema": SCHEMA,
        "dl_dir_snapshot": {
            # The role, not the location. Which directory it was is a property of the
            # machine; that it was DL_DIR is what a reader needs, and it is the same
            # everywhere, so it can live inside the digest.
            "path": "${DL_DIR}",
            "artefact_count": sum(
                len(m["sources"]) for m in manifests.values()
            ),
        },
        "components": entries,
        # One manifest per recipe, and the recipes that produced no manifest at all.
        "recipes": {
            recipe: {
                "file": f"{recipe}.json",
                "components": manifest["components"],
                "path_count": manifest["path_count"],
                "paths_digest": manifest["paths_digest"],
            }
            for recipe, manifest in sorted(manifests.items())
        },
        "components_without_archive": sorted(missing),
        "components_with_recipe_vars": sum(
            1 for e in entries.values() if e["recipe_vars_captured"]
        ),
        # Recipes the build itself could not parse, so their components have a file
        # manifest and no variables. Recorded because "asked and the build could not
        # answer" is a different claim from "nobody asked", and only one of them is a
        # gap in this pipeline.
        "recipes_not_parsed": sorted(recipes_not_parsed or []),
        # Which git-fetched recipes were listed and which were not, with the reason.
        # A recipe whose revision nobody captured has no manifest, and that has to be
        # visible rather than looking like a recipe with no files.
        "git_listings": sorted(git_report, key=lambda item: (item["recipe"],
                                                            item.get("bare") or "")),
        "scope_note": "Only components under assessment are included. Nothing "
        "outside this list is reachable through the broker.",
    }
    index = {
        **body,
        "built_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "locations": {
            "dl_dir": str(root),
            "note": "not covered by content_digest: where the archives sat, which is "
            "a property of the machine rather than of the bundle",
        },
    }
    index["content_digest"] = index_digest(index)
    spdxio.write_json(target / "index.json", index)
    return index


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dl-dir", required=True)
    parser.add_argument(
        "--components",
        required=True,
        help='JSON list of names, or [{"name":..., "version":...}]',
    )
    parser.add_argument(
        "--recipe-vars",
        help="JSON map of expanded recipe variables per component, captured with "
        "bitbake-getvar. PACKAGECONFIG is recorded unexpanded in the SBOM, so "
        "this is the only reliable source for it.",
    )
    parser.add_argument(
        "--normalized",
        help="the normalised index. Without it the bundle falls back to matching "
        "DL_DIR filenames against component names, which found 83 of 603 on the "
        "reference image",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    components = spdxio.read_json(args.components)
    recipe_vars: dict | None = None
    not_parsed: list[str] = []
    if args.recipe_vars:
        # Imported here rather than at the top: recipe_vars imports this module for the
        # recipe join, and one of the two has to break the cycle.
        from . import recipe_vars as recipe_vars_tool

        recipe_vars, not_parsed = recipe_vars_tool.read(args.recipe_vars)
    normalized = spdxio.read_json(args.normalized) if args.normalized else None
    index = build(
        args.dl_dir, components, recipe_vars, args.out, normalized, not_parsed
    )

    total_paths = sum(e["path_count"] for e in index["components"].values())
    size = sum(
        p.stat().st_size for p in pathlib.Path(args.out).glob("*.json")
    )
    inlined = sum(
        1
        for entry in index["recipes"].values()
        if spdxio.read_json(pathlib.Path(args.out) / entry["file"])["inline_files"]
    )
    # Paths counted per recipe rather than per component: the same manifest serves
    # every package a recipe produced, and adding it up per component would report a
    # number several times the size of the bundle.
    recipe_paths = sum(e["path_count"] for e in index["recipes"].values())
    print(
        f"components={len(index['components'])} recipes={len(index['recipes'])} "
        f"paths={recipe_paths} inlined={inlined} "
        f"recipe_vars={index['components_with_recipe_vars']} "
        f"bundle={size / 1e6:.2f}MB digest={index['content_digest']}"
    )
    listed = [g for g in index["git_listings"] if g["listed"]]
    if index["git_listings"]:
        print(
            f"git mirrors: {len(listed)} listed, "
            f"{len(index['git_listings']) - len(listed)} not"
        )
        for item in index["git_listings"]:
            if not item["listed"]:
                print(f"  {item['recipe']}: {item['why']}")
    if index["components_without_archive"]:
        print(
            "no archive found in DL_DIR for: "
            + ", ".join(index["components_without_archive"][:12])
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

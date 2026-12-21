# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""What this build patched, by CVE, read from the patches themselves.

The primary assessment reports `fix-file-included` for the CVEs it knew about. That
is not the same set as the CVEs this build carries a patch for: on the reference
build the patches name 165 CVEs, the primary calls 62 of them `fix-file-included`,
and **85 of them appear nowhere in the assessment at all** - the database had no
record, or `CVE_PRODUCT` did not match. When a candidate arrives months later from a
scanner or a distro tracker, "this build already patched it" has to be answerable,
and without this artefact it is not.

Answerable *after* the build is the point. Patch contents live in the layer
checkout, and upstream's own reader says so: it skips remote and compressed patches
because it cannot see them either. So the reading happens at extraction, and the
result travels with the registration.

Upstream's two rules are implemented exactly, from
`oe-core/meta/lib/oe/cve_check.py`:

    filename   `.*(CVE-\\d{4}-\\d{4,})`, case-insensitive, and only the LAST match
               in the name counts
    contents   every line beginning with `CVE:`, all ids on it, any delimiter

Both are needed. Of 1,249 patches in oe-core, 192 name a CVE in the filename and
211 carry one in a `CVE:` line - and 20 have the line without the name
(`handle-hup.patch` fixes CVE-2021-3468). A filename-only reader misses those, and
misses them silently, which is the shape of defect this repository exists to refuse.

What this does not do is decide anything. A patch naming a CVE is evidence that the
build addressed it; whether the patch is complete is a judgement, and it is recorded
as `fix_file_included` for a human or a Skill to weigh.

Usage:
    python -m tools.yocto.patch_cves --recipe-vars runs/<id>/recipe-vars.json \\
        --layers "<BBLAYERS>" --out runs/<id>/patched-cves.json
"""

from __future__ import annotations

import argparse
import collections
import pathlib
import re

from . import recipe_vars as recipe_vars_tool
from ..sbom import spdxio

SCHEMA = "aaa.patched-cves/1"

# Upstream's regexes, not paraphrases of them.
FILENAME = re.compile(r".*(CVE-\d{4}-\d{4,})", re.IGNORECASE)
IN_LINE = re.compile(r"CVE-\d{4}-\d{4,}")
MAX_PATCH_BYTES = 8 * 1024 * 1024


def from_filename(name: str) -> str | None:
    """The last CVE id in a filename, upstream's rule and its limitation.

    A patch called `0001-CVE-2026-1111-and-CVE-2026-2222.patch` yields only the
    second id here, because that is what upstream's matcher returns and a
    disagreement with upstream on which CVEs are patched would be invisible.
    """
    match = FILENAME.search(name)
    return match.group(1).upper() if match else None


def from_contents(text: str) -> set[str]:
    found: set[str] = set()
    for line in text.split("\n"):
        if line.startswith("CVE:"):
            found.update(IN_LINE.findall(line))
    return found


def patch_names(src_uri: str) -> list[str]:
    """The `file://` entries of a SRC_URI that look like patches."""
    names = []
    for entry in src_uri.split():
        if not entry.startswith("file://"):
            continue
        name = entry[len("file://"):].split(";", 1)[0]
        if name.endswith((".patch", ".diff")) or ".patch" in name:
            names.append(name.rsplit("/", 1)[-1])
    return names


def locate(layers: list[str]) -> dict[str, list[pathlib.Path]]:
    """Every patch in the layer checkouts, by basename.

    By basename because SRC_URI names a file and FILESPATH resolves it, and
    resolving FILESPATH per recipe would mean asking bitbake once per recipe again.
    A name that occurs in two layers is reported rather than picked between.
    """
    index: dict[str, list[pathlib.Path]] = collections.defaultdict(list)
    for layer in layers:
        root = pathlib.Path(layer)
        if not root.is_dir():
            continue
        for path in root.rglob("*.patch"):
            index[path.name].append(path)
        for path in root.rglob("*.diff"):
            index[path.name].append(path)
    return index


def build(recipe_vars: dict[str, dict], layers: list[str]) -> dict:
    available = locate(layers)
    components: dict[str, dict] = {}
    unscanned: list[str] = []
    ambiguous: list[str] = []

    for component, values in sorted(recipe_vars.items()):
        patches = patch_names((values or {}).get("SRC_URI") or "")
        if not patches:
            continue
        cves: dict[str, list[str]] = collections.defaultdict(list)
        for name in patches:
            from_name = from_filename(name)
            if from_name:
                cves[from_name].append(name)
            found = available.get(name) or []
            if len(found) > 1:
                ambiguous.append(f"{component}:{name}")
            if not found:
                # Upstream says the same thing about patches it cannot see: the
                # filename still counts, the contents are not scanned. Recorded so
                # that "no CVE line" and "never read" stay distinguishable.
                unscanned.append(f"{component}:{name}")
                continue
            path = found[0]
            if path.stat().st_size > MAX_PATCH_BYTES:
                unscanned.append(f"{component}:{name}")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for cve in sorted(from_contents(text)):
                if name not in cves[cve]:
                    cves[cve].append(name)
        if cves:
            components[component] = {
                "cves": {cve: sorted(files) for cve, files in sorted(cves.items())},
                "patch_count": len(patches),
            }

    body = {
        "schema": SCHEMA,
        "components": components,
        "rules": {
            "filename": FILENAME.pattern + " (case-insensitive, last match only)",
            "contents": "lines beginning with 'CVE:'",
            "source": "oe-core/meta/lib/oe/cve_check.py",
        },
        "patches_not_scanned": sorted(unscanned),
        "patch_names_in_several_layers": sorted(ambiguous),
        "note": "A patch naming a CVE is evidence that this build addressed it. "
        "Whether the fix is complete is a judgement and is not made here.",
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recipe-vars", required=True, help="expanded SRC_URI per component")
    parser.add_argument("--layers", required=True, help="BBLAYERS, space separated")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    recipe_vars, _ = recipe_vars_tool.read(args.recipe_vars)
    record = build(recipe_vars, args.layers.split())
    spdxio.write_json(args.out, record)

    cves = {cve for entry in record["components"].values() for cve in entry["cves"]}
    print(
        f"components={len(record['components'])} cves={len(cves)} "
        f"digest={record['content_digest']}"
    )
    if record["patches_not_scanned"]:
        print(
            f"contents not read for {len(record['patches_not_scanned'])} patch(es); "
            "their filenames still counted",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

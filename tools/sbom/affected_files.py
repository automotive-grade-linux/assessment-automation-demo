# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Derive affected source files from an advisory's patch references.

This was going to be a Skill. Measuring it showed the task is deterministic for
most of the cases that have any route at all, so it is a tool instead.

On the reference image, 11 of the 30 non-kernel residual CVEs carry a
patch-tagged reference. Seven resolve with no inference: the commit's own
``.patch`` lists the files it changed, and that is the answer. The remaining four
point at cgit and GitLab, whose URL shapes differ - a finite, enumerable
difference that belongs in a handler rather than in a model.

Retrieval happens in ``scripts/prefetch-patches.py``, not here. tools/ never
reaches the network, and a derivation that depends on a live fetch answers
differently when GitHub rate-limits - which is the variability the freeze exists
to remove. This module reads the pinned corpus.

Two things that look like judgement and are not:

*Which commit is the fix.* The Python CVEs carry five to eight references,
because a fix is backported across branches. The file sets are identical across
them, so choosing does not arise; take the union.

*Excluding tests.* ``Lib/test/test_tarfile.py`` changes in the same commit as
``Lib/tarfile.py`` but is not the vulnerable code. Path shape settles it.

What is left for a Skill is the case where no reference resolves and the advisory
prose is the only source. That is genuinely weaker evidence and is marked as such,
so the strength reaches the score rather than being flattened into "we have
files".

Usage:
    scripts/prefetch-patches.py --cves C --records R --out runs/<id>/patch-corpus
    python -m tools.sbom.affected_files --cves C --records R \
        --patch-corpus runs/<id>/patch-corpus \
        --out runs/<id>/affected-files.json
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re

SCHEMA = "aaa.affected-files/1"

SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".py", ".rs", ".go", ".S")

# Test code changes alongside a fix and is not the vulnerable code. Excluding it
# is path shape, not judgement.
TEST_MARKERS = ("/test/", "/tests/", "/test_", "Lib/test/")


def _is_test(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    # Compare with a leading slash so a repository-root test/ directory matches
    # the same marker as a nested one. OpenSSL's fix commits touch top-level
    # test/, and without this the test file survives, fails the upstream
    # existence check, and sinks an otherwise complete exclusion.
    slashed = "/" + path
    return base.startswith("test_") or any(m in slashed for m in TEST_MARKERS)


# Forge URL shapes. Enumerable, so a handler rather than a model.
FORGES = {
    "github_commit": re.compile(
        r"^(https?://github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40})"
    ),
    "cgit": re.compile(r"^https?://[^/]*cgit[^/]*/.*[?&]id=([0-9a-f]{7,40})"),
    "gitlab_commit": re.compile(
        r"^(https?://gitlab\.[^/]+/.+/-/commit/[0-9a-f]{7,40})"
    ),
}


def classify(url: str) -> str:
    for name, pattern in FORGES.items():
        if pattern.match(url or ""):
            return name
    return "unresolvable"


def files_from_patch(text: str) -> list[str]:
    """Changed files, from a patch already retrieved and pinned."""
    return sorted(set(re.findall(r"^diff --git a/(\S+) b/\S+", text, re.M)))


def patch_references(record: dict) -> list[str]:
    urls: list[str] = []
    containers = record.get("containers", {}) or {}
    for section in [containers.get("cna") or {}] + (containers.get("adp") or []):
        for reference in section.get("references", []) or []:
            tags = [t.lower() for t in (reference.get("tags") or [])]
            if "patch" in tags and reference.get("url"):
                urls.append(reference["url"])
    return urls


def program_files(record: dict) -> list[str]:
    files: list[str] = []
    containers = record.get("containers", {}) or {}
    for section in [containers.get("cna") or {}] + (containers.get("adp") or []):
        for affected in section.get("affected", []) or []:
            files.extend(affected.get("programFiles", []) or [])
    return sorted(set(files))


# What a description would have to contain for a prose reading to yield anything. The
# regexes are deliberately loose: they order the work list, they never remove a subject
# from it. A model may read a shape these miss, and a filter that dropped the subject
# would make that unrecoverable, so `nothing_to_read` is a rank, not a verdict.
_PATH_LIKE = re.compile(r"[\w./-]+\.(?:c|h|cpp|cc|py|pl|sh|java|go|rs)\b")
_FUNCTION_LIKE = re.compile(r"\b[a-z_][a-z0-9_]{2,}\(\)")


def prospect(record: dict) -> str:
    """Whether this advisory's prose has anything a reading could extract.

    Measured on the reference image before this existed: of 83 unresolved CVEs, 17
    descriptions name something path-shaped, 8 name only a function, and 58 name
    neither. The Skill was asked about them in CVE-id order, so a run limited to three
    subjects spent all three on the 58 - and reported, correctly, that there was nothing
    to extract. That is a subject-selection defect being read as a model result.
    """
    text = " ".join(
        (item.get("value") or "")
        for item in (((record.get("containers") or {}).get("cna") or {}).get(
            "descriptions"
        ) or [])
    )
    if _PATH_LIKE.search(text):
        return "path_named"
    if _FUNCTION_LIKE.search(text):
        return "function_named"
    return "nothing_to_read"


def derive(cve: str, record: dict, corpus: dict[str, str] | None) -> dict:
    """Return one entry: files, provenance, strength, and what did not resolve."""
    declared = program_files(record)
    if declared:
        # The record says it. Nothing to derive, and the strongest provenance
        # available.
        return {
            "files": declared,
            "provenance": "cvelist_v5.programFiles",
            "strength": "strong",
            "note": None,
        }

    references = patch_references(record)
    if not references:
        return {
            "files": [],
            "provenance": None,
            "strength": None,
            "note": "no programFiles and no patch-tagged reference: no route from "
            "the record. Advisory prose is the only remaining source, and it is "
            "weaker evidence.",
        }

    shapes = collections.Counter(classify(url) for url in references)
    collected: set[str] = set()
    statuses: collections.Counter = collections.Counter()

    for url in references:
        shape = classify(url)
        if shape != "github_commit":
            statuses[shape] += 1
            continue
        text = (corpus or {}).get(url)
        if text is None:
            statuses["not_in_corpus"] += 1
            continue
        statuses["ok"] += 1
        collected.update(files_from_patch(text))

    source = sorted(f for f in collected if f.endswith(SOURCE_SUFFIXES))
    excluded_tests = sorted(f for f in source if _is_test(f))
    kept = [f for f in source if not _is_test(f)]

    if not kept:
        return {
            "files": [],
            "provenance": None,
            "strength": None,
            "reference_shapes": dict(shapes),
            "fetch_status": dict(statuses),
            "note": "patch references exist but none resolved to changed source "
            "files here. Shapes other than a GitHub commit URL need a handler, "
            "not a model.",
        }

    return {
        "files": kept,
        "provenance": "derived:fix_commit",
        "strength": "strong",
        "reference_shapes": dict(shapes),
        "fetch_status": dict(statuses),
        "excluded_tests": excluded_tests,
        "note": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cves", required=True, help='[[component, cve, notes], ...] or [cve, ...]'
    )
    parser.add_argument(
        "--records",
        required=True,
        help="directory of CVE List V5 records, one <CVE>.json per CVE",
    )
    parser.add_argument(
        "--patch-corpus",
        help="pinned corpus from scripts/prefetch-patches.py. Without it only "
        "programFiles resolves, which is the correct offline behaviour",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    raw = json.loads(pathlib.Path(args.cves).read_text())
    entries = [
        (item[0], item[1]) if isinstance(item, list) else (None, item) for item in raw
    ]
    records = pathlib.Path(args.records)

    corpus: dict[str, str] = {}
    if args.patch_corpus:
        root = pathlib.Path(args.patch_corpus)
        index = json.loads((root / "index.json").read_text())
        for url, name in index.get("stored", {}).items():
            corpus[url] = (root / name).read_text()

    affected: dict[str, list[str]] = {}
    provenance: dict[str, str] = {}
    strength: dict[str, str] = {}
    notes: dict[str, str] = {}
    # What this route could not resolve, named rather than only counted. It is the
    # work list for the prose Skill, and a count is not a work list: without the
    # names the Skill was invoked once for a whole run with nothing to iterate.
    unresolved: list[dict] = []
    tally: collections.Counter = collections.Counter()

    for component, cve in entries:
        path = records / f"{cve}.json"
        if not path.exists():
            notes[cve] = "record not present in the frozen snapshot"
            tally["record_absent"] += 1
            continue
        result = derive(cve, json.loads(path.read_text()), corpus)
        if result["files"]:
            affected[cve] = result["files"]
            provenance[cve] = result["provenance"]
            strength[cve] = result["strength"]
            tally[result["provenance"]] += 1
        else:
            tally["unresolved"] += 1
            rank = prospect(json.loads(path.read_text()))
            tally[f"unresolved/{rank}"] += 1
            unresolved.append(
                {"cve": cve, "component": component, "prospect": rank}
            )
        if result.get("note"):
            notes[cve] = result["note"]

    payload = {
        "schema": SCHEMA,
        "affected_files": affected,
        "provenance": provenance,
        "strength": strength,
        "notes": notes,
        # Ordered by prospect, then by id. The Skill takes them in order and a limited
        # run therefore spends its calls where a reading can produce something.
        "unresolved": sorted(
            unresolved,
            key=lambda item: (
                {"path_named": 0, "function_named": 1}.get(item["prospect"], 2),
                item["cve"],
                item["component"] or "",
            ),
        ),
        "summary": dict(tally),
        "unresolved_needs": "a Skill reading advisory prose, marked as weaker "
        "evidence, or a forge handler for non-GitHub reference shapes",
        "prospect_note": "unresolved is ordered by what the description contains: "
        "path_named first, then function_named, then nothing_to_read. The rank orders "
        "the work list and never removes a subject from it.",
    }
    pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.out).write_text(
        json.dumps(payload, indent=1, sort_keys=True) + "\n"
    )
    print(json.dumps(payload["summary"], indent=1))
    print(f"{len(affected)} of {len(entries)} CVEs resolved with no inference")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

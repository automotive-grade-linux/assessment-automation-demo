# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Which components still need their identity resolved, and nothing else.

Resolving identity is the one place in this pipeline where inference is expensive and
the answer is durable. The judgement is "this component is that upstream project" -
and that does not change when a vulnerability database is republished, or when the
same component is built again at a new version. The version does change, and
`tools/aaa/registry.py` substitutes it from the build, so a mapping approved once holds.

So the cost of name matching should scale with the number of *components*, not
with the number of runs. This tool is what makes that true: it lists only components
that have never been answered, so a run either has new work or has none.

Three reasons a component is not in the queue, and the third is the one usually
missing from designs like this:

    identified   it already carries an identifier that can reach a database
    mapped       the registry holds an approved mapping, reused at this build's version
    unresolved   somebody looked and found nothing, and said so

Without the third, a component with no answer is asked about again every generation,
for ever, at full price. `unresolved` is not a verdict about the component - it
records that the question was put and the evidence did not support an answer, so it
is skipped until the evidence changes.

Usage:
    python -m tools.aaa.identity_queue --normalized runs/<id>/normalized.index.json \
        --registry skills/data/identifier-registry \
        [--assessments runs/<id>/gated.jsonl] --out runs/<id>/identity-queue.json
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

from . import registry as registry_tool
from ..sbom import spdxio

SCHEMA = "aaa.identity-queue/1"

# Why a component is not in the queue. The third is the one that bounds the cost of
# inference, and the fourth is the one that keeps host tooling out of it.
SKIP_REASONS = (
    "already_identified",
    "mapped_in_registry",
    "asked_and_unresolved",
    "not_shipped",
)


def build(
    index: dict,
    entries: dict[str, dict],
    residual: dict[str, int] | None = None,
) -> dict:
    residual = residual or {}
    queue: list[dict] = []
    skipped: collections.Counter = collections.Counter()

    for component in index.get("components", []):
        name = component["name"]
        # Only what shipped. Asking a model to identify a host compiler that never
        # reached the image spends inference on a component no recipient can be
        # affected by.
        if "install" not in (component.get("purposes") or []):
            skipped["not_shipped"] += 1
            continue
        if component.get("has_usable_identifier"):
            skipped["already_identified"] += 1
            continue
        entry = entries.get(name)
        if entry and (entry.get("accepted") or entry.get("lookup")):
            skipped["mapped_in_registry"] += 1
            continue
        if entry and entry.get("unresolved"):
            skipped["asked_and_unresolved"] += 1
            continue
        queue.append(
            {
                "component": name,
                "version": (component.get("versions") or [None])[0],
                "purls": component.get("purls") or [],
                "cpes": component.get("cpes") or [],
                "residual_cves": residual.get(name, 0),
            }
        )

    # Ordered by what it would buy: a component with thirty residual CVEs and no
    # identifier is thirty answers behind one mapping.
    queue.sort(key=lambda item: (-item["residual_cves"], item["component"]))
    body = {
        "schema": SCHEMA,
        "queue": queue,
        "skipped": dict(skipped),
        "note": "A mapping is approved once and reused at every later build's "
        "version; this queue is therefore the work that has never been done, not "
        "the work of this run.",
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--normalized", required=True)
    parser.add_argument("--registry", default="skills/data/identifier-registry")
    parser.add_argument(
        "--assessments",
        help="records to count residual CVEs from, so the queue is ordered by what "
        "resolving each component would settle",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    index = spdxio.read_json(args.normalized)
    entries = registry_tool._load_registry(args.registry)

    residual: collections.Counter = collections.Counter()
    if args.assessments:
        for line in pathlib.Path(args.assessments).read_text().splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            if record.get("entry_state") == "residual":
                residual[record["component"]["name"]] += 1

    report = build(index, entries, residual)
    spdxio.write_json(args.out, report)
    print(
        f"identity queue: {len(report['queue'])} component(s) never answered; "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["skipped"].items()))
    )
    for item in report["queue"][:8]:
        print(f"  {item['component']:28s} {item['residual_cves']:4d} residual CVEs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

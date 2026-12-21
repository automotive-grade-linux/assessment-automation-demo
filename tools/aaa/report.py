# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Collect the run's metrics.

Every figure carries the run id and the manifest digest. A reproducibility claim
made with unattributed numbers is not one, and the same discipline applies to
the numbers that end up on a slide.

Usage:
    python -m tools.aaa.report --assessments runs/<id>/proposed.jsonl \
        --manifest runs/<id>/manifest.json \
        --compiled-index runs/<id>/compiled-index.json \
        --out runs/<id>/metrics.json [--markdown runs/<id>/summary.md]
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

import yaml

from ..sbom import spdxio
from . import scope as aaa_scope


def metrics(records: list[dict], manifest: dict, index: dict,
            triage_scope: str = "product") -> dict:
    entry: collections.Counter = collections.Counter()
    scope: collections.Counter = collections.Counter()
    upstream: collections.Counter = collections.Counter()
    reasons: collections.Counter = collections.Counter()
    derived: collections.Counter = collections.Counter()
    gates: collections.Counter = collections.Counter()
    gate_fail_components: collections.Counter = collections.Counter()
    proposals: collections.Counter = collections.Counter()
    residual_components: collections.Counter = collections.Counter()
    affected_sources: collections.Counter = collections.Counter()
    comparison_redone: collections.Counter = collections.Counter()
    no_identifier = 0
    unassessed = 0
    excluded = 0

    for record in records:
        state = record["entry_state"]
        entry[state] += 1
        # Counted rather than inferred from an absence. A run whose queue held 153 fewer
        # records has to be able to say which they were and on what grounds.
        scope[record.get("product_scope")] += 1
        if aaa_scope.excluded(record, triage_scope) and not record.get("proposal"):
            excluded += 1
        up = record["upstream"]
        if up.get("status"):
            upstream[up["status"]] += 1
        if up.get("reason_class"):
            reasons[up["reason_class"]] += 1
            derived[(up["reason_class"], up.get("derived_by"))] += 1
        gate = record.get("gate")
        if gate:
            gates[gate["result"]] += 1
            if gate["result"] == "fail":
                gate_fail_components[record["component"]["name"]] += 1
            if gate["result"] == "pass":
                # Both keys, always, once there is a pass to report. A reader who
                # sees only `trusted` cannot tell zero re-comparisons from a metric
                # that was never computed, and the whole point of the split is to
                # state how much of the queue rests on trust.
                comparison_redone.setdefault("verified", 0)
                comparison_redone.setdefault("trusted", 0)
                redone = gate.get("comparison_redone", False)
                comparison_redone["verified" if redone else "trusted"] += 1
        proposal = record.get("proposal")
        if proposal:
            proposals[proposal["status"]] += 1
            if proposal.get("affected_files_source"):
                affected_sources[proposal["affected_files_source"]] += 1
        if state == "residual":
            residual_components[record["component"]["name"]] += 1
        if state == "unassessed":
            unassessed += 1
            if not up.get("usable_identifier"):
                no_identifier += 1

    components = index.get("components", {})
    enabled = sum(
        1 for c in components.values() if c.get("compiled_sources_enabled")
    )
    total_paths = sum(c["features"]["path_count"] for c in components.values())

    result = {
        "run_id": manifest["run_id"],
        "manifest_digest": manifest["content_digest"],
        "compiled_index_digest": index.get("content_digest"),
        "entry_states": dict(entry),
        "product_scope": {
            str(key): count for key, count in sorted(scope.items(), key=lambda kv: str(kv[0]))
        },
        # The scope that was applied, not where it came from. An override is an input to
        # the run, and a run that does not record it cannot explain a statement count.
        "triage_scope": triage_scope,
        "excluded_without_proposal": excluded,
        "upstream_status": dict(upstream),
        "reason_classes": dict(reasons.most_common()),
        "reason_class_by_origin": {
            f"{cls}/{origin}": count for (cls, origin), count in derived.most_common()
        },
        "gate_outcomes": dict(gates),
        "gate_failures_by_component": dict(gate_fail_components.most_common()),
        "proposals": dict(proposals),
        "residual_by_component": dict(residual_components.most_common(15)),
        "affected_files_source": dict(affected_sources),
        "unassessed_components": unassessed,
        "unassessed_without_usable_identifier": no_identifier,
        "index": {
            "components": len(components),
            "components_with_compiled_sources_enabled": enabled,
            "total_paths": total_paths,
        },
    }
    if comparison_redone:
        result["gate_pass_by_verification"] = dict(comparison_redone)
    return result


def as_markdown(data: dict) -> str:
    lines = [
        "## Assessment run summary",
        "",
        f"- run: `{data['run_id']}`",
        f"- manifest: `{data['manifest_digest']}`",
        f"- compiled index: `{data['compiled_index_digest']}`",
        "",
        "### Where the judgement went",
        "",
        "| entry state | count |",
        "|---|---:|",
    ]
    for key, value in sorted(data["entry_states"].items()):
        lines.append(f"| {key} | {value} |")

    if data["gate_outcomes"]:
        lines += [
            "",
            "### Completeness gate",
            "",
            "| outcome | count |",
            "|---|---:|",
        ]
        for key, value in sorted(data["gate_outcomes"].items()):
            lines.append(f"| {key} | {value} |")
        if data.get("gate_pass_by_verification"):
            lines += [
                "",
                "Of the verdicts that passed the gate:",
                "",
            ]
            for key, value in sorted(data["gate_pass_by_verification"].items()):
                # A pass means the re-done comparison *agreed* with upstream.
                # Contradicting upstream comes out as a fail, so it is counted
                # under gate_outcomes, not here.
                label = (
                    "comparison re-done and it agreed with upstream"
                    if key == "verified"
                    else "accepted on trust (source list sane, comparison not re-done)"
                )
                lines.append(f"- {value} — {label}")
        if data["gate_failures_by_component"]:
            lines += [
                "",
                "Tool-derived `not_affected` verdicts that did not survive the "
                "gate:",
                "",
            ]
            for name, count in data["gate_failures_by_component"].items():
                lines.append(f"- `{name}` — {count}")

    if data["proposals"]:
        lines += ["", "### Proposals", "", "| status | count |", "|---|---:|"]
        for key, value in sorted(data["proposals"].items()):
            lines.append(f"| {key} | {value} |")

    lines += [
        "",
        f"Components with no usable identifier: "
        f"{data['unassessed_without_usable_identifier']} of "
        f"{data['unassessed_components']} unassessed.",
        "",
        "Every figure above is a function of the manifest digest. Re-running the "
        "same manifest reproduces it.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assessments", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--compiled-index", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--markdown")
    parser.add_argument(
        "--policy", default="policy/triage-policy.yaml",
        help="read the triage scope from here, so the run records the scope it applied",
    )
    aaa_scope.add_argument(parser)
    args = parser.parse_args(argv)

    records = [
        json.loads(line)
        for line in pathlib.Path(args.assessments).read_text().splitlines()
        if line.strip()
    ]
    data = metrics(
        records,
        spdxio.read_json(args.manifest),
        spdxio.read_json(args.compiled_index),
        aaa_scope.resolve(
            yaml.safe_load(pathlib.Path(args.policy).read_text()), args.triage_scope
        ),
    )
    spdxio.write_json(args.out, data)
    if args.markdown:
        pathlib.Path(args.markdown).write_text(as_markdown(data), encoding="utf-8")
    print(json.dumps(data, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

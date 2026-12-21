#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Turn a gated run into a proposal set, an overlay and a delta.
#
# Fully implementable: every step is a tool in this repository, and the order
# between them is the design rather than a configuration choice.
#
# One option, and it is a parameter rather than a second job: --triage-scope names which
# components this run assesses. The default comes from policy/triage-policy.yaml, which
# says `product`, and `all` includes the ones the SBOM flags native. Auditing the build
# host is a real job that nobody needs yet; when someone does, it is this flag and not a
# patch. The three programs that act on the scope are given the same value, and
# tools/aaa/report.py records what was applied: an override is an input to the run.
#
# Usage: scripts/propose.sh <run-dir> <generation> [<previous-overlay>] [--triage-scope product|all]

set -euo pipefail

RUN="${1:?run directory required}"
GENERATION="${2:?generation number required}"
PREVIOUS=""
SCOPE_ARG=()
shift 2
while (($#)); do
    case "$1" in
        --triage-scope)
            SCOPE_ARG=(--triage-scope "${2:?product or all}")
            shift 2
            ;;
        --triage-scope=*)
            SCOPE_ARG=(--triage-scope "${1#*=}")
            shift
            ;;
        *)
            PREVIOUS="$1"
            shift
            ;;
    esac
done

need() { [[ -f "$1" ]] || { echo "missing required input: $1" >&2; exit 1; }; }
need "${RUN}/manifest.json"
need "${RUN}/compiled-index.json"
need "${RUN}/gated.jsonl"

AFFECTED="${RUN}/affected-files.json"
if [[ ! -f "$AFFECTED" ]]; then
    # Legitimate: without derived affected files nothing can be excluded, and
    # the run should say so rather than silently proposing nothing.
    echo "no ${AFFECTED}; no exclusion can be proposed this generation" >&2
    printf '{"affected_files":{},"provenance":{}}\n' > "$AFFECTED"
fi

BUNDLE_ARG=()
if [[ -d "${RUN}/evidence-bundle" ]]; then
    BUNDLE_ARG=(--evidence-bundle "${RUN}/evidence-bundle")
else
    # Without the bundle, upstream existence of a derived path cannot be
    # confirmed, so no not_affected will be proposed. That is the correct
    # outcome, not a degraded one.
    echo "no evidence bundle in ${RUN}; not_affected will not be proposed" >&2
fi

python3 -m tools.aaa.gate propose \
    --assessments "${RUN}/gated.jsonl" \
    --compiled-index "${RUN}/compiled-index.json" \
    --affected-files "$AFFECTED" \
    "${BUNDLE_ARG[@]}" \
    "${SCOPE_ARG[@]}" \
    --run "${RUN}" \
    --out "${RUN}/proposed.jsonl"

# What people established, folded into the evidence set. Two of the three justifications
# that are decidable_by human require statements no machine can make, so without this they
# cannot complete and the vocabulary is three entries smaller than the policy says. The
# findings are an input like any other: the manifest pins them, so recording one makes the
# next generation different rather than changing this one (invariant 7).
#
# In place, so `proposed.jsonl` stays the name for "the proposals". What the gate alone
# said is kept on each record it changed, as `superseded_proposal`.
FINDINGS_ARG=(--findings corpus/findings)
[[ -f "${RUN}/justification-proposals.json" ]] &&
    FINDINGS_ARG+=(--proposals "${RUN}/justification-proposals.json")
[[ -f "${RUN}/installed-files.json" ]] &&
    FINDINGS_ARG+=(--installed-files "${RUN}/installed-files.json")

python3 -m tools.aaa.human_findings \
    --assessments "${RUN}/proposed.jsonl" \
    "${FINDINGS_ARG[@]}" \
    --build-id "$(basename "${RUN}" | sed 's/-gen[0-9]*$//')" \
    --out "${RUN}/proposed.jsonl"

python3 -m tools.aaa.route \
    --assessments "${RUN}/proposed.jsonl" \
    "${SCOPE_ARG[@]}" \
    --out "${RUN}/routed.jsonl"

SEVERITY_ARG=()
if [[ -f "${RUN}/severity.json" ]]; then
    python3 - "${RUN}/severity.json" "${RUN}/severity.entries.json" <<'PY'
import json, sys
snapshot = json.load(open(sys.argv[1]))
json.dump(snapshot["entries"], open(sys.argv[2], "w"))
PY
    SEVERITY_ARG=(--severity "${RUN}/severity.entries.json")
else
    # priority_score stays null and the queue orders by evidence alone.
    echo "no severity snapshot in ${RUN}; priority scores will be null" >&2
fi

python3 -m tools.aaa.score \
    --assessments "${RUN}/routed.jsonl" \
    --policy policy/scoring.yaml \
    "${SEVERITY_ARG[@]}" \
    --out "${RUN}/scored.jsonl"

# The package-scope view, which is where the largest single lever is: linux-yocto
# carries 459 residual records on the reference image, and one answer about the
# component removes them rather than deciding them one at a time. It is also the
# subject list the integrated-assessment Skill is asked from: a Skill answering per
# package cannot be routed to by tools/aaa/route.py, which decides per record, and that
# mismatch is why both programs sat unused.
python3 -m tools.aaa.package_view \
    --assessments "${RUN}/scored.jsonl" \
    --normalized "${RUN}/normalized.index.json" \
    ${AFFECTED:+--affected-files "$AFFECTED"} \
    --out "${RUN}/package-view.json"

PREV_ARG=()
[[ -n "$PREVIOUS" ]] && PREV_ARG=(--previous "$PREVIOUS")

python3 -m tools.aaa.overlay \
    --assessments "${RUN}/scored.jsonl" \
    --manifest "${RUN}/manifest.json" \
    --generation "$GENERATION" \
    "${PREV_ARG[@]}" \
    --out-overlay "${RUN}/overlay.json" \
    --out-delta "${RUN}/delta"

# The overlay restated in OpenVEX, and checked. It is what the review pull request
# asks a human to approve, so it is part of the run rather than a later step, and a
# document that fails a check fails the run instead of reaching the branch.
./scripts/openvex.sh "${RUN}"

python3 -m tools.aaa.report \
    --assessments "${RUN}/scored.jsonl" \
    --manifest "${RUN}/manifest.json" \
    --compiled-index "${RUN}/compiled-index.json" \
    "${SCOPE_ARG[@]}" \
    --out "${RUN}/metrics.json" \
    --markdown "${RUN}/summary.md"

python3 -m tools.aaa.finalize \
    --overlay "${RUN}/overlay.json" \
    --assessments "${RUN}/scored.jsonl" \
    --out "${RUN}/release.json" || true

echo "generation ${GENERATION}: $(find "${RUN}/delta" -name '*.json' | wc -l) changed statements"

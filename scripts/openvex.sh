#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Produce this run's OpenVEX document and put it in front of both checks.
#
# The document is what the review pull request asks a human to approve, so it is
# produced inside the run rather than by hand afterwards, and it is checked in the
# same breath: a non-conformant document must fail the run instead of being
# committed. scripts/propose.sh calls this, `just openvex` calls this, and there
# is one copy of the argument assembly rather than one per caller.
#
# Nothing here decides anything. The arguments come from the run and from policy:
#
#   author     AAA_VEX_AUTHOR, else this checkout's git identity. Who is speaking
#              is a claim, so there is no default to fall back on
#   timestamp  manifest.json's frozen_at: the time this run already recorded.
#              A wall-clock read here would make the output irreproducible
#   version    the overlay's generation, read by the tool itself
#   action     one policy-level sentence from policy/triage-policy.yaml, because
#              OpenVEX requires one on every `affected` and we have none per
#              record. See tools/aaa/overlay_vex.py
#
# Three claims come out, and they are not the same claim. Keeping them apart is
# the point of running two checks:
#
#   our structural check   our reading of the specification. Complete, runs
#                          anywhere, and nothing corroborates it
#   vexctl                 the reference implementation could load the document.
#                          Measured: go-vex accepts a not_affected with no
#                          justification, an affected with no action statement and
#                          an invented status word, so this is not conformance
#   grype                  a real consumer accepted it, and acted on N statements
#
# Usage: scripts/openvex.sh <run-dir>
#   env: AAA_VEX_AUTHOR, AAA_VEXCTL (openvex/vexctl), AAA_GRYPE

set -euo pipefail
cd "$(dirname "$0")/.."

RUN="${1:?run directory required}"
POLICY="${AAA_POLICY:-policy/triage-policy.yaml}"

need() { [[ -f "$1" ]] || { echo "missing required input: $1" >&2; exit 1; }; }
need "${RUN}/overlay.json"
need "${RUN}/normalized.index.json"
need "${RUN}/manifest.json"

AUTHOR="${AAA_VEX_AUTHOR:-$(git config --get user.email || true)}"
: "${AUTHOR:?set AAA_VEX_AUTHOR: an OpenVEX document names who is speaking, and inventing that is a false claim about authorship}"

TIMESTAMP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["frozen_at"])' "${RUN}/manifest.json")"
ACTION="$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["openvex"]["action_statement"].strip())' "$POLICY")"

python3 -m tools.aaa.overlay_vex \
    --overlay "${RUN}/overlay.json" \
    --normalized "${RUN}/normalized.index.json" \
    --author "$AUTHOR" \
    --timestamp "$TIMESTAMP" \
    --action-statement "$ACTION" \
    --out "${RUN}/openvex.json"

echo "conformance - ours, then the reference implementation's weaker claim:"
python3 -m tools.sbom.openvex check \
    --document "${RUN}/openvex.json" \
    ${AAA_VEXCTL:+--vexctl "$AAA_VEXCTL"} \
    --out "${RUN}/openvex-check.json"

# A conformant document a consumer cannot act on is the failure mode this half
# exists to make visible, so it runs even when there is no grype to ask: the
# reachable count comes from the run's own pinned scan either way.
if [[ -f "${RUN}/scan.json" ]]; then
    SBOM_ARG=()
    if [[ -f "${RUN}/scan-input.spdx2.json" ]]; then
        SBOM_ARG=(--sbom "${RUN}/scan-input.spdx2.json")
    fi
    echo "usefulness - what a consumer could act on:"
    python3 -m tools.aaa.vex_consumer \
        --document "${RUN}/openvex.json" \
        --scan "${RUN}/scan.json" \
        "${SBOM_ARG[@]}" \
        --out "${RUN}/openvex-consumer.json"
else
    echo "no ${RUN}/scan.json; what a consumer could act on was not measured" >&2
fi

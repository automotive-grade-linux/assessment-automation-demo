#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Assess a registered build by hand, resolving the three things a generation needs.
#
# scripts/assess-run.sh takes them as arguments and resolves nothing, which is what
# makes it the one script both CI and a person run. Somebody still has to answer
# them, and on GitHub that is assess.yml's resolve step. This is the same three
# answers for a local run:
#
#   which advisory snapshot   the newest one, synthetic ones skipped
#   which generation          one past the highest already in runs/
#   which previous overlay    the previous generation's, if it is still there
#
# Synthetic snapshots are skipped here for the same reason assess.yml skips them: a
# real build assessed against the scenario fixture's EPSS, KEV and scanner output
# produces a manifest that looks like a measurement of this build and is not one.
#
# Inference transport follows the same rule as CI: an API key selects Anthropic, a
# region-and-model pair selects Bedrock, and neither leaves the stub, which keeps
# the run offline and marks its own output synthetic.
#
# Usage: scripts/assess-local.sh <build-id> [<trigger>] [<snapshot-dir>] [--triage-scope product|all]
#   env: AAA_REGISTRY (default: registry), ANTHROPIC_API_KEY, AAA_MODEL_L2

set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_ID="${1:?build id required. just registry lists what is registered}"
shift
POSITIONAL=()
SCOPE_ARG=()
while (($#)); do
    case "$1" in
        --triage-scope) SCOPE_ARG=(--triage-scope "${2:?product or all}"); shift 2 ;;
        --triage-scope=*) SCOPE_ARG=(--triage-scope "${1#*=}"); shift ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done
TRIGGER="${POSITIONAL[0]:-new_build}"
ADVISORY="${POSITIONAL[1]:-}"
REGISTRY="${AAA_REGISTRY:-registry}"

[[ -f "${REGISTRY}/builds/${BUILD_ID}/registration.json" ]] || {
    echo "${BUILD_ID} is not registered under ${REGISTRY}" >&2
    exit 1
}

if [[ -z "$ADVISORY" ]]; then
    # The same question assess.yml's resolve step asks, so the same program answers it.
    # Two copies of the rule drift, and the caller reading the stale one is the one that
    # passes for the wrong reason.
    ADVISORY="$(python3 -m tools.aaa.resolve --registry "$REGISTRY" \
        --build-id "$BUILD_ID" | sed -n 's/^advisory=//p')"
fi
[[ -n "$ADVISORY" ]] || {
    echo "no advisory snapshot under ${REGISTRY}/advisory was derived for" \
         "${BUILD_ID}. A snapshot carries that build's scanner output and its" \
         "derived CVE sets, so another build's will not do." >&2
    echo "  just advisory-snapshot ${BUILD_ID}" >&2
    exit 1
}

# One past the highest generation that finished. A generation is counted by its
# overlay, not by its directory. A run that was refused (a snapshot belonging to
# another build, say) leaves a half-populated directory behind and produced no
# statements, so counting directories would burn a generation number on it and leave
# the next one with no previous overlay to diff against. This is also what assess.yml
# counts on the assessment branch, where only a merged generation leaves anything.
shopt -s nullglob
existing=(runs/"${BUILD_ID}"-gen*/overlay.json)
GEN=$(( ${#existing[@]} + 1 ))
RUN="runs/${BUILD_ID}-gen${GEN}"
PREVIOUS=()
[[ -f "runs/${BUILD_ID}-gen$((GEN - 1))/overlay.json" ]] &&
    PREVIOUS=("runs/${BUILD_ID}-gen$((GEN - 1))/overlay.json")

if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
    export AAA_SKILL_RUNNER="python3 scripts/anthropic_runner.py"
    export AAA_MODEL="${AAA_MODEL_L2:-claude-haiku-4-5}"
elif [[ -n "${AAA_BEDROCK_REGION:-}" && -n "${AAA_MODEL_L2:-}" ]]; then
    export AAA_SKILL_RUNNER="python3 scripts/bedrock_runner.py"
    export AAA_MODEL="$AAA_MODEL_L2"
else
    export AAA_SKILL_RUNNER="python3 scripts/stub_runner.py"
    export AAA_MODEL="stub"
fi

printf 'build     %s\ngeneration %s\nadvisory  %s\nrunner    %s (%s)\n' \
    "$BUILD_ID" "$GEN" "$ADVISORY" "$AAA_SKILL_RUNNER" "$AAA_MODEL"

AAA_REGISTRY="$REGISTRY" ./scripts/assess-run.sh \
    "$BUILD_ID" "$GEN" "$TRIGGER" "$RUN" "$ADVISORY" "${PREVIOUS[@]}" "${SCOPE_ARG[@]}"

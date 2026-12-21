#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Put every registered document in front of the SPDX implementation again.
#
# Against what is registered rather than whatever a run left in runs/, because the
# registered artefact is the one a recipient gets and the one a verdict cites. The
# validation that runs during extraction covers the document as produced; this
# covers the document as kept, which is the same file only if nothing edited the
# registry.
#
# Usage: scripts/validate-registered.sh [registry-path]
#   env: AAA_SPDX_TOOLS_JAR

set -euo pipefail
cd "$(dirname "$0")/.."

REGISTRY="${1:-registry}"

shopt -s nullglob
documents=("$REGISTRY"/builds/*/normalized.spdx.json)
if (( ${#documents[@]} == 0 )); then
    echo "no registered document under ${REGISTRY}" >&2
    exit 1
fi

for document in "${documents[@]}"; do
    python3 -m tools.sbom.spdx_validate --document "$document" --out /tmp/aaa-verdict.json
done

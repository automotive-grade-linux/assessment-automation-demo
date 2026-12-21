#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Check that a change did not flip a decision a human already made.
#
# Fully implementable. Whether a Skill became smarter is not testable; whether it
# changed an approved verdict is, and that is what this asks.
#
# A flip is not necessarily wrong. It must be re-approved explicitly, never
# absorbed, so a non-zero exit here is a request for attention rather than a
# verdict that the change is bad.
#
# Usage: scripts/skill-regression.sh <run-dir> [<corpus>]

set -euo pipefail

RUN="${1:?run directory required}"
CORPUS="${2:-corpus/decisions.jsonl}"

if [[ ! -f "$CORPUS" ]]; then
    # Expected before the first generation is approved. The corpus is built from
    # approvals, so regression detection begins working at generation two.
    echo "no corpus at ${CORPUS} yet; nothing to regress against" >&2
    exit 0
fi

python3 -m tools.aaa.regress check \
    --assessments "${RUN}/scored.jsonl" \
    --corpus "$CORPUS" \
    --out "${RUN}/regressions.json"

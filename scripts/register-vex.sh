#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Record a run's approved OpenVEX document into the registry.
#
# On GitHub this happens in review-merge.yml, in the same commit as the decision
# corpus: approval is the merge, and two commits for one act would let one land
# without the other. This is the same act without a remote, because everything here
# has to be runnable from a build machine.
#
# The approver is named, never inferred. A git identity says who is at this
# keyboard, not who approved a generation, and recording the one as the other would
# be a false claim about a person.
#
# Usage: scripts/register-vex.sh <run-dir> <approved-by>
#   env: AAA_REGISTRY (default: registry)

set -euo pipefail
cd "$(dirname "$0")/.."

RUN="${1:?run directory required}"
APPROVED_BY="${2:?who approved it is required; there is no default for a human act}"
REGISTRY="${AAA_REGISTRY:-registry}"

python3 -m tools.aaa.register_vex \
    --run "$RUN" \
    --registry "$REGISTRY" \
    --approved-by "$APPROVED_BY"

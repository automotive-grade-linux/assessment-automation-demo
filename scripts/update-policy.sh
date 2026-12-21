#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Change one policy value.
#
# Fully implementable when the correction names the key and the value; a
# threshold is a number in a file, and there is nothing to infer.
#
# Convention:
#   improve: policy_threshold: <file> <dotted.key> <value>
#
# The change is written but not justified. A threshold moved without a reason
# recorded in the pull request is the sort of change that is impossible to
# explain a year later, so review is where the justification belongs.
#
# Which is why tools/aaa/policy_edit.py edits the value in place rather than
# round-tripping it through a YAML writer. A rewrite drops every comment in the file,
# and those comments are the recorded reasons: on triage-policy.yaml a one-number
# change came out as 84 insertions and 187 deletions, with the reason for each
# surviving threshold gone and the actual change buried.
#
# Usage: scripts/update-policy.sh "<detail>"

set -euo pipefail

DETAIL="${1:?detail required}"
read -r FILE KEY VALUE <<<"$DETAIL"
[[ -n "${FILE:-}" && -n "${KEY:-}" && -n "${VALUE:-}" ]] || {
    echo "expected: <file> <dotted.key> <value>" >&2
    exit 1
}
[[ -f "policy/${FILE}" ]] || { echo "no policy/${FILE}" >&2; exit 1; }

python3 -m tools.aaa.policy_edit --file "policy/${FILE}" --key "$KEY" --value "$VALUE"

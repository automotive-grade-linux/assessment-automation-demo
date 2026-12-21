#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Route a reviewer's correction to exactly one artefact.
#
# Fully implementable, because the routing is a convention rather than an
# inference. A structured comment names the target; free prose does not route and
# fails loudly.
#
# The target is not inferred from prose. Getting it wrong puts a correction in the
# wrong artefact, which shows up later as recurrence - the same item decided twice -
# and recurrence is the anomaly signal the convergence measurement depends on. A
# convention that sometimes refuses is better than a guess that sometimes misfiles.
#
# Convention:
#   improve: <target>: <detail>
#
# Targets, from policy/triage-policy.yaml improvement_targets:
#   identifier_registry  procedural_skill  reasoning_skill  policy_threshold
#   upstream_cve_status
#
# Usage: scripts/classify-improvement.sh "<comment body>"

set -euo pipefail

BODY="${1:?comment body required}"
VALID=(identifier_registry procedural_skill reasoning_skill policy_threshold
       upstream_cve_status)

if [[ ! "$BODY" =~ ^improve:[[:space:]]*([a-z_]+):[[:space:]]*(.+)$ ]]; then
    cat >&2 <<EOF
unroutable correction.

Expected: improve: <target>: <detail>
Targets:  ${VALID[*]}

A correction that cannot be routed means a human has to decide what to change,
which is a real outcome rather than an error to work around. Nothing is applied.
EOF
    exit 1
fi

TARGET="${BASH_REMATCH[1]}"
DETAIL="${BASH_REMATCH[2]}"

matched=0
for candidate in "${VALID[@]}"; do
    [[ "$TARGET" == "$candidate" ]] && matched=1 && break
done
if (( ! matched )); then
    echo "'${TARGET}' is not an improvement target. Valid: ${VALID[*]}" >&2
    exit 1
fi

# upstream_cve_status leaves this repository entirely: the judgement does not
# depend on the product, so it belongs in a recipe where it stops appearing in
# every future delta: ours and everyone else's.
if [[ "$TARGET" == "upstream_cve_status" ]]; then
    cat >&2 <<EOF
This correction is product-independent and belongs upstream as a CVE_STATUS
entry, not in this repository.

Nothing is applied here. Prepare a patch against the recipe, follow the Yocto
contributor guide, and label model assistance per section 4.10.

Detail: ${DETAIL}
EOF
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf 'target=%s\n' "$TARGET" >> "$GITHUB_OUTPUT"
    printf 'detail=%s\n' "$DETAIL" >> "$GITHUB_OUTPUT"
fi
printf '%s\t%s\n' "$TARGET" "$DETAIL"

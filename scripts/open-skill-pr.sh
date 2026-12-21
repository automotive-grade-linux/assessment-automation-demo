#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Open the pull request for a correction applied to a Skill, registry or policy.
#
# PARTIALLY IMPLEMENTED, for the same reason as open-pr.sh: composing the body is
# knowable, branch naming and the remote are repository conventions.
#
# Usage: scripts/open-skill-pr.sh <target> "<detail>" [--body-only]

set -euo pipefail

TARGET="${1:?target required}"
DETAIL="${2:?detail required}"
MODE="${3:-}"

BODY="$(mktemp)"
cat > "$BODY" <<EOF
## Correction to \`${TARGET}\`

${DETAIL}

### Why this shape

A review comment does not edit a verdict. It names what produced the wrong
verdict, and the named artefact changes. The updated artefact gets a new hash,
which makes a new frozen manifest, which makes a new generation — so the
correction reaches every future run rather than one record.

### Before merging

- [ ] The regression check ran and any flipped decision was re-approved
      explicitly rather than absorbed.
- [ ] If a threshold moved, the reason is in this pull request. A threshold
      changed without a recorded reason cannot be explained a year later.
- [ ] If the judgement does not depend on the product, it belongs upstream as a
      \`CVE_STATUS\` entry instead of here, where it would stop appearing in
      every future delta.
EOF

if [[ "$MODE" == "--body-only" ]]; then
    cat "$BODY"
    exit 0
fi

: "${AAA_BRANCH_PREFIX:?set AAA_BRANCH_PREFIX, or use --body-only}"
: "${AAA_BASE_BRANCH:?set AAA_BASE_BRANCH, or use --body-only}"
command -v gh >/dev/null || { echo "the GitHub CLI is required, or use --body-only" >&2; exit 1; }

BRANCH="${AAA_BRANCH_PREFIX}/improve-${TARGET}-$(date -u +%Y%m%dT%H%M%SZ)"
git switch -c "$BRANCH"
git add -A skills policy
git commit -m "improve: ${TARGET}"
git push -u origin "$BRANCH"
gh pr create --base "$AAA_BASE_BRANCH" --head "$BRANCH" \
    --title "improve: ${TARGET}" --body-file "$BODY"

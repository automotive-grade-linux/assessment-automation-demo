#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Open the review pull request for one generation.
#
# PARTIALLY IMPLEMENTED.
#
# Implemented: composing the pull request from the delta and the metrics, which
# is where the design lives. The body is the review surface: reviewers see what
# changed since the previous generation, not the whole assessment, so getting it
# right matters more than the mechanics of creating it.
#
# The body is ordered as a decision, not as a report: what this pull request asks a
# human to approve, then how far each finding can be trusted, then what was settled
# without judgement, then what a Skill proposed, then the movement. A count with no
# provenance is what makes a reviewer approve the wrong thing, so every number here
# says which route produced it.
#
# NOT IMPLEMENTED: the branch naming convention and the remote. Those are
# repository conventions this project cannot know, and guessing produces branches
# nobody expects. Set AAA_BRANCH_PREFIX and AAA_BASE_BRANCH, or run with
# --body-only to get the composed body and open the pull request by hand.
#
# Requires the GitHub CLI, authenticated, unless --body-only is given.
#
# Usage: scripts/open-pr.sh <run-dir> <generation> [--body-only]

set -euo pipefail

RUN="${1:?run directory required}"
GENERATION="${2:?generation number required}"
MODE="${3:-}"

[[ -f "${RUN}/metrics.json" ]] || { echo "missing ${RUN}/metrics.json; run propose.sh first" >&2; exit 1; }

BODY="${RUN}/pr-body.md"
python3 -m tools.aaa.pr_body --run "$RUN" --generation "$GENERATION" --out "$BODY"

if [[ "$MODE" == "--body-only" ]]; then
    exit 0
fi

: "${AAA_BRANCH_PREFIX:?set AAA_BRANCH_PREFIX, or use --body-only; branch naming is a repository convention this project does not know}"
: "${AAA_BASE_BRANCH:?set AAA_BASE_BRANCH, or use --body-only}"
command -v gh >/dev/null || { echo "the GitHub CLI is required, or use --body-only" >&2; exit 1; }

BRANCH="${AAA_BRANCH_PREFIX}/gen-${GENERATION}-$(basename "$RUN")"
git switch -c "$BRANCH"
git add "${RUN}/delta" "${RUN}/overlay.json" "${RUN}/metrics.json" "${RUN}/summary.md"
git commit -m "assessment generation ${GENERATION} for $(basename "$RUN")"
git push -u origin "$BRANCH"
gh pr create --base "$AAA_BASE_BRANCH" --head "$BRANCH" \
    --title "Assessment generation ${GENERATION}" --body-file "$BODY"

#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Prepare a Skill change for review.
#
# NOT IMPLEMENTED, and not implementable here.
#
# Editing a Skill means rewriting instructions in prose so that a future run
# behaves differently. That is an inference task, not a text substitution: the
# reviewer's comment says what went wrong, and turning it into a change to
# guidance requires understanding both. A script that appended the comment to the
# SKILL.md would produce a file that grows without converging, and instructions
# that contradict themselves are worse than instructions that are merely wrong.
#
# What is implementable, and is done here: assemble the change request so a Skill
# or a person can act on it, with the evidence that prompted it attached.
#
# Then exit non-zero, because nothing was applied. Exiting zero here reads as "the
# correction is in", and the caller acts on that: scripts/open-skill-pr.sh stages
# `skills` and `policy`, finds nothing staged, and fails at `git commit` with a
# message about an empty commit rather than about a Skill that needs a human. The
# request goes to the run directory, or to a temporary one, so that it never lands
# in the repository root where the next command will not look for it either.
#
# Usage: scripts/update-skill.sh <family> "<detail>" [<run-dir>]

set -euo pipefail

FAMILY="${1:?family required: procedural or reasoning}"
DETAIL="${2:?detail required}"
RUN="${3:-}"

case "$FAMILY" in
    procedural|reasoning) ;;
    *) echo "family must be procedural or reasoning" >&2; exit 1 ;;
esac

read -r SKILL REST <<<"$DETAIL"
[[ -n "${SKILL:-}" ]] || { echo "expected: <skill-name> <what went wrong>" >&2; exit 1; }
SKILL_FILE="skills/${FAMILY}/${SKILL}/SKILL.md"
[[ -f "$SKILL_FILE" ]] || { echo "no ${SKILL_FILE}" >&2; exit 1; }

REQUEST="${RUN:-$(mktemp -d)}/skill-change-request.${SKILL}.json"
python3 -m tools.aaa.skill_improvement --skill "$SKILL" --skill-file "$SKILL_FILE" \
    --complaint "${REST:-}" --run "$RUN" --out "$REQUEST"

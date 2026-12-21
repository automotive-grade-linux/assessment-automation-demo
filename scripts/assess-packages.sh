#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Ask the integrated-assessment Skill about the packages worth looking at.
#
# Separate from scripts/assess-run.sh, and deliberately so. This is the one Skill whose
# subject is a package rather than a record, and on the reference image 231 packages
# carry a signal, so running it as part of every generation would spend an L3 call per
# package whether or not anyone was going to read the answer. It is also the highest-
# value question in the loop: linux-yocto alone carries 459 residual records, and one
# answer about the component removes them instead of deciding them one at a time.
#
# The subject list comes from tools/aaa/package_view.py, which propose.sh already writes.
# A limit is honoured and recorded: the output says how many packages were available
# beside how many were asked, so a partial run cannot be read as the whole answer.
#
# Usage: scripts/assess-packages.sh <run-dir> [<limit>] [<cve-records-dir>]
#   env: AAA_SKILL_RUNNER, AAA_MODEL (the stub keeps it offline)

set -euo pipefail
cd "$(dirname "$0")/.."

RUN="${1:?run directory required}"
LIMIT="${2:-}"
RECORDS="${3:-}"

[[ -f "${RUN}/package-view.json" ]] || {
    echo "${RUN}/package-view.json is missing. It is written by scripts/propose.sh," \
         "which aggregates the run by component; without it there is no work list" \
         "and asking a model to invent one would be routing by inference." >&2
    exit 1
}

./scripts/run-skill.sh integrated-assessment "$RUN" "$RECORDS" "$LIMIT"

cat <<MSG

These are proposals about packages, and every one carries requires_human. A
package-level action removes records rather than deciding them, which is why it is
worth a reviewer's attention first - but nothing here changes a status.
MSG

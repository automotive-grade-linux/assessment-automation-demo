#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Run one Skill against a frozen run.
#
# This assembles the entitled inputs, runs the Skill and checks the output. How a
# model is invoked is NOT IMPLEMENTED, deliberately: the harness, the model identifier
# and the way credentials reach CI are deployment choices, and the model identifier is
# a frozen input, so an invented one would corrupt the record.
#
#   Set AAA_SKILL_RUNNER to a command implementing the contract below. Until it is set
#   this script assembles the context, says what is missing, and exits non-zero.
#
# Contract for AAA_SKILL_RUNNER:
#   stdin   {"skill", "run", "instructions", "context"}
#   stdout  the Skill's output, in the shape its SKILL.md documents
#   env     AAA_MODEL exported, so the identifier reaches the freeze manifest
#
# Usage: scripts/run-skill.sh <skill-name> <run-dir> [<cve-records-dir>] [<limit>]
#   <limit> caps how many subjects are asked about, for a trial run against a real
#   model. It is not a silent cap: the output records how many were available beside
#   how many were asked, so a partial run cannot be read as a whole one.
#   The record directory lives in the advisory snapshot rather than the run, and a
#   Skill that reads advisory prose needs it. Passed rather than taken from the
#   environment: which records a generation may read is part of the request.

set -euo pipefail

SKILL="${1:?skill name required}"
RUN="${2:?run directory required}"
RECORDS="${3:-}"
LIMIT="${4:-}"

SKILL_FILE=""
for family in procedural reasoning; do
    if [[ -f "skills/${family}/${SKILL}/SKILL.md" ]]; then
        SKILL_FILE="skills/${family}/${SKILL}/SKILL.md"
        break
    fi
done
[[ -n "$SKILL_FILE" ]] || {
    echo "no SKILL.md for '${SKILL}' under skills/procedural or skills/reasoning" >&2
    exit 1
}

[[ -f "${RUN}/manifest.json" ]] || {
    echo "no ${RUN}/manifest.json. A Skill runs against a frozen run, not a directory of loose files." >&2
    exit 1
}

CONTEXT="${RUN}/skill-context.${SKILL}.json"

# What a Skill may see is bounded by what the run froze. Assembling it here keeps
# that boundary in one place; the broker is the only other way in, and it logs.
python3 -m tools.aaa.skill_context --skill "$SKILL" --run "$RUN" --out "$CONTEXT"

if [[ -z "${AAA_SKILL_RUNNER:-}" ]]; then
    cat >&2 <<EOF

AAA_SKILL_RUNNER is not set, so no inference ran.

Context was assembled and written to ${CONTEXT}.

To wire this up, set AAA_SKILL_RUNNER to a command that reads the JSON context on
stdin and writes the Skill's output on stdout, and export AAA_MODEL so the model
identifier reaches the freeze manifest.

Deliberately not guessed: the harness, the model, and how credentials reach CI.
EOF
    exit 3
fi

[[ -n "${AAA_MODEL:-}" ]] || {
    echo "AAA_MODEL is not exported. The model identifier is a frozen input; a run without it is unattributable." >&2
    exit 1
}

# Where the upstream archives are, for a Skill the entitlement table grants source
# content to. A machine location like AAA_REGISTRY, so it comes from the environment.
# Left empty, tools/aaa/skill_request.py falls back to the DL_DIR the bundle recorded if
# that directory is still here; either way tools/aaa/broker.py checks the registered
# digest before serving a byte. scripts/fetch-sources.sh fills a cache when DL_DIR is gone.
OUT="${RUN}/skill-output.${SKILL}.json"
INSTALLED_FILES=""
[[ -f "${RUN}/installed-files.json" ]] && INSTALLED_FILES="${RUN}/installed-files.json"
python3 -m tools.aaa.skill_request --skill "$SKILL" --run "$RUN" \
        --skill-file "$SKILL_FILE" --context "$CONTEXT" \
        --records "$RECORDS" --limit "$LIMIT" \
        --dl-dir "${AAA_SOURCE_DIR:-}" \
        > "${RUN}/.skill-request.json"
$AAA_SKILL_RUNNER < "${RUN}/.skill-request.json" > "$OUT"
rm -f "${RUN}/.skill-request.json"

# Output is checked before it is accepted, and the checks live in tools/ because
# they have to be deterministic.
case "$SKILL" in
    identity-resolution)
        # The subject list is what bounds the answer, and it is written by
        # scripts/resolve-identities.sh from the identity queue. Without it the check
        # below has no scope to compare against, so say which program produces it
        # rather than failing with a traceback about a missing path.
        [[ -f "${RUN}/identity-subjects.json" ]] || {
            echo "${RUN}/identity-subjects.json is missing, so there is no subject" \
                 "list to check the candidates against. Run this Skill through" \
                 "scripts/resolve-identities.sh ${RUN}, which asks only about" \
                 "components that have never been answered." >&2
            exit 1
        }
        # Checked before anyone reads it: a candidate for a component the run did not
        # ask about is out of scope, and an evidence id invented in prose cannot be
        # counted into an Evidence Score.
        python3 -m tools.aaa.identity_proposals \
            --output "$OUT" \
            --subjects "${RUN}/identity-subjects.json" \
            --out "${RUN}/identity-proposals.json"
        ;;
    integrated-assessment)
        python3 -m tools.aaa.integrated_check \
            --output "$OUT" \
            --subjects "${RUN}/skill-subjects.integrated-assessment.json" \
            --out "${RUN}/integrated-assessment.checked.json"
        ;;
    justification-proposal)
        # The output that argues toward not_affected, so the one whose shape and score
        # are checked where they are produced rather than only at write time.
        # --installed-files where the run carries it: a component that ships a service
        # unit contradicts init_unit_evidence, and that finding should not depend on the
        # model having looked.
        python3 -m tools.aaa.justification_proposals \
            --output "$OUT" \
            --subjects "${RUN}/skill-subjects.justification-proposal.json" \
            ${INSTALLED_FILES:+--installed-files "$INSTALLED_FILES"} \
            --out "${RUN}/justification-proposals.json"
        ;;
    tool-output-reconciliation)
        # Everything the Skill was allowed to read, so every citation can be re-read:
        # the documents, the subject it was asked about, its own frozen context, and
        # the means to re-run a broker call. A citation nothing can resolve is reported
        # as unverifiable rather than accepted.
        python3 -m tools.aaa.reconcile verify \
            --records "$OUT" \
            --scan "${RUN}/scan.json" \
            --normalized "${RUN}/normalized.index.json" \
            --subjects "${RUN}/skill-subjects.tool-output-reconciliation.json" \
            --context "$CONTEXT" \
            --evidence-bundle "${RUN}/evidence-bundle" \
            ${RECORDS:+--cve-records "$RECORDS"} \
            --run "$RUN" \
            --out "${RUN}/reconciliations.verified.json"
        ;;
    advisory-prose-extraction)
        python3 -m tools.aaa.prose_check --output "$OUT"
        # Upstream existence of each path is checked later, by tools.aaa.gate propose
        # with --evidence-bundle. A path that does not exist upstream is a bad
        # derivation, and its absence from the compiled set would otherwise read
        # as proof that code was not compiled.
        ;;
    *)
        echo "note: no output check implemented for '${SKILL}'; downstream tools will reject malformed input" >&2
        ;;
esac

echo "${SKILL} -> ${OUT} (model: ${AAA_MODEL})"

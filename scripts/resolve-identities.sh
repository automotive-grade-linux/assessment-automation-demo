#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Resolve component identity for what has never been answered. Deliberate, not
# per-run.
#
# Where this sits is a design decision, not an accident of wiring.
#
# **Not in extraction.** Extraction contains no inference at all: every stage of it
# is a tool under tools/, which may not call a model (invariant 1). Three reasons to
# keep it that way. The build machine has no model credentials and often no network
# (BB_NO_NETWORK), so putting inference there is a deployment change rather than a
# code change. Extraction's output is covered by the registration digest, and
# registering different content under the same build id fails by design, so a
# model's variance would either break re-registration or quietly change a build's
# identity. And the mapping is not a fact about the build: it says this component is
# that upstream project, which is true of every build that ships it, so it belongs in
# the shared registry rather than inside one registration.
#
# **Not once per run either.** Identity does not change when a vulnerability database
# is republished, and the version comes from the build each time, so a mapping is paid
# for once and reused (docs/content/en/findings/recall.md#identity-paid-once). This script therefore reads
# `identity-queue.json`, which lists only components that have never been answered.
# An empty queue is the normal steady state and exits 0 having done nothing.
#
# What it produces is a proposal, never a registry entry. The registry is written by
# approval, scripts/update-registry.sh, from a review comment, because an identifier
# that reaches the assessed index is a claim about the product.
#
# Usage: scripts/resolve-identities.sh <run-dir> [<limit>]
#   env: AAA_SKILL_RUNNER, AAA_MODEL (as for any Skill; the stub keeps it offline)

set -euo pipefail
cd "$(dirname "$0")/.."

RUN="${1:?run directory required}"
LIMIT="${2:-25}"
QUEUE="${RUN}/identity-queue.json"

[[ -f "$QUEUE" ]] || {
    echo "no ${QUEUE}; run the assessment first (tools.aaa.identity_queue writes it)" >&2
    exit 1
}

COUNT="$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["queue"]))' "$QUEUE")"
if (( COUNT == 0 )); then
    echo "identity queue is empty: every shipped component has been answered once."
    echo "That is the steady state - a mapping is approved once and reused."
    exit 0
fi

echo "${COUNT} component(s) have never been answered; asking about the first ${LIMIT}."
echo "Ordered by residual CVEs, so the first answers settle the most records."

# The queue is the subject, and it is handed over as part of the Skill's context so
# that what was asked is recorded next to what came back.
python3 - "$QUEUE" "$LIMIT" > "${RUN}/identity-subjects.json" <<'PY'
import json, pathlib, sys

queue = json.loads(pathlib.Path(sys.argv[1]).read_text())["queue"]
limit = int(sys.argv[2])
print(json.dumps({"schema": "aaa.identity-subjects/1", "subjects": queue[:limit]}, indent=1))
PY

# run-skill.sh checks the output before accepting it, as it does for every Skill,
# and writes identity-proposals.json.
./scripts/run-skill.sh identity-resolution "$RUN"

cat <<EOF

These are proposals. Nothing has been written to the registry, because an identifier
that reaches the assessed index is a claim about the product and needs approval.

Approve one at a time, and the version is not part of it:

    ./scripts/update-registry.sh "<component> <identifier> <evidence-ids> [lookup]" "\$(git config user.name)"

Or record that there is no answer, so nobody pays for the question twice:

    ./scripts/update-registry.sh "<component> unresolved <why>" "\$(git config user.name)"
EOF

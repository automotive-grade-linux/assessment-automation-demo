#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Run the whole loop locally, one command, offline: as a rehearsal of exactly
# what the GitHub workflows run. The sequence below is the same script chain
# the workflows call:
#
#   register-scenario-build.yml -> scenarios/register_fixture.py     (step 0 here)
#   assess.yml              -> scripts/assess-run.sh        (each generation)
#   merging the PR          -> review-merge.yml             (simulated: scenarios/review.py
#                              approve + tools.aaa.regress record)
#   `improve:` PR comment   -> skill-update.yml             (simulated:
#                              classify-improvement.sh + update-registry.sh)
#
# Cases:
#   1  a gate-passing not_affected proposal is approved by a reviewer
#   2  a reviewer's `improve:` comment updates the identifier registry, the
#      registry changes the next generation's inputs, and generation 2 surfaces
#      a CVE that was unreachable before
#   3  an upstream not_affected that failed the completeness gate and went to
#      under_investigation, never proposed
#
# No network, no credentials. On GitHub the same loop runs PR-native: see
# scenarios/README.md for the setup.
#
# Usage: scripts/run-scenarios.sh [--keep]

set -euo pipefail
cd "$(dirname "$0")/.."

KEEP="${1:-}"
export AAA_REGISTRY="runs/scenario-registry"
export AAA_CORPUS="runs/scenario-corpus/decisions.jsonl"
export AAA_SKILL_RUNNER="python3 scripts/stub_runner.py"
export AAA_MODEL="stub"
# Who is speaking in the fixture's OpenVEX document. The build is synthetic and says
# so throughout, so the author is the fixture rather than a person, and naming it
# here is what keeps the real path from having a default, where an invented author
# would be a false claim about who made the statements.
export AAA_VEX_AUTHOR="${AAA_VEX_AUTHOR:-urn:assessment-automation:scenario-fixture}"

banner() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

if [[ "$KEEP" != "--keep" ]]; then
    rm -rf runs/scenario-registry runs/scenario-corpus scenarios/build
    # The libyaml registry entry is created BY case 2. Resetting it makes the
    # run idempotent; without this, a second run starts with the
    # correction already applied and the case shows nothing. libxcrypt's entry
    # is repository state and is deliberately left alone.
    rm -f skills/data/identifier-registry/pkg/yocto/core/libyaml.yaml
fi

banner "0. Register the synthetic build (registration is the trigger)"
python3 scenarios/register_fixture.py --registry "$AAA_REGISTRY" | tee /tmp/aaa-register.out
BUILD_ID=$(grep '^build_id=' /tmp/aaa-register.out | cut -d= -f2)
ADVISORY="$AAA_REGISTRY/advisory/$(grep '^advisory_snapshot=' /tmp/aaa-register.out | cut -d= -f2)"
RUN1="runs/${BUILD_ID}-gen1"
RUN2="runs/${BUILD_ID}-gen2"
if [[ "$KEEP" != "--keep" ]]; then rm -rf "$RUN1" "$RUN2"; fi

# ------------------------------------------------------------- generation 1
./scripts/assess-run.sh "$BUILD_ID" 1 new_build "$RUN1" "$ADVISORY"

banner "review PR for generation 1 (what a reviewer sees on GitHub)"
sed -n '1,20p' "$RUN1/pr-body.md"

banner "CASE 1: merging the PR approves; recorded to the corpus"
python3 scenarios/review.py approve \
    --assessments "$RUN1/scored.jsonl" \
    --pair "openssl:CVE-2026-11001" \
    --pair "linux-yocto:CVE-2026-11006" \
    --reviewer reviewer-scenario \
    --out "$RUN1/approved.jsonl"
mkdir -p "$(dirname "$AAA_CORPUS")"
python3 -m tools.aaa.regress record \
    --assessments "$RUN1/approved.jsonl" \
    --corpus "$AAA_CORPUS"
# The other half of what merging does: the approved OpenVEX document lands in the
# registry under this build, in its own generation directory. review-merge.yml runs
# both in one commit, so the rehearsal runs both here.
./scripts/register-vex.sh "$RUN1" reviewer-scenario

banner "CASE 2: the reviewer rejects by naming what produced the wrong answer"
COMMENT="improve: identifier_registry: libyaml pkg:github/yaml/libyaml@0.2.5 src_uri_host,license_match"
echo "review comment: ${COMMENT}"
ROUTED=$(./scripts/classify-improvement.sh "$COMMENT")
TARGET="${ROUTED%%$'\t'*}"
DETAIL="${ROUTED#*$'\t'}"
echo "routed to: ${TARGET}"
./scripts/update-registry.sh "$DETAIL" "reviewer-scenario"

banner "CASE 2: a free-prose comment does not route, by design"
if ./scripts/classify-improvement.sh "please fix the libyaml thing" 2>/dev/null; then
    echo "ERROR: prose should not have routed" >&2
    exit 1
else
    echo "refused, as designed: an unroutable correction is a human's decision"
fi

# ------------------------------------------------------------- generation 2
./scripts/assess-run.sh "$BUILD_ID" 2 skill_update "$RUN2" "$ADVISORY" "$RUN1/overlay.json"

banner "CASE 3: what the design refused to propose (both generations)"
python3 - "$RUN2/gated.jsonl" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    record = json.loads(line)
    gate = record.get("gate") or {}
    if gate.get("result") == "fail":
        print(f"  {record['cve']} / {record['component']['name']}: "
              f"upstream said not_affected; the gate failed "
              f"{gate['failed']} -> {record['proposal']['status']}")
PY

banner "delta gen1 -> gen2 (what one review comment changed)"
ls "$RUN2/delta" | sed 's/^/  /'

banner "summary"
python3 - "$RUN1" "$RUN2" <<'PY'
import json, pathlib, sys
for run in sys.argv[1:3]:
    metrics = json.loads(pathlib.Path(run, "metrics.json").read_text())
    overlay = json.loads(pathlib.Path(run, "overlay.json").read_text())
    statuses = {}
    for statement in overlay["statements"]:
        statuses[statement["status"]] = statuses.get(statement["status"], 0) + 1
    print(f"  {pathlib.Path(run).name}: manifest {metrics['manifest_digest'][:23]}… "
          f"statements {statuses}")
print("\n  case 1: approvals recorded in the corpus; generation 2 flipped none")
print("  case 2: `improve:` -> registry -> new input hash -> CVE-2026-11008 surfaced")
print("  case 3: libpam's computed not_affected never became a proposal")
print("\n  On GitHub the same loop is PR-native: register-scenario-build.yml registers,")
print("  assess.yml opens the PR, merging records approvals, `improve:` comments")
print("  route corrections. All data under scenarios/build is SYNTHETIC.")
PY

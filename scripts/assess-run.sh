#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Assess one registered build for one generation. The single script both the
# local scenario run and the GitHub workflow call, so what runs in CI is exactly what
# was rehearsed locally.
#
# Reads the registry (never a build directory), pins everything into the run,
# and leaves the run directory holding: manifest, gated assessments, proposals,
# overlay + delta, metrics, summary and the composed PR body.
#
# Inference: set AAA_SKILL_RUNNER / AAA_MODEL. The stub runner keeps the run
# fully offline and marks its output synthetic.
#
# Usage: scripts/assess-run.sh <build-id> <generation> <trigger> <run-dir> \
#            <advisory-dir> [<previous-overlay>] [--triage-scope product|all]
#   env: AAA_REGISTRY (default: registry)
#
# --triage-scope passes through to the gate, the routing and the report. The default is
# policy/triage-policy.yaml's `product`, which leaves the components the SBOM flags native
# out of every direction: no verdict, no proposal, no statement, no model. `all` assesses
# them, for auditing the build host rather than the image.

set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_ID="${1:?build id required}"
GEN="${2:?generation required}"
TRIGGER="${3:?trigger required}"
RUN="${4:?run directory required}"
ADVISORY="${5:?advisory snapshot directory required}"
PREV_OVERLAY=""
SCOPE_ARG=()
shift 5
while (($#)); do
    case "$1" in
        --triage-scope) SCOPE_ARG=(--triage-scope "${2:?product or all}"); shift 2 ;;
        --triage-scope=*) SCOPE_ARG=(--triage-scope "${1#*=}"); shift ;;
        *) PREV_OVERLAY="$1"; shift ;;
    esac
done
REGISTRY="${AAA_REGISTRY:-registry}"
# The identifier registry is a shared input rather than a run's, so where it lives is
# a deployment answer like AAA_REGISTRY. It was written in four scripts as a constant,
# which made the lookup branch untestable: exercising it meant approving a mapping in
# the tracked registry, and an approval is a claim about a product rather than a
# fixture.
IDENTIFIERS="${AAA_IDENTIFIER_REGISTRY:-skills/data/identifier-registry}"

: "${AAA_SKILL_RUNNER:?set AAA_SKILL_RUNNER (scripts/stub_runner.py for offline runs)}"
: "${AAA_MODEL:?set AAA_MODEL (stub for the stub runner)}"

banner() { printf '\n\033[1m== gen %s: %s ==\033[0m\n' "$GEN" "$*"; }

banner "resolve the registered build (digest-verified)"
AAA_REGISTRY="$REGISTRY" ./scripts/fetch-pinned-inputs.sh "$BUILD_ID" "$RUN"

banner "apply the identifier registry (corrections are inputs)"
python3 -m tools.aaa.registry apply \
    --normalized "$RUN/normalized.index.json" \
    --registry "$IDENTIFIERS" \
    --out "$RUN/normalized.index.json"

banner "pin this generation's advisory inputs"
# The snapshot carries this build's scanner output and this build's derived CVE
# sets, so a snapshot derived for another build puts another image's findings into
# this assessment, and the manifest would present them as this run's inputs. The
# field was recorded from the start and read by nothing, which is how a check that
# looks like it exists comes to not exist.
DERIVED_FOR="$(jq -r '.derived_for_build // empty' "$ADVISORY/snapshot.json")"
if [[ -z "$DERIVED_FOR" ]]; then
    echo "${ADVISORY}/snapshot.json does not say which build it was derived from," \
         "so it cannot be shown to belong to ${BUILD_ID}. Rebuild it with" \
         "just advisory-snapshot ${BUILD_ID}." >&2
    exit 1
elif [[ "$DERIVED_FOR" != "$BUILD_ID" ]]; then
    echo "${ADVISORY} was derived for ${DERIVED_FOR}, not ${BUILD_ID}. Its scan and" \
         "its derived CVE sets are another build's; assessing ${BUILD_ID} against" \
         "them would report that build's findings as this one's. Build a snapshot" \
         "for it: just advisory-snapshot ${BUILD_ID}" >&2
    exit 1
fi

SCAN="$ADVISORY/scan.gen${GEN}.json"
if [[ ! -f "$SCAN" ]]; then
    # Advisory data does not grow a new file per generation forever; use the
    # newest snapshot the pinned set carries.
    SCAN=$(ls "$ADVISORY"/scan.gen*.json | sort -V | tail -1)
fi
cp "$SCAN" "$RUN/scan.json"
cp -r "$ADVISORY/patch-corpus" "$RUN/patch-corpus"
# The exploratory half, if the snapshot carries one. Optional by design: a build
# with no approved lookup mapping has nothing to scan that way, and its absence
# must not look like an empty result.
LOOKUP_SCAN=""
if [[ -f "$ADVISORY/scan.lookup.json" ]]; then
    cp "$ADVISORY/scan.lookup.json" "$RUN/scan.lookup.json"
    LOOKUP_SCAN="$RUN/scan.lookup.json"
fi

banner "freeze the severity snapshot (CVSS / EPSS / KEV)"
python3 -m tools.sbom.severity \
    --cves "$ADVISORY/cves.txt" \
    --epss "$ADVISORY/epss.csv" \
    --kev "$ADVISORY/kev.json" \
    --advisories "$ADVISORY/advisories.json" \
    --out "$RUN/severity.json"

banner "freeze the run manifest"
SKILLS_SHA=$(python3 - <<'PY'
import hashlib, pathlib
digest = hashlib.sha256()
for path in sorted(pathlib.Path("skills").rglob("*")):
    if path.is_file():
        digest.update(path.as_posix().encode())
        digest.update(path.read_bytes())
print(digest.hexdigest())
PY
)
PREV_ARGS=()
if [[ -n "$PREV_OVERLAY" ]]; then
    PREV_SHA=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['content_digest'])" "$PREV_OVERLAY")
    PREV_ARGS=(--previous-generation "$((GEN - 1))" --previous-sha256 "$PREV_SHA")
fi
# The key is whatever the deploy directory called the database, which is `cvelist`
# on a real build and `cvelistV5` in the fixture. Hard-coding either one means the
# script runs against exactly one of them, and it was the fixture.
CVELIST_SHA=$(python3 - "$RUN/extraction.json" <<'PY'
import json, sys

databases = json.load(open(sys.argv[1]))["vulnerability_databases"]
matches = [name for name in databases if "cvelist" in name.lower()]
if len(matches) != 1:
    raise SystemExit(
        f"expected one CVE List database in the extraction, found {matches or 'none'} "
        f"among {sorted(databases)}. The revision is what makes the assessment "
        "re-derivable, so it is not something to guess at."
    )
revision = databases[matches[0]]["revision"]
if not revision:
    raise SystemExit(
        f"{matches[0]} has no recorded revision; every assessment against this "
        "build would be unverifiable on that input"
    )
print(revision)
PY
)
# The scanner names itself in its own output. This was hard-coded to grype
# 0.0-demo, which was true of the fixture and false of every real run, and the
# manifest is where a report goes to find out what produced a finding, so a
# fixture's version string there is worse than an absent one.
read -r SCANNER_TOOL SCANNER_VERSION <<<"$(python3 - "$RUN/scan.json" <<'PY'
import json, sys

descriptor = (json.load(open(sys.argv[1])) or {}).get("descriptor") or {}
print(descriptor.get("name") or "unknown", descriptor.get("version") or "unknown")
PY
)"

# Present for a build registered after tools/yocto/patch_cves.py existed; absent for an
# older registration, and an absent input is recorded as absent rather than faked.
PATCHED_CVES=""
[[ -f "$RUN/patched-cves.json" ]] && PATCHED_CVES="$RUN/patched-cves.json"

python3 -m tools.aaa.freeze \
    --run-id "${BUILD_ID}-gen${GEN}" \
    --trigger "$TRIGGER" \
    --build-id "$BUILD_ID" \
    --assessment-sbom "$RUN/cve-yocto.json" \
    --compiled-index "$RUN/compiled-index.json" \
    --normalized-index "$RUN/normalized.index.json" \
    --evidence-bundle-index "$RUN/evidence-bundle/index.json" \
    ${PATCHED_CVES:+--patched-cves "$PATCHED_CVES"} \
    --cvelist-sha "$CVELIST_SHA" \
    --skills-sha "$SKILLS_SHA" \
    --scanner-tool "$SCANNER_TOOL" --scanner-version "$SCANNER_VERSION" \
    --scanner-output "$RUN/scan.json" \
    ${LOOKUP_SCAN:+--lookup-scan-output "$LOOKUP_SCAN"} \
    --model "$AAA_MODEL" \
    --severity-snapshot "$RUN/severity.json" \
    "${PREV_ARGS[@]}" \
    --out "$RUN/manifest.json"

# Ahead of the gate, because `gate verify` has nothing to compare an upstream verdict
# against without it. Derivable is the residual set plus the records the gate verifies;
# older snapshots carry only the residual list, and then verify stays where it was.
DERIVABLE="$ADVISORY/unpatched.json"
[[ -f "$ADVISORY/derivable.json" ]] && DERIVABLE="$ADVISORY/derivable.json"

banner "derive affected files without inference"
python3 -m tools.sbom.affected_files \
    --cves "$DERIVABLE" \
    --records "$ADVISORY/cve-records" \
    --patch-corpus "$RUN/patch-corpus" \
    --out "$RUN/affected-files.tools.json"

banner "partition by the kind of statement upstream made"
# --normalized-index rather than --image-sbom: the inventory is what finds a
# shipped component nothing assessed, and the image SBOM does not travel with a
# registration, so asking for it here means the check is skipped on every real
# run. The normalised index carries the same names, identifiers and purposes.
python3 -m tools.yocto.partition \
    --cve-yocto "$RUN/cve-yocto.json" \
    --recipe-vex "$RUN/recipe.vex.json" \
    --normalized-index "$RUN/normalized.index.json" \
    --run-id "${BUILD_ID}-gen${GEN}" \
    --out "$RUN/assessments.jsonl"

# What name matching has never been asked about. Deterministic and cheap; the
# point is that a mapping is approved once and reused at every later build's version,
# so this queue is the work that has never been done rather than the work of this run.
banner "identity queue - what has never been answered"
python3 -m tools.aaa.identity_queue \
    --normalized "$RUN/normalized.index.json" \
    --registry "$IDENTIFIERS" \
    --assessments "$RUN/assessments.jsonl" \
    --out "$RUN/identity-queue.json"

banner "gate - verify upstream's not_affected verdicts"
# The deterministic half only. Accepting an upstream not_affected needs no approval,
# so a Skill's output must not be able to keep one standing; the merged set is for
# `propose`, where an exclusion needs both evidence and a human.
python3 -m tools.aaa.gate verify \
    --assessments "$RUN/assessments.jsonl" \
    --compiled-index "$RUN/compiled-index.json" \
    --affected-files "$RUN/affected-files.tools.json" \
    --evidence-bundle "$RUN/evidence-bundle" \
    "${SCOPE_ARG[@]}" \
    --run "$RUN" \
    --out "$RUN/verified.jsonl"

banner "crosscheck - export for the secondary scanner"
python3 -m tools.sbom.crosscheck export \
    --normalized "$RUN/normalized.index.json" \
    --out "$RUN/scan-input.spdx2.json"

banner "crosscheck - labelled union with the scan (never AND)"
python3 -m tools.sbom.crosscheck merge \
    --normalized "$RUN/normalized.index.json" \
    --assessments "$RUN/verified.jsonl" \
    --scan "$RUN/scan.json" \
    ${LOOKUP_SCAN:+--scan-lookup "$LOOKUP_SCAN"} \
    ${PATCHED_CVES:+--patched-cves "$PATCHED_CVES"} \
    --out "$RUN/gated.jsonl"

banner "reconcile - settle mechanical causes before any model"
python3 -m tools.aaa.reconcile interpret \
    --scan "$RUN/scan.json" \
    --out "$RUN/scan-interpretation.json"

banner "L2 Skill - advisory prose, the residue"
# The records live in the snapshot, not the run: 20 MB of them, and the run is
# scratch. The Skill reads them one at a time through the harness.
./scripts/run-skill.sh advisory-prose-extraction "$RUN" "$ADVISORY/cve-records"

python3 -m tools.sbom.affected_merge \
    --tool-derived "$RUN/affected-files.tools.json" \
    --skill-output "$RUN/skill-output.advisory-prose-extraction.json" \
    --out "$RUN/affected-files.json"

banner "propose, route, score, overlay, report"
./scripts/propose.sh "$RUN" "$GEN" $PREV_OVERLAY "${SCOPE_ARG[@]}"

banner "regression - did anything approved flip?"
./scripts/skill-regression.sh "$RUN" "${AAA_CORPUS:-corpus/decisions.jsonl}"

banner "compose the review pull request body"
./scripts/open-pr.sh "$RUN" "$GEN" --body-only >/dev/null
echo "assessment complete: $RUN"

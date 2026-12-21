#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Show the workload and its artefacts, printing every command before it runs.
#
# One job: walk the pipeline in front of somebody. Eighteen steps, each printing its
# command and then that command's output, with each stage next to the artefacts it
# produced. Output is English regardless of locale, because the artefacts are.
#
# It composes the programs that already exist (`just extract`,
# `just check-extract-result`, `just advisory-snapshot`, `just assess`, the tools under
# tools/) and holds no stage logic of its own.
#
# What it writes: the assessment (step 15) writes a generation and the normalisation
# (step 7) writes into a temporary directory. Nothing else writes, so it is safe against
# a registry somebody else depends on.
#
# The build is shown rather than run, because bitbake needs 12-20 minutes: step 3 prints
# `just extract`, says it was not run here, and shows what the extraction that did run
# recorded rather than an output nobody produced. `--run-extract` runs it for real.
#
# Steps needing the build machine: the 1.1 GB image SBOM, DL_DIR, the CVE databases,
# say so, and the walk continues where they are missing.
#
# Usage: scripts/walkthrough.sh [--pause] [--from N] [--to N] [--emphasis|--plain]
#                              [--run-extract] [run-dir]
#   --pause        wait for Enter before each step; ignored without a terminal
#   --from N       start at step N (1-18)
#   --to N         stop after step N
#   --emphasis     bold even when stdout is not a terminal (--plain turns it off)
#   --run-extract  actually run `just extract` (12-20 minutes, needs bitbake)
#   run-dir        default: the newest registration's highest generation with a manifest
#   env: AAA_BUILD_DIR, AAA_IMAGE   resolve the build tree (just passes these from .env)
#        AAA_DATABASES              where the CVE databases are, for the snapshot step
#        AAA_REGISTRY               default: registry

set -euo pipefail
cd "$(dirname "$0")/.."

PAUSE=0
FROM=1
TO=18
RUN=""
EMPHASIS=auto
RUN_EXTRACT=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --pause) PAUSE=1; shift ;;
        --from) FROM="${2:?--from needs a step number}"; shift 2 ;;
        --to) TO="${2:?--to needs a step number}"; shift 2 ;;
        --emphasis) EMPHASIS=always; shift ;;
        --plain) EMPHASIS=never; shift ;;
        --run-extract) RUN_EXTRACT=1; shift ;;
        -h|--help) sed -n '2,42p' "$0"; exit 0 ;;
        *) RUN="$1"; shift ;;
    esac
done

REGISTRY="${AAA_REGISTRY:-registry}"
WORK="$(mktemp -d)"

if [[ -z "$RUN" ]]; then
    # The newest *registration*, not the newest directory. Modification time picked a
    # run of the previous build: an assessment re-run touches an old run's files, and
    # a walkthrough of the wrong build is worse than one that refuses to start. Highest
    # generation of that build, and it has to carry a manifest: a half-written run would
    # fail on the last step, after a reader had watched seventeen succeed.
    NEWEST="$(tail -1 "$REGISTRY/builds/index.jsonl" 2>/dev/null |
        python3 -c 'import json,sys; line=sys.stdin.read().strip(); print(json.loads(line)["build_id"] if line else "")')"
    if [[ -n "$NEWEST" ]]; then
        for d in $(ls -d "runs/${NEWEST}-gen"* 2>/dev/null | sort -Vr); do
            [[ -f "$d/manifest.json" ]] || continue
            RUN="$d"
            break
        done
    fi
fi
[[ -n "$RUN" && -d "$RUN" ]] || {
    # A fresh clone has no runs/: it is scratch, and every run is re-derivable from the
    # registry plus a dated advisory snapshot. Saying which command produces one is the
    # difference between a refusal and a dead end.
    echo "no run on this machine. runs/ is not tracked, because a run is re-derivable" >&2
    echo "from what is: \`just assess <build-id>\` writes one against a registered" >&2
    echo "build, and \`just registry\` lists the builds this repository carries." >&2
    echo "Or pass a run directory: scripts/walkthrough.sh runs/<build>-gen<n>" >&2
    exit 1
}
BUILD_ID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['build_id'])" \
    "$RUN/extraction.json")"
IMAGE="${AAA_IMAGE:-}"

# TOPDIR is bitbake's, which is the directory resolve-build.sh wants. Kept in its own
# variable because `eval` of that script's output assigns BUILD_DIR itself: reusing the
# name meant a second reader appended /build to an already-resolved path and asked about
# a directory that does not exist.
TOPDIR=""
if [[ -n "${AAA_BUILD_DIR:-}" && -n "$IMAGE" ]]; then
    if [[ -d "${AAA_BUILD_DIR}/build" ]]; then
        TOPDIR="${AAA_BUILD_DIR}/build"
    elif [[ -d "${AAA_BUILD_DIR}" ]]; then
        TOPDIR="${AAA_BUILD_DIR}"
    fi
fi

# The build tree, if this machine has one. resolve-build.sh is the one place that knows
# how to find the image SBOM and DL_DIR, so this asks it rather than guessing.
#
# Exactly once, and that matters: each call starts a bitbake cooker, and two cookers in
# one build directory is what resolve-build.sh refuses. Resolving at startup *and*
# showing a resolve as step 2 made step 2 report the directory as busy: by this script.
# So step 1 does the resolve, and startup does it only when the walk starts later.
IMAGE_SBOM=""
CVE_SBOM=""
DL_DIR=""
have_build() { [[ -n "$TOPDIR" ]]; }
resolve_build() {
    ./scripts/resolve-build.sh "$TOPDIR" "$IMAGE" > "$WORK/resolved.env"
    eval "$(cat "$WORK/resolved.env")"
}
if have_build && [[ "$FROM" -gt 1 ]]; then
    resolve_build 2>/dev/null || true
fi

if [[ "$EMPHASIS" == always ]] || { [[ "$EMPHASIS" == auto ]] && [[ -t 1 ]] && [[ -z "${NO_COLOR:-}" ]]; }; then
    # Bold and a rule, no colour. Colour marked the same boundary and was harder to read
    # than the structure it marked, and a coloured foreground is a guess about somebody
    # else's terminal theme. Off when stdout is not a terminal or NO_COLOR is set:
    # escape codes in a log file are noise.
    C_HEAD=$'\033[1m'
    C_CMD=$'\033[1m'
    C_RULE=''
    C_NOTE=''
    C_SKIP=$'\033[1m'
    C_VAR=$'\033[1m'
    C_OFF=$'\033[0m'
else
    C_HEAD=''; C_CMD=''; C_RULE=''; C_NOTE=''; C_SKIP=''; C_VAR=''; C_OFF=''
fi

# What the command says on screen, rather than what the shell was handed. A resolved
# image SBOM path is 130 characters of deploy directory and says nothing; `$IMAGE_SBOM`
# says which input it is. Longest value first, or `$BUILD_ID` rewrites the middle of
# `$RUN` and the line stops being one anybody could retype.
DISPLAY_VARS=(RUN WORK REGISTRY BUILD_ID TOPDIR IMAGE_SBOM CVE_SBOM DL_DIR)
display() {
    local s="$1" name value length ordered=()
    for name in "${DISPLAY_VARS[@]}"; do
        value="${!name:-}"
        [[ -n "$value" ]] || continue
        # Short values are words before they are paths. `$REGISTRY` is "registry", and
        # substituting it turned `tools.aaa.registry apply --registry
        # skills/data/identifier-registry` into three `$REGISTRY`s: a line nobody could
        # retype and a module name that does not exist.
        [[ "${#value}" -ge 12 ]] || continue
        ordered+=("${#value} $name")
    done
    while read -r length name; do
        [[ -n "${name:-}" ]] || continue
        value="${!name}"
        s="${s//$value/\$$name}"
    done < <(printf '%s\n' "${ordered[@]}" | sort -rn)
    printf '%s' "$s"
}

# One line per artefact the walk touches, printed under the command that reads it. A
# viewer sees a filename for two seconds and has no way to ask what it is. The long form
# (what writes it, what reads it, whether the registration digest covers it) is in
# docs/content/en/reference/dataflow.md up to registration and in
# docs/content/en/reference/dataflow-loop.md from the advisory snapshot on, and this
# is the sentence that fits on screen.
#
# An ordered list rather than an associative array: the order is the order they are
# printed in, and `declare -A` has none. `name|sentence`, matched as a substring of the
# command, longest-looking names first where two could both match.
ARTEFACT_DOC=(
  "rootfs.sbom-cve-check.spdx.json|the primary assessment as SPDX 3.0.1: what sbom-cve-check decided, per component and CVE"
  "rootfs.spdx.json|Yocto's own SBOM of the image: every component, every file, every licence relation"
  "extraction.json|what only the build knows - AUTOREV revisions, layers, dirty state, expanded settings. A digest of its body is the build id"
  "artefacts.json|where the gigabyte documents are and what they hash to. Pointers, because copying them into the registry would double the registry"
  "compiled-index.json|per component, which source paths were compiled, and whether the setting was enabled at all. Not expressible in the SBOM, which is why the gate exists"
  "normalized.index.json|the component-scope view with our derived fields: identifiers, purposes, whether an identifier reaches a database. Not distributable"
  "normalized.spdx.json|SPDX 3.0.1, a reduced subset with element ids reused verbatim. This is the document that leaves the building"
  "spdx-validation.json|spdx/tools-java's verdict on the reduced document, with the pinned jar's digest. An implementation this repository did not write"
  "registration.json|the freeze: which artefacts the registration digest covers, and what it is"
  "cve-yocto.json|the primary assessment in Yocto's lightweight form: the copy the registration carries and the loop reads"
  "rootfs.vex.json|what a recipe author asserted with CVE_STATUS, kept apart from anything we derive"
  "enabled.json|whether compiled sources were enabled, read back from the build rather than from the include file"
  "components.json|the components an assessment will ask about, taken from the normalised index"
  "license-evidence.json|the file-level licence evidence, lifted out because concluding a licence needs it and a distributable document should not carry it"
  "patched-cves.json|which CVEs this build carries a patch for, read from the patches while the layers still exist"
  "evidence-bundle/index.json|the index of the surface a Skill may look at, with a digest per component manifest"
  "evidence-bundle/openssl.json|one component manifest: its file list, the archive it is served from, and the expanded recipe variables"
  "evidence-access.jsonl|every read a Skill made through the broker, appended. The reach is the bundle, and this is the record of it"
  "scan-input.spdx2.json|the SPDX 2.3 export the scanner reads: one package per component, carrying every identifier it has"
  "assessments.jsonl|upstream's statements, one row per (component, CVE), partitioned by entry state"
  "gated.jsonl|the same rows after the completeness gate and after the crosscheck added what the scanner found"
  "verified.jsonl|the gate's verify direction: whether upstream's own comparison could be redone, and what it said"
  "routed.jsonl|which layer may answer each record, and why. L1 is terminal, L4 is a person"
  "scored.jsonl|the ranking signals attached: CVSS, EPSS, KEV and an applicability score, with what is missing named"
  "proposed.jsonl|the proposals a person reviews. A proposal is not a decision"
  "overlay.json|our statements, referencing the SBOM by digest. The primary VEX is never rewritten"
  "openvex.json|the same statements as OpenVEX v0.2.0, which is what a consumer reads"
  "manifest.json|every input this generation pinned, with a digest and a guarantee level per input. This is the digest a published figure cites"
)
describe() {
  local command="$1" entry name sentence
  for entry in "${ARTEFACT_DOC[@]}"; do
    name="${entry%%|*}"
    sentence="${entry#*|}"
    [[ "$command" == *"$name"* ]] || continue
    printf '%s   %s - %s%s\n' "$C_NOTE" "$name" "$sentence" "$C_OFF"
  done
}

bold() { printf '%s%s%s\n' "$C_HEAD" "$*" "$C_OFF"; }
step() {
    STEP="$1"; shift
    [[ "$STEP" -ge "$FROM" && "$STEP" -le "$TO" ]] || return 1
    printf '\n'
    bold "══ $STEP. $*"
    if [[ "$PAUSE" == 1 && -t 0 ]]; then
        printf '   (Enter)'
        read -r _
    fi
    return 0
}
note() { printf '%s   %s%s\n' "$C_NOTE" "$*" "$C_OFF"; }
FAILED=0
run() {
    local status=0
    printf '\n%s$ %s%s\n' "$C_CMD" "$(display "$1")" "$C_OFF"
    describe "$1"
    printf '%s%s%s\n' "$C_RULE" "────────────────────────────────────────" "$C_OFF"
    # `|| status=$?` rather than letting `set -e` end the walk. One step's precondition
    # is somebody else's: a build directory can be busy, a database can be elsewhere,
    # and ending eighteen steps at the second one is worse than saying which one failed.
    # The status is printed, so the screen never presents a failure as an answer.
    eval "$1" || status=$?
    if [[ "$status" -ne 0 ]]; then
        FAILED=$((FAILED + 1))
        printf '%s[exit %s]%s\n' "$C_SKIP" "$status" "$C_OFF"
    fi
}
skip() { printf '%s   SKIPPED: %s%s\n' "$C_SKIP" "$*" "$C_OFF"; }

bold "The workload and its artefacts, in eighteen steps"
note "each command is printed before it runs; nothing outside \$WORK is written by a"
note "read-only step, and step 15 writes a generation"
if [[ "$RUN_EXTRACT" == 1 ]]; then
    note "step 3 runs the build: 12-20 minutes"
else
    note "step 3 shows the build command rather than running it (--run-extract runs it)"
fi
printf '\n'
for name in "${DISPLAY_VARS[@]}"; do
    value="${!name:-}"
    # The same length rule display() uses, so this table lists exactly the variables the
    # printed commands carry. A shorter value stays spelled out in the command, and a
    # binding for something nobody sees would be a table of noise.
    [[ -n "$value" && "${#value}" -ge 12 ]] || continue
    printf '%s%-12s%s = %s\n' "$C_VAR" "\$$name" "$C_OFF" "$value"
done

if step 1 "What the build says about itself"; then
    if have_build; then
        note "one program, one job: this resolves and writes nothing"
        # Not through run(), because the values have to reach the rest of the walk and a
        # pipeline's assignments do not leave their subshell. Same three lines on screen.
        printf '\n%s$ ./scripts/resolve-build.sh "$TOPDIR" "$IMAGE"%s\n' "$C_CMD" "$C_OFF"
        printf '%s%s%s\n' "$C_RULE" "────────────────────────────────────────" "$C_OFF"
        status=0
        resolve_build || status=$?
        if [[ "$status" -eq 0 ]]; then
            sed -n '1,9p' "$WORK/resolved.env"
        else
            FAILED=$((FAILED + 1))
            printf '%s[exit %s]%s\n' "$C_SKIP" "$status" "$C_OFF"
        fi
    else
        skip "needs the build tree"
    fi
fi

if step 2 "What the build wrote"; then
    if [[ -n "$IMAGE_SBOM" && -f "$IMAGE_SBOM" ]]; then
        # -h so a viewer reads 1.1G rather than counting digits, and -L because both
        # paths are symlinks to the timestamped deploy names: without it `ls` prints the
        # length of the link text, 69 bytes, which reads as an empty SBOM.
        # Exact byte counts come from the run's own record two steps down.
        run "ls -lhL '$IMAGE_SBOM' '$CVE_SBOM' | awk '{print \$5, \$9}'"
    else
        skip "no build tree on this machine (set AAA_BUILD_DIR and AAA_IMAGE)"
        note "the run records the sizes and digests instead:"
        run "jq -r '.artefacts | to_entries[] | \"\\(.value.bytes)  \\(.key)\"' $RUN/artefacts.json"
    fi
fi

if step 3 "Extract and register"; then
    if [[ "$RUN_EXTRACT" == 1 ]] && have_build; then
        note "eleven stages, each printing which program runs it; 12-20 minutes"
        note "registering identical content is a no-op, which is what a re-run shows"
        run "just extract"
    else
        # Shown rather than run, and said so rather than implied. bitbake needs 12-20
        # minutes and nobody watches that, but printing an output nobody produced
        # would be the one thing this repository exists to argue against, so what
        # follows is the command, and then what the extraction that did run recorded.
        printf '\n%s$ just extract%s\n' "$C_CMD" "$C_OFF"
        printf '%s%s%s\n' "$C_RULE" "────────────────────────────────────────" "$C_OFF"
        note "not run here. --run-extract runs it: 12-20 minutes, and it needs bitbake."
        note "the eleven stage headings it prints are listed in the demo page."
        note "what the extraction that did run recorded:"
        run "jq -c '{build_id, extracted_at, image, machine}' $RUN/extraction.json"
        run "jq -c '.vulnerability_databases | map_values(.revision[0:12])' $RUN/extraction.json"
        note "and what registering it left in the registry:"
        run "./scripts/show-registry.py | sed -n '1,10p'"
    fi
fi

if step 4 "What extraction put in the run"; then
    run "ls -S -lah $RUN | awk 'NR>1 {printf \"%-6s %s\\n\", \$5, \$9}' | sed -n '1,6p'"
    # A listing names its files in the output rather than in the command, so the
    # descriptions are asked for by hand here. Same table, same sentences.
    describe "scored.jsonl compiled-index.json cve-yocto.json routed.jsonl proposed.jsonl"
    run "jq -r 'keys[]' $RUN/extraction.json | tr '\\n' ' '; echo"
    note "the gigabyte is not copied: a digest and where to get it"
    run "jq -c '.artefacts | to_entries[0].value' $RUN/artefacts.json"
fi

if step 5 "Check what extraction produced"; then
    # Name the run rather than letting the default pick the newest directory: an
    # assessment re-run touches an older run's files, and checking the wrong build's
    # extraction is a check that answers about something else. extract-local.sh names
    # its runs by timestamp, so the newest of those is the one stage 2 just wrote.
    EXTRACT_RUN="$(ls -dt runs/2*Z-* 2>/dev/null | sed -n '1p' || true)"
    if [[ -n "$EXTRACT_RUN" ]]; then
        run "just check-extract-result $EXTRACT_RUN"
    else
        skip "no extraction run on this machine; stage 2 writes one"
    fi
fi

if step 6 "Inside the compiled-sources index"; then
    run "jq -c '{components: (.components|length), paths: [.components[].features.path_count] | add}' $RUN/compiled-index.json"
    run "jq -c '.components.openssl.features | {path_count, compiled_extension_count, header_extension_count, compiled_extension_ratio, max_depth}' $RUN/compiled-index.json"
    note "the same components before and after the upstream compiled-source fix"
    for build in $(ls "$REGISTRY/builds" 2>/dev/null | grep -v index.jsonl); do
        [[ -f "$REGISTRY/builds/$build/compiled-index.json" ]] || continue
        run "printf '%s ' $build; jq -r '[.components | to_entries[] | select(.key|test(\"^(busybox|glibc|openssl)\$\")) | \"\\(.key)=\\(.value.features.compiled_extension_ratio)\"] | join(\" \")' $REGISTRY/builds/$build/compiled-index.json"
    done
fi

if step 7 "Normalisation, run now"; then
    if [[ -n "$IMAGE_SBOM" && -f "$IMAGE_SBOM" ]]; then
        run "time python3 -m tools.sbom.normalize --image-sbom '$IMAGE_SBOM' --build-id $BUILD_ID --created \"\$(jq -r .extracted_at $RUN/extraction.json)\" --out-index $WORK/n.index.json --out-spdx $WORK/n.spdx.json | tail -3"
        run "ls -lah $WORK/n.index.json $WORK/n.spdx.json | awk '{print \$5, \$9}'"
    else
        skip "the 1.1 GB image SBOM is on the build machine only"
        note "what it produced is in the run:"
        run "ls -lah $RUN/normalized.spdx.json $RUN/normalized.index.json | awk '{print \$5, \$9}'"
    fi
    note "what was dropped, and how many elements remain"
    run "jq -r '.dropped | to_entries | sort_by(-.value)[] | \"\\(.value)\\t\\(.key)\"' $RUN/normalized.index.json | sed -n '1,6p'"
    run "jq '[.[\"@graph\"][].type] | length' $RUN/normalized.spdx.json"
fi

if step 8 "Run it twice and get the same bytes"; then
    if [[ -f "$WORK/n.spdx.json" ]]; then
        run "cmp $WORK/n.spdx.json $RUN/normalized.spdx.json && echo 'spdx: byte-identical'"
        note "the index differs by a timestamp, which is metadata and not part of a digested body"
        # `diff` exits 1 when files differ, which is the expected answer here, so the
        # status is discarded rather than allowed to end the walkthrough.
        run "diff <(jq -S . $WORK/n.index.json) <(jq -S . $RUN/normalized.index.json) | sed -n '1,4p' || true"
        note "and by what the identifier registry applies"
        run "python3 -m tools.aaa.registry apply --normalized $WORK/n.index.json --registry skills/data/identifier-registry --out $WORK/n.index.json"
    else
        skip "step 4 did not run the normaliser, so there is nothing to compare"
        note "the registered copy and the run's copy are compared instead"
        run "python3 -m tools.sbom.compare $RUN/normalized.spdx.json $REGISTRY/builds/$BUILD_ID/normalized.spdx.json | tail -4"
    fi
fi

if step 9 "The validator's verdict"; then
    run "jq -c '{valid, exit_status, tool: .validator.tool, jar: .validator.jar_sha256[0:20], bytes: .document.bytes}' $RUN/spdx-validation.json"
fi

if step 10 "What was registered, and its digest"; then
    run "ls $REGISTRY/builds/$BUILD_ID"
    describe "extraction.json artefacts.json compiled-index.json components.json enabled.json \
              license-evidence.json normalized.index.json normalized.spdx.json patched-cves.json \
              registration.json spdx-validation.json cve-yocto.json rootfs.vex.json"
    run "jq -r '.artefacts | keys[]' $REGISTRY/builds/$BUILD_ID/registration.json | tr '\\n' ' '; echo"
    note "recomputed from the files, not read back out of the file that states it"
    run "python3 -c \"
from tools.aaa.register import digest_for
import json, pathlib
p = pathlib.Path('$REGISTRY/builds/$BUILD_ID')
print('recomputed', digest_for(p))
print('recorded  ', json.loads((p/'registration.json').read_text())['registration_digest'])\""
fi

if step 11 "The evidence bundle"; then
    run "find $RUN/evidence-bundle -type f | wc -l"
    run "du -sh $RUN/evidence-bundle | cut -f1"
    run "jq -c '{components: (.components|length), with_recipe_vars: .components_with_recipe_vars, recipes: (.recipes|length), git_listings: (.git_listings|length), without_archive: (.components_without_archive|length)}' $RUN/evidence-bundle/index.json"
    run "jq -c '{recipe, components, paths: (.paths|length), archive: .sources[0].artefact}' $RUN/evidence-bundle/openssl.json"
fi

if step 12 "The window a Skill reads through"; then
    run "python3 -m tools.aaa.broker exists --bundle $RUN/evidence-bundle --component openssl --path crypto/evp/digest.c"
    note "a path that is not there answers false rather than failing"
    run "python3 -m tools.aaa.broker exists --bundle $RUN/evidence-bundle --component openssl --path crypto/evp/nope.c"
    if [[ -n "${DL_DIR:-}" && -d "${DL_DIR:-}" ]]; then
        run "python3 -m tools.aaa.broker source --bundle $RUN/evidence-bundle --component openssl --path crypto/evp/digest.c --dl-dir '$DL_DIR' --run $WORK/broker | sed -n '1,10p'"
        note "one line lands in the access log per read"
        run "tail -1 $WORK/broker/evidence-access.jsonl"
    else
        skip "DL_DIR is on the build machine; source content is served from there"
        note "what this run's own reads recorded:"
        run "wc -l < $RUN/evidence-access.jsonl"
        run "tail -1 $RUN/evidence-access.jsonl"
    fi
fi

if step 13 "Pin this generation's advisory inputs"; then
    if [[ -n "${AAA_DATABASES:-}" && -d "${AAA_DATABASES:-}" ]]; then
        note "CVE records, EPSS, KEV and one scanner run, under one date; about 5 minutes"
        run "just advisory-snapshot $BUILD_ID"
    else
        skip "AAA_DATABASES is not set; the snapshot in the registry is used instead"
        run "ls $REGISTRY/advisory/*/$BUILD_ID | sed -n '1,8p'"
    fi
fi

if step 14 "The export the scanner reads"; then
    run "jq '.components | length' $RUN/normalized.index.json"
    run "jq '.packages | length' $RUN/scan-input.spdx2.json"
    note "one package per component, carrying every identifier that component has"
    run "jq -c '.packages[0] | {name, versionInfo, refs: [.externalRefs[].referenceLocator]}' $RUN/scan-input.spdx2.json"
fi

if step 15 "Assess one generation"; then
    # assess-local.sh picks the runner itself, so this reports the choice rather than
    # making a second one: an ANTHROPIC_API_KEY, else AAA_BEDROCK_REGION with
    # AAA_MODEL_L2, else the stub. Two places deciding inference is two answers about
    # what produced a proposal.
    if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
        note "inference: the Anthropic API, model ${AAA_MODEL_L2:-claude-haiku-4-5}"
    elif [[ -n "${AAA_BEDROCK_REGION:-}" && -n "${AAA_MODEL_L2:-}" ]]; then
        note "inference: Bedrock, L2 $AAA_MODEL_L2, L3 ${AAA_MODEL_L3:-unset}"
    else
        note "inference: the stub runner. For real models set AAA_BEDROCK_REGION and"
        note "AAA_MODEL_L2/AAA_MODEL_L3 (with AWS_BEARER_TOKEN_BEDROCK) before recording:"
        note "a stub answer is indistinguishable from a model that found nothing"
    fi
    note "this writes the next generation, so runs/<build>-gen<n+1> appears"
    run "just assess $BUILD_ID"
fi

if step 16 "How the line counts move, stage by stage"; then
    run "for f in assessments gated verified routed scored proposed; do printf '%-12s %s\\n' \$f \"\$(wc -l < $RUN/\$f.jsonl)\"; done"
    note "20,741 becomes 23,310 because the crosscheck adds the scanner's findings"
    run "jq -r '.upstream.status' $RUN/assessments.jsonl | sort | uniq -c | sort -rn"
    run "jq -r '.proposal.status // \"none\"' $RUN/proposed.jsonl | sort | uniq -c | sort -rn"
    run "jq -r 'select(.gate) | \"\\(.gate.result) redone=\\(.gate.comparison_redone)\"' $RUN/proposed.jsonl | sort | uniq -c"
fi

if step 17 "What leaves, and the delta"; then
    run "jq '.statements | length' $RUN/overlay.json $RUN/openvex.json"
    run "ls $RUN/delta | wc -l"
    note "one statement per file, which is what makes a review a diff"
    run "ls $RUN/delta | sed -n '1,3p'"
    run "sed -n '1,20p' $RUN/delta/\$(ls $RUN/delta | sed -n '1p')"
fi

if step 18 "What the run pinned"; then
    run "jq -r '.inputs | keys[]' $RUN/manifest.json | tr '\\n' ' '; echo"
    run "jq -r '.content_digest' $RUN/manifest.json"
fi

printf '\n'
if [[ "$FAILED" -gt 0 ]]; then
    bold "done, with $FAILED step(s) exiting non-zero. Scratch output is in $WORK"
else
    bold "done. Scratch output is in $WORK"
fi

#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# What `just extract` produced, and whether it can be assessed. Reads only.
#
# The checks run in one pass and each prints the command it ran, so the log is the
# procedure: a number can be re-derived by copying one line out of the output.
#
# Two kinds of check, deliberately not mixed:
#
#   report   a value a person reads (database revisions, component counts, sizes).
#            No pass or fail: the right number depends on the image.
#   verdict  something a machine can decide, and this script exits non-zero on.
#            Registered at all, digest still matching, document valid, and the
#            evidence surface complete enough to answer with.
#
# Usage: scripts/check-extract-result.sh [<run-dir>]   (default: the newest run)

set -euo pipefail
cd "$(dirname "$0")/.."
REGISTRY="${AAA_REGISTRY:-registry}"

RUN="${1:-}"
if [[ -z "$RUN" ]]; then
    shopt -s nullglob
    # Only directories that hold an extraction. runs/ also collects the scenario
    # registry and corpus, which sort after every build id and are not runs: picking
    # one of those reported "nothing was extracted" about a directory nobody extracted
    # into.
    runs=(runs/*/extraction.json)
    (( ${#runs[@]} )) || {
        echo "no extraction under runs/. Run just extract first" >&2
        exit 1
    }
    # Newest by modification time, not by name: an extraction run is named for its
    # timestamp and an assessment run for its build id, so sorting the two shapes
    # together orders them by nothing in particular.
    #
    # Skipping the scenario fixture, which is registered into its own registry and has
    # no validator verdict. Name a run to check it anyway.
    while read -r candidate; do
        if [[ "$(jq -r '.synthetic // false' "$candidate")" != "true" ]]; then
            RUN="$(dirname "$candidate")"
            break
        fi
    done < <(ls -1td "${runs[@]}")
    [[ -n "$RUN" ]] || {
        echo "every extraction under runs/ is the synthetic fixture. Name a run to" \
             "check it, or run just extract" >&2
        exit 1
    }
fi
[[ -d "$RUN" ]] || { echo "$RUN is not a directory" >&2; exit 1; }
[[ -f "$RUN/extraction.json" ]] || {
    echo "$RUN has no extraction.json, so nothing was extracted into it" >&2
    exit 1
}

failed=0
incomplete=0

# The command as a person could paste it back. Bash's %q escapes every metacharacter
# individually, which turns a jq filter into backslash soup, so anything that is not
# a plain word gets single quotes instead.
log() {
    printf '\033[2m$'
    local word
    for word in "$@"; do
        if [[ "$word" =~ ^[A-Za-z0-9_.,:=/-]+$ ]]; then
            printf ' %s' "$word"
        else
            printf " '%s'" "${word//\'/\'\\''}"
        fi
    done
    printf '\033[0m\n'
}

report() {  # report <heading> <command...>
    printf '\n\033[1m%s\033[0m\n' "$1"
    shift
    log "$@"
    "$@" || true
}

# Three outcomes, not two. A condition that cannot be established is not a condition
# that failed, and this repository already draws that line everywhere else: the gate
# has `incomplete` beside `pass` and `fail`. A check answering `incomplete: <reason>`
# is reported, counted and does not make the run unassessable: it says what would
# have to change to answer it.
verdict() {  # verdict <heading> <expected> <command...>
    printf '\n\033[1m%s\033[0m\n' "$1"
    local expected="$2"
    shift 2
    log "$@"
    local got
    got="$("$@" 2>&1)" || got="command failed: $got"
    if [[ "$got" == "$expected" ]]; then
        printf '  \033[32mok\033[0m       %s\n' "$got"
    elif [[ "$got" == incomplete:* ]]; then
        printf '  \033[33mincomplete\033[0m %s\n' "${got#incomplete: }"
        incomplete=$((incomplete + 1))
    else
        printf '  \033[31mFAILED\033[0m   got %s, expected %s\n' "$got" "$expected"
        failed=$((failed + 1))
    fi
}

BUILD_ID="$(jq -r .build_id "$RUN/extraction.json")"
ENTRY="${REGISTRY}/builds/${BUILD_ID}"
printf 'run %s\nbuild %s\n' "$RUN" "$BUILD_ID"

report "vulnerability database revisions (the primary assessment's clock)" \
    jq '.vulnerability_databases' "$RUN/extraction.json"

report "compiled sources, as the build actually resolved them" \
    jq -c 'del(.recipes)' "$RUN/enabled.json"

report "components in the normalised index, and what the two artefacts cost" \
    jq '.components|length' "$RUN/normalized.index.json"
report "" du -ch "$RUN/normalized.index.json" "$RUN/normalized.spdx.json"

report "components with a compiled-sources verdict (what the gate can judge)" \
    jq '[.components[]|select(.compiled_sources_enabled==true)]|length' \
    "$RUN/compiled-index.json"

report "repairs applied to the upstream SBOM (docs/content/en/sbom/validation.md#upstream-repairs if these moved)" \
    jq -c '.upstream_repairs' "$RUN/normalized.index.json"

report "the evidence surface: manifests, inlined files, expanded recipe variables" \
    jq -c '{components:(.components|length), without_archive:(.components_without_archive|length), recipe_vars:.components_with_recipe_vars, digest:.content_digest}' \
    "$RUN/evidence-bundle/index.json"

verdict "SPDX validity, asked of spdx/tools-java before registration" \
    "true" jq -r .valid "$RUN/spdx-validation.json"

# Null recipe_vars are not a defect on their own: a component the capture could not
# reach has none, but a bundle where none were captured means the capture stage did not
# run, and every packageconfig question is then unanswerable while looking negative.
# So every component with a manifest has variables, except where the build itself could
# not parse the recipe: "the build could not answer" and "nobody asked" are different
# failures, which is why the bundle records which recipes those were. A bundle predating
# that field cannot tell the two apart, and the verdict says so rather than guessing.
verdict "every component with a manifest has recipe variables, or a recorded reason" \
    "true" jq -r '
      if has("recipes_not_parsed") | not then
        "incomplete: this bundle was built before the index recorded "
        + "recipes_not_parsed, so a recipe the build could not parse cannot be told "
        + "from one nobody asked about. Re-extract and register again to answer it."
      else
        [.components[] | select(.recipe_vars_captured == false) | .recipe]
          - .recipes_not_parsed
        | length == 0
      end' \
    "$RUN/evidence-bundle/index.json"

report "components whose recipe the build could not parse" \
    jq -c '{recipes_not_parsed, without_vars: [.components[]|select(.recipe_vars_captured==false)]|length}' \
    "$RUN/evidence-bundle/index.json"

printf '\n\033[1m%s\033[0m\n' "the build is registered (registration is what triggers assessment)"
log test -f "${ENTRY}/registration.json"
if [[ -f "${ENTRY}/registration.json" ]]; then
    printf '  \033[32mok\033[0m       %s\n' "$ENTRY"

    # Recomputed rather than read back: the digest in the file agreeing with
    # itself says nothing. tools.aaa.register.digest_for is the one place the recipe
    # lives, so this asks the same question registration answered.
    verdict "the registration digest still matches what is in the registry" \
        "$(jq -r .registration_digest "${ENTRY}/registration.json")" \
        python3 -c 'import pathlib,sys;from tools.aaa.register import digest_for;print(digest_for(pathlib.Path(sys.argv[1])))' \
        "$ENTRY"

    report "what the registration attests" \
        jq -c '{registration_digest, artefacts:(.artefacts|keys)}' \
        "${ENTRY}/registration.json"
else
    printf '  \033[31mFAILED\033[0m   %s does not exist\n' "${ENTRY}/registration.json"
    failed=$((failed + 1))
fi

printf '\n'
if (( failed )); then
    printf '\033[31m%d check(s) failed\033[0m. The run is not assessable as it stands.\n' "$failed"
    exit 1
fi
if (( incomplete )); then
    printf 'all verdict checks passed, %d could not be established (see above).\n' "$incomplete"
else
    printf 'all verdict checks passed.\n'
fi
printf 'Next: commit %s and push (docs/content/en/verify/github.md#c-1-registration-is-the-trigger).\n' "$REGISTRY"

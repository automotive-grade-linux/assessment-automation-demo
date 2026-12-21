#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Fetch the upstream archives a Skill may be served source from, and refuse the wrong one.
#
# The broker serves source content out of an archive whose sha256 the registration
# recorded. On the build machine that archive is in DL_DIR; a year later, on a machine
# that never had it, it is nowhere, and the Skill that needs a call site to answer
# `entry_point_evidence` cannot answer at all. So the archive is re-fetched.
#
# Re-fetching is not a hole in the freeze, because both halves come from the
# registration: the URL from the recipe's expanded SRC_URI in the evidence bundle, and
# the digest from the same bundle's sources[]. An archive whose digest does not match is
# deleted rather than kept, which is the same rule tools/aaa/broker.py applies before it
# serves a byte: "a re-fetched tarball is not a substitute for the one the build
# registered" holds exactly because the digest decides.
#
# The network read is why this is a script and not a tool: tools/ is deterministic.
# tools/yocto/src_uri.py does the parsing, which is the part that has to be.
#
# Usage: scripts/fetch-sources.sh <run-dir> <cache-dir> [<component>...]
#   with no component, every component the bundle records an archive for

set -euo pipefail
cd "$(dirname "$0")/.."

RUN="${1:?run directory required}"
CACHE="${2:?cache directory required}"
shift 2

BUNDLE="${RUN}/evidence-bundle"
[[ -d "$BUNDLE" ]] || { echo "no evidence bundle in ${RUN}" >&2; exit 1; }
mkdir -p "$CACHE"

# What to fetch, resolved deterministically: component, artefact, digest, URL.
python3 -m tools.yocto.source_plan --bundle "$BUNDLE" ${1:+--components "$@"} \
    > "${CACHE}/.plan.jsonl"

fetched=0 present=0 refused=0 unfetchable=0
while IFS=$'\t' read -r component artefact digest url; do
    if [[ -z "$url" ]]; then
        echo "  no archive URL for ${component} (${artefact:-none}): fetched by another mechanism" >&2
        unfetchable=$((unfetchable + 1))
        continue
    fi
    target="${CACHE}/${artefact}"
    if [[ -f "$target" ]]; then
        actual="sha256:$(sha256sum "$target" | cut -d' ' -f1)"
        if [[ "$actual" == "$digest" ]]; then
            present=$((present + 1))
            continue
        fi
        echo "  ${artefact} in the cache is not the registered artefact; refetching" >&2
        rm -f "$target"
    fi
    echo "  ${component}: ${url}"
    if ! curl -fsSL --retry 2 -o "${target}.part" "$url"; then
        echo "  fetch failed for ${component} from ${url}" >&2
        rm -f "${target}.part"
        refused=$((refused + 1))
        continue
    fi
    actual="sha256:$(sha256sum "${target}.part" | cut -d' ' -f1)"
    if [[ "$actual" != "$digest" ]]; then
        # Not the artefact the build read. Deleted rather than cached: keeping it would
        # put content in the evidence that no registration attests.
        echo "  ${artefact} fetched from ${url} is ${actual}, registered as ${digest}. Refused." >&2
        rm -f "${target}.part"
        refused=$((refused + 1))
        continue
    fi
    mv "${target}.part" "$target"
    fetched=$((fetched + 1))
done < <(python3 -m tools.yocto.source_plan --bundle "$BUNDLE" ${1:+--components "$@"} --tsv)

rm -f "${CACHE}/.plan.jsonl"
printf 'sources: %d fetched, %d already cached, %d refused, %d not fetchable as an archive\n' \
    "$fetched" "$present" "$refused" "$unfetchable"
[[ "$refused" -eq 0 ]]

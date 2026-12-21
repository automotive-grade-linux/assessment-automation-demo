#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Scan the components that carry a lookup identifier, by claiming to be that distro.
#
# This is the exploratory half of the crosscheck, and it is a separate program from
# scripts/scan-image.sh because it makes a different claim. That one offers the
# product's own identity: a CPE with a real vendor, a purl we asserted, and its
# answers are about this build. This one asserts that a component is another distro's
# source package, so its answers carry that distro's patch state, and the tier
# `lookup` follows the findings all the way to the pull request.
#
# It exists because measurement said the reach is real and the precision is not: a
# distro claim surfaced 362 CVEs a CPE-based scan did not, four of them published
# after the build's own database was pinned, and 66 of 71 genuinely new candidates
# were cases where the distro attributes a CVE to its source package while NVD keys
# it to the product the code lives in (docs/content/en/findings/recall.md#post-ship-recall). Recall worth having,
# precision worth labelling.
#
# The distro has to be named, and naming it is the claim. Grype ignores the distro
# written in the purl and answers out of whatever `--distro` says, so the same
# component yields 61 CVEs as rhel:8 and 50 as debian:12; leaving it implicit would
# hide which tracker answered.
#
# Only components with an approved `use: lookup` identifier are offered. That keeps
# the guessing where it belongs: a human approved the mapping, with evidence, in the
# identifier registry.
#
# Usage: scripts/scan-lookup.sh <registry-entry> <distro> <out.json>
#   e.g. scripts/scan-lookup.sh registry/builds/<id> debian:12 runs/<id>/scan.lookup.json
#   env: AAA_GRYPE (default: grype)

set -euo pipefail
cd "$(dirname "$0")/.."

ENTRY="${1:?registry entry required}"
DISTRO="${2:?distro claim required, e.g. debian:12}"
OUT="${3:?output path required}"
GRYPE="${AAA_GRYPE:-grype}"

command -v "$GRYPE" >/dev/null || {
    echo "$GRYPE is not on PATH; see scripts/scan-image.sh for the install line" >&2
    exit 1
}

CORRECTED="$(mktemp -t aaa-lookup-index.XXXXXX.json)"
EXPORT="$(mktemp -t aaa-lookup-input.XXXXXX.spdx.json)"
trap 'rm -f "$CORRECTED" "$EXPORT"' EXIT

# The identifier registry is a shared input rather than a run's, so where it lives is
# a deployment answer like AAA_REGISTRY. It was written in four scripts as a constant,
# which made the lookup branch untestable: exercising it meant approving a mapping in
# the tracked registry, and an approval is a claim about a product rather than a
# fixture.
IDENTIFIERS="${AAA_IDENTIFIER_REGISTRY:-skills/data/identifier-registry}"
python3 -m tools.aaa.registry apply \
    --normalized "$ENTRY/normalized.index.json" \
    --registry "$IDENTIFIERS" \
    --out "$CORRECTED" >/dev/null

python3 -m tools.aaa.lookup_scan export --normalized "$CORRECTED" \
    --scan "$OUT" > "$EXPORT"

mkdir -p "$(dirname "$OUT")"
"$GRYPE" "sbom:${EXPORT}" --distro "$DISTRO" -o json --file "$OUT"

# Same reason as scan-image.sh: the cache path is under $HOME and a snapshot is
# committed. The distro claim is recorded in its place, because it decides the answer.
python3 -m tools.aaa.lookup_scan record --scan "$OUT" --distro "$DISTRO"

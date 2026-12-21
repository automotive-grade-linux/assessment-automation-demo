#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Assemble one advisory snapshot for a registered build. Composition only: every
# step is one of the four programs that each do one job.
#
# A snapshot is the second clock. A build is registered once and assessed many
# times, and each (build, advisory snapshot) pairing is one generation, so this is
# what a re-assessment needs when nothing about the build has changed. That is also
# why it is dated rather than versioned: the date is the claim.
#
# What lands in it, and from where:
#
#   derive-advisories.py    cves.txt, unpatched.json, advisories.json, cve-records/
#                           from the registration and the build's pinned databases
#   fetch-advisory-data.sh  epss.csv, kev.json                    from FIRST, CISA
#   scan-image.sh           scan.gen1.json                             from Grype
#   prefetch-patches.py     patch-corpus/                       from the fix commits
#   tools.aaa.snapshot_record  snapshot.json: what was used, with digests
#
# `synthetic` is false here and true in the scenario fixture, and assess.yml filters on
# it: a real build assessed against synthetic EPSS and a synthetic scanner run
# produces a manifest that looks like a measurement and is not one.
#
# Usage: scripts/build-advisory-snapshot.sh <build-id> [<databases-dir>] [<epss-date>]
#   env: AAA_REGISTRY (default: registry), AAA_BUILD_DIR and AAA_IMAGE (used only
#        when <databases-dir> is omitted, to ask the build where its databases are)

set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_ID="${1:?build id required. just registry lists what is registered}"
DATABASES="${2:-}"
EPSS_DATE="${3:-$(date -u -d yesterday +%Y-%m-%d)}"
# The distro a lookup mapping is answered out of. Explicit because it decides the
# answer: the same component yields 61 CVEs as rhel:8 and 50 as debian:12.
LOOKUP_DISTRO="${AAA_LOOKUP_DISTRO:-debian:12}"
REGISTRY="${AAA_REGISTRY:-registry}"
ENTRY="${REGISTRY}/builds/${BUILD_ID}"

[[ -f "$ENTRY/registration.json" ]] || {
    echo "${BUILD_ID} is not registered under ${REGISTRY}" >&2
    exit 1
}

# Where the databases are is a question about the build, and resolve-build.sh is
# the program that answers questions about builds.
if [[ -z "$DATABASES" ]]; then
    # eval rather than cutting the field: resolve-build.sh quotes its values.
    eval "$(./scripts/resolve-build.sh \
        "${AAA_BUILD_DIR:?set AAA_BUILD_DIR or pass the databases directory}" \
        "${AAA_IMAGE:?set AAA_IMAGE or pass the databases directory}")"
    DATABASES="$DB_DIR"
fi
[[ -d "$DATABASES" ]] || { echo "no database directory at ${DATABASES}" >&2; exit 1; }

# One directory per build inside the date it cites. The date alone was the whole
# name once, which made a second build registered the same day unassessable: its
# scanner output and its derived CVE sets are its own, so it cannot borrow the first
# build's snapshot, and there was nowhere else to put them.
SNAPSHOT="${REGISTRY}/advisory/${EPSS_DATE}/${BUILD_ID}"
[[ -e "$SNAPSHOT" ]] && {
    echo "${SNAPSHOT} already exists. A snapshot is dated and immutable; remove it" \
         "deliberately or pick another date." >&2
    exit 1
}
mkdir -p "$SNAPSHOT"

echo "== derive from the registration and the build's pinned databases =="
./scripts/derive-advisories.py --entry "$ENTRY" --databases "$DATABASES" \
    --out "$SNAPSHOT" | tee "${SNAPSHOT}/.derived"

echo "== fetch EPSS and KEV =="
./scripts/fetch-advisory-data.sh "$SNAPSHOT" "$EPSS_DATE" > "${SNAPSHOT}/.fetched"
sed 's/^/  /' "${SNAPSHOT}/.fetched"

echo "== scan (crosscheck) =="
./scripts/scan-image.sh "$ENTRY" "${SNAPSHOT}/scan.gen1.json"

# Only if some component carries an approved lookup mapping; exit 3 from the script
# means there was nothing to offer, which is a state and not a failure.
echo "== scan again as ${LOOKUP_DISTRO} (exploratory, lookup identifiers only) =="
status=0
./scripts/scan-lookup.sh "$ENTRY" "$LOOKUP_DISTRO" "${SNAPSHOT}/scan.lookup.json" \
    || status=$?
if (( status == 3 )); then
    echo "  no approved lookup mapping; skipped"
    rm -f "${SNAPSHOT}/scan.lookup.json"
elif (( status != 0 )); then
    exit "$status"
fi

# Over everything a derivation may need files for, not only the residual set: the
# records the gate verifies need them too, or verifying an upstream verdict has nothing
# to compare against.
echo "== fetch the patch corpus for everything derivable =="
./scripts/prefetch-patches.py --cves "${SNAPSHOT}/derivable.json" \
    --records "${SNAPSHOT}/cve-records" --out "${SNAPSHOT}/patch-corpus"

echo "== record what this snapshot is =="
python3 -m tools.aaa.snapshot_record --snapshot "$SNAPSHOT" \
    --build-id "$BUILD_ID" --snapshot-date "$EPSS_DATE"

cat <<EOF

${SNAPSHOT} is ready. Assess the build against it:

    ./scripts/assess-run.sh ${BUILD_ID} 1 new_build runs/${BUILD_ID}-gen1 ${SNAPSHOT}

Inference: AAA_SKILL_RUNNER=scripts/stub_runner.py keeps it offline and marks the
output synthetic; an API key runs the real thing. Commit the snapshot with the
registry - it is what the generation cites.
EOF

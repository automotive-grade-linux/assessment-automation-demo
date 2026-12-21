#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Fetch the two advisory inputs that only exist outside this repository: EPSS and
# KEV. Prints what it fetched as KEY=VALUE so a caller can record it.
#
# Network access is in scripts/ because tools/ may not reach the network
# (invariant 1). The reason is not tidiness: EPSS is republished daily and KEV
# changes without notice, so a ranking that reads them live cannot be reproduced,
# and a delta between two generations stops being attributable.
#
# The two do not offer the same guarantee, and tools/sbom/severity.py records which is
# which. FIRST publishes a dated EPSS file per day and keeps it, so a run can be
# re-fetched. CISA publishes only the current KEV catalogue, so our copy is the
# record: if it is lost, that day's catalogue is not recoverable.
#
# Usage: scripts/fetch-advisory-data.sh <out-dir> [<epss-date>]
#   <epss-date> defaults to yesterday UTC: today's file is published during the
#   day and asking too early gets a 404 rather than an older score.

set -euo pipefail

OUT="${1:?output directory required}"
DATE="${2:-$(date -u -d yesterday +%Y-%m-%d)}"
mkdir -p "$OUT"

EPSS_URL="https://epss.empiricalsecurity.com/epss_scores-${DATE}.csv.gz"
KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

echo "fetching EPSS for ${DATE}" >&2
# Decompressed on the way in: severity.py picks its reader by extension, and a
# gzip stream called .csv is the kind of mismatch that surfaces as an empty score
# set rather than as an error.
curl -sSfL --max-time 180 "$EPSS_URL" | gunzip > "${OUT}/epss.csv"

echo "fetching the KEV catalogue" >&2
curl -sSfL --max-time 120 -o "${OUT}/kev.json" "$KEV_URL"

# The model date as EPSS itself states it, rather than as the filename claims.
EPSS_HEADER="$(sed -n '1{/^#/p}' "${OUT}/epss.csv" | tr -d '#')"
EPSS_ROWS="$(($(wc -l < "${OUT}/epss.csv") - 2))"
KEV_COUNT="$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["vulnerabilities"]))' "${OUT}/kev.json")"
KEV_RELEASED="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["dateReleased"])' "${OUT}/kev.json")"

cat <<VALUES
EPSS_URL=${EPSS_URL}
EPSS_DATE=${DATE}
EPSS_HEADER=${EPSS_HEADER}
EPSS_ROWS=${EPSS_ROWS}
EPSS_SHA256=$(sha256sum "${OUT}/epss.csv" | cut -d' ' -f1)
KEV_URL=${KEV_URL}
KEV_RELEASED=${KEV_RELEASED}
KEV_COUNT=${KEV_COUNT}
KEV_SHA256=$(sha256sum "${OUT}/kev.json" | cut -d' ' -f1)
VALUES

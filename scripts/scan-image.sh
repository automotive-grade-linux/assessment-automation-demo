#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Run the crosscheck: Grype over the SBOM this repository exports for it.
#
# The crosscheck exists because the two matchers disagree in both directions, and
# the direction that matters is the one where the primary assessment says
# Unpatched and the scanner says nothing: 45 of 191 in the reference measurement.
# A scanner run is therefore an input to an assessment, and like every other input
# it has to be pinned: the file this writes is what the run cites, not a live scan.
#
# Grype reads the SPDX 2.3 document from `tools.sbom.crosscheck export`, which fans out
# one entry per identifier candidate. That fan-out is why the export exists: the
# formats can carry several identifiers per component and the scanners read one, so
# a component with a purl and six CPEs is offered to Grype as seven entries and
# folded back on the aaa:component property afterwards.
#
# Usage: scripts/scan-image.sh <registry-entry> <out.json>
#   env: AAA_GRYPE (default: grype)

set -euo pipefail
cd "$(dirname "$0")/.."

ENTRY="${1:?registry entry required, e.g. registry/builds/<build-id>}"
OUT="${2:?output path required, e.g. registry/advisory/<snapshot>/scan.gen1.json}"
GRYPE="${AAA_GRYPE:-grype}"

command -v "$GRYPE" >/dev/null || {
    echo "$GRYPE is not on PATH. Install it once, pinned by the caller:" >&2
    echo "  curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh" \
         "| sh -s -- -b \$HOME/.local/bin" >&2
    exit 1
}
[[ -f "$ENTRY/normalized.index.json" ]] || {
    echo "$ENTRY has no normalized.index.json; it is not a registered build" >&2
    exit 1
}

EXPORT="$(mktemp -t aaa-scan-input.XXXXXX.spdx.json)"
CORRECTED="$(mktemp -t aaa-scan-index.XXXXXX.json)"
trap 'rm -f "$EXPORT" "$CORRECTED"' EXIT

# The identifier registry is applied first. An approved identifier exists so that
# a component nothing could match becomes matchable, and the scanner is what does
# the matching: exporting the registered index instead means every approval is
# invisible to the one consumer it was recorded for. The registry is tracked files,
# so this stays deterministic.
# The identifier registry is a shared input rather than a run's, so where it lives is
# a deployment answer like AAA_REGISTRY. It was written in four scripts as a constant,
# which made the lookup branch untestable: exercising it meant approving a mapping in
# the tracked registry, and an approval is a claim about a product rather than a
# fixture.
IDENTIFIERS="${AAA_IDENTIFIER_REGISTRY:-skills/data/identifier-registry}"
python3 -m tools.aaa.registry apply \
    --normalized "$ENTRY/normalized.index.json" \
    --registry "$IDENTIFIERS" \
    --out "$CORRECTED"

python3 -m tools.sbom.crosscheck export \
    --normalized "$CORRECTED" --format spdx2 --out "$EXPORT"

mkdir -p "$(dirname "$OUT")"
# Grype's own database is its business and it updates on its own clock; what gets
# pinned here is the output. The version and db status are printed so the run has
# them in its log even though the JSON records the version itself.
"$GRYPE" version | sed -n '1,3p' >&2
"$GRYPE" "sbom:${EXPORT}" -o json --file "$OUT"

# Grype records where its cache sits and its whole effective configuration, and the
# cache path is under $HOME. A snapshot is committed, so a machine's user name would
# travel with it: the same reason tools/yocto/extract.py keeps machine paths out of the
# digested body. What identifies the scan is kept: version, db schema, build date
# and the db's own checksum.
python3 - "$OUT" <<'PY'
import json, sys

path = sys.argv[1]
raw = json.load(open(path))
descriptor = raw.get("descriptor") or {}
descriptor.pop("configuration", None)
status = (descriptor.get("db") or {}).get("status") or {}
if status.get("path"):
    status["path"] = "<cache>/" + status["path"].rsplit("/", 1)[-1]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(raw, handle, indent=1, sort_keys=True)
    handle.write("\n")
PY

python3 - "$OUT" <<'PY'
import json, sys
raw = json.load(open(sys.argv[1]))
matches = raw.get("matches") or []
cves = {
    (m.get("vulnerability") or {}).get("id")
    for m in matches
    if str((m.get("vulnerability") or {}).get("id", "")).startswith("CVE-")
}
descriptor = raw.get("descriptor") or {}
status = ((descriptor.get("db") or {}).get("status") or {})
print(f"matches={len(matches)} cves={len(cves)}")
print(
    f"grype={descriptor.get('version')} db_schema={status.get('schemaVersion')} "
    f"db_built={status.get('built')}"
)
PY

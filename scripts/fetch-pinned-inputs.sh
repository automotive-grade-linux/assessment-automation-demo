#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Resolve a registered build's inputs for an assessment run.
#
# PARTIALLY IMPLEMENTED, and the split is deliberate.
#
# Implemented: reading the registration, copying the artefacts that travel with
# it, and verifying every digest. That is knowable from the repository.
#
# NOT IMPLEMENTED: retrieving the large artefacts that were registered by digest
# only. Where they live is a deployment choice: object storage, an OCI registry,
# a filesystem on a build host, and the credentials to reach them are not
# something this repository can know. artefacts.json records a retrieval location
# per artefact; wiring the transport is the deployment's job.
#
# The absence is safe: tools that need a large artefact take a path, and refuse
# to serve a document whose digest does not match what the build registered. A
# missing artefact fails loudly at the point of use rather than being silently
# replaced.
#
# Usage: scripts/fetch-pinned-inputs.sh <build-id> <run-dir> [<registry>]

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_ID="${1:?build id required}"
RUN="${2:?run directory required}"
REGISTRY="${3:-${AAA_REGISTRY:?registry path required, or set AAA_REGISTRY}}"

SOURCE="${REGISTRY}/builds/${BUILD_ID}"
[[ -d "$SOURCE" ]] || { echo "build ${BUILD_ID} is not registered" >&2; exit 1; }
[[ -f "${SOURCE}/registration.json" ]] || {
    echo "${SOURCE} has no registration.json; it was never registered, only written" >&2
    exit 1
}

mkdir -p "$RUN"
# Everything tools.aaa.register.digest_for covers has to travel, or the verification
# below fails on an artefact that is present in the registry and absent here, which
# is what happened when patched-cves.json joined the digest and not this list.
for name in registration.json extraction.json artefacts.json \
            normalized.index.json normalized.spdx.json compiled-index.json \
            patched-cves.json spdx-validation.json enabled.json \
            license-evidence.json installed-files.json; do
    [[ -f "${SOURCE}/${name}" ]] && cp "${SOURCE}/${name}" "${RUN}/${name}"
done
[[ -d "${SOURCE}/evidence-bundle" ]] && cp -r "${SOURCE}/evidence-bundle" "${RUN}/"

# Every artefact the extraction marked as travelling is part of the
# registration and must reach the run: the assessment inputs (the lightweight
# cve-check output, the recipe VEX, the image SBOM) are exactly these.
PYTHONPATH="$REPO" python3 -m tools.aaa.pinned_inputs copy \
    --source "$SOURCE" --run "$RUN"

# Verify what travelled. A registration digest that no longer matches means the
# registry has been edited, and every assessment citing this build is affected.
#
# The digest is recomputed by tools.aaa.register.digest_for rather than reimplemented
# here. A second copy of the recipe passes against the digest it knows about, which is
# not the one the registration covers.
PYTHONPATH="$REPO" python3 -m tools.aaa.pinned_inputs verify --run "$RUN"

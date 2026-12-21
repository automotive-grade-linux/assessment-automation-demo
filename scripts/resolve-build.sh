#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Print what a build says about itself, as KEY=VALUE lines. Reads, never writes.
#
# One job. Resolving and extracting are separate programs, so "show me what you
# resolved" is an answer rather than a mode.
#
# Everything except the image is read from the build rather than passed in, because a
# flag can disagree with the build and this is the one place the truth exists. The
# image has to be named: a deploy directory accumulates every image ever built, so
# nothing there says which one an assessment is about. A wrong name is answered with
# the list of what is deployed.
#
# Output is eval-able and greppable:
#
#     eval "$(scripts/resolve-build.sh "$WORKSPACE" core-image-minimal)"
#     scripts/resolve-build.sh "$WORKSPACE" core-image-minimal | grep '^DB_DIR='
#
# Values are quoted, so a reader that wants one of them should eval and use the
# variable rather than cut the field.
#
# Usage: scripts/resolve-build.sh <build-dir> <image>

set -euo pipefail

BUILD_DIR="$(cd "${1:?build directory (TOPDIR) required}" && pwd)"
IMAGE="${2:?image recipe name required, e.g. core-image-full-cmdline}"

# A bitbake-setup workspace was given rather than TOPDIR.
[[ -d "$BUILD_DIR/conf" || ! -d "$BUILD_DIR/build/conf" ]] || BUILD_DIR="$BUILD_DIR/build"
[[ -f "$BUILD_DIR/conf/local.conf" ]] || {
    echo "$BUILD_DIR has no conf/local.conf, so it is not a build directory" >&2
    exit 1
}

# Extraction reads a finished build, and so does this: asking a busy directory gets
# a cooker that cannot be reached, several minutes later, with a traceback that
# names none of it. bitbake's own lock is the answer to "is this directory busy".
if [[ -e "$BUILD_DIR/bitbake.lock" ]] && ! flock -n "$BUILD_DIR/bitbake.lock" true
then
    echo "$BUILD_DIR is busy: a build, or another resolve, holds bitbake.lock." \
         "Wait for it - two cookers in one build directory answer nothing." >&2
    exit 1
fi

# One parse per variable, each inside the build environment. Slow, and still
# cheaper than a flag that lies: sourcing costs a moment where the parse costs
# tens of seconds. The failure is caught rather than propagated so that an
# undefined variable is reported by name below, instead of as bitbake's own
# message about a variable the reader never asked for.
HERE="$(cd "$(dirname "$0")/.." && pwd)"
getvar() {  # getvar <variable> [<recipe>]
    local recipe=()
    [[ -z "${2:-}" ]] || recipe=(-r "$2")
    "$HERE/scripts/in-build-env.sh" "$BUILD_DIR" \
        bitbake-getvar "${recipe[@]}" --value "$1" 2>/dev/null | tail -1
}

MACHINE="$(getvar MACHINE || true)"
DL_DIR="$(getvar DL_DIR || true)"
DEPLOY="$(getvar DEPLOY_DIR_IMAGE || true)"
# Where the patches are. Their contents say which CVEs a build fixed, upstream reads
# them the same way, and they are only readable while the checkout exists.
LAYERS="$(getvar BBLAYERS || true)"
for pair in "MACHINE=$MACHINE" "DL_DIR=$DL_DIR" "DEPLOY_DIR_IMAGE=$DEPLOY"; do
    [[ -n "${pair#*=}" ]] || { echo "${pair%%=*} is unset in this build" >&2; exit 1; }
done

IMAGE_SBOM="${DEPLOY}/${IMAGE}-${MACHINE}.rootfs.spdx.json"
CVE_SBOM="${DEPLOY}/${IMAGE}-${MACHINE}.rootfs.sbom-cve-check.spdx.json"

# Before the recipe parse below, which is the slow part: a typo in the image name
# should not cost a minute to report.
for required in "$IMAGE_SBOM" "$CVE_SBOM"; do
    [[ -f "$required" ]] && continue
    echo "missing $required" >&2
    shopt -s nullglob
    for found in "$DEPLOY"/*.rootfs.spdx.json; do
        found="$(basename "$found" .rootfs.spdx.json)"
        echo "  deployed here: ${found%-$MACHINE}" >&2
    done
    exit 1
done

# Not in the base configuration: sbom-cve-check-common.bbclass brings it in with
# `require conf/sbom-cve-check-config.inc`, so it only exists for a recipe that
# inherits the class. The image does, through the fragment's IMAGE_CLASSES, which
# makes asking the image both authoritative and a check that the fragment is on.
DB_DIR="$(getvar SBOM_CVE_CHECK_DEPLOY_DB_DIR "$IMAGE" || true)"
[[ -n "$DB_DIR" ]] || {
    echo "SBOM_CVE_CHECK_DEPLOY_DB_DIR is not defined for ${IMAGE}: this build" \
         "does not have the sbom-cve-check fragment enabled" >&2
    echo "  bitbake-config-build enable-fragment core/yocto/sbom-cve-check" >&2
    exit 1
}
# The databases are the one fact that cannot be recovered later, and tools.yocto.extract
# records nothing at all if the directory is missing rather than failing. Absence
# of the directory is not an empty set of databases.
[[ -d "$DB_DIR" ]] || { echo "no database directory at $DB_DIR" >&2; exit 1; }

RECIPES="${BUILD_DIR}/conf/aaa-compiled-recipes.inc"
# Empty or absent is a state, not a problem: the first pass writes it empty and
# generates its contents from its own output. Reported because it says which pass
# this is, and because a global assignment can enable every recipe without any line
# in it.
PER_RECIPE=1
grep -qs 'SPDX_INCLUDE_COMPILED_SOURCES:pn-' "$RECIPES" || PER_RECIPE=0

# Values are quoted. BBLAYERS is a list, so it contains spaces, and an unquoted
# `LAYERS=/a /b` makes `eval` run /b as a command, which is what happened. Any of
# these can contain a space in principle, so all of them are quoted rather than the
# one that bit first. `eval` unquotes; a reader that greps a line gets the quotes and
# should eval instead of cutting the field.
cat <<VALUES
BUILD_DIR="${BUILD_DIR}"
IMAGE="${IMAGE}"
MACHINE="${MACHINE}"
DEPLOY="${DEPLOY}"
DL_DIR="${DL_DIR}"
LAYERS="${LAYERS}"
DB_DIR="${DB_DIR}"
IMAGE_SBOM="${IMAGE_SBOM}"
CVE_SBOM="${CVE_SBOM}"
RECIPES="${RECIPES}"
PER_RECIPE_ASSIGNMENTS="${PER_RECIPE}"
VALUES

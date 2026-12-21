#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Run a command inside a bitbake build environment. Shaped like env(1): it changes
# the environment and execs, and has no opinion about what it runs.
#
# Anything that reaches for bitbake, bitbake-getvar or bitbake-layers needs the
# build environment on PATH, and that environment comes from sourcing a script that
# also changes directory and is not written for `set -eu`. Doing that in every
# caller means the same twenty lines in each, and doing it once in a caller that
# also does other work means the environment becomes an invisible shared state. Split
# that program in two and the half that sourced the environment keeps it to itself: the
# other half runs without bitbake on PATH, and nothing says so.
#
# The working directory is preserved. Sourcing leaves the shell in the build
# directory, and every caller here runs `python3 -m tools.*` from the repository.
#
# Usage: scripts/in-build-env.sh <build-dir> <command> [args...]

set -euo pipefail

BUILD_DIR="$(cd "${1:?build directory required}" && pwd)"
shift
[[ $# -gt 0 ]] || { echo "a command to run is required" >&2; exit 1; }

# Held in an array before anything is sourced. bitbake-setup's wrapper ends with
# `set --`, which clears the positional parameters of the shell that sourced it,
# so `exec "$@"` afterwards execs nothing, returns 0, and the whole pipeline looks
# like it succeeded while doing nothing at all.
COMMAND=("$@")

# A bitbake-setup workspace was given rather than TOPDIR.
[[ -d "$BUILD_DIR/conf" || ! -d "$BUILD_DIR/build/conf" ]] || BUILD_DIR="$BUILD_DIR/build"

# bitbake-setup writes an initialiser into the build directory; plain poky keeps
# oe-init-build-env in the layer checkout above it.
INIT=""
for candidate in "$BUILD_DIR/init-build-env" "$BUILD_DIR/../oe-init-build-env"; do
    [[ -f "$candidate" ]] && { INIT="$candidate"; break; }
done
[[ -n "$INIT" ]] || {
    echo "no build environment initialiser: expected $BUILD_DIR/init-build-env" \
         "or $BUILD_DIR/../oe-init-build-env" >&2
    exit 1
}

HERE="$PWD"

# oe-init-build-env is not written for `set -eu`, and it leaves the shell in the
# build directory.
set +eu
# shellcheck disable=SC1090
source "$INIT" "$BUILD_DIR" >/dev/null
set -eu
command -v bitbake-getvar >/dev/null || {
    echo "sourcing $INIT did not put bitbake on PATH" >&2
    exit 1
}

cd "$HERE"
exec "${COMMAND[@]}"

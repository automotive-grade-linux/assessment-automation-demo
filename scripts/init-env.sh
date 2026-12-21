#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Write .env: the three answers that are about this machine rather than about the
# project.
#
# Where a build tree sits, which image to assess and where to keep the validator
# jar differ per machine and per person. Holding them in a tracked file means
# everyone else edits it to run anything, and the edit then looks like a change to
# the project. .env is not committed; .env.example documents the shape.
#
# The image cannot be defaulted from the build: a deploy directory accumulates
# every image ever built into it, so there is nothing there that says which one an
# assessment is about. What this can do is list what is deployed and let a person
# pick, which is why the prompt exists at all.
#
# Usage: scripts/init-env.sh [--force]

set -euo pipefail
cd "$(dirname "$0")/.."

FORCE="${1:-}"

if [[ -f .env && "$FORCE" != "--force" ]]; then
    echo ".env exists:"
    sed 's/^/  /' .env
    read -rp "overwrite? [y/N] " reply
    [[ "$reply" == [yY] ]] || { echo "kept"; exit 0; }
fi

# Offer what is on this machine rather than asking for a path from nothing.
found=()
for candidate in /workdir/ /workdir/*/ "$HOME"/poky*/ "$HOME"/yocto*/; do
    [[ -d "${candidate}build/conf" || -d "${candidate}conf" ]] && found+=("${candidate%/}")
done
if (( ${#found[@]} )); then
    echo "build trees found here:"
    printf '  %s\n' "${found[@]}"
fi

default_build="${found[0]:-}"
read -rp "build directory (TOPDIR, or a bitbake-setup workspace) [${default_build}]: " build
build="${build:-$default_build}"
[[ -n "$build" ]] || { echo "a build directory is required" >&2; exit 1; }
if [[ ! -d "$build/conf" && ! -d "$build/build/conf" ]]; then
    echo "  no conf/ under there. Writing it anyway; extract will say so"
fi

deploy=""
for images in "$build"/build/tmp/deploy/images/*/ "$build"/tmp/deploy/images/*/; do
    [[ -d "$images" ]] && { deploy="$images"; break; }
done
if [[ -n "$deploy" ]]; then
    # The machine name is the deploy directory's, and it contains a hyphen
    # (genericx86-64), so the suffix comes off by name and not by cutting at the
    # last dash.
    machine="$(basename "${deploy%/}")"
    images=()
    for sbom in "$deploy"*.rootfs.spdx.json; do
        [[ -e "$sbom" ]] || continue
        name="$(basename "$sbom" .rootfs.spdx.json)"
        images+=("${name%-$machine}")
    done
    if (( ${#images[@]} )); then
        echo "images deployed there:"
        printf '  %s\n' "${images[@]}" | sort -u
    fi
fi

read -rp "image recipe [core-image-full-cmdline]: " image
image="${image:-core-image-full-cmdline}"

default_tools="${HOME}/.local/share/spdx-tools"
read -rp "where to keep the SPDX validator jar [${default_tools}]: " tools
tools="${tools:-$default_tools}"

cat > .env <<ENV
# Written by \`just init\`. Not committed: these are answers about this machine.
AAA_BUILD_DIR=${build}
AAA_IMAGE=${image}
AAA_SPDX_TOOLS_DIR=${tools}
ENV

echo
echo "wrote .env"
sed 's/^/  /' .env
echo
echo "next: just validator, then just resolve"

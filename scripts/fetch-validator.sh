#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Fetch the pinned SPDX validator and refuse anything that is not it.
#
# This is the one place in the repository that downloads a tool, and it is a
# script rather than something under tools/ for that reason: nothing under tools/
# reaches the network (invariant 1). The digest is checked because "the validator"
# has to mean one artefact: a verdict recorded against an unknown build of
# tools-java says nothing a year later.
#
# The version, URL and expected digest are arguments rather than constants here.
# They are project facts, so they live where everyone reading the project sees
# them, and this script stays the mechanism.
#
# Usage: scripts/fetch-validator.sh <jar-path> <url> <sha256>

set -euo pipefail

JAR="${1:?jar path required}"
URL="${2:?url required}"
SHA="${3:?expected sha256 required}"

mkdir -p "$(dirname "$JAR")"
if [[ ! -f "$JAR" ]]; then
    echo "fetching $(basename "$JAR")"
    curl -sSL -o "$JAR" "$URL"
fi

echo "${SHA}  ${JAR}" | sha256sum -c -
java -jar "$JAR" Version

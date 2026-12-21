#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Fetch the pinned openvex/vexctl binary and refuse anything that is not it.
#
# A sibling of scripts/fetch-validator.sh rather than a second job inside it. Both
# fetch a pinned tool and check a digest, and the six lines that do that are the
# same, but the last line of each is the tool's own way of naming itself, `java
# -jar ... Version` against `vexctl version`, and a fetcher that takes "how do I
# ask this thing what it is" as a fourth argument is a fetcher nobody can read.
# One program, one job: this one fetches vexctl.
#
# The digest is checked because "the reference implementation" has to mean one
# artefact. A verdict recorded against an unknown build of vexctl says nothing a
# year later, and the binary is a release asset that can be replaced.
#
# The binary is 102 MB, so like the validator jar it is kept outside the
# repository. AAA_VEXCTL names it afterwards.
#
# Usage: scripts/fetch-vexctl.sh <binary-path> <url> <sha256>

set -euo pipefail

BIN="${1:?binary path required}"
URL="${2:?url required}"
SHA="${3:?expected sha256 required}"

mkdir -p "$(dirname "$BIN")"
if [[ ! -f "$BIN" ]]; then
    echo "fetching $(basename "$BIN")"
    curl -sSL -o "$BIN" "$URL"
fi

echo "${SHA}  ${BIN}" | sha256sum -c -
chmod +x "$BIN"
"$BIN" version

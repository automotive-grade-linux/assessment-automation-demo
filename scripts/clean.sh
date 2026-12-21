#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Remove what a run leaves behind, and nothing else.
#
# Two things make this worth a script rather than a remembered rm. The scenario run
# one *tracked* path, the identifier registry entry its second case creates, so
# writes one *tracked* path, so forgetting it means committing a correction that
# a case is supposed to make, and the next run starts from the corrected state and
# shows nothing. And runs/
# is scratch while registry/ is the record, so a pattern wide enough to catch the
# scenario runs is wide enough to catch a real one.
#
# registry/ is never touched. It is tracked state and removing it is a decision,
# not cleanup: pass --registry to say so out loud.
#
# Whether the tree is clean afterwards is a different question and belongs to
# scripts/preflight.sh. Answering it here made `clean` fail whenever there were
# legitimate uncommitted edits, which is the wrong program refusing.
#
# Usage: scripts/clean.sh [--registry]

set -euo pipefail
cd "$(dirname "$0")/.."

REMOVE_REGISTRY="${1:-}"
removed=0

remove() {
    for path in "$@"; do
        [[ -e "$path" ]] || continue
        rm -rf "$path"
        echo "  removed $path"
        removed=$((removed + 1))
    done
}

echo "runs (scratch: re-derivable from a registration and its manifest)"
shopt -s nullglob
for run in runs/*; do
    [[ "$run" == "runs/README.md" ]] && continue
    remove "$run"
done

echo "scenario output"
remove scenarios/build
# Created by case 2, in a directory that is otherwise tracked. The
# repository's own entry for libxcrypt lives beside it and must survive.
remove skills/data/identifier-registry/pkg/yocto/core/libyaml.yaml

echo "stray tool output"
for stray in skill-change-request.*.json; do
    remove "$stray"
done

echo "python caches"
remove .pytest_cache
while IFS= read -r cache; do
    remove "$cache"
done < <(find . -type d -name __pycache__ -not -path "./.git/*" 2>/dev/null)

if [[ "$REMOVE_REGISTRY" == "--registry" ]]; then
    echo "registry (asked for explicitly)"
    remove registry
elif [[ -d registry ]]; then
    echo "registry: kept. It is the record, not output. Pass --registry to remove it"
fi

echo
if (( removed == 0 )); then
    echo "nothing to remove"
else
    echo "removed ${removed} path(s)"
fi

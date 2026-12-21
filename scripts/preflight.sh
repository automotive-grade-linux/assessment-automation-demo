#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# What to check before a push. Each item is cheap now and expensive afterwards.
#
# The registry is committed, so anything in it is permanent once pushed: a
# hostname on a workstation is a person's name, and a 36 MB blob stays in the
# history whether or not the file survives. Both were real here.
#
# Usage: scripts/preflight.sh

set -euo pipefail
cd "$(dirname "$0")/.."

fail=0

echo "tests"
python3 -m pytest tests/ -q || fail=1

echo "working tree"
if [[ -n "$(git status --porcelain)" ]]; then
    git status --short | sed 's/^/  /'
    echo "  not clean. scripts/clean.sh removes run output"
    fail=1
else
    echo "  clean"
fi

echo "personal data in the registry"
# grep's own status, not a pipeline's: `grep | head` reports what head did, and
# head closing the pipe leaves grep with SIGPIPE, which is 141 under pipefail.
hits="$(grep -rlE "$(id -un)|$(hostname)" registry 2>/dev/null || true)"
if [[ -n "$hits" ]]; then
    # sed reads to the end where head would not.
    echo "$hits" | sed -n '1,3s/^/  /p'
    echo "  the files above name this user or host"
    fail=1
else
    echo "  none found"
fi

echo "files from a repository template"
# They arrive by merging whatever the remote already carried, which is how the import
# is documented, and they name an organisation's teams and services rather than
# anything this project reads. Cheap to remove now; in the history afterwards.
TEMPLATE_FILES=(.github/CODEOWNERS .github/pull_request_template.md
                .github/PULL_REQUEST_TEMPLATE.md .github/ISSUE_TEMPLATE
                catalog-info.yml .pre-commit-config.yaml)
present=()
for path in "${TEMPLATE_FILES[@]}"; do
    [[ -e "$path" ]] && present+=("$path")
done
if (( ${#present[@]} )); then
    printf '  %s\n' "${present[@]}"
    echo "  came from a repository template. Remove them or add them to this list on purpose"
    fail=1
else
    echo "  none"
fi

echo "blob size"
# GitHub warns at 50 MB and refuses at 100 MB. compiled-index.json grows with the
# image, so the ceiling is closer than it looks.
big="$(find . -path ./.git -prune -o -type f -size +45M -print 2>/dev/null || true)"
if [[ -n "$big" ]]; then
    while IFS= read -r path; do
        [[ -n "$path" ]] && echo "  $(du -h "$path")"
    done <<<"$big"
    echo "  over 45 MB. GitHub warns at 50 and refuses at 100"
else
    echo "  nothing over 45 MB"
fi

echo
if (( fail )); then
    echo "preflight failed"
    exit 1
fi
echo "preflight passed"

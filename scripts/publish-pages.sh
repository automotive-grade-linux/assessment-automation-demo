#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Put a built site on a branch, as one commit that replaces the whole tree.
#
# This exists because GitHub Enterprise Server has no artifact v2 API, and
# `actions/upload-pages-artifact` and `actions/deploy-pages` need one. Pages
# serving a branch needs no API at all: it needs a branch whose root is the site.
#
# One job: it publishes a directory that something else built. It does not build,
# and it reads no configuration of its own.
set -euo pipefail

site="${1:?usage: publish-pages.sh <site-dir> <branch>}"
branch="${2:?usage: publish-pages.sh <site-dir> <branch>}"

[ -d "$site" ] || { echo "no such directory: $site" >&2; exit 1; }
[ -n "$(ls -A "$site")" ] || { echo "empty site: $site" >&2; exit 1; }

source_commit="$(git rev-parse --short HEAD)"
work="$(mktemp -d)/site"

cleanup() {
  git worktree remove --force "$work" 2>/dev/null || true
  rmdir "$(dirname "$work")" 2>/dev/null || true
}
trap cleanup EXIT

# The branch holds no history worth keeping: every commit replaces the site. It is
# created as an orphan the first time, and reused after that, so the published
# branch never shares a commit with the source branch.
if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  git fetch --depth 1 origin "$branch"
  git worktree add -B "$branch" "$work" "origin/$branch" >/dev/null
else
  # A local branch of that name is a leftover from a run that did not push. It
  # holds no history worth keeping, and `checkout --orphan` refuses to start
  # beside it, so it goes.
  git branch -D "$branch" >/dev/null 2>&1 || true
  git worktree add --detach "$work" >/dev/null
  git -C "$work" checkout --orphan "$branch" >/dev/null
  git -C "$work" rm -rq --cached . 2>/dev/null || true
fi

# Replace rather than merge. A file the site no longer builds has to disappear
# from the branch, or the published site keeps serving it.
find "$work" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -a "$site"/. "$work"/

# Pages runs Jekyll over a branch unless this file exists, and Jekyll drops every
# directory whose name starts with an underscore.
touch "$work/.nojekyll"

git -C "$work" add -A
if git -C "$work" diff --cached --quiet; then
  echo "publish-pages: $branch already matches $source_commit"
  exit 0
fi

git -C "$work" \
  -c "user.name=${PAGES_COMMIT_NAME:-aaa-bot}" \
  -c "user.email=${PAGES_COMMIT_EMAIL:-aaa-bot@users.noreply.github.com}" \
  commit --quiet -m "docs: publish the site built from $source_commit"
git -C "$work" push origin "$branch"
echo "publish-pages: pushed $branch from $source_commit"

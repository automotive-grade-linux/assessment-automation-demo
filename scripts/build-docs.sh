#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Build the documentation site. The markdown under docs/content/ is the input as
# it stands, so no prose is copied anywhere to make a site out of it.
#
#   docs/content/index.md   the cover, and the entry to either language
#   docs/content/ja/**      the Japanese pages  -> site/ja/
#   docs/content/en/**      the English pages   -> site/en/
#
# One build for both languages. zensical carries one canonical language for the
# whole project and cannot set it per page, but it does emit several directories
# from one build, so the cover concentrates the language choice and nothing else
# has to switch. suikou's own site decided it this way (its D-60).
#
# One job: it builds. Publishing is scripts/publish-pages.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

# suikou check only reports the upper bound of each metric. Sentence length, the
# share of short sentences, demonstrative density, and the density of examples and
# restatements are lower bounds, so a document that passes check can still miss the
# ja-style standard. This checks that side.
# The bilingual cover is left out: it holds two sentences per language, and a
# document-level metric means nothing at that length. .suikou/README.md records why.
python3 scripts/check-prose.py $(find docs/content/ja docs/content/en -name '*.md')

zensical build --clean

# Pages runs Jekyll on a branch unless this file is there, and Jekyll drops every
# directory whose name starts with an underscore.
touch site/.nojekyll

echo "built site/ ($(find site -type f | wc -l) files)"

#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Build the work tree `suikou review` serves from, then build the site in it.
#
# The work tree is needed because review has to cover two things the published
# site does not hold together: the pages under docs/content/, and the documents
# that live outside the doc tree (README.md, docs/README.md, .suikou/README.md).
#
# Every file in the tree is a symlink to the real file, so a comment records a
# position in the file a person actually edits. Directories are never symlinked
# — a comment on a page reached through a directory link records the link's path
# instead of the real one.
#
# The config is generated from mkdocs.yml on every run. A hand-kept copy goes
# stale: a page renamed in mkdocs.yml kept its old name in the review sidebar
# until a reviewer reported the mismatch.
set -euo pipefail
cd "$(dirname "$0")/.."

TREE=.suikou/review-site
rm -rf "$TREE"
mkdir -p "$TREE/content"

# docs/content/ の木をディレクトリだけ作って、ファイルは実体へのリンクにする
(cd docs/content && find . -type d) | while read -r d; do mkdir -p "$TREE/content/$d"; done
(cd docs/content && find . -type f) | while read -r f; do
  ln -s "$PWD/docs/content/${f#./}" "$TREE/content/${f#./}"
done

# 文書サイトへ載せない文書。名前が衝突しないよう付け替える
ln -s "$PWD/README.md" "$TREE/content/repo-readme.md"
ln -s "$PWD/docs/README.md" "$TREE/content/docs-readme.md"
ln -s "$PWD/.suikou/README.md" "$TREE/content/suikou-readme.md"

python3 - "$TREE" <<'PY'
import re, sys
tree = sys.argv[1]
config = open("mkdocs.yml", encoding="utf-8").read()
config = re.sub(r"(?m)^docs_dir:.*$", "docs_dir: content", config)
config = config.rstrip("\n") + """
  - ドキュメントツリー外:
    - README.md: repo-readme.md
    - docs/README.md: docs-readme.md
    - .suikou/README.md: suikou-readme.md
"""
open(f"{tree}/mkdocs.yml", "w", encoding="utf-8").write(config)
PY

(cd "$TREE" && zensical build --clean)

cat <<EOS
$TREE を作った。配信は次のとおりである。

  suikou review $TREE/site --content $TREE/content --since <rev> --port <port>
EOS

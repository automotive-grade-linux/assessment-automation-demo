#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Fetch the commits an advisory's patch references point at, once, before assessment.

Network access belongs here and not in tools/. The invariant that tools/ never
reaches the network is not fussiness: a derivation that depends on a live fetch
produces a different answer when GitHub rate-limits, and that is exactly the
variability the freeze exists to remove. A test holds the line, because the failure is
invisible in review: the code reads the same either way.

So the split mirrors how the vulnerability databases are handled: retrieve once,
pin the result, and let the deterministic half read the pinned copy.

The corpus this writes carries a digest and belongs in the run manifest. Commits
are addressed by SHA, so the content is stable - but only our copy proves what we
read, in the same way the DL_DIR mirror does for sources.

Usage:
    scripts/prefetch-patches.py --cves runs/<id>/unpatched.json \
        --records runs/<id>/cve-records --out runs/<id>/patch-corpus
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

# One reading of "which reference is a patch reference". The deterministic half derives
# the set from it and this script fetches what it named, so a second copy here would let
# the corpus and the derivation disagree about what was wanted.
from tools.sbom.affected_files import patch_references  # noqa: E402
from tools.sbom import spdxio  # noqa: E402

GITHUB_COMMIT = re.compile(r"^(https?://github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40})")


def fetch(url: str) -> tuple[str, str | None, str]:
    """Retrieve a commit as a patch. Preferred over the API, which rate-limits
    unauthenticated callers too quickly for a batch."""
    match = GITHUB_COMMIT.match(url)
    if not match:
        return url, None, "not_a_github_commit_url"
    request = urllib.request.Request(
        match.group(1) + ".patch", headers={"User-Agent": "assessment-automation"}
    )
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            return url, response.read().decode("utf-8", "replace"), "ok"
    except urllib.error.HTTPError as error:
        return url, None, f"http_{error.code}"
    except Exception as error:  # noqa: BLE001 - reported, not raised
        return url, None, f"err_{type(error).__name__}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cves", required=True)
    parser.add_argument("--records", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    records = pathlib.Path(args.records)

    raw = json.loads(pathlib.Path(args.cves).read_text())
    cves = [item[1] if isinstance(item, list) else item for item in raw]

    wanted: dict[str, list[str]] = {}
    for cve in cves:
        path = records / f"{cve}.json"
        if path.exists():
            urls = patch_references(json.loads(path.read_text()))
            if urls:
                wanted[cve] = urls

    unique = sorted({url for urls in wanted.values() for url in urls})
    status: collections.Counter = collections.Counter()
    stored: dict[str, str] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for url, text, state in pool.map(fetch, unique):
            status[state] += 1
            if text is None:
                continue
            name = hashlib.sha256(url.encode()).hexdigest()[:16] + ".patch"
            (out / name).write_text(text)
            stored[url] = name

    index = {
        "schema": "aaa.patch-corpus/1",
        "references": wanted,
        "stored": stored,
        "fetch_status": dict(status),
        "note": "Commits are addressed by SHA, so their content is stable. This "
        "copy is what proves what we read, as the DL_DIR mirror does for sources.",
    }
    index["content_digest"] = spdxio.sha256_canonical(index)
    spdxio.write_json(out / "index.json", index)

    print(json.dumps(dict(status), indent=1))
    print(f"{len(stored)} of {len(unique)} references stored -> {out}")
    unreachable = sorted(
        {
            url
            for urls in wanted.values()
            for url in urls
            if url not in stored and not GITHUB_COMMIT.match(url)
        }
    )
    if unreachable:
        print(
            "\nreference shapes with no handler (a handler, not a model, is what "
            "these need):",
        )
        for url in unreachable[:8]:
            print(f"  {url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

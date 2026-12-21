# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The re-fetch is only sound because the digest decides. So test that it decides.

`scripts/fetch-sources.sh` exists so that a machine which never had the build's DL_DIR can
still serve source content to a Skill: the URL comes from the recipe's expanded SRC_URI in
the evidence bundle and the digest comes from the same bundle. If a wrong archive were
cached anyway, the broker's promise - "a re-fetched tarball is not a substitute for the one
the build registered" - would be words.

A local HTTP server rather than a mock, because the thing under test is a shell script
calling curl. `file://` is not usable here: Yocto's SRC_URI uses it for layer files, so
`tools/yocto/src_uri.py` deliberately refuses to treat one as an upstream archive.
"""

from __future__ import annotations

import functools
import hashlib
import http.server
import json
import pathlib
import subprocess
import threading

REPO = pathlib.Path(__file__).resolve().parents[1]


def _serve(directory: pathlib.Path):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _bundle(root: pathlib.Path, url: str, digest: str) -> pathlib.Path:
    bundle = root / "run" / "evidence-bundle"
    bundle.mkdir(parents=True)
    (bundle / "index.json").write_text(json.dumps({"components": {}}))
    (bundle / "demo.json").write_text(
        json.dumps(
            {
                "recipe": "demo",
                "components": ["demo"],
                "recipe_vars": {"SRC_URI": f"{url} file://a-layer-file.patch"},
                "sources": [
                    {"artefact": "demo-1.0.tar.gz", "kind": "archive", "sha256": digest}
                ],
            }
        )
    )
    return root / "run"


def _fetch(run: pathlib.Path, cache: pathlib.Path):
    return subprocess.run(
        [str(REPO / "scripts/fetch-sources.sh"), str(run), str(cache), "demo"],
        capture_output=True, text=True, cwd=REPO,
    )


def test_a_fetched_archive_that_is_not_the_registered_one_is_refused(tmp_path):
    payload = tmp_path / "www"
    payload.mkdir()
    (payload / "demo-1.0.tar.gz").write_bytes(b"an archive, but not that one")
    server = _serve(payload)
    port = server.server_address[1]
    try:
        run = _bundle(tmp_path, f"http://127.0.0.1:{port}/demo-1.0.tar.gz",
                      "sha256:" + "0" * 64)
        cache = tmp_path / "cache"
        result = _fetch(run, cache)

        assert result.returncode != 0, "a wrong archive was accepted"
        assert "Refused" in result.stderr
        # Deleted rather than cached: keeping it would put unattested content one
        # broker call away from a model.
        assert list(cache.iterdir()) == []
    finally:
        server.shutdown()


def test_the_registered_archive_is_fetched_and_cached(tmp_path):
    payload = tmp_path / "www"
    payload.mkdir()
    body = b"the archive the build read"
    (payload / "demo-1.0.tar.gz").write_bytes(body)
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    server = _serve(payload)
    port = server.server_address[1]
    try:
        run = _bundle(tmp_path, f"http://127.0.0.1:{port}/demo-1.0.tar.gz", digest)
        cache = tmp_path / "cache"
        assert _fetch(run, cache).returncode == 0
        assert (cache / "demo-1.0.tar.gz").read_bytes() == body

        # A second run neither refetches nor complains: the digest already matches.
        again = _fetch(run, cache)
        assert again.returncode == 0
        assert "1 already cached" in again.stdout

        # A cache entry that has been replaced is refetched rather than trusted.
        (cache / "demo-1.0.tar.gz").write_bytes(b"replaced")
        third = _fetch(run, cache)
        assert third.returncode == 0
        assert "refetching" in third.stderr
        assert (cache / "demo-1.0.tar.gz").read_bytes() == body
    finally:
        server.shutdown()


def test_a_component_fetched_by_git_is_reported_rather_than_skipped(tmp_path):
    """Silence would report success for a source surface that was never filled."""
    from tools.yocto import source_plan, src_uri

    bundle = tmp_path / "evidence-bundle"
    bundle.mkdir()
    (bundle / "kernel.json").write_text(
        json.dumps(
            {
                "recipe": "linux-yocto",
                "components": ["kernel"],
                "recipe_vars": {"SRC_URI": "git://git.yoctoproject.org/linux;branch=main"},
                "sources": [],
            }
        )
    )
    rows = source_plan.plan(str(bundle))
    assert len(rows) == 1
    assert rows[0]["url"] is None
    assert rows[0]["other_schemes"] == ["git"]
    assert "no archive" in rows[0]["why"]
    assert src_uri.archive_urls("git://example.invalid/x", "x.tar.gz") == []

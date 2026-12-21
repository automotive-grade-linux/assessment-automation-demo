# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Which URL in a recipe's SRC_URI fetches a given archive.

Parsing only. No network: this is `tools/`, and the fetch lives in
`scripts/fetch-sources.sh` where a network read belongs.

The evidence bundle records, per component, the archive it served source from - name and
sha256 - and the expanded `SRC_URI` the recipe used. That pair is enough to re-fetch on a
machine that never had the build's `DL_DIR`: the URL comes from the registration and so
does the digest, so the archive a later run reads is the one the build read or the fetch
is refused. What must not happen is a fetch that finds *an* openssl tarball.

SRC_URI is a space-separated list of URIs with `;name=value` parameters, and Yocto's own
fetcher keys a checksum off `name=`. Only the entries whose basename matches the recorded
artefact are candidates; `file://` entries are patches and configuration that live in the
layer rather than upstream, and a git URL fetches a revision rather than an archive.
"""

from __future__ import annotations

import posixpath
import urllib.parse

# Fetched by a different mechanism, and saying so is more useful than an empty list: a
# component whose sources are a git checkout cannot be re-fetched as an archive, and the
# caller has to report that rather than silently skip it.
GIT_SCHEMES = ("git", "gitsm", "svn", "hg", "npmsw", "crate", "gomod")
LOCAL_SCHEMES = ("file",)


def entries(src_uri: str | None) -> list[dict]:
    """Every SRC_URI entry, as {url, scheme, basename, params}."""
    out: list[dict] = []
    for token in (src_uri or "").split():
        url, _, tail = token.partition(";")
        scheme = urllib.parse.urlsplit(url).scheme or ""
        params = {}
        for item in tail.split(";") if tail else []:
            key, _, value = item.partition("=")
            if key:
                params[key] = value
        # `downloadfilename=` renames the fetched file, which is what the bundle then
        # records, so it is the basename to match on when it is present.
        basename = params.get("downloadfilename") or posixpath.basename(
            urllib.parse.urlsplit(url).path
        )
        out.append({"url": url, "scheme": scheme, "basename": basename, "params": params})
    return out


def archive_urls(src_uri: str | None, artefact: str) -> list[str]:
    """The URLs that fetch `artefact`, in the order SRC_URI lists them."""
    return [
        entry["url"]
        for entry in entries(src_uri)
        if entry["scheme"] not in LOCAL_SCHEMES
        and entry["scheme"] not in GIT_SCHEMES
        and entry["basename"] == artefact
    ]


def unfetchable(src_uri: str | None) -> list[str]:
    """The schemes in this SRC_URI that an archive fetch cannot serve."""
    return sorted(
        {
            entry["scheme"]
            for entry in entries(src_uri)
            if entry["scheme"] in GIT_SCHEMES
        }
    )

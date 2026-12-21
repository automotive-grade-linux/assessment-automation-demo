# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Path and namespace shapes that only Yocto produces.

Split out of ``tools.sbom.spdxio``: the rest of that module is generic SPDX
reading and writing, while these two functions encode how bitbake lays out a
build directory and how ``create-spdx-3.0`` mints a document namespace per
recipe. Neither is meaningful outside Yocto.

No inference, no network, no model calls. See ../../AGENTS.md.
"""

from __future__ import annotations

import re

# The document namespace Yocto mints per recipe: /spdxdocs/<recipe>-<uuid>/...
_RECIPE_NAMESPACE = re.compile(
    r"/spdxdocs/(.+?)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/"
)


def recipe_of(spdx_id: str) -> str | None:
    """The recipe an element belongs to, read from its document namespace.

    Runtime packages are renamed away from their recipe - ``openssl`` ships
    ``libcrypto3``, ``glibc`` ships ``libc6``, ``acl`` ships ``libacl1`` - so a
    package name cannot be matched against a recipe name, and guessing by prefix
    misses exactly those. The namespace carries the recipe, which makes the join
    exact instead of approximate.
    """
    match = _RECIPE_NAMESPACE.search(spdx_id)
    return match.group(1) if match else None


def canonical_path(path: str | None, roots: dict[str, str]) -> str | None:
    """Rewrite a machine path into the role it plays, so it can be digested.

    Yocto does the same thing for the same reason. `DEBUG_PREFIX_MAP` rewrites
    `<TMPDIR>/work/core2-64-poky-linux/curl/8.19.0/sources/curl-8.19.0` to
    `/usr/src/debug/curl/8.19.0` before it reaches a debug symbol, because the build
    directory's name is not a property of the software and a reproducible artefact
    cannot carry it.

    A record of a build has the same problem. `/workdir/build/tmp`
    says which machine ran the build; `${TMPDIR}` says what the directory was for, and
    two machines building identical content then produce identical records. So the
    canonical form goes in the digested body and the raw path, where anything still
    needs to be *retrieved*, stays outside it.

    Roots are matched longest first, because they nest: TMPDIR is inside TOPDIR, and
    matching the shorter one would leave `${TOPDIR}/tmp` where `${TMPDIR}` belongs.
    """
    if not path:
        return path
    text = str(path)
    for token, root in sorted(roots.items(), key=lambda kv: -len(kv[1] or "")):
        if not root:
            continue
        root = str(root).rstrip("/")
        if text == root:
            return f"${{{token}}}"
        if text.startswith(root + "/"):
            return f"${{{token}}}/{text[len(root) + 1:]}"
    return text

# A Yocto SPDX document id ends with the uuid5 the generator mints per recipe.
_UUID = re.compile(
    r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def document_stem(spdx_id: str) -> str:
    """Recover the recipe name from an spdxId.

    ``.../spdxdocs/libpam-a7f4aae6-2d2b-58b1-94e7-a15e43466aba/<hash>/build/recipe``
    becomes ``libpam``. Returns an empty string when the shape does not match,
    so callers can fall back rather than guess.
    """
    marker = "/spdxdocs/"
    start = spdx_id.find(marker)
    if start < 0:
        return ""
    segment = spdx_id[start + len(marker) :].split("/", 1)[0]
    return _UUID.sub("", segment)


def normalise_source_path(path: str) -> str:
    """Reduce a Yocto SBOM file path to a repository relative path.

    Observed layouts in ``SPDX_INCLUDE_SOURCES`` / ``COMPILED_SOURCES`` output:

      ``sources/acl-2.3.2/libacl/acl_to_any_text.c``  -> ``libacl/acl_to_any_text.c``
      ``gcc-16.1.0/gcc/tree.c``                       -> ``gcc/tree.c``
      ``linux-yocto-6.18.35+git/init/main.c``          -> ``init/main.c``

    A single leading ``sources/`` is dropped, then one ``<name>-<version>``
    directory. Paths that match neither shape are returned unchanged; callers
    compare on basenames as well, so an unstripped prefix degrades matching
    rather than breaking it.
    """
    parts = path.split("/")
    if parts and parts[0] == "sources":
        parts = parts[1:]
    if len(parts) > 1 and re.search(r"-\d", parts[0]):
        parts = parts[1:]
    return "/".join(parts)

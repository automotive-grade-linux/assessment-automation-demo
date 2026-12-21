# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Streaming helpers for SPDX 3.0.1 JSON-LD documents.

Assessment SBOMs reach multiple gigabytes, so every reader here streams
``@graph`` one element at a time and never materialises the document.

No inference, no network, no model calls. See ../../AGENTS.md.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import ijson

# A Yocto SPDX document id looks like
#   http://spdx.org/spdxdocs/<recipe>-<uuid>/<hash>/build/recipe
# where <uuid> is five dash separated hex groups.
SOURCE_EXTENSIONS = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".c++", ".s", ".asm", ".m", ".mm", ".rs", ".go"}
)
HEADER_EXTENSIONS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inc"})

# Quilt keeps pristine copies under .pc/; they are not build inputs.
EXCLUDED_PATH_MARKERS = ("/.pc/", ".pc/")


def graph(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield every element of the document's ``@graph`` in file order."""
    with open(path, "rb") as handle:
        yield from ijson.items(handle, "@graph.item")


def sha256_file(path: str | Path, *, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return f"sha256:{digest.hexdigest()}"


def sha256_canonical(obj: Any) -> str:
    """Digest a structure by its canonical JSON form.

    Callers must exclude wall-clock fields before digesting, otherwise the
    digest stops being a function of the content.
    """
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"sha256:{hashlib.sha256(blob.encode()).hexdigest()}"


def short_id(spdx_id: str) -> bytes:
    """8 byte key for an spdxId.

    Element ids are ~150 character URLs and an assessment SBOM holds close to
    a million of them, so keeping the raw strings in memory is wasteful.
    """
    return hashlib.blake2b(spdx_id.encode(), digest_size=8).digest()


def element_name(spdx_id: str) -> str:
    """Last path segment of an spdxId, e.g. ``.../recipe/grub-efi`` -> ``grub-efi``."""
    return spdx_id.rstrip("/").rsplit("/", 1)[-1]


def as_list(value: Any) -> list:
    """An SPDX field that may hold one value or many, read as many.

    The serialisation allows either, so a reader that assumes a list drops the
    single-value form silently. Two modules in this layer walk the same documents,
    so the reading lives in one place.
    """
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_excluded_path(path: str) -> bool:
    return any(marker in path for marker in EXCLUDED_PATH_MARKERS)


def read_json(path: str | Path) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: str | Path, obj: Any) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, indent=1, sort_keys=True, ensure_ascii=False)
        handle.write("\n")

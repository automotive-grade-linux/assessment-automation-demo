# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Are these two documents the same content? Compare, ignoring what varies per build.

Every other module in this layer produces an artefact. This one asks a question
about two of them, which is why the layer has it at all: re-deriving a normalised
artefact from unchanged inputs writes a fresh wall-clock into ``normalised_at``,
so the bytes differ and the digest with them, and "did anything actually change"
then gets answered by a script somebody writes twice. Stamping an output is not a
habit of this repository in particular - any producer that records when it ran
has the same question - so the program that answers it knows nothing about Yocto
or about the pipeline that motivated it.

Two shapes, decided by reading the file rather than by asking the caller:

    SPDX 3.0.1 JSON-LD   a top-level ``@graph``, streamed through ``spdxio.graph``.
                         An image SBOM reaches a gigabyte and must never be loaded
    plain JSON           anything else - a normalised index, a coverage record

Elements in a graph have identity, so the comparison is per ``spdxId`` (or per
``@id``, which is what the blank node of a ``CreationInfo`` carries): which ids
appear on one side only, and for the ids on both sides, which properties differ.
Never by position. A graph is a set, and two documents listing the same elements
in a different order are the same document.

The streamed path keeps a 16-byte digest per element rather than the element, so
memory is a function of the element count and not of the document size. Naming
what differs then needs the elements back, so a document that differs is streamed
a second time to recover the ids and properties the first pass only knew by key.

**The ignored fields are printed on every run, match or no match.** A comparison
that quietly sets a field aside is a comparison whose verdict cannot be read: the
reader has to see what was excluded from the judgement before believing the
answer. For the same reason the difference count is always exact, while the listing
is bounded - a program that prints a megabyte of diff has answered nothing either.

Exit status, because a caller has three answers to tell apart and one status per
answer is the only way it can:

    0   equivalent, once the ignored fields are set aside
    1   they differ, and the differences are named on stdout
    2   usage error (argparse)
    3   an input could not be read, or is not JSON

Usage:
    python -m tools.sbom.compare <left> <right> [--ignore FIELD]... [--limit N]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path
from typing import Any

import ijson

from . import spdxio

# Wall-clock fields read off the artefacts this repository has on disk, not guessed:
# `created` is what an SPDX CreationInfo carries, `normalised_at` is stamped by the
# normaliser, `generated_at` by an index producer. All three are a record of when a
# program ran and none of them is a property of the content. A field somebody else
# stamps is what --ignore is for; this list is the floor, never the whole answer.
IGNORED_BY_DEFAULT = ("created", "generated_at", "normalised_at")

# Enough differences to see the shape of the disagreement, not enough to bury it.
LIMIT = 20

# How much of a value is worth quoting. Past this the line stops being readable and
# the id or the field name is what the reader needs anyway.
RENDERED = 120

EQUIVALENT, DIFFERS, UNREADABLE = 0, 1, 3


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _render(value: Any) -> str:
    text = _canonical(value)
    return text if len(text) <= RENDERED else text[:RENDERED] + "…"


def _prune(value: Any, ignore: frozenset[str]) -> Any:
    """Drop the ignored keys at every depth, so nesting cannot smuggle one back in."""
    if isinstance(value, dict):
        return {k: _prune(v, ignore) for k, v in value.items() if k not in ignore}
    if isinstance(value, list):
        return [_prune(item, ignore) for item in value]
    return value


def _body_key(value: Any) -> bytes:
    """16-byte digest of a pruned element body. Collision is not a practical risk."""
    return hashlib.blake2b(_canonical(value).encode(), digest_size=16).digest()


def shape(path: str | Path) -> str:
    """``spdx`` if the top-level object has an ``@graph``, otherwise ``json``.

    Answered from a parse event stream, so a gigabyte document costs the keys that
    precede ``@graph`` rather than the graph itself.
    """
    with open(path, "rb") as handle:
        events = ijson.parse(handle)
        for _, event, _value in events:
            if event != "start_map":
                return "json"  # a top-level array or scalar is not a JSON-LD document
            break
        for prefix, event, value in events:
            if prefix:
                continue
            if event == "map_key" and value == "@graph":
                return "spdx"
            if event == "end_map":
                break
    return "json"


def _identity(element: dict) -> str:
    """An element's own id. ``@id`` is the blank-node form a CreationInfo uses."""
    return element.get("spdxId") or element.get("@id") or ""


def _index(path: str | Path, ignore: frozenset[str]) -> tuple[dict[bytes, bytes], int]:
    """Stream a graph into ``{id key: body key}``, and count what went in.

    The count is kept separately because the mapping collapses a repeated id, and a
    document that states an element twice is not the document that states it once.
    """
    keys: dict[bytes, bytes] = {}
    total = 0
    for element in spdxio.graph(path):
        total += 1
        keys[spdxio.short_id(_identity(element))] = _body_key(_prune(element, ignore))
    return keys, total


def _resolve(
    path: str | Path,
    wanted: dict[bytes, str],
    ignore: frozenset[str],
    limit: int,
) -> dict[bytes, tuple[str, dict]]:
    """Second pass: recover the id and body of the elements a report has to name.

    ``wanted`` maps an id key to the category it was found in, and each category is
    capped at ``limit`` in file order - which is what keeps a report on two
    unrelated documents bounded, and keeps it deterministic.
    """
    found: dict[bytes, tuple[str, dict]] = {}
    taken: collections.Counter[str] = collections.Counter()
    for element in spdxio.graph(path):
        identity = _identity(element)
        key = spdxio.short_id(identity)
        category = wanted.get(key)
        if category is None or key in found or taken[category] >= limit:
            continue
        taken[category] += 1
        found[key] = (identity, _prune(element, ignore))
    return found


def _walk(left: Any, right: Any, path: str, out: list[str]) -> None:
    """Append one line per difference between two already-pruned structures."""
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            here = f"{path}.{key}" if path else key
            if key not in right:
                out.append(f"{here}: only in left ({_render(left[key])})")
            elif key not in left:
                out.append(f"{here}: only in right ({_render(right[key])})")
            else:
                _walk(left[key], right[key], here, out)
        return
    if isinstance(left, list) and isinstance(right, list):
        if len(left) == len(right):
            for position, (a, b) in enumerate(zip(left, right)):
                _walk(a, b, f"{path}[{position}]", out)
            return
        # Lengths disagree, so position names nothing: compare as multisets and say
        # what was added and what was removed.
        left_items = collections.Counter(_canonical(item) for item in left)
        right_items = collections.Counter(_canonical(item) for item in right)
        for item in sorted((left_items - right_items).elements()):
            out.append(f"{path}: only in left ({_render(json.loads(item))})")
        for item in sorted((right_items - left_items).elements()):
            out.append(f"{path}: only in right ({_render(json.loads(item))})")
        return
    if left != right:
        out.append(f"{path or '(document)'}: {_render(left)} != {_render(right)}")


def _compare_spdx(
    left: str | Path, right: str | Path, ignore: frozenset[str], limit: int
) -> tuple[list[str], int, int, str]:
    """``(lines, differing ids, ids the lines cover, a note on the two sizes)``.

    A difference here is an element, not a line: one element can disagree in three
    properties and it is still one element. So the count and what the listing covers
    are both in the same unit, and "12 more, not listed" means twelve elements.
    """
    left_keys, left_total = _index(left, ignore)
    right_keys, right_total = _index(right, ignore)

    only_left = set(left_keys) - set(right_keys)
    only_right = set(right_keys) - set(left_keys)
    differing = {
        key
        for key in set(left_keys) & set(right_keys)
        if left_keys[key] != right_keys[key]
    }
    count = len(only_left) + len(only_right) + len(differing)
    note = f"{left_total} and {right_total} elements"

    lines: list[str] = []
    if not count:
        # Same ids, same bodies. A count that still disagrees means one side repeats
        # an id, which the mapping above cannot show on its own.
        if left_total != right_total:
            lines.append(
                f"(document): {left_total} elements != {right_total}, with the same "
                "ids on both sides - one side states an id more than once"
            )
        return lines, len(lines), len(lines), note

    wanted = {key: "only_left" for key in only_left}
    wanted.update({key: "differing" for key in differing})
    left_found = _resolve(left, wanted, ignore, limit)
    right_wanted = {key: "only_right" for key in only_right}
    # The differing ids the right side has to produce are exactly the ones the left
    # side chose, so both halves of a property comparison come from the same element.
    right_wanted.update(
        {key: "differing" for key in left_found if wanted[key] == "differing"}
    )
    right_found = _resolve(right, right_wanted, ignore, limit)

    def named(found: dict[bytes, tuple[str, dict]], categories: dict[bytes, str],
              category: str) -> list[bytes]:
        picked = [key for key in found if categories[key] == category]
        return sorted(picked, key=lambda key: found[key][0])

    shown = 0
    for key in named(left_found, wanted, "only_left"):
        lines.append(f"only in left: {left_found[key][0]}")
        shown += 1
    for key in named(right_found, right_wanted, "only_right"):
        lines.append(f"only in right: {right_found[key][0]}")
        shown += 1
    for key in named(left_found, wanted, "differing"):
        spdx_id, body = left_found[key]
        if key not in right_found:
            continue
        properties: list[str] = []
        _walk(body, right_found[key][1], "", properties)
        lines.extend(f"{spdx_id}: {line}" for line in properties)
        shown += 1
    return lines, count, shown, note


def compare(
    left: str | Path,
    right: str | Path,
    ignore: tuple[str, ...] = IGNORED_BY_DEFAULT,
    limit: int = LIMIT,
) -> dict:
    """What differs between two documents once ``ignore`` is set aside.

    ``count`` is exact; ``differences`` is capped at ``limit`` per category, so a
    report on two unrelated documents stays readable.
    """
    ignored = frozenset(ignore)
    shapes = (shape(left), shape(right))
    result = {
        "left": str(left),
        "right": str(right),
        "shape": shapes[0] if shapes[0] == shapes[1] else "/".join(shapes),
        "ignored": sorted(ignored),
        "note": "",
    }
    if shapes[0] != shapes[1]:
        result["differences"] = [f"(document): shape {shapes[0]} != {shapes[1]}"]
        result["count"] = result["shown"] = 1
    elif shapes[0] == "spdx":
        lines, count, shown, note = _compare_spdx(left, right, ignored, limit)
        result["differences"] = lines
        result["count"], result["shown"], result["note"] = count, shown, note
    else:
        lines = []
        _walk(
            _prune(spdxio.read_json(left), ignored),
            _prune(spdxio.read_json(right), ignored),
            "",
            lines,
        )
        result["count"] = len(lines)
        result["differences"] = lines[:limit]
        result["shown"] = len(result["differences"])
    result["equivalent"] = result["count"] == 0
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left")
    parser.add_argument("right")
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="FIELD",
        help="a further field name to set aside, at any depth. Repeatable. Added "
        f"to the default set: {', '.join(IGNORED_BY_DEFAULT)}",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=LIMIT,
        help=f"differences to list per category (default {LIMIT}). The count is "
        "always exact",
    )
    args = parser.parse_args(argv)

    try:
        result = compare(
            args.left,
            args.right,
            (*IGNORED_BY_DEFAULT, *args.ignore),
            args.limit,
        )
    except (OSError, ValueError, ijson.JSONError) as problem:
        # Not the same answer as "they differ", so not the same status either.
        print(f"cannot compare: {problem}")
        return UNREADABLE

    print(f"left  {result['left']}")
    print(f"right {result['right']}")
    print(f"shape {result['shape']}" + (f", {result['note']}" if result["note"] else ""))
    print(f"ignored, and so excluded from this verdict: {', '.join(result['ignored'])}")
    if result["equivalent"]:
        print("equivalent")
        return EQUIVALENT
    # An SPDX difference is counted per element, a plain-JSON one per field, so the
    # unit is named rather than left for the reader to assume.
    unit = "differing element" if result["shape"] == "spdx" else "difference"
    print(f"{result['count']} {unit}(s):")
    for line in result["differences"]:
        print(f"  {line}")
    if result["count"] > result["shown"]:
        remaining = result["count"] - result["shown"]
        print(f"  … {remaining} more {unit}(s), not listed (--limit {args.limit})")
    return DIFFERS


if __name__ == "__main__":
    raise SystemExit(main())

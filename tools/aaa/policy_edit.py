# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Set one dotted key in a policy file, in place.

In place rather than round-tripped through a YAML writer, because the comments in
`policy/` are the recorded reasons for the thresholds they sit beside. A rewrite drops
all of them: on triage-policy.yaml a one-number change came out as 84 insertions and
187 deletions, with the actual change buried. This touches one line, so the diff is the
change.

Nothing is created. A key that does not already exist is refused, because creating one
silently would let a typo become a new setting that nothing reads. The edit is textual,
so the value is read back through the parser before the program reports success.

Usage:
    python -m tools.aaa.policy_edit --file policy/triage-policy.yaml \
        --key thresholds.escalate_above --value 7.5
"""

from __future__ import annotations

import argparse
import json
import re
import sys

import yaml

# Find the one line that defines this key, by tracking the indentation stack the
# way the parser does. Matching on the leaf name alone would hit a key of the
# same name under a different parent.
KEY_LINE = re.compile(r"^(\s*)([A-Za-z0-9_.\-]+):(.*)$")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--value", required=True)
    args = parser.parse_args(argv)

    path, dotted, raw = args.file, args.key, args.value
    document = yaml.safe_load(open(path).read())

    node = document
    parts = dotted.split(".")
    for part in parts[:-1]:
        if part not in node:
            print(f"{dotted}: '{part}' does not exist in {path}", file=sys.stderr)
            return 1
        node = node[part]
    leaf = parts[-1]
    if leaf not in node:
        # Creating a key silently would let a typo become a new setting that nothing
        # reads.
        print(f"{dotted}: '{leaf}' does not exist in {path}", file=sys.stderr)
        return 1

    try:
        value = yaml.safe_load(raw)
    except yaml.YAMLError:
        value = raw

    before = node[leaf]

    lines = open(path).read().splitlines(keepends=True)
    stack: list[tuple[int, str]] = []
    found: list[int] = []
    for number, line in enumerate(lines):
        match = KEY_LINE.match(line)
        if not match:
            continue
        indent, key = len(match.group(1)), match.group(2)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        if [name for _, name in stack] == parts:
            found.append(number)

    if len(found) != 1:
        print(
            f"{dotted}: matched {len(found)} lines in {path}; edit it by hand rather "
            "than have this guess which one",
            file=sys.stderr,
        )
        return 1

    number = found[0]
    prefix, _, rest = lines[number].partition(":")
    comment = ""
    if "#" in rest:
        _, _, comment = rest.partition("#")
        comment = "  #" + comment.rstrip("\n")
    # JSON scalars are valid YAML, and unlike yaml.safe_dump they come out without a
    # document-end marker attached.
    lines[number] = f"{prefix}: {json.dumps(value)}{comment}\n"
    open(path, "w").write("".join(lines))

    # The edit was textual, so confirm the parser agrees the value landed where it
    # was meant to.
    written = yaml.safe_load(open(path).read())
    for part in parts:
        written = written[part]
    if written != value:
        print(f"{dotted}: wrote {value!r} but the file parses as {written!r}",
              file=sys.stderr)
        return 1

    print(f"{dotted}: {before!r} -> {value!r} (policy/{path.split('/')[-1]}:{number + 1})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

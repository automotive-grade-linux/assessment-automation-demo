# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Record that name matching was attempted and produced nothing.

Not a verdict about the component. It says the question was put, the evidence in the
frozen bundle did not support a candidate, and nobody should pay for the same model
call again next generation - `tools/aaa/identity_queue.py` skips a component that has
been answered, and "nothing" is an answer.

It is reversible by construction: the note names who recorded it and when, and new
evidence (a component rebuilt from a different SRC_URI, a CPE dictionary that gained
an entry) is a reason to remove it and ask again.

Usage:
    python -m tools.aaa.registry_note --file skills/data/identifier-registry/.../x.yaml \
        --component x --by reviewer --note "no candidate found"
"""

from __future__ import annotations

import argparse
import datetime as dt
import pathlib

import yaml


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True)
    parser.add_argument("--component", required=True)
    parser.add_argument("--by", required=True)
    parser.add_argument("--note", default="no candidate found")
    args = parser.parse_args(argv)

    target = pathlib.Path(args.file)
    document = (
        yaml.safe_load(target.read_text())
        if target.exists()
        else {
            "schema": "aaa.identifier-registry/1",
            "component": args.component,
            "accepted": [],
            "rejected": [],
        }
    )
    document["unresolved"] = {
        "note": args.note,
        "recorded_by": args.by,
        # A date rather than a timestamp: this is a record of a human decision, and
        # the day it was taken is what a reviewer needs.
        "recorded_at": dt.date.today().isoformat(),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(document, sort_keys=True, allow_unicode=True))
    print(f"recorded 'unresolved' for {args.component} in {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

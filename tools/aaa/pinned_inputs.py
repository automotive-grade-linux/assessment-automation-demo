# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Bring a registered build's artefacts into a run under the names the loop reads, and verify what arrived.

`copy` copies every artefact the extraction marked as travelling, and copies it a second
time under its role name. Yocto names its artefacts after the image, the machine and the
build timestamp; the loop reads them by role. Mapped here rather than renamed at
extraction, because the registry keeps upstream's name - which is what a report has to
cite - and the run gets the role name.

`verify` recomputes `registration_digest` over what arrived, using
`tools/aaa/register.py`'s own recipe rather than a second copy of it. A second copy passes
against the digest it knows about, which is not the one the registration covers. A mismatch means the registry has been edited since registration,
and every assessment citing the build is affected.

A large artefact registered by digest only is reported as absent rather than treated as a
failure: transport is a deployment choice, and a tool that needs one refuses a document
whose digest does not match.

Usage:
    python -m tools.aaa.pinned_inputs copy --source registry/builds/<id> --run runs/<id>
    python -m tools.aaa.pinned_inputs verify --run runs/<id>
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys

from tools.aaa.register import digest_for

# Yocto names its artefacts after the image, the machine and the build timestamp.
# The loop reads them by role, and the two were bridged only in the fixture, which
# writes the role names directly, so a real registration reached assess-run.sh
# and failed on a missing cve-yocto.json.
#
# Mapped here rather than renamed at extraction: the registry keeps upstream's
# name, which is what a report has to cite, and the run gets the role name.
BY_ROLE = {
    ".rootfs.sbom-cve-check.yocto.json": "cve-yocto.json",
    ".rootfs.vex.json": "recipe.vex.json",
    ".rootfs.spdx.json": "image.spdx.json",
}


def copy(args) -> int:
    source, run = pathlib.Path(args.source), pathlib.Path(args.run)
    manifest = json.loads((source / "extraction.json").read_text())
    for name, entry in manifest.get("artefacts", {}).items():
        if not (entry.get("travels") and (source / name).exists()):
            continue
        shutil.copy2(source / name, run / name)
        for suffix, role in BY_ROLE.items():
            if name.endswith(suffix) and not (run / role).exists():
                shutil.copy2(source / name, run / role)
    return 0


def verify(args) -> int:
    run = pathlib.Path(args.run)
    registration = json.loads((run / "registration.json").read_text())
    recomputed = digest_for(run)

    if recomputed != registration["registration_digest"]:
        print(
            "registration digest does not match the artefacts present. The registry "
            "has been edited since registration, and every assessment citing this "
            "build is affected.",
            file=sys.stderr,
        )
        return 1

    pointers = json.loads((run / "artefacts.json").read_text())["artefacts"]
    absent = [
        name
        for name, entry in pointers.items()
        if not pathlib.Path(entry["retrieval"]).exists()
    ]
    print(f"verified registration {registration['registration_digest']}")
    if absent:
        print(
            "large artefacts not available locally: " + ", ".join(sorted(absent)),
            file=sys.stderr,
        )
        print(
            "Retrieve them from the locations in artefacts.json if a Skill needs the "
            "detail. Transport is not implemented here; see the header.",
            file=sys.stderr,
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    copy_parser = sub.add_parser("copy", help="copy what travels, under its role name too")
    copy_parser.add_argument("--source", required=True)
    copy_parser.add_argument("--run", required=True)
    copy_parser.set_defaults(handler=copy)

    verify_parser = sub.add_parser("verify", help="recompute the registration digest")
    verify_parser.add_argument("--run", required=True)
    verify_parser.set_defaults(handler=verify)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Capture expanded recipe variables for the components the bundle can cover.

The SBOM records build variables unexpanded. On the reference image
``PACKAGECONFIG`` reaches the document as
``${@bb.utils.filter('DISTRO_FEATURES', 'pam', d)}`` for a large share of
recipes, which answers nothing: whether pam was built depends on
``DISTRO_FEATURES`` at the time, and that is exactly the question a
``vulnerableCodeNotInExecutePath`` justification turns on
(``policy/evidence-requirements.yaml``). So the expanded value has to be read
from the build, and it has to be read while the build still exists.

One ``bitbake -e <recipe>`` per component, about five seconds each with a warm
cache, and every variable comes from that one parse rather than from one
``bitbake-getvar`` call per variable.

Scoped to the components with an archive in DL_DIR, because those are the ones
the evidence bundle writes a file for and there is nowhere to put a value for the
others. That scoping is the reason this reads DL_DIR at all.

``S`` is captured in canonical form. It is a path inside the build tree, and a raw
build path in a registered artefact would make the record say something about one
machine - so the workspace roots are rewritten into the roles they play
(``${WORKDIR}/sources/curl-8.19.0``), which is what Yocto does to build paths before
they reach a debug symbol. It is worth having: it says what the source tree of a
component was rooted at, which is what the affected-file paths are relative to.

A variable that the recipe does not define is recorded as null rather than as an
empty string, and a component that could not be queried is left out of the map
entirely. The bundle turns a missing component into ``recipe_vars: null``, which
a Skill has to treat as "not captured" and never as "configures nothing".

Usage:
    python -m tools.yocto.recipe_vars capture --components components.json \
        --dl-dir DL_DIR --out runs/<id>/recipe-vars.json

Runs inside the build environment: scripts/in-build-env.sh puts bitbake on PATH.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

from ..sbom import spdxio
from . import evidence_bundle, paths

# What a justification actually needs. PACKAGECONFIG decides whether a feature
# was built, SRC_URI says what was fetched and which patches were applied,
# HOMEPAGE and LICENSE identify the upstream project when the purl does not.
VARS = ("PACKAGECONFIG", "SRC_URI", "HOMEPAGE", "LICENSE", "S", "SRCREV")

# Rewritten out of every captured value. Longest root wins, and they nest: WORKDIR
# sits inside TMPDIR, which sits inside TOPDIR. `S` and `B` are deliberately not roots
#: `S` is one of the captured variables, and a variable cannot be expressed in terms
# of itself.
PATH_ROOTS = ("WORKDIR", "TMPDIR", "TOPDIR", "DL_DIR")


SCHEMA = "aaa.recipe-vars/1"


def read(path) -> tuple[dict, list[str]]:
    """The captured variables and the recipes the build could not parse.

    One reader because the file has two consumers - the evidence bundle and the patch
    record - and it grew a wrapper when the parse failures had to travel with the
    values. The first version of that change broke the second consumer, which iterated
    the file's values and met an integer. A bare map is still accepted: a file written
    before the wrapper existed is not wrong, it just says nothing about failures.
    """
    payload = spdxio.read_json(str(path))
    if isinstance(payload, dict) and "variables" in payload:
        return payload["variables"], payload.get("not_parsed") or []
    return payload, []


def parse(text: str, var: str) -> str | None:
    """The expanded value of one variable in `bitbake -e` output.

    Values are printed as ``VAR="…"`` and may run over several lines. A variable
    the recipe does not define has no assignment line, and that is reported as
    None rather than as an empty value - "not set" and "set to nothing" are
    different answers to a configuration question.
    """
    pattern = re.compile(rf'^(?:export )?{re.escape(var)}="(.*?)"$', re.M | re.S)
    match = pattern.search(text)
    if match is None:
        return None
    return " ".join(match.group(1).split())


def capture(
    recipes: list[str],
    runner=None,
) -> tuple[dict[str, dict], list[str]]:
    """Query the build once per recipe.

    Per recipe rather than per component, because a recipe is what has variables:
    `openssl` ships `libcrypto3` and `libssl3`, and asking the build about each package
    means asking it the same question three times - or, when the package name is not a
    recipe at all, not asking it. Keying on the recipe took the reference image from 81
    components covered to every recipe that fetched a source.
    """
    out: dict[str, dict] = {}
    failed: list[str] = []
    run = runner or _bitbake_e

    for name in recipes:
        if name in out:
            continue
        text = run(name)
        if text is None:
            failed.append(name)
            continue
        # The build's own roots, read from the same parse, so every captured value can
        # be rewritten into the role a path plays rather than the machine it sat on.
        roots = {}
        for token in PATH_ROOTS:
            value = parse(text, token)
            if value and value.startswith("/"):
                roots[token] = value
        captured = {
            var: paths.canonical_path(parse(text, var), roots) for var in VARS
        }
        # One SRCREV per named SRC_URI entry. A recipe fetching two repositories has
        # `SRCREV_machine` and `SRCREV_meta` and no plain SRCREV at all: linux-yocto
        # is exactly that, and it is the component the git listing exists for, so
        # reading only SRCREV would have missed the case that matters.
        for entry in (captured.get("SRC_URI") or "").split():
            for option in entry.split(";"):
                key, _, value = option.partition("=")
                if key == "name" and value:
                    variable = f"SRCREV_{value}"
                    captured[variable] = parse(text, variable)
        out[name] = captured
    return out, failed


def _bitbake_e(recipe: str) -> str | None:
    """`bitbake -e <recipe>`, or None if the recipe cannot be parsed.

    A component name that is not a recipe is a legitimate outcome rather than a
    failure of the run: the name may be a runtime package that no recipe
    provides. It is reported and left out of the map.
    """
    result = subprocess.run(
        ["bitbake", "-e", recipe],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    # One subcommand, kept because the caller names it and because a second one is
    # foreseeable: reading a captured file back is a different job from capturing.
    sub = parser.add_subparsers(dest="command", required=True)
    capture_command = sub.add_parser("capture")
    capture_command.add_argument(
        "--normalized",
        required=True,
        help="the normalised index. Recipes are read from it with the same join the "
        "evidence bundle uses, so the two cover the same set",
    )
    capture_command.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    index = spdxio.read_json(args.normalized)
    _, archives_of_recipe = evidence_bundle.recipe_map(index)
    recipes = sorted(archives_of_recipe)

    print(f"asking the build about {len(recipes)} recipe(s) that fetched a source")
    captured, failed = capture(recipes)
    # The failures travel with the values. Without them the bundle cannot tell a recipe
    # nobody asked about from one the build could not parse, and those are different
    # claims: the first is a gap in this pipeline, the second is a fact about the
    # build. `git-native` is the second on the reference image.
    spdxio.write_json(
        args.out,
        {
            "schema": SCHEMA,
            "asked": len(recipes),
            "variables": captured,
            "not_parsed": sorted(failed),
        },
    )
    print(f"captured {len(captured)} of {len(recipes)}")
    if failed:
        print(
            f"{len(failed)} recipe(s) could not be parsed: "
            + ", ".join(failed[:8]),
            file=sys.stderr,
        )
    revisions = sum(
        1
        for values in captured.values()
        if any(k.startswith("SRCREV") and values.get(k) for k in values)
    )
    print(f"{revisions} recipe(s) carry at least one usable SRCREV")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

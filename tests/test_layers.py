# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The three layers of tools/, and what keeps them separable.

`tools/sbom/` is meant to be liftable into its own project, `tools/yocto/` into a
second one that depends on it, and `tools/aaa/` is this proof of concept. That is only
true while the dependencies point one way, so the direction is checked rather than
trusted (`tests/test_invariants.py` holds the import-direction test).

These tests check the other half, the one an import graph cannot see: whether the
general layer still *knows* about Yocto or about this pipeline. A module can import
nothing and still be unusable elsewhere, by branching on `pkg:yocto/` or by writing a
field only this repository reads.

The distinction that matters is code against prose. A comment saying "Yocto emits `or`
where SPDX requires `OR`" is why the repair exists and belongs in the file; a line
saying `if purl.startswith("pkg:yocto/")` is a dependency wearing a string. So these
tests read the source with `ast` and `tokenize`, ignore docstrings and comments, and
look only at what executes.
"""

from __future__ import annotations

import ast
import io
import pathlib
import re
import tokenize

REPO = pathlib.Path(__file__).resolve().parents[1]
GENERAL = REPO / "tools" / "sbom"

# Words that name a producer or this project. In the general layer they may appear in
# prose and must not appear in code.
PRODUCER_WORDS = re.compile(
    r"yocto|bitbake|openembedded|PACKAGECONFIG|DL_DIR|SRC_URI|bbappend|sbom-cve-check"
    r"|oe-spdx|openembedded\.org",
    re.I,
)

# What the general layer is still allowed to know, with the reason. Listing them beats
# loosening the pattern: a new coupling fails this test, and the ones that remain are
# on the record instead of hiding behind a regex nobody reads.
#
# Each entry is a substring of the offending line. Keep the reasons honest: two of
# these are here because correcting them changes the bytes of a document a registered
# build was frozen against, which is a re-registration rather than an edit.
ACCEPTED_COUPLING = {
    "normalize.py": {
        # This project's own name, written into every document's CreationInfo. A
        # document has to say who produced it, and one constant is where a reusing
        # project changes that.
        "PRODUCER": "the producing project names itself",
        # Output text, inside a known-unknown explanation. Naming the producer is
        # accurate for this pipeline and wrong for a reused one, but the string is
        # part of a registered artefact.
        '"note": "Value and algorithm are two elements.':
            "output text in a registered artefact; see the layering notes",
        # Where a producer states that a component is a build-host tool. The notion is
        # generic: every cross-compiling build system has it, and the index needs it to
        # hold a triage scope, and only the IRIs are Yocto's, so they are a default a
        # reusing project overrides, like identifiers.py's feedless purl types.
        "DEFAULT_NATIVE_EXTENSION": "an overridable default: where the flag lives",
        "DEFAULT_NATIVE_FLAG": "an overridable default: what the flag is called",
    },
    "identifiers.py": {
        # The default for a parameter, not a branch. A reusing project passes its own
        # feedless types; this one would otherwise have to state Yocto at every call
        # site, and one of those call sites is in this same layer.
        "FEEDLESS_PURL_TYPES = frozenset": "a declared, overridable default",
    },
}


def _executable_lines(path: pathlib.Path) -> list[tuple[int, str]]:
    """Every source line that is neither a docstring nor a comment."""
    source = path.read_text()
    skip: set[int] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node, clean=False) and node.body:
                first = node.body[0]
                skip.update(range(first.lineno, first.end_lineno + 1))
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            skip.add(token.start[0])
    return [
        (n, line)
        for n, line in enumerate(source.splitlines(), 1)
        if n not in skip and line.strip()
    ]


def test_the_general_layer_has_no_producer_specific_code():
    """A `pkg:yocto/` test in tools/sbom/ is a dependency written as a string.

    Two of these were found when the layers were split. `normalize.py` and what is now
    `aaa/registry.py` both branched on `pkg:yocto/` to decide whether a component had a
    usable identifier - the same rule, copied. It is one function in
    `sbom/identifiers.py` now, with the feedless purl types as an argument, so a project
    reusing the layer passes its own. And `score.py` weighted Yocto's reason classes
    (`("recipe", "pass")`, `derived:recipe_patch`), which is not generic work at all; it
    moved to `tools/aaa/`.

    Prose is exempt on purpose. Knowing that a repair exists because Yocto writes `or`
    for `OR` is what makes the repair reviewable, and deleting that sentence to satisfy
    a test would trade understanding for tidiness.
    """
    offenders: list[str] = []
    for module in sorted(GENERAL.glob("*.py")):
        allowed = ACCEPTED_COUPLING.get(module.name, {})
        for number, line in _executable_lines(module):
            if not PRODUCER_WORDS.search(line):
                continue
            if any(fragment in line for fragment in allowed):
                continue
            offenders.append(f"{module.name}:{number}: {line.strip()}")
    assert not offenders, "producer-specific code in the general layer:\n  " + "\n  ".join(
        offenders
    )


def test_the_identifier_rule_lives_in_one_place():
    """Both callers ask the same function, and neither keeps a copy.

    The registry has to recompute this after it applies an approved identifier, which
    is why a second copy existed. A rule with two implementations is a rule that will
    answer two ways, and this repository has already paid for that once with a digest
    check that recomputed the wrong recipe.
    """
    from tools.aaa import registry
    from tools.sbom import identifiers, normalize

    cases = [
        ([], [], False),
        (["pkg:yocto/core/libpam@1.7.2"], [], False),
        (["pkg:yocto/core/libpam@1.7.2"], ["cpe:2.3:a:*:libpam:1.7.2:*:*:*:*:*:*:*"], False),
        (["pkg:yocto/core/libpam@1.7.2"], ["cpe:2.3:a:linux-pam:libpam:1.7.2:*:*:*:*:*:*:*"], True),
        (["pkg:github/yaml/libyaml@0.2.5"], [], True),
        ([], ["cpe:2.3:a:-:x:1:*:*:*:*:*:*:*"], False),
    ]
    for purls, cpes, expected in cases:
        assert identifiers.has_usable_identifier(purls, cpes) is expected, (purls, cpes)
        assert normalize._usable(purls, cpes) is expected, (purls, cpes)
        assert registry._usable(purls, cpes) is expected, (purls, cpes)

    # The feedless set is the caller's fact, not the module's. Without this a second
    # producer would have to edit the general layer to use it.
    assert not identifiers.has_usable_identifier(
        ["pkg:openwrt/base/busybox@1.36"], [], frozenset({"openwrt"})
    )
    assert identifiers.has_usable_identifier(["pkg:yocto/core/x@1"], [], frozenset({"openwrt"}))


def test_every_layer_says_what_belongs_in_it():
    """A reader meeting tools/sbom/ has to be able to learn the rule from the layer.

    The three `__init__.py` files are where the boundary is explained. An empty one
    leaves the layering as a convention nobody wrote down, which is how it erodes.
    """
    for layer in ("sbom", "yocto", "aaa"):
        init = REPO / "tools" / layer / "__init__.py"
        assert init.exists(), f"tools/{layer}/ has no __init__.py"
        doc = ast.get_docstring(ast.parse(init.read_text()))
        assert doc and len(doc.split()) >= 20, (
            f"tools/{layer}/__init__.py does not say what belongs in the layer"
        )
        assert "import" in doc.lower(), (
            f"tools/{layer}/__init__.py does not say what it may import"
        )

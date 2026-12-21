# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Apply the identifier registry to the normalised index.

This is the reading half of the correction loop. ``scripts/update-registry.sh`` records
an accepted mapping; this tool overlays every accepted identifier onto the matching
component in ``normalized.index.json``, recomputes the usable-identifier flags and
recomputes the content digest - so a registry change is a changed input hash, which is a
new generation. A registry nothing read would leave generation N+1 byte-identical to N.

Deterministic by construction (invariant 1): the registry is files, the index is
a file, and the output is a function of both. Rejected identifiers are honoured
too: an identifier listed under ``rejected`` is removed even if the SBOM carries
it, because a reviewer said it was wrong and the correction is an input.

Provenance stays legible. Applied identifiers are listed per component under
``identifier_registry`` with the registry file that supplied them, so a reviewer
can see which candidates came from the build and which from an approval.

Usage:
    python -m tools.aaa.registry apply --normalized runs/<id>/normalized.index.json \
        --registry skills/data/identifier-registry \
        --out runs/<id>/normalized.index.json
"""

from __future__ import annotations

import argparse
import pathlib
import re

import yaml

from ..sbom import identifiers, spdxio

SCHEMA = "aaa.registry-application/1"


def _load_registry(root: str) -> dict[str, dict]:
    """{component: {"accepted": [...], "lookup": [...], "rejected": [...], "file": ...}}

    An accepted entry may carry ``use: lookup``, and the two are kept apart here
    because they are different claims. ``cpe:2.3:a:openbsd:openssh:10.3p1`` says
    this component *is* that upstream product, and evidence can support it.
    ``pkg:deb/debian/pam`` says a distro ships the same source under that name,
    which is useful for finding candidates and answers with that distro's patch
    state - so it must not make a component look identified, and nothing derived
    from it may support a not_affected. Default is ``identity``: an entry written
    before this distinction existed means what it used to mean.
    """
    entries: dict[str, dict] = {}
    for path in sorted(pathlib.Path(root).rglob("*.yaml")):
        document = yaml.safe_load(path.read_text()) or {}
        component = document.get("component")
        if not component:
            continue
        accepted, lookup = [], []
        approved_for: dict[str, str] = {}
        for item in document.get("accepted", []) or []:
            identifier = item.get("identifier") if isinstance(item, dict) else item
            if not identifier:
                continue
            use = item.get("use", "identity") if isinstance(item, dict) else "identity"
            if isinstance(item, dict) and item.get("derived_for_version"):
                approved_for[identifier] = item["derived_for_version"]
            (lookup if use == "lookup" else accepted).append(identifier)
        entries[component] = {
            "accepted": accepted,
            "lookup": lookup,
            "rejected": [e["identifier"] for e in document.get("rejected", []) or []
                         if isinstance(e, dict) and e.get("identifier")],
            # "we asked and found nothing" is an answer worth keeping. Without it the
            # queue re-asks a model about the same component every generation, and
            # the cost of resolving identity would scale with the number of runs
            # rather than with the number of components.
            "unresolved": document.get("unresolved"),
            # The version the reviewer had in front of them. Provenance, not a key:
            # it is reported when it differs from the build's so that a mapping
            # approved against 4.4.x being used at 5.x is visible rather than assumed
            # to be fine.
            "approved_for_version": approved_for,
            "file": str(path),
        }
    return entries


_NUMERIC_CORE = re.compile(r"^(\d+(?:\.\d+)*)")


def _floor_version(version: str) -> str | None:
    """The version rounded *down* to its numeric core, for a lookup identifier.

    Which direction to round is not a matter of taste. A distro answers "is this
    version affected, and has this distro fixed it", so naming a version above ours
    invites the answer "already fixed" - a false negative, produced by our own
    rounding. Naming one below ours can only produce findings that may not apply,
    which is the direction the asymmetry already allows: raising the stated risk needs
    no approval.

    Measured on curl under debian:12: `7.88.1` returns 53 CVEs and
    `7.88.1-10+deb12u14` returns 28. The 25 that disappear are the ones Debian fixed
    in its own revisions, which says nothing about a Yocto build of the same upstream
    release. So a distro revision is dropped, and so is any suffix that sorts *above*
    the numeric core in dpkg or rpm ordering (`10.3p1`, `2.43+git`).

    The cost is stated: a CVE that only affects a version newer than the core is missed
    here, and the identity route - a CPE with a real vendor, compared against upstream
    ranges - is what covers it.

    Returns None when there is no numeric core at all (an AUTOREV git hash), because
    no comparison against a distro's versions can mean anything then.
    """
    match = _NUMERIC_CORE.match(version.strip())
    return match.group(1) if match else None


def _retarget(
    identifier: str,
    build_version: str | None,
    approved_version: str | None = None,
    floor: bool = False,
) -> tuple[str, str | None]:
    """Put the build's version into an approved identifier.

    An approved mapping is a judgement about *identity* - that this component is that
    upstream project, or that distro's source package - and identity does not change
    when a version does. Keeping the approved version is how a mapping goes stale
    unnoticed: with `pkg:github/besser82/libxcrypt@v4.4.36` in the registry and 4.5.2 in
    the build, applying it verbatim tells the scanner the wrong version *and* marks the
    component identified.

    So the version is substituted from the build and the mapping is reused. The tag
    shape is kept, because it is part of what was approved: an identifier approved as
    `@v4.4.36` becomes `@v4.5.2`, not `@4.5.2`.

    Returns (identifier, note). A note means the version could not be placed, and the
    caller reports it rather than applying a guess.
    """
    if build_version and floor:
        floored = _floor_version(build_version)
        if floored is None:
            return identifier, (
                f"version {build_version!r} has no numeric core, so no comparison "
                "against a distro's versions can mean anything"
            )
        build_version = floored

    if not build_version:
        # No version for this component in the build. The identity is still worth
        # having: it is what reaches an advisory database at all, so it is applied
        # with the version left open rather than refused or invented. CPE has a
        # wildcard for exactly this; a purl simply carries no version.
        if identifier.startswith("cpe:2.3:"):
            parts = identifier.split(":")
            if len(parts) >= 6:
                parts[5] = "*"
                return ":".join(parts), None
        if identifier.startswith("pkg:"):
            return identifier.partition("@")[0], None
        return identifier, "unrecognised identifier shape"


    if identifier.startswith("pkg:"):
        base, _, own = identifier.partition("@")
        # The tag shape is part of what was approved: `version_tag_shape` is an
        # evidence id for exactly this, so a project tagged `v4.4.36` keeps its `v`
        # when the version is replaced. The shape comes from whichever version the
        # entry knows: its own, or the one it was approved against.
        shape = own or approved_version or ""
        prefix = "v" if shape.startswith(("v", "V")) else ""
        return f"{base}@{prefix}{build_version}", None

    if identifier.startswith("cpe:2.3:"):
        parts = identifier.split(":")
        if len(parts) < 6:
            return identifier, "not a well-formed CPE 2.3 name"
        parts[5] = build_version
        return ":".join(parts), None

    return identifier, "unrecognised identifier shape"


def _usable(purls: list[str], cpes: list[str]) -> bool:
    # One rule, in sbom/identifiers.py. The registry asks it again rather than keeping
    # a copy, because applying an approved identifier can change the answer after
    # normalisation ran, and a second copy of a rule drifts from the first.
    return identifiers.has_usable_identifier(purls, cpes)


def apply(index: dict, registry: dict[str, dict]) -> tuple[dict, dict]:
    applied: dict[str, dict] = {}
    for component in index.get("components", []):
        entry = registry.get(component["name"])
        if not entry:
            continue
        # Both shapes, because an approved identifier is usually a CPE: the standard
        # correction for a component carrying only `pkg:yocto` is a CPE with a real
        # vendor. Applying purls alone would record the approval, change the skills
        # digest and leave the index untouched, which tells the reviewer a correction
        # landed when it did not. Every approved identifier is then retargeted to the
        # version this build shipped: the mapping is approved once, the version comes
        # from the build every time.
        version = (component.get("versions") or [None])[0]
        retargeted: dict[str, str] = {}
        notes: list[str] = []
        approved_versions = entry.get("approved_for_version") or {}
        lookup_ids = set(entry.get("lookup") or ())
        for identifier in entry["accepted"] + sorted(lookup_ids):
            # Rounded down for a lookup identifier only. The identity route is
            # compared against upstream version ranges, where our exact version is
            # the right claim; the lookup route is compared against a distro's
            # packaging, where rounding up would answer "already fixed".
            fixed, note = _retarget(
                identifier,
                version,
                approved_versions.get(identifier),
                floor=identifier in lookup_ids,
            )
            if note:
                notes.append(f"{identifier}: {note}")
                continue
            retargeted[identifier] = fixed

        added_purls = sorted(
            retargeted[identifier]
            for identifier in entry["accepted"]
            if identifier in retargeted
            and identifier.startswith("pkg:")
            and retargeted[identifier] not in component["purls"]
        )
        added_cpes = sorted(
            retargeted[identifier]
            for identifier in entry["accepted"]
            if identifier in retargeted
            and identifier.startswith("cpe:")
            and retargeted[identifier] not in component["cpes"]
        )
        unknown = sorted(
            identifier
            for identifier in entry["accepted"]
            if not identifier.startswith(("pkg:", "cpe:"))
        )
        added = added_purls + added_cpes
        lookup = sorted(
            retargeted.get(identifier, identifier)
            for identifier in (entry.get("lookup") or [])
        )
        removed_purls = [p for p in component["purls"] if p in entry["rejected"]]
        removed_cpes = [c for c in component["cpes"] if c in entry["rejected"]]
        if not added and not lookup and not removed_purls and not removed_cpes \
                and not unknown and not notes:
            continue
        component["purls"] = sorted(
            [p for p in component["purls"] if p not in entry["rejected"]] + added_purls
        )
        component["cpes"] = sorted(
            [c for c in component["cpes"] if c not in entry["rejected"]] + added_cpes
        )
        component["identifier_candidates"] = len(component["purls"]) + len(
            component["cpes"]
        )
        component["has_usable_identifier"] = _usable(
            component["purls"], component["cpes"]
        )
        # Kept out of purls and cpes on purpose, so that identifier_candidates and
        # has_usable_identifier keep describing what this component is. An
        # exploratory scan reads this field; the assessment does not.
        if lookup:
            component["lookup_identifiers"] = lookup
        component["identifier_registry"] = {
            "added": added,
            "lookup": lookup,
            "version_from_build": version,
            "approved_as": sorted(
                identifier for identifier, fixed in retargeted.items()
                if identifier != fixed
            ),
            "approved_against_another_version": sorted(
                f"{identifier} (approved for {approved})"
                for identifier, approved in (entry.get("approved_for_version") or {}).items()
                if version and approved and approved.lstrip("vV") != version
            ),
            # An identifier that could not be retargeted is reported and not applied:
            # applying it would mean asserting a version this build does not ship.
            "not_applied": sorted(notes),
            "removed": removed_purls + removed_cpes,
            # An accepted identifier in a shape nothing consumes is reported rather
            # than dropped: it means the correction was approved and cannot land.
            "unapplied_shape": unknown,
            "from": entry["file"],
        }
        applied[component["name"]] = component["identifier_registry"]

    # Re-digest exactly the way normalise does: the digest covers the body
    # without the wall-clock field, so identical inputs give identical digests.
    stamp = index.pop("normalised_at", None)
    index.pop("content_digest", None)
    index["registry_application"] = {
        "schema": SCHEMA,
        "applied": applied,
        "registry_components": sorted(registry),
    }
    index["content_digest"] = spdxio.sha256_canonical(index)
    if stamp is not None:
        index["normalised_at"] = stamp
    summary = {
        "components_in_registry": len(registry),
        "components_changed": len(applied),
        "identifiers_added": sum(len(v["added"]) for v in applied.values()),
        "identifiers_removed": sum(len(v["removed"]) for v in applied.values()),
        "accepted_but_unapplicable": sum(
            len(v["unapplied_shape"]) for v in applied.values()
        ),
        "lookup_only": sum(len(v["lookup"]) for v in applied.values()),
        "retargeted_to_build_version": sum(
            len(v["approved_as"]) for v in applied.values()
        ),
        "not_applied": sum(len(v["not_applied"]) for v in applied.values()),
        "content_digest": index["content_digest"],
    }
    return index, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    section = sub.add_parser("apply")
    section.add_argument("--normalized", required=True, help="normalized.index.json")
    section.add_argument(
        "--registry", default="skills/data/identifier-registry",
        help="registry root; every *.yaml below it is read",
    )
    section.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    index = spdxio.read_json(args.normalized)
    registry = _load_registry(args.registry)
    index, summary = apply(index, registry)
    spdxio.write_json(args.out, index)
    import json as _json

    print(_json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Write one approved identifier mapping into the registry, identity only.

The mapping is a judgement about identity: this component is that upstream project,
or that distro's source package. A version is not part of it. It is what happened to
be in front of the reviewer, and storing it turns a durable fact into a per-build one
- this registry held `pkg:github/besser82/libxcrypt@v4.4.36` while the build shipped
4.5.2, and applying that would have told the scanner the wrong version while marking
the component identified.

So the version is stripped here and kept as `derived_for_version`, provenance rather
than a key. `tools/aaa/registry.py` mints the version each build ships when it applies
the mapping, and reports when a mapping approved against one version is being used at
another. That is what makes a mapping worth paying inference for exactly once.

Kept out of scripts/update-registry.sh because writing YAML through a heredoc inside
a shell script is untestable, and this file has a rule in it worth testing.

Usage:
    python -m tools.aaa.registry_accept --file <registry>.yaml --component libxcrypt \\
        --identifier pkg:github/besser82/libxcrypt@v4.4.36 \\
        --evidence src_uri_host,license_match --by reviewer-a [--use identity]
"""

from __future__ import annotations

import argparse
import pathlib

import yaml

USES = ("identity", "lookup")


def split_version(identifier: str) -> tuple[str, str | None]:
    """Identity, and the version it was written with.

    purl carries it after `@`; CPE 2.3 in field 5, which becomes `*` - the wildcard
    the format already has for "any version" - rather than being dropped, so the name
    stays a well-formed CPE.
    """
    if identifier.startswith("pkg:") and "@" in identifier:
        base, _, version = identifier.partition("@")
        return base, version or None
    if identifier.startswith("cpe:2.3:"):
        parts = identifier.split(":")
        if len(parts) >= 6 and parts[5] not in ("*", "", "-"):
            version = parts[5]
            parts[5] = "*"
            return ":".join(parts), version
    return identifier, None


def accept(
    document: dict,
    identifier: str,
    evidence: list[str],
    by: str,
    use: str,
) -> tuple[dict, str]:
    identity, version = split_version(identifier)
    document.setdefault("accepted", [])
    if any(entry["identifier"] == identity for entry in document["accepted"]):
        return document, f"{identity} already accepted"
    entry = {
        "identifier": identity,
        "use": use,
        "evidence": evidence,
        "approved_by": by,
    }
    if version:
        entry["derived_for_version"] = version
    document["accepted"].append(entry)
    return document, f"recorded {identity}" + (
        f" (approved against {version}; the version is taken from each build)"
        if version
        else ""
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True)
    parser.add_argument("--component", required=True)
    parser.add_argument("--identifier", required=True)
    parser.add_argument("--evidence", required=True, help="comma separated evidence ids")
    parser.add_argument("--by", required=True)
    parser.add_argument("--use", default="identity", choices=USES)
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
    document, message = accept(
        document,
        args.identifier,
        args.evidence.split(","),
        args.by,
        args.use,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(document, sort_keys=True, allow_unicode=True))
    print(f"{message} for {args.component} in {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

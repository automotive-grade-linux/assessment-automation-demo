#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Which files each component put into the assembled image.

The SBOM names components and the archives they came from. It does not say what landed in
the product, and two evidence ids ask exactly that: `init_unit_evidence` asks whether a
component is started at boot, and `entry_point_evidence` asks whether the vulnerable code
is reachable from something the product runs. Both were unanswerable by any machine,
because no artefact carried an installed-file list.

Yocto knows. `tmp/pkgdata/<machine>/runtime/<package>` carries `FILES_INFO`, a map of
installed path to size, and the image manifest says which packages were installed. This
reads the two together and writes the list per component, which is the only stage that can:
the pkgdata is gone by the time the loop runs.

    python -m tools.yocto.installed_files --pkgdata <build>/tmp/pkgdata/<machine> \\
        --manifest <deploy>/<image>.manifest --out runs/$RUN/installed-files.json

What it does not record, and why: the execute bit. `FILES_INFO` carries sizes and not
modes, so a claim about what is executable would be a guess dressed as a fact. Service
units are recorded because a path is enough to recognise one - `/lib/systemd/system/*.service`
is a unit whatever its mode - and that is what `init_unit_evidence` needs.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from ..sbom import spdxio

SCHEMA = "aaa.installed-files/1"

# A path is a service definition if it sits where an init system looks for one. Recognising
# it by location rather than by content: an init system does the same.
UNIT_DIRECTORIES = (
    "/lib/systemd/system/",
    "/usr/lib/systemd/system/",
    "/etc/systemd/system/",
    "/etc/init.d/",
    "/etc/rc.d/",
)
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".path", ".mount")


def installed_packages(manifest: pathlib.Path) -> list[str]:
    """The packages the image manifest says are in the product, in its order."""
    names = []
    for line in manifest.read_text().splitlines():
        parts = line.split()
        if parts:
            names.append(parts[0])
    return names


def read_runtime(pkgdata: pathlib.Path, package: str) -> tuple[str | None, dict]:
    """The component a package belongs to, and the paths it installed.

    Read through `runtime-reverse/`, which is keyed on the name the image manifest uses. A
    package can be renamed - `acl` produces `libacl1` - and the file under `runtime/` is
    named after the internal package, so looking there directly finds a third of them and
    silently misses the rest. The reverse directory exists for this.

    Inside, the keys are suffixed with the internal name, and `PKG:<internal>` gives the
    runtime name. A package with no `FILES_INFO` installed nothing, which is a fact rather
    than a gap: an empty list says so and a missing entry would not.
    """
    path = pkgdata / "runtime-reverse" / package
    if not path.is_file():
        path = pkgdata / "runtime" / package
        if not path.is_file():
            return None, {}
    component, files, internal = None, {}, None
    fields: dict[str, str] = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition(": ")
        fields[key] = value
        if key == "PN":
            component = value.strip()
        elif key.startswith("PKG:") and value.strip() == package:
            internal = key.split(":", 1)[1]
    if internal is None:
        # Not renamed: the internal name is the one the manifest used.
        internal = package
    raw = fields.get(f"FILES_INFO:{internal}")
    if raw:
        try:
            files = json.loads(raw)
        except json.JSONDecodeError:
            files = {}
    return component, files


def is_unit(path: str) -> bool:
    if any(path.startswith(directory) for directory in UNIT_DIRECTORIES):
        return path.endswith(UNIT_SUFFIXES) or path.startswith("/etc/init.d/")
    return False


def collect(pkgdata: pathlib.Path, manifest: pathlib.Path) -> dict:
    components: dict[str, dict] = {}
    unknown: list[str] = []
    for package in installed_packages(manifest):
        component, files = read_runtime(pkgdata, package)
        if component is None:
            # The manifest named a package pkgdata does not describe. Recorded rather than
            # skipped: a component missing from this artefact and one that installed
            # nothing are different answers.
            unknown.append(package)
            continue
        entry = components.setdefault(
            component, {"packages": [], "paths": set(), "service_units": set()}
        )
        entry["packages"].append(package)
        for path in files:
            entry["paths"].add(path)
            if is_unit(path):
                entry["service_units"].add(path)

    out = {}
    for component, entry in sorted(components.items()):
        paths = sorted(entry["paths"])
        out[component] = {
            "packages": sorted(entry["packages"]),
            "paths": paths,
            "file_count": len(paths),
            "paths_digest": spdxio.sha256_canonical(paths),
            "service_units": sorted(entry["service_units"]),
        }
    body = {
        "schema": SCHEMA,
        "components": out,
        "packages_not_in_pkgdata": sorted(unknown),
        "note": (
            "Paths as they are in the product, rooted at /. Modes are not recorded: "
            "FILES_INFO carries sizes, so a claim about what is executable would be a guess."
        ),
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pkgdata", type=pathlib.Path, required=True,
                        help="tmp/pkgdata/<machine>, which holds runtime/<package>")
    parser.add_argument("--manifest", type=pathlib.Path, required=True,
                        help="the image manifest: which packages reached the product")
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)

    document = collect(args.pkgdata, args.manifest)
    spdxio.write_json(args.out, document)

    components = document["components"]
    with_units = [name for name, entry in components.items() if entry["service_units"]]
    print(
        f"{len(components)} components, "
        f"{sum(entry['file_count'] for entry in components.values()):,} installed paths, "
        f"{len(with_units)} with a service unit"
    )
    if document["packages_not_in_pkgdata"]:
        print(
            f"{len(document['packages_not_in_pkgdata'])} package(s) in the manifest that "
            "pkgdata does not describe: "
            + ", ".join(document["packages_not_in_pkgdata"][:5]),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

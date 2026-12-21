# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The single mediated path to anything a Skill may read.

There were two of these - one serving upstream source from the DL_DIR snapshot,
one serving detail that normalisation removed. Same shape, same deny list, same
logging obligation, two places to reason about scope. One place is better: the
question "what can a Skill see" should have one answer.

What it serves, and from where:

    exists / source   the upstream archive, via the frozen evidence bundle
    files / vex       detail dropped during normalisation, from the artefact
                      the build registered, by digest
    locate            where a large artefact is, without fetching it

Three properties matter more than convenience.

Scope. Only components in the evidence bundle are reachable. Widening it is a
change to the run, not a request the broker can grant.

Digests. The artefact registered for a build is the one served or none is. A
document that has since been replaced cannot quietly stand in for it.

The log. Every request is appended to the run's access log - a content read, an
existence check, a filtered listing - and that log is part of the evidence: a Skill
citing a file has a matching entry, and one citing something it never read does not.
An existence check is logged because it decides a gate condition; leaving it out would
make this paragraph false about exactly the requests a verdict rests on.

Usage:
    python -m tools.aaa.broker exists --bundle B --component libpam --path modules/x.c
    python -m tools.aaa.broker source --bundle B --dl-dir DL --component libpam \
        --path modules/x.c --run runs/<id>
    python -m tools.aaa.broker files --normalized N.json --artefact IMAGE.spdx.json \
        --component libpam --run runs/<id>
    python -m tools.aaa.broker vex --artefact CVE.spdx.json --component libpam \
        --cve CVE-2026-1 --run runs/<id>
    python -m tools.aaa.broker locate --artefacts builds/<id>/artefacts.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import pathlib
import sys
import tarfile

from ..sbom import spdxio
from ..yocto import evidence_bundle

MAX_READ_BYTES = 256 * 1024
MAX_FILES = 5000

# Never served, whatever is asked for. Less a threat model than a statement that
# these cannot bear on a CVE judgement, so a request for one means something
# upstream of here has gone wrong.
DENY_GLOBS = (
    "*.key",
    "*.pem",
    "*id_rsa*",
    "*.p12",
    "*.jks",
    # Both forms: fnmatch's `*` needs at least one character, so `*/.git/config`
    # matches `repo/.git/config` and misses a path that starts at `.git/`.
    ".git/*",
    "*/.git/*",
    "*.netrc",
    "*credentials*",
)


class BrokerError(Exception):
    pass


def _log(run: str | None, entry: dict) -> None:
    if not run:
        return
    target = pathlib.Path(run) / "evidence-access.jsonl"
    target.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        **entry,
        "at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
    }
    with open(target, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def _denied(path: str) -> bool:
    return any(fnmatch.fnmatch(path, pattern) for pattern in DENY_GLOBS)


def _verify_digest(artefact: str, expected: str | None) -> str:
    digest = spdxio.sha256_file(artefact)
    if expected and digest != expected:
        raise BrokerError(
            f"{artefact} has digest {digest}, but the build registered {expected}. "
            "This is not the document the assessment was made against and will "
            "not be served in its place."
        )
    return digest


# --------------------------------------------------------------------------
# upstream source, via the evidence bundle
# --------------------------------------------------------------------------

def _bundle_entry(bundle: str, component: str) -> dict:
    index = spdxio.read_json(pathlib.Path(bundle) / "index.json")
    _verify_index(index)
    entry = index["components"].get(component)
    if entry is None:
        raise BrokerError(
            f"{component!r} is not in the assessment scope for this run. The "
            "bundle defines what is reachable; widening it is a change to the "
            "run, not a request the broker can grant."
        )
    record = spdxio.read_json(pathlib.Path(bundle) / entry["file"])
    _verify_record(component, entry, record)
    return record


def _verify_index(index: dict) -> None:
    """The bundle is the one whose digest the registration records, or nothing.

    Checked here rather than trusted because this is where a Skill's reach begins.
    The registration digest covers the index digest, the index covers each
    component file, and a component file covers its own path list - so a path
    served through the broker chains back to the registration that cited it. A
    bundle assembled by hand between the two breaks the chain at this check.
    """
    recorded = index.get("content_digest")
    if not recorded:
        raise BrokerError(
            "the bundle index carries no content digest, so it cannot be shown "
            "to be the bundle that was registered"
        )
    if recorded != evidence_bundle.index_digest(index):
        raise BrokerError(
            "the bundle index does not match its own digest; it has been edited "
            "since registration and nothing in it can be relied on"
        )


def _verify_record(component: str, entry: dict, record: dict) -> None:
    recomputed = spdxio.sha256_canonical(record["paths"])
    if entry.get("paths_digest") != recomputed or record.get("paths_digest") != recomputed:
        raise BrokerError(
            f"the file manifest for {component!r} does not match the digest the "
            "bundle index records for it"
        )


def exists_upstream(
    bundle: str, component: str, path: str, run: str | None = None
) -> bool:
    """Does this path exist in the upstream archive?

    The question the derivation step needs answered. A derived affected path that
    does not exist upstream is a bad derivation, and treating its absence from
    the compiled set as evidence would invert the meaning.
    """
    record = _bundle_entry(bundle, component)
    present = path in record["paths"] or any(
        candidate.endswith("/" + path) for candidate in record["paths"]
    )
    # Logged like any other read. This one decides a gate condition, so leaving it out
    # of the access log would make "every request is recorded" false about exactly the
    # requests a verdict rests on. `run` is optional because callers that only ask a
    # yes/no question during a test have no run to write to.
    _log(
        run,
        {
            "tool": "broker.exists",
            "component": component,
            "path": path,
            "result": "present" if present else "absent",
        },
    )
    return present


def read_source(
    bundle: str, dl_dir: str, component: str, path: str, run: str | None
) -> tuple[str, dict]:
    record = _bundle_entry(bundle, component)
    if _denied(path):
        _log(run, {"tool": "broker.source", "component": component, "path": path,
                   "result": "denied"})
        raise BrokerError(f"{path!r} is on the deny list and is never served")
    if not exists_upstream(bundle, component, path):
        _log(run, {"tool": "broker.source", "component": component, "path": path,
                   "result": "not_found"})
        raise BrokerError(
            f"{path!r} is not present in the upstream archive for {component!r}"
        )

    for source in record["sources"]:
        archive = pathlib.Path(dl_dir) / source["artefact"]
        if not archive.exists() or archive.name.lower().endswith(".zip"):
            continue
        # The digest the bundle recorded, checked before a byte is served. DL_DIR
        # is a live directory: an artefact can be re-fetched or replaced there
        # long after registration, and serving the replacement under the recorded
        # digest would put content in the evidence that the build never saw.
        # Refusing is the documented behaviour of this broker; it was not
        # implemented until the check below existed.
        actual = spdxio.sha256_file(archive)
        if actual != source["sha256"]:
            _log(run, {"tool": "broker.source", "component": component,
                       "path": path, "artefact": source["artefact"],
                       "artefact_sha256": actual, "result": "digest_mismatch"})
            raise BrokerError(
                f"{source['artefact']} in DL_DIR is not the artefact registered "
                f"for {component!r} ({actual} recorded as {source['sha256']}). "
                "A replaced archive is refused rather than substituted."
            )
        with tarfile.open(archive, "r:*") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                relative = (
                    member.name.split("/", 1)[-1] if "/" in member.name else member.name
                )
                if relative != path and not relative.endswith("/" + path):
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                raw = handle.read(MAX_READ_BYTES + 1)
                truncated = len(raw) > MAX_READ_BYTES
                meta = {
                    "tool": "broker.source",
                    "component": component,
                    "path": path,
                    "artefact": source["artefact"],
                    "artefact_sha256": source["sha256"],
                    "bytes": len(raw) - (1 if truncated else 0),
                    "truncated": truncated,
                    "result": "served",
                }
                _log(run, meta)
                return raw[:MAX_READ_BYTES].decode("utf-8", "replace"), meta

    _log(run, {"tool": "broker.source", "component": component, "path": path,
               "result": "unreadable"})
    raise BrokerError(f"{path!r} is listed for {component!r} but could not be read")


def list_paths(
    bundle: str, component: str, pattern: str, run: str | None = None
) -> dict:
    record = _bundle_entry(bundle, component)
    matched = [p for p in record["paths"] if fnmatch.fnmatch(p, pattern)]
    _log(
        run,
        {
            "tool": "broker.list",
            "component": component,
            "pattern": pattern,
            "matched": len(matched),
        },
    )
    return {
        "component": component,
        "path_count": len(record["paths"]),
        "matched": len(matched),
        "paths": matched[:500],
        # null means nobody captured them, which is not the same claim as an empty
        # configuration. Reported alongside so a caller cannot read one as the
        # other without ignoring a field.
        "recipe_vars": record.get("recipe_vars"),
        "recipe_vars_captured": record.get("recipe_vars") is not None,
    }


# --------------------------------------------------------------------------
# detail removed during normalisation
# --------------------------------------------------------------------------

def files(
    normalized: str | None,
    artefact: str,
    component: str,
    expected: str | None,
    run: str | None,
) -> dict:
    elements: set[str] = set()
    if normalized:
        document = spdxio.read_json(normalized)
        for entry in document["components"]:
            if entry["name"] == component:
                elements = set(entry["deferred"]["elements"])
                break
        if not elements:
            raise BrokerError(f"{component!r} is not in the normalised document")
        expected = expected or document.get("source", {}).get("sha256")

    digest = _verify_digest(artefact, expected)
    wanted = {spdxio.short_id(e) for e in elements} if elements else set()
    contained: list[str] = []
    names: dict[bytes, str] = {}
    matched_owner = False

    for element in spdxio.graph(artefact):
        kind = element.get("type")
        if kind == "software_File":
            spdx_id = element.get("spdxId")
            name = element.get("name")
            if spdx_id and name:
                names[spdxio.short_id(spdx_id)] = name
        elif kind == "Relationship" and element.get("relationshipType") == "contains":
            origin = element.get("from")
            if not origin:
                continue
            if wanted and spdxio.short_id(origin) not in wanted:
                continue
            if not wanted and spdxio.element_name(origin) != component:
                continue
            matched_owner = True
            contained.extend(element.get("to") or [])

    resolved = sorted(
        {names[spdxio.short_id(t)] for t in contained if spdxio.short_id(t) in names}
    )
    _log(
        run,
        {
            "tool": "broker.files",
            "component": component,
            "artefact_sha256": digest,
            "file_count": len(resolved),
            "result": "served" if matched_owner else "no_contains_relation",
        },
    )
    return {
        "component": component,
        "artefact": pathlib.Path(artefact).name,
        "artefact_sha256": digest,
        "owner_found": matched_owner,
        "file_count": len(resolved),
        "truncated": len(resolved) > MAX_FILES,
        "files": resolved[:MAX_FILES],
    }


def vex(
    artefact: str, component: str, cve: str | None, expected: str | None,
    run: str | None,
) -> dict:
    digest = _verify_digest(artefact, expected)
    statements: list[dict] = []
    for element in spdxio.graph(artefact):
        kind = element.get("type", "")
        if not kind.startswith("security_Vex"):
            continue
        if component not in [spdxio.element_name(t) for t in element.get("to") or []]:
            continue
        origin = element.get("from", "") or ""
        if cve and cve not in origin:
            continue
        statements.append(
            {
                "type": kind,
                "vulnerability": origin,
                "status_notes": element.get("security_statusNotes"),
                "justification": element.get("security_justificationType"),
                "action_statement": element.get("security_actionStatement"),
            }
        )
    statements.sort(key=lambda s: (s["vulnerability"], s["type"]))
    _log(
        run,
        {
            "tool": "broker.vex",
            "component": component,
            "cve": cve,
            "artefact_sha256": digest,
            "statement_count": len(statements),
            "result": "served",
        },
    )
    return {
        "component": component,
        "cve": cve,
        "artefact_sha256": digest,
        "statements": statements,
    }


def locate(artefacts: str) -> dict:
    pointers = spdxio.read_json(artefacts)
    for entry in pointers["artefacts"].values():
        entry["available_locally"] = pathlib.Path(entry["retrieval"]).exists()
    return pointers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("exists", "source", "list"):
        section = sub.add_parser(name)
        section.add_argument("--bundle", required=True)
        section.add_argument("--component", required=True)
        if name == "list":
            section.add_argument("--pattern", default="*")
        else:
            section.add_argument("--path", required=True)
        if name == "source":
            section.add_argument("--dl-dir", required=True)
            section.add_argument("--run")

    detail_files = sub.add_parser("files")
    detail_files.add_argument("--normalized")
    detail_files.add_argument("--artefact", required=True)
    detail_files.add_argument("--component", required=True)
    detail_files.add_argument("--expect-sha256")
    detail_files.add_argument("--run")

    detail_vex = sub.add_parser("vex")
    detail_vex.add_argument("--artefact", required=True)
    detail_vex.add_argument("--component", required=True)
    detail_vex.add_argument("--cve")
    detail_vex.add_argument("--expect-sha256")
    detail_vex.add_argument("--run")

    where = sub.add_parser("locate")
    where.add_argument("--artefacts", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "exists":
            print(
                json.dumps(
                    {
                        "component": args.component,
                        "path": args.path,
                        "exists_upstream": exists_upstream(
                            args.bundle, args.component, args.path
                        ),
                    },
                    indent=1,
                )
            )
        elif args.command == "list":
            print(
                json.dumps(
                    list_paths(args.bundle, args.component, args.pattern), indent=1
                )
            )
        elif args.command == "source":
            text, meta = read_source(
                args.bundle, args.dl_dir, args.component, args.path, args.run
            )
            print(json.dumps(meta, indent=1))
            print("---")
            print(text)
        elif args.command == "files":
            result = files(
                args.normalized, args.artefact, args.component,
                args.expect_sha256, args.run,
            )
            if not result["owner_found"]:
                print(
                    f"no contains relation for {args.component!r} in this "
                    "artefact; the component may hold no files, or the detail "
                    "may live in a different one",
                    file=sys.stderr,
                )
            print(json.dumps(result, indent=1, ensure_ascii=False))
        elif args.command == "vex":
            print(
                json.dumps(
                    vex(args.artefact, args.component, args.cve,
                        args.expect_sha256, args.run),
                    indent=1,
                    ensure_ascii=False,
                )
            )
        else:
            print(json.dumps(locate(args.artefacts), indent=1, ensure_ascii=False))
    except BrokerError as error:
        print(f"broker refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

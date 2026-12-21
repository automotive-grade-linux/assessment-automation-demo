# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Interpret and reconcile tool output: the deterministic half.

Two jobs, and separating them is the point.

``interpret`` reads what a scanner already said about how it reached a finding. Much
of what looks like interpretation is structured data nobody reads: Grype records the
matcher and the identifier it searched by. This runs first, and whatever it settles
never reaches a model.

``verify`` takes a reconciliation record from the Skill and re-reads every field it
cited, so a cause asserted without support does not survive. The claim is about
documents, and documents can be re-read - which is what makes the result trustworthy
without trusting the model.

``tally`` counts causes across a run. A false-positive rate says how much noise there
is; the cause breakdown says whether to fix an identifier, a scanner or the
normalisation.

Usage:
    python -m tools.aaa.reconcile interpret --scan grype.json --out interpreted.json
    python -m tools.aaa.reconcile verify --records reconciliations.json \
        --scan grype.json --normalized normalized.index.json --out verified.json
    python -m tools.aaa.reconcile tally --verified verified.json \
        --policy policy/triage-policy.yaml
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re

import yaml

from ..sbom import spdxio

SCHEMA = "aaa.reconciliation/1"

CAUSES = (
    "wildcard_cpe_collision",
    "identifier_absent_from_primary",
    "version_string_unparsed",
    "subpackage_duplication",
    "reason_class_not_honoured",
    "advisory_range_open_ended",
    "renamed_upstream_component",
    "different_advisory_source",
    "genuine_coverage_gap",
)

# Version shapes that defeat one parser or another. Not exhaustive; the point is
# that the check is mechanical where it can be.
UNPARSEABLE_MARKERS = ("+git", "AUTOINC", "+gitr", "snapshot", "~")


def _iter_matches(scan: dict):
    for match in scan.get("matches", []) or []:
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        yield match, vulnerability, artifact


def interpret(scan_path: str) -> dict:
    """Read what the scanner already recorded about each match.

    Nothing here is inference. Every field is one the tool emitted and that
    consumers routinely ignore.
    """
    scan = spdxio.read_json(scan_path)
    findings: list[dict] = []
    matchers: collections.Counter = collections.Counter()
    searched_by_kind: collections.Counter = collections.Counter()
    mechanical: collections.Counter = collections.Counter()

    for match, vulnerability, artifact in _iter_matches(scan):
        details = match.get("matchDetails") or []
        cpes: list[str] = []
        matcher_names: list[str] = []
        for detail in details:
            matcher = detail.get("matcher")
            if matcher:
                matcher_names.append(matcher)
                matchers[matcher] += 1
            searched = detail.get("searchedBy") or {}
            for value in searched.get("cpes", []) or []:
                cpes.append(value)
            if "cpes" in searched:
                searched_by_kind["cpe"] += 1
            if searched.get("package") or searched.get("purl"):
                searched_by_kind["package_or_purl"] += 1

        version = artifact.get("version") or ""
        wildcard = [
            cpe
            for cpe in cpes
            if len(cpe.split(":")) > 4
            and (cpe.split(":")[3] == "*" or cpe.split(":")[4] == "*")
        ]
        awkward = [marker for marker in UNPARSEABLE_MARKERS if marker in version]

        # Causes that need no model at all. Recorded here so they never reach
        # one.
        settled = None
        if wildcard:
            settled = "wildcard_cpe_collision"
        elif awkward:
            settled = "version_string_unparsed"
        if settled:
            mechanical[settled] += 1

        findings.append(
            {
                "cve": vulnerability.get("id"),
                "component": artifact.get("name"),
                "version": version,
                "matchers": sorted(set(matcher_names)),
                "searched_by_cpes": sorted(set(cpes)),
                "wildcard_cpes": sorted(set(wildcard)),
                "awkward_version_markers": awkward,
                "mechanically_settled_cause": settled,
            }
        )

    return {
        "schema": "aaa.interpretation/1",
        "source": pathlib.Path(scan_path).name,
        "findings": findings,
        "summary": {
            "matchers": dict(matchers.most_common()),
            "searched_by": dict(searched_by_kind),
            "mechanically_settled": dict(mechanical.most_common()),
            "needs_reconciliation": sum(
                1 for f in findings if not f["mechanically_settled_cause"]
            ),
            "note": "Findings with a mechanically settled cause never reach a "
            "model. What the tool recorded about its own matching answers the "
            "question.",
        },
    }


TOOL_CALL = re.compile(r'^([a-z_]+)\((.*)\)$')


def _call_args(text: str) -> list | None:
    """The arguments of a cited tool call, however the model quoted them."""
    if not text.strip():
        return []
    try:
        return json.loads("[" + text + "]")
    except json.JSONDecodeError:
        pass
    parts = []
    for part in text.split(","):
        # `bundle_exists(component="tar", path="src/list.c")` is how a model often
        # writes the call it made. Without dropping the keyword the value becomes
        # `component=tar` and the broker refuses a component nobody asked about.
        _, _, value = part.strip().partition("=") if "=" in part else ("", "", part)
        parts.append(value.strip().strip("\"'"))
    return parts if all(parts) else None


def _replay(root: str, replayer):
    """Re-run a cited tool call, or say why it cannot be re-run.

    A Skill working through scripts/skill_loop.py cites what it actually read -
    `bundle_exists("tar", "src/list.c")` - so a replayer that only knows document roots
    answers "unknown" to every one of those, and a correctly reasoned reconciliation
    fails on its citations. A broker call is deterministic and reads a frozen bundle, so
    re-running it
    proves the claim again rather than only proving that something was read; the replay
    is itself logged, which is the reason the log is worth having.
    """
    match = TOOL_CALL.match(root)
    if not match:
        return None, f"unknown document root {root!r}"
    if replayer is None:
        return None, (
            f"{root} is a tool call and this verification was given no way to re-run "
            "one; pass the evidence bundle and the frozen records"
        )
    name, raw = match.groups()
    args = _call_args(raw)
    if args is None:
        return None, f"{root}: the arguments could not be read"
    return replayer(name, args)


def _resolve(path: str, documents: dict, replayer=None):
    """Follow a citation's field path, e.g. secondary.matchDetails[0].matcher.

    Two kinds of root. A document the run froze, and a tool call the Skill made -
    `read_cve_record("CVE-...")`, `bundle_exists("tar", "...")` - which is re-run.
    """
    parts = path.replace("]", "").split(".")
    root = parts[0]
    # A tool call's arguments may contain dots, so the root is everything up to the
    # closing bracket rather than up to the first separator.
    if "(" in path:
        head, bracket, tail = path.partition(")")
        root = head + bracket
        parts = [root] + [part for part in tail.replace("]", "").split(".") if part]
    if root in documents:
        node = documents[root]
    else:
        node, error = _replay(root, replayer)
        if error:
            return None, error
    if node is None:
        return None, f"{root} resolved to nothing"
    for part in parts[1:]:
        if "[" in part:
            name, _, index = part.partition("[")
            node = (node or {}).get(name) if isinstance(node, dict) else None
            if not isinstance(node, list):
                return None, f"{path}: {name} is not a list"
            try:
                node = node[int(index)]
            except (ValueError, IndexError):
                return None, f"{path}: index {index} out of range"
        elif isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list):
            return None, f"{path}: {part} applied to a list"
        else:
            return None, f"{path}: cannot descend into {type(node).__name__}"
    return node, None


def replayer_for(bundle: str | None, records: str | None, run: str | None,
                 dl_dir: str | None = None):
    """Re-run the tools a Skill is allowed to have used, and nothing else.

    Same reach as scripts/skill_loop.py gives a Skill, so a citation to something
    outside it fails here rather than resolving. Deterministic: the bundle is frozen
    and digest-checked by the broker, the records are the pinned corpus. `run` is
    passed through so the re-read appears in the access log beside the original.
    """
    from . import broker

    def replay(name: str, args: list):
        try:
            if name == "read_cve_record":
                if not records:
                    return None, "no frozen CVE records were given to this verification"
                path = pathlib.Path(records) / f"{args[0]}.json"
                if not path.exists():
                    # The same envelope scripts/skill_loop.py hands the Skill, so the
                    # verification sees what the Skill saw. An absent record is a result
                    # it may cite: the pinned corpus is CVE List V5, so a scanner's GHSA
                    # has no record, and that is the evidence for
                    # `different_advisory_source`.
                    return {"error": f"{args[0]} is not in the frozen record set"}, None
                return {"record": json.loads(path.read_text())}, None
            if not bundle:
                return None, f"{name} needs the evidence bundle and none was given"
            if name == "bundle_exists":
                return broker.exists_upstream(bundle, args[0], args[1], run), None
            if name == "bundle_list":
                return broker.list_paths(bundle, args[0], args[1], run), None
            if name == "read_source":
                # In a Skill's reach, so a citation to it has to be re-readable. The
                # DL_DIR snapshot is not always on the machine doing the verification,
                # and saying so beats reporting the citation as unsupported.
                if not dl_dir:
                    return None, (
                        f"{name} can only be replayed where the DL_DIR snapshot is; "
                        "this verification was not given one"
                    )
                text, _ = broker.read_source(bundle, dl_dir, args[0], args[1], run)
                return {"content": text}, None
        except broker.BrokerError as refusal:
            return None, f"{name}: the broker refused the replay: {refusal}"
        except IndexError:
            return None, f"{name}: not enough arguments to re-run the call"
        return None, (
            f"{name} is not a tool a Skill may use, so a citation to it cannot be "
            "re-read"
        )

    return replay


def _records_from(payload: dict) -> list[dict]:
    """Read either shape a Skill's output arrives in, and refuse a third.

    A Skill answering per subject returns flat records, and scripts/skill_loop.py keys
    each one by its subject, so the output is {field: {id: value}}. This read
    `payload["reconciliations"]` only, found nothing, and reported "verified 0/0" -
    a check that passes because it never found what it was checking. Zero records out
    of a non-empty answer is a shape error, and it says so now.
    """
    if isinstance(payload.get("reconciliations"), list):
        return payload["reconciliations"]

    keyed = {
        field: value
        for field, value in payload.items()
        if isinstance(value, dict) and not field.startswith("_")
    }
    ids = sorted({key for value in keyed.values() for key in value})
    records = [
        {"cve": item, **{field: value.get(item) for field, value in keyed.items()}}
        for item in ids
    ]
    if not records and any(not k.startswith("_") for k in payload):
        raise SystemExit(
            "the output carries neither a `reconciliations` list nor fields keyed by "
            "subject, so there is nothing to verify. Reporting 0 of 0 here would be a "
            f"check that passed by not running. Fields present: {sorted(payload)}"
        )
    return records


def verify(records: list[dict], documents: dict, replayer=None) -> list[dict]:
    """Re-read every cited field. A cause without support does not survive."""
    verified: list[dict] = []
    for record in records:
        problems: list[str] = []
        cause = record.get("cause")
        if cause not in CAUSES:
            problems.append(
                f"cause {cause!r} is not in the vocabulary; a cause that cannot "
                "be counted cannot be acted on"
            )

        citations = record.get("citations") or []
        if not citations:
            problems.append("no citations; an uncited cause is an impression")

        checked: list[dict] = []
        for citation in citations:
            field = citation.get("field", "")
            claimed = citation.get("value")
            actual, error = _resolve(field, documents, replayer)
            if error:
                problems.append(error)
                checked.append({**citation, "verified": False, "reason": error})
                continue
            matches = str(actual) == str(claimed) or (
                isinstance(actual, list) and claimed in [str(v) for v in actual]
            )
            if not matches:
                problems.append(
                    f"{field}: cited {claimed!r} but the document says {actual!r}"
                )
            checked.append({**citation, "verified": matches, "actual": actual})

        if cause == "genuine_coverage_gap" and not record.get("ruled_out"):
            problems.append(
                "genuine_coverage_gap asserted without saying which other causes "
                "were ruled out; it is the residual category and carries the most "
                "weight"
            )

        verified.append(
            {
                "schema": SCHEMA,
                **record,
                "citations": checked,
                "verified": not problems,
                "problems": problems,
            }
        )
    return verified


def tally(verified: list[dict], policy: dict) -> dict:
    causes: collections.Counter = collections.Counter()
    rejected = 0
    routed: collections.Counter = collections.Counter()
    mapping = (policy.get("crosscheck") or {}).get("cause_routes", {})

    for record in verified:
        if not record.get("verified"):
            rejected += 1
            continue
        cause = record.get("cause")
        causes[cause] += 1
        target = mapping.get(cause)
        if target:
            routed[target] += 1

    return {
        "causes": dict(causes.most_common()),
        "rejected_for_unsupported_citations": rejected,
        "improvement_targets": dict(routed.most_common()),
        "note": "A false-positive rate says how much noise there is. This says "
        "where it comes from, which is what decides whether to fix an "
        "identifier, report a scanner bug, or change the normalisation.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    first = sub.add_parser("interpret")
    first.add_argument("--scan", required=True)
    first.add_argument("--out", required=True)

    second = sub.add_parser("verify")
    second.add_argument("--records", required=True)
    second.add_argument("--scan", required=True)
    second.add_argument("--normalized")
    second.add_argument("--advisory")
    second.add_argument(
        "--subjects", help="the subject list run-skill.sh recorded; citations to "
        "subject.* resolve against the entry for the record being verified",
    )
    second.add_argument("--context", help="the Skill's frozen context, for context.*")
    second.add_argument(
        "--evidence-bundle",
        help="without it a citation to a broker call cannot be re-run, and is "
        "reported as unverifiable rather than passed",
    )
    second.add_argument("--cve-records", help="the frozen record set, for replaying "
                                             "read_cve_record()")
    second.add_argument("--run", help="run directory, so a replayed read is logged")
    second.add_argument("--out", required=True)

    third = sub.add_parser("tally")
    third.add_argument("--verified", required=True)
    third.add_argument("--policy", default="policy/triage-policy.yaml")

    args = parser.parse_args(argv)

    if args.command == "interpret":
        result = interpret(args.scan)
        spdxio.write_json(args.out, result)
        print(json.dumps(result["summary"], indent=1, ensure_ascii=False))
        return 0

    if args.command == "verify":
        documents = {"secondary": spdxio.read_json(args.scan)}
        if args.normalized:
            documents["normalized"] = spdxio.read_json(args.normalized)
        if args.advisory:
            documents["advisory"] = spdxio.read_json(args.advisory)
        if args.context:
            documents["context"] = spdxio.read_json(args.context)
        subjects = {}
        if args.subjects:
            subjects = {
                item.get("cve"): item
                for item in spdxio.read_json(args.subjects).get("subjects", [])
            }
        records = spdxio.read_json(args.records)
        if isinstance(records, dict):
            records = _records_from(records)
        replay = replayer_for(args.evidence_bundle, args.cve_records, args.run)
        result = []
        for record in records:
            # `subject` is per record, so it cannot live in one shared document set.
            result.extend(
                verify(
                    [record],
                    {**documents, "subject": subjects.get(record.get("cve"))},
                    replay,
                )
            )
        spdxio.write_json(args.out, {"schema": SCHEMA, "reconciliations": result})
        good = sum(1 for r in result if r["verified"])
        print(f"verified {good}/{len(result)} reconciliations")
        for record in result:
            if not record["verified"]:
                print(f"  {record.get('cve')} {record.get('component')}:")
                for problem in record["problems"]:
                    print(f"    {problem}")
        return 0

    verified = spdxio.read_json(args.verified)
    policy = yaml.safe_load(pathlib.Path(args.policy).read_text())
    print(
        json.dumps(
            tally(verified.get("reconciliations", verified), policy),
            indent=1,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

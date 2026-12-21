# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Whether a not_affected verdict may stand.

One module, because there is one question, asked in two directions:

    verify   an upstream not_affected exists. Is it supported?
    propose  no verdict exists. Is there enough to make one?

Those need different conditions - verifying takes upstream's affected-file set on
trust because upstream must have had one to reach the verdict, while proposing our
own has to establish that the files exist upstream at all. One condition table
holds both, so the difference is stated rather than implied.

The behaviour everything else depends on: when a condition cannot be established,
the record goes to under_investigation, never to not_affected.

Upstream sanity-checks the source list for the Linux kernel and accepts it
unchecked everywhere else, which is why on a stock build a flat list of nine
fetched artefacts produced vulnerableCodeNotPresent for libpam.

Usage:
    python -m tools.aaa.gate verify --assessments A --compiled-index I --out O
    python -m tools.aaa.gate propose --assessments A --compiled-index I \
        --affected-files F --evidence-bundle B --out O
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib

import yaml

from ..sbom import spdxio
from . import broker, scope

# The conditions, defined once. Which subset applies depends on the direction.
CONDITIONS = {
    # The setting, not the outcome: oe-core's filter keeps every file when it cannot
    # read the debug-source list. `gate.index_sanity` is what asks whether the
    # resulting list is a compiled subset, and neither claim substitutes for the other.
    "gate.compiled_sources_enabled": "compiled sources were enabled for this "
    "specific component",
    "gate.index_sanity": "the index entry looks like a source tree for its "
    "component class",
    "gate.affected_files_known": "an affected-file set exists to compare against",
    "gate.affected_files_exist_upstream": "every affected path is present in the "
    "upstream archive",
    "gate.no_affected_file_in_index": "none of the affected files were compiled",
}

# Verifying an existing verdict asks one thing upstream does not: was the source list
# it compared against a compiled-sources list at all. Those two conditions are required,
# and they are what invariant 4 is about.
#
# The comparison itself is taken on trust. Where an affected-file set of our own exists
# it is re-done and can contradict upstream, which is the strongest result the gate
# produces. Where it does not, the record says the comparison was not re-done.
# Requiring it in both directions refuses 963 verdicts on the reference image, 955 of
# them linux-yocto, whose sources are a bare git mirror with no file tree to look a path
# up in: human review bought with no information.
VERIFY_REQUIRED = (
    "gate.compiled_sources_enabled",
    "gate.index_sanity",
)
# Added only when the comparison was actually re-done.
VERIFY_STRENGTHENING = (
    "gate.affected_files_exist_upstream",
    "gate.no_affected_file_in_index",
)
VERIFY_CONDITIONS = VERIFY_REQUIRED + VERIFY_STRENGTHENING

# Making our own. Every link in the chain has to be established, including that
# the paths exist at all: a wrongly derived filename is absent from the compiled
# set for the trivial reason that it is absent from everything.
PROPOSE_CONDITIONS = (
    "gate.compiled_sources_enabled",
    "gate.index_sanity",
    "gate.affected_files_known",
    "gate.affected_files_exist_upstream",
    "gate.no_affected_file_in_index",
)

# Reason classes whose verdict comes from comparing affected files against the
# compiled source list. Only these are verified here.
COMPILED_SOURCE_REASONS = frozenset({"not-applicable-config"})

# Dropped before the comparison. Upstream does not drop them, and the divergence is
# one-directional: these appear in nearly every source list, so we report
# `no_affected_files` and leave the record for a person rather than reaching a
# `not_affected` upstream would not have reached.
IGNORED_AFFECTED_NAMES = frozenset({"Makefile", "Kconfig"})

# What a gate result can be. Declared rather than left as literals so that
# docs/content/*/reference/vocabulary.md can be checked against it: a value nobody
# documented is a value a reader has to guess at.
GATE_RESULTS = ("pass", "fail", "incomplete", "not_applicable")

# Recorded on every verify result. False means the two required conditions held and
# upstream's own comparison was taken on trust, because no affected-file set could be
# compared, which is a different claim from having checked it, and a report has to be
# able to separate the two.
VERIFY_ANNOTATIONS = ("comparison_redone", "not_redone_because")


def _check(name: str, ok: bool | None, detail: str) -> dict:
    return {
        "id": name,
        "result": "pass" if ok else ("unknown" if ok is None else "fail"),
        "detail": detail,
    }


def _component_class(name: str) -> str:
    return "kernel" if name.startswith("linux-") else "generic"


def upstream_existence(
    bundle: str | None, component: str, paths: list[str], run: str | None = None
) -> tuple[bool, str]:
    """Do the affected paths exist in the upstream archive at all?

    A derived path that does not exist upstream is a bad derivation, and its absence
    from the compiled set means nothing. Without this check the pipeline reads our own
    mistake as proof that code was not compiled.

    Both directions use it: `verify` compares against a derivation of ours too, so the
    derivation can be wrong there in the same way.
    """
    if not bundle:
        return False, (
            "no evidence bundle supplied, so upstream existence of the affected "
            "paths could not be confirmed"
        )
    try:
        missing = [
            path
            for path in paths
            # `run` so the manifest lookups behind a gate condition land in the run's
            # access log. A condition decided from a read nobody recorded is a
            # condition an audit cannot re-derive.
            if not broker.exists_upstream(bundle, component, path, run)
        ]
    except broker.BrokerError as refusal:
        # Out of scope is a result, not a crash. The component is not in the bundle,
        # so existence cannot be confirmed, so no not_affected may stand: the same
        # conclusion as any other unconfirmable condition.
        return False, f"cannot confirm upstream existence: {refusal}"
    if missing:
        return False, (
            "affected path(s) absent from the upstream archive: "
            + ", ".join(missing[:3])
            + " - the derivation is wrong, not the compilation"
        )
    return True, f"all {len(paths)} affected paths exist in the upstream archive"


def sanity(entry: dict, component: str, policy: dict) -> tuple[bool, str]:
    rules = policy["index_sanity"]
    features = entry.get("features", {})
    paths = entry.get("paths", [])

    if _component_class(component) == "kernel":
        wanted = rules["kernel"]
        names = set(paths)
        if any(
            path in names or any(candidate.endswith(path) for candidate in names)
            for path in wanted["require_any_path"]
        ):
            return True, "kernel marker path present"
        if any(path.endswith(s) for s in wanted["require_any_suffix"] for path in paths):
            return True, "kernel module marker present"
        return False, "no kernel marker path in the index entry"

    generic = rules["generic"]
    if features.get("path_count", 0) < generic["min_path_count"]:
        return False, (
            f"only {features.get('path_count', 0)} paths, below "
            f"{generic['min_path_count']}"
        )
    if features.get("max_depth", 0) < generic["min_max_depth"]:
        return False, (
            f"max path depth {features.get('max_depth', 0)} - a flat list of "
            "fetched artefacts, not a source tree"
        )
    if features.get("compiled_extension_count", 0) < generic[
        "min_compiled_extension_count"
    ]:
        return False, "no compiled-language source files in the index entry"
    # A handful of source files among thousands of documents and test fixtures is
    # what a list looks like when the compiled sources have been filtered out of
    # it rather than into it. The reason for the value is beside it in the policy.
    ratio = features.get("compiled_extension_ratio", 0)
    if ratio < generic["min_compiled_extension_ratio"]:
        return False, (
            f"compiled-language files are {ratio:.2%} of the entry, below "
            f"{generic['min_compiled_extension_ratio']:.0%} - the compiled "
            "sources are missing from this list rather than absent from the build"
        )
    return True, "path count, depth and extension mix consistent with a source tree"


def _index_by_basename(paths: list[str]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = collections.defaultdict(list)
    for path in paths:
        if path.endswith("/"):
            continue
        base = path.rsplit("/", 1)[-1]
        if base:
            grouped[base].append(path)
    return grouped


def is_compiled(affected_path: str, by_basename: dict[str, list[str]]) -> bool:
    """Basename first, then require the relative path to be a suffix.

    Same file in a different tree position is not the same file.

    **This mirrors upstream's rule on purpose**, from
    ``sbom_cve_check/analysis/computed_vuln.py`` in v1.3.1::

        name = pathlib.Path(affected_file).name
        paths = compiled_files.get(name)
        p = f"/{affected_file}" if (affected_file[:1] != "/") else affected_file
        for path in paths:
            if f"/{path}".endswith(p):
                return None

    Verifying an upstream verdict means asking upstream's question, so a rule of our own
    would produce disagreements that say nothing about the verdict. If upstream changes
    this matching, this function changes with it. `tests/test_invariants.py` pins the two
    cases that tell this rule from an equality test.
    """
    candidates = by_basename.get(affected_path.rsplit("/", 1)[-1])
    if not candidates:
        return False
    needle = affected_path if affected_path.startswith("/") else f"/{affected_path}"
    return any(f"/{candidate}".endswith(needle) for candidate in candidates)


def evaluate_intersection(
    affected: list[str], entry: dict
) -> tuple[str, list[str], list[str]]:
    """Return (outcome, compiled_hits, considered).

    Makefile and Kconfig are dropped: they appear in nearly every source list, so
    excluding on their absence would be an artefact of the data rather than a
    finding.
    """
    considered = [
        path
        for path in affected
        if path.rsplit("/", 1)[-1] not in IGNORED_AFFECTED_NAMES
    ]
    if not considered:
        return "no_affected_files", [], []
    by_basename = _index_by_basename(entry.get("paths", []))
    hits = [path for path in considered if is_compiled(path, by_basename)]
    return ("present" if hits else "not_present"), hits, considered


def _sampled(run_id: str, cve: str, component: str, rate: float) -> bool:
    """Deterministic from the run id, so a sample cannot be reshuffled later."""
    if rate <= 0:
        return False
    key = f"{run_id}|{component}|{cve}".encode()
    draw = int.from_bytes(hashlib.blake2b(key, digest_size=8).digest(), "big")
    return (draw % 10_000) < rate * 10_000


# --------------------------------------------------------------------------
# verify: is upstream's not_affected supported?
# --------------------------------------------------------------------------

def verify_upstream(
    records: list[dict],
    index: dict,
    policy: dict,
    affected_files: dict[str, list[str]] | None,
    bundle: str | None = None,
    run: str | None = None,
    in_scope: str | None = None,
) -> list[dict]:
    components = index.get("components", {})
    affected_files = affected_files or {}
    rate = policy.get("sampling", {}).get("carried_over_review_rate", 0.0)
    in_scope = scope.resolve(policy, in_scope)

    for record in records:
        upstream = record["upstream"]
        if upstream.get("status") != "Ignored":
            continue
        # Verifying a verdict the run will not act on either way. On this build the
        # question never arises: the primary assessment states nothing about a native
        # component, and applying the scope here keeps that true if it ever does.
        if scope.excluded(record, in_scope):
            continue
        if upstream.get("reason_class") not in COMPILED_SOURCE_REASONS:
            continue
        if upstream.get("derived_by") != "tool":
            record["gate"] = {
                "result": "not_applicable",
                "reason": "verdict declared in the recipe, not computed; a human "
                "wrote it and a human owns it",
            }
            continue

        name = record["component"]["name"]
        entry = components.get(name)
        checks = []

        # Not knowing whether compiled sources were enabled is a failure, not an
        # unknown. The condition is "it was enabled", and treating absence as an
        # open question is the leniency that let three verdicts through upstream.
        enabled = (entry or {}).get("compiled_sources_enabled")
        checks.append(
            _check(
                "gate.compiled_sources_enabled",
                bool(enabled),
                f"enabled for {name}"
                if enabled
                else f"SPDX_INCLUDE_COMPILED_SOURCES was not recorded as enabled "
                f"for {name}",
            )
        )

        if entry is None:
            checks.append(
                _check("gate.index_sanity", False, "no index entry for this component")
            )
        else:
            ok, detail = sanity(entry, name, policy)
            checks.append(_check("gate.index_sanity", ok, detail))

        # Re-do upstream's comparison where we can. Where we cannot: no derived set,
        # or a component whose sources are a git mirror with no file tree, say so and
        # move on: the two required conditions above are what upstream never checked,
        # and they were checked.
        affected = affected_files.get(record["cve"])
        redone = False
        not_redone_reason = "no affected-file set was derived for this CVE"
        if affected and entry is not None:
            considered = [
                path
                for path in affected
                if path.rsplit("/", 1)[-1] not in IGNORED_AFFECTED_NAMES
            ]
            exists, exists_detail = upstream_existence(bundle, name, considered, run)
            if exists:
                outcome, hits, compared = evaluate_intersection(affected, entry)
                checks.append(
                    _check(
                        "gate.affected_files_exist_upstream", True, exists_detail
                    )
                )
                checks.append(
                    _check(
                        # "not_present" is the sentinel evaluate_intersection returns
                        # for "none of them were compiled"; "absent" is not one of its
                        # values, and comparing against it failed every verdict it was
                        # meant to confirm.
                        "gate.no_affected_file_in_index",
                        outcome == "not_present",
                        f"none of {len(compared)} affected paths were compiled"
                        if outcome == "not_present"
                        else "upstream said not affected and our own comparison "
                        f"finds {len(hits)} of its affected paths in the compiled "
                        f"set: {', '.join(sorted(hits)[:3])}",
                    )
                )
                redone = True
            else:
                not_redone_reason = exists_detail
        elif affected:
            not_redone_reason = "no compiled-sources index entry for this component"

        record["checks"].extend(checks)
        failed = [c["id"] for c in checks if c["result"] == "fail"]
        unknown = [c["id"] for c in checks if c["result"] == "unknown"]

        if failed:
            record["gate"] = {"result": "fail", "failed": failed,
                              "comparison_redone": redone}
            record["proposal"] = {
                "status": "under_investigation",
                "justification": None,
                "reason": "upstream not_affected rests on a source list that "
                "cannot be shown to be a compiled-sources list",
                "proposed_by": "tools/aaa/gate.py",
            }
        elif unknown:
            record["gate"] = {"result": "incomplete", "unknown": unknown,
                              "comparison_redone": redone}
        else:
            record["gate"] = {"result": "pass", "comparison_redone": redone}
            if not redone:
                # Accepted on the strength of the source list being real, with
                # upstream's comparison against it taken on trust. Recorded per record so
                # a report can say how much of the queue rests on that trust.
                record["gate"]["not_redone_because"] = not_redone_reason
            if _sampled(record["run_id"], record["cve"], name, rate):
                record["gate"]["sampled_for_review"] = True

    return records


# --------------------------------------------------------------------------
# propose: is there enough to make a not_affected?
# --------------------------------------------------------------------------

def propose_exclusion(
    records: list[dict],
    index: dict,
    policy: dict,
    affected_files: dict[str, list[str]],
    provenance: dict[str, str],
    bundle: str | None = None,
    run: str | None = None,
    in_scope: str | None = None,
) -> list[dict]:
    components = index.get("components", {})
    in_scope = scope.resolve(policy, in_scope)

    for record in records:
        if record["entry_state"] != "residual":
            continue
        # Outside the scope, and so outside every direction. A status is a judgement, and
        # `affected` on a build host tool would be one this run declined to make: it also
        # reaches the released VEX, where it is a claim about the product. The record keeps
        # its upstream status and its scope so nothing is deleted, and carries no proposal.
        if scope.excluded(record, in_scope):
            continue
        cve = record["cve"]
        name = record["component"]["name"]
        entry = components.get(name)
        affected = affected_files.get(cve)
        source = provenance.get(cve, "unknown")

        # A finding reached only by claiming the component is another distro's package
        # is a question about this build, not a statement about it. `affected` in the
        # released VEX on that basis would be as untrue as `not_affected`, and raising
        # it to under_investigation needs no approval
        # (docs/content/en/findings/identifiers.md#three-tiers).
        confidence = (record.get("crosscheck") or {}).get("evidence_confidence")
        if confidence == "lookup" and not record["upstream"].get("status"):
            record["checks"].append(
                _check(
                    "gate.match_confidence",
                    False,
                    "reached only by a distro lookup mapping, which carries that "
                    "distro's patch state and not this build's",
                )
            )
            record["proposal"] = {
                "status": "under_investigation",
                "reason": "the only route to this finding was a lookup identifier; "
                "confirm the component's identity before treating it as affected",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            }
            continue

        patch_files = (record.get("crosscheck") or {}).get("build_patch")
        if not affected:
            if patch_files:
                # The build applied a patch naming this CVE. Whether the fix is
                # complete is a judgement, so this is not `fixed`; but proposing
                # `affected` while holding that patch would report the opposite of the
                # evidence in hand.
                record["checks"].append(
                    _check(
                        "gate.build_patch_present",
                        True,
                        "this build applies " + ", ".join(sorted(patch_files)),
                    )
                )
                record["proposal"] = {
                    "status": "under_investigation",
                    "reason": "a patch in this build names this CVE ("
                    + ", ".join(sorted(patch_files))
                    + "); confirm the fix is complete rather than assuming either way",
                    "proposed_by": "tools/aaa/gate.py",
                    "requires_human": True,
                }
                continue
            record["proposal"] = {
                "status": "affected",
                "reason": "no affected-file set available for this CVE, from the "
                "record or from derivation",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            }
            continue

        if entry is None:
            record["checks"].append(
                _check(
                    "gate.index_sanity",
                    False,
                    "no compiled-sources index entry for this component",
                )
            )
            record["proposal"] = {
                "status": "affected",
                "reason": "cannot evaluate reachability without a source list",
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            }
            continue

        enabled = entry.get("compiled_sources_enabled")
        sane, sanity_detail = sanity(entry, name, policy)
        outcome, hits, considered = evaluate_intersection(affected, entry)

        exists, exists_detail = upstream_existence(bundle, name, considered, run)

        checks = [
            _check(
                "gate.compiled_sources_enabled",
                bool(enabled),
                f"compiled sources enabled for {name}: {bool(enabled)}",
            ),
            _check("gate.index_sanity", sane, sanity_detail),
            _check(
                "gate.affected_files_known",
                True,
                f"{len(considered)} affected files, source: {source}",
            ),
            _check("gate.affected_files_exist_upstream", exists, exists_detail),
            _check(
                "gate.no_affected_file_in_index",
                outcome == "not_present",
                "none of the affected files appear in the compiled set"
                if outcome == "not_present"
                else f"affected file(s) compiled: {', '.join(hits[:3])}",
            ),
        ]
        record["checks"].extend(checks)

        required = len(PROPOSE_CONDITIONS)
        confirmed = sum(1 for check in checks if check["result"] == "pass")

        if confirmed == required:
            record["proposal"] = {
                "status": "not_affected",
                "justification": "vulnerableCodeNotPresent",
                "evidence_score": {"confirmed": confirmed, "required": required},
                "evidence": [check["detail"] for check in checks],
                "affected_files_source": source,
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            }
        else:
            record["proposal"] = {
                "status": "affected" if outcome == "present" else "under_investigation",
                "justification": None,
                "evidence_score": {"confirmed": confirmed, "required": required},
                "reason": "; ".join(
                    check["detail"] for check in checks if check["result"] != "pass"
                ),
                "affected_files_source": source,
                "proposed_by": "tools/aaa/gate.py",
                "requires_human": True,
            }

    return records


def _load(path: str) -> list[dict]:
    return [
        json.loads(line)
        for line in pathlib.Path(path).read_text().splitlines()
        if line.strip()
    ]


def _write(path: str, records: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("verify", "propose"):
        section = sub.add_parser(name)
        section.add_argument("--assessments", required=True)
        section.add_argument("--compiled-index", required=True)
        section.add_argument("--policy", default="policy/triage-policy.yaml")
        scope.add_argument(section)
        section.add_argument("--out", required=True)
        section.add_argument(
            "--affected-files",
            required=(name == "propose"),
            help="{cve: [paths]}. For propose, tools/sbom/affected_merge.py output. For "
            "verify, the deterministic half only (affected-files.tools.json): a "
            "Skill's output must not be able to keep an upstream not_affected "
            "standing, because accepting one needs no approval",
        )
        section.add_argument(
            "--evidence-bundle",
            help="without it, upstream existence cannot be confirmed, and neither "
            "direction may let a not_affected stand",
        )
        section.add_argument(
            "--run",
            help="run directory to append bundle reads to (evidence-access.jsonl). "
            "Omitting it does not change a verdict, only whether the reads behind "
            "one were recorded",
        )

    args = parser.parse_args(argv)
    records = _load(args.assessments)
    index = spdxio.read_json(args.compiled_index)
    policy = yaml.safe_load(pathlib.Path(args.policy).read_text())

    if args.command == "verify":
        affected = (
            spdxio.read_json(args.affected_files) if args.affected_files else None
        )
        if isinstance(affected, dict):
            affected = affected.get("affected_files", affected)
        records = verify_upstream(
            records, index, policy, affected, args.evidence_bundle, args.run,
            args.triage_scope
        )
        _write(args.out, records)

        outcome: collections.Counter = collections.Counter()
        failing: collections.Counter = collections.Counter()
        for record in records:
            gate = record.get("gate")
            if not gate:
                continue
            outcome[gate["result"]] += 1
            if gate["result"] == "fail":
                failing[record["component"]["name"]] += 1
        print(json.dumps({"gate_outcomes": dict(outcome)}, indent=1))
        if failing:
            print("tool-derived not_affected that did not survive the gate:")
            for name, count in failing.most_common():
                print(f"  {count:5d}  {name}")
        return 0

    payload = spdxio.read_json(args.affected_files)
    records = propose_exclusion(
        records,
        index,
        policy,
        payload.get("affected_files", payload),
        payload.get("provenance", {}),
        args.evidence_bundle,
        args.run,
        args.triage_scope,
    )
    _write(args.out, records)
    tally: collections.Counter = collections.Counter()
    for record in records:
        if record["entry_state"] == "residual" and record.get("proposal"):
            tally[record["proposal"]["status"]] += 1
    print(json.dumps({"residual_proposals": dict(tally)}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

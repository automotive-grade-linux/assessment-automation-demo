# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Check a justification proposal before anyone reads it, and recount its score.

This is the Skill whose output argues toward `not_affected`, so it is the one whose
output most needs checking at the point of production. Nothing checked it: the note
`no output check implemented for 'justification-proposal'` was printed on every run,
and the answer "the overlay refuses an incomplete statement later" is true and not
enough - a reviewer reads the proposal, and a proposal that miscounts its own evidence
wastes the scarcest thing in the loop.

Four checks, all mechanical, all from `policy/evidence-requirements.yaml` rather than
restated here:

    asked about        a proposal for a CVE the run did not route here is out of
                       scope, and scope is the run's rather than the model's to widen
    human-decidable    `componentNotPresent` and `vulnerableCodeNotPresent` are
                       settled by tools/. A Skill proposing one is claiming a route it
                       does not own, whatever evidence it assembled
    known evidence ids an id the justification does not require cannot count toward
                       its score. Reported, never counted
    the score          recounted from the evidence rather than taken from the output.
                       Measured on the first real run: Opus 5 reported 1 of 4 for a
                       justification the policy scores out of 3, using ids the policy
                       does not list. Counting is ours to do

Three outcomes, not two. `accepted` is a proposal to read, `dropped` is an answer that
cannot be used, and `declined` is the Skill doing what it was told: "if none fits, say
none fits". Folding a refusal into `dropped` would report a model that followed the
instruction like one that made a word up, and throw away the reason it refused - which is
usually that the evidence is out of reach, and is the most useful half of the answer: it
names the surface to widen.

Nothing here writes a status or an overlay statement. It reports what a human is being
asked to approve and how far the evidence actually goes.

Usage:
    python -m tools.aaa.justification_proposals \\
        --output runs/<id>/skill-output.justification-proposal.json \\
        --subjects runs/<id>/skill-subjects.justification-proposal.json \\
        --policy policy/evidence-requirements.yaml \\
        --out runs/<id>/justification-proposals.json
"""

from __future__ import annotations

import argparse
import json
import pathlib

import yaml

from ..sbom import spdxio

SCHEMA = "aaa.justification-proposals/1"


# The Skill is told to say so when nothing fits: "Name the justification from the
# vocabulary. If none fits, say none fits." A refusal is therefore a correct answer, and
# counting it as an invented vocabulary term would report a model that behaved exactly as
# instructed the same way as one that made a word up. The set is closed because an
# unrecognised word has to stay a defect: `vulnerableCodeNotPresentish` is not a refusal.
DECLINED = frozenset({"none", "none fits", "no justification", "no justification fits"})


def _declined(named) -> bool:
    return named is None or (
        isinstance(named, str) and named.strip().lower().rstrip(".") in DECLINED
    )


def _per_cve(output: dict, field: str) -> dict:
    value = output.get(field)
    return value if isinstance(value, dict) else {}


def _replays(cited, replayer) -> bool:
    """Whether a cited call can be re-run. The citation shape is the one a Skill uses.

    `bundle_exists("openssl", "ssl/quic/quic_port.c")` - the same spelling
    tools/aaa/reconcile.py replays, so a Skill cites one way and both checks read it.
    """
    if not isinstance(cited, str) or not cited.strip():
        return False
    from . import reconcile

    match = reconcile.TOOL_CALL.match(cited.strip())
    if not match:
        return False
    name, raw = match.groups()
    args = reconcile._call_args(raw)
    if args is None:
        return False
    value, problem = replayer(name, args)
    return problem is None and value is not None


def semantics(policy: dict, name: str) -> dict:
    """How this evidence id may be settled. Absent means the ordinary case.

    Public because two callers need the same reading: this checker, and
    `tools/aaa/human_findings.py` when it folds a person's statements into the evidence
    set. Two copies would let one of them count an id the other refuses.
    """
    return (policy.get("evidence_ids") or {}).get(name) or {
        "satisfied_by": "brokered_read",
        "machine_may": "confirm",
    }


def _units_by_component(installed: dict | None) -> dict[str, list[str]]:
    """Which components the product starts, from the installed-file element.

    `init_unit_evidence` is `machine_may: contradict_only`, and this is the artefact that
    makes the contradiction checkable. A component that ships a service unit cannot claim
    its code is never reached, and the finding does not need a model to report it.

    The reverse does not hold and the policy says so: no unit naming a component is not
    evidence that nothing starts it, because a library runs inside whatever links it. So
    this only ever adds a contradiction, never a confirmation.
    """
    if not installed:
        return {}
    return {
        name: entry["service_units"]
        for name, entry in (installed.get("components") or {}).items()
        if entry.get("service_units")
    }


def check(output: dict, subjects: set[str], policy: dict, replayer=None,
          installed: dict | None = None, components: dict[str, str] | None = None) -> dict:
    justifications = policy["justifications"]
    proposals = _per_cve(output, "proposed_justification")
    evidence = _per_cve(output, "evidence")
    scores = _per_cve(output, "evidence_score")

    units = _units_by_component(installed)
    accepted: list[dict] = []
    dropped: list[dict] = []
    declined: list[dict] = []
    considered = _per_cve(output, "candidate_justifications_considered")
    owners = _per_cve(output, "missing_and_who_supplies_it") or _per_cve(
        output, "missing_evidence_and_owners"
    )

    for cve in sorted(proposals):
        named = proposals[cve]
        if cve not in subjects:
            dropped.append({"cve": cve, "why": "not routed to this Skill for this run"})
            continue
        if _declined(named):
            # What it looked at and what it could not get is the useful half: it names
            # the evidence surface to widen, which is an input to the next generation.
            declined.append(
                {
                    "cve": cve,
                    "component": (_per_cve(output, "component") or {}).get(cve),
                    "considered": considered.get(cve),
                    "missing_and_who_supplies_it": owners.get(cve),
                }
            )
            continue
        rule = justifications.get(named)
        if rule is None:
            dropped.append({"cve": cve, "why": f"{named!r} is not a justification in "
                                               "the standard vocabulary"})
            continue
        if rule.get("decidable_by") != "human":
            dropped.append(
                {
                    "cve": cve,
                    "why": f"{named!r} is decided by tools/ ({rule.get('decidable_by')}); "
                    "a Skill proposing it is claiming a route it does not own",
                }
            )
            continue

        required = list(rule.get("requires") or [])
        items = evidence.get(cve) or []
        confirmed, unconfirmed, unknown = [], [], []
        contradicting, uncited, human = [], [], []
        for item in items:
            if not isinstance(item, dict):
                unknown.append(item)
                continue
            name = item.get("id")
            if name not in required:
                unknown.append(name)
                continue
            rules = semantics(policy, name)
            if rules["satisfied_by"] == "human_statement":
                human.append(name)
            if item.get("confirmed") is not True:
                unconfirmed.append(name)
                continue
            if rules["machine_may"] == "contradict_only":
                # A confirmation here is a finding that the code *is* reached, and that
                # refuses the justification rather than supporting it. There is no
                # finding that supports it: showing something is never called cannot be
                # done from an image, so an absence would be the only way to "confirm"
                # it, and an absence is not evidence.
                contradicting.append(name)
                continue
            cited = item.get("cited") or item.get("citation")
            if replayer is not None and not _replays(cited, replayer):
                # Counted toward nothing rather than trusted. A confirmation whose call
                # cannot be re-run is a sentence, and this is the direction where a
                # sentence becomes a not_affected.
                uncited.append(name)
                continue
            confirmed.append(name)

        # The artefact's own contradiction, added whether or not the Skill noticed it. A
        # refusal needs no approval, so a deterministic finding may always take this
        # direction (invariant 3).
        component = (components or {}).get(cve) or (
            _per_cve(output, "component") or {}
        ).get(cve)
        from_artefact = []
        if "init_unit_evidence" in required and component in units:
            contradicting.append("init_unit_evidence")
            from_artefact.append(
                {"id": "init_unit_evidence", "service_units": units[component]}
            )

        recounted = {"confirmed": len(set(confirmed)), "required": len(required)}
        accepted.append(
            {
                "cve": cve,
                "component": component,
                "proposed_justification": named,
                "evidence_score": recounted,
                # Kept beside the recount rather than replaced by it: a Skill whose
                # own count differs is worth knowing about, and only a comparison
                # shows it.
                "evidence_score_as_stated": scores.get(cve),
                "score_disagrees": scores.get(cve) not in (None, recounted),
                "confirmed": sorted(set(confirmed)),
                "unconfirmed": sorted(set(unconfirmed)),
                "still_missing": sorted(set(required) - set(confirmed)),
                "evidence_ids_not_required_by_this_justification": sorted(
                    str(name) for name in unknown
                ),
                "contradicting_the_justification": sorted(set(contradicting)),
                # Which contradictions came from an artefact rather than from the Skill,
                # so a reviewer can see what was checked instead of reported.
                "contradicted_by_the_bundle": from_artefact,
                "confirmed_without_a_citation_that_replays": sorted(set(uncited)),
                "waiting_on_a_person": sorted(set(human) - set(contradicting)),
                # A proposal with a contradiction is not short of evidence; it is the
                # wrong justification, and saying "incomplete" would invite somebody to
                # go and complete it.
                "refused": bool(contradicting),
                "complete": bool(not contradicting) and set(required) <= set(confirmed),
                "decision_needed_from": _per_cve(output, "decision_needed_from").get(cve),
            }
        )

    body = {
        "schema": SCHEMA,
        "model": output.get("_model"),
        "accepted": accepted,
        # Three outcomes, not two. A refusal is what the Skill was told to give when
        # nothing fits, and reading it as a malformed answer hides both the correct
        # behaviour and the reason, which is usually that the evidence is out of reach.
        "declined": declined,
        "dropped": dropped,
        # A proposal whose evidence is complete is the only one that could become a
        # not_affected, and it still needs a human. Counted so a report can say how
        # many are actually ready rather than how many were produced.
        "complete": [item["cve"] for item in accepted if item["complete"]],
        "refused": [item["cve"] for item in accepted if item["refused"]],
        "partial": [
            item["cve"] for item in accepted
            if not item["complete"] and not item["refused"]
        ],
        "note": "Evidence completeness is not approval. tools/aaa/overlay.py drops a "
        "not_affected whose evidence falls short, and tools/aaa/finalize.py blocks one "
        "without a recorded approval.",
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


def _subjects(path: pathlib.Path) -> set[str]:
    """What the run asked about, from the record of what it asked.

    scripts/run-skill.sh writes that file from tools/aaa/route.py's decision, so which
    task routes here is stated in one place. This program never needs to know the task
    name - and must not, or the test that watches for a routed task appearing inside
    tools/ could not tell a checker from an implementation.
    """
    payload = json.loads(path.read_text())
    return {item["cve"] for item in payload.get("subjects", [])}


def _components_asked(path: pathlib.Path) -> dict[str, str]:
    """Which component each subject was about, from the same record.

    Read here rather than taken from the Skill's answer, which does not carry it on every
    output shape and would be a claim rather than a fact either way. The subject list is
    what the run asked, so it is what a check about the component has to key on.
    """
    payload = json.loads(path.read_text())
    return {
        item["cve"]: item["component"]
        for item in payload.get("subjects", [])
        if item.get("component")
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="the Skill's output")
    parser.add_argument(
        "--subjects", required=True,
        help="the subject list scripts/run-skill.sh recorded for this Skill",
    )
    parser.add_argument("--policy", default="policy/evidence-requirements.yaml")
    # To re-run a citation. Without them a confirmation is taken as written, which is
    # what "reported, never counted" was supposed to stop being.
    parser.add_argument("--bundle", default="")
    parser.add_argument("--records", default="")
    parser.add_argument("--dl-dir", default="")
    parser.add_argument("--run", default="")
    parser.add_argument(
        "--installed-files",
        default="",
        help="the bundle's installed-file element. With it, a component that ships a service "
             "unit contradicts init_unit_evidence without a model having to notice",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    replayer = None
    if args.bundle or args.records:
        from . import reconcile

        replayer = reconcile.replayer_for(
            args.bundle or None, args.records or None, args.run or None,
            args.dl_dir or None,
        )

    report = check(
        spdxio.read_json(args.output),
        _subjects(pathlib.Path(args.subjects)),
        yaml.safe_load(pathlib.Path(args.policy).read_text()),
        replayer,
        spdxio.read_json(args.installed_files) if args.installed_files else None,
        _components_asked(pathlib.Path(args.subjects)),
    )
    spdxio.write_json(args.out, report)

    print(
        f"justification proposals: {len(report['accepted'])} accepted "
        f"({len(report['complete'])} with complete evidence, "
        f"{len(report['partial'])} short), {len(report['refused'])} refused by a "
        f"contradiction, {len(report['declined'])} declined, "
        f"{len(report['dropped'])} dropped"
    )
    for item in report["accepted"]:
        if item["refused"]:
            state = "refused: " + ", ".join(item["contradicting_the_justification"])
        elif item["complete"]:
            state = "complete"
        else:
            state = "missing " + ", ".join(item["still_missing"])
        print(f"  {item['cve']:18} {item['proposed_justification']:42} {state}")
        if item["waiting_on_a_person"]:
            print(f"    a person supplies: {', '.join(item['waiting_on_a_person'])}")
        if item["confirmed_without_a_citation_that_replays"]:
            print(
                "    confirmed with no citation that re-runs: "
                + ", ".join(item["confirmed_without_a_citation_that_replays"])
            )
        if item["score_disagrees"]:
            print(
                f"    stated {item['evidence_score_as_stated']}, "
                f"recounted {item['evidence_score']}"
            )
    for item in report["declined"]:
        # The missing half is what a reviewer and the next generation both need: it names
        # the evidence the run could not reach.
        missing = item.get("missing_and_who_supplies_it")
        print(f"  declined {item['cve']}: no justification in the vocabulary fits")
        if missing:
            print(f"    missing: {json.dumps(missing, ensure_ascii=False)[:160]}")
    for item in report["dropped"]:
        print(f"  dropped {item['cve']}: {item['why']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

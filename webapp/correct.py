# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Turn a reviewer's disagreement into the programs that already route a correction.

Approving was the only act this application could record, so a reviewer who disagreed
with a proposal had nothing to do here but close the tab. On the GitHub surface that act
is a comment - `improve: <target>: <detail>` - and `.github/workflows/skill-update.yml`
routes it. The same programs in the same order run from here, for the same reason
`webapp/approve.py` calls the merge workflow's three: a repository reviews on one surface
or the other, and if each had its own idea of what a correction writes, one complaint
could reach two different artefacts.

    scripts/classify-improvement.sh "improve: <target>: <detail>"    routes, or refuses
      identifier_registry  ->  scripts/update-registry.sh "<detail>" "<by>"
      procedural_skill     ->  scripts/update-skill.sh procedural "<detail>" "<run>"
      reasoning_skill      ->  scripts/update-skill.sh reasoning "<detail>" "<run>"
      policy_threshold     ->  scripts/update-policy.sh "<detail>"
      upstream_cve_status  ->  nothing here. It leaves this repository
    scripts/skill-regression.sh <run> corpus/decisions.jsonl         the guard after

**No status is set and no verdict is edited.** A correction names what produced the wrong
verdict - the identifier registry, a Skill, a threshold - and the artefact it names gets a
new digest, which makes a new manifest and a new generation (invariant 7). That is why
there is no button here that writes `affected` on a record: raising the stated risk is
what the gate already does without asking anybody, and the reviewer's job is to correct
the input that produced the proposal, not the output.

One step of the workflow is deliberately absent: `scripts/open-skill-pr.sh`. A pull
request is how the GitHub surface gets a second pair of eyes on the correction itself, and
this application is the alternative to that surface rather than a client of it. Here the
change lands in the working tree, `git diff` is the review, and the tools record who asked
and when inside the file they write.

Exit status 2 from `update-skill.sh` is an outcome, not a failure. `tools/aaa/
skill_improvement.py` records the complaint, the digest of the instructions as they stand
and the evidence to argue from, and applies nothing, because rewriting instructions in
prose is inference rather than substitution. A page that painted that red would be telling
a reviewer their correction was lost.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

from . import data, i18n

CORPUS = "corpus/decisions.jsonl"

# The one target that is answered by leaving. A judgement that does not depend on the
# product belongs in the recipe as a CVE_STATUS entry, after which it stops appearing in
# every future delta - ours and every other Yocto user's.
LEAVES_THE_REPOSITORY = "upstream_cve_status"

# What the detail has to say, per target. These are the conventions the scripts document
# and parse; shown to a reviewer because a form that accepted free prose would produce the
# refusal `classify-improvement.sh` exists to give.
CONVENTIONS = {
    "identifier_registry": "<component> <identifier|unresolved> <evidence-ids|note> [use]",
    "procedural_skill": "<skill-name> <what went wrong>",
    "reasoning_skill": "<skill-name> <what went wrong>",
    "policy_threshold": "<file> <dotted.key> <value>",
    LEAVES_THE_REPOSITORY: "<what the recipe should say>",
}


def targets() -> list[str]:
    """Where a correction may be routed, in the policy's order.

    Read from `policy/triage-policy.yaml` rather than listed here, because a target this
    page offered and the classifier rejected would be a dead control, and the recurrence
    measurement is about which target a correction went to.
    """
    return data.improvement_targets()


def _steps(run: pathlib.Path, target: str, detail: str, by: str) -> list[list[str]]:
    comment = f"improve: {target}: {detail}"
    steps = [["./scripts/classify-improvement.sh", comment]]
    if target == "identifier_registry":
        steps.append(["./scripts/update-registry.sh", detail, by])
    elif target in ("procedural_skill", "reasoning_skill"):
        family = target.removesuffix("_skill")
        steps.append(["./scripts/update-skill.sh", family, detail, str(run)])
    elif target == "policy_threshold":
        steps.append(["./scripts/update-policy.sh", detail])
    if len(steps) > 1:
        # The same guard the workflow runs after applying: whether a correction changed a
        # decision a human already made is testable, and whether a Skill got smarter is not.
        steps.append(["./scripts/skill-regression.sh", str(run), CORPUS])
    return steps


def refusal(current: data.Run, target: str, detail: str, by: str):
    """Why this correction must not be routed, or None.

    The grammar of a correction belongs to `classify-improvement.sh` and is left to it: a
    second parser here would be a second convention. What is checked first is what the
    page is responsible for - a named person, a target the policy knows, and something to
    route at all - because each of those would otherwise reach a program that defaults it
    or fails on it after part of the work is done.
    """
    if not by.strip():
        return i18n.t(
            "Nobody is named as the reviewer. A correction is a human act: "
            "scripts/update-registry.sh would record it as `unknown`, and an "
            "unattributable input is worse than none."
        )
    if target not in targets():
        return i18n.t(
            "{target} is not one of the improvement targets "
            "policy/triage-policy.yaml lists: {known}."
        ).format(target=target or i18n.t("(nothing)"), known=", ".join(targets()))
    if not detail.strip():
        return i18n.t(
            "A correction has to say what to change. The convention for {target} is "
            "{convention}."
        ).format(target=target, convention=CONVENTIONS.get(target, ""))
    return None


def route(current: data.Run, target: str, detail: str, by: str) -> dict:
    """Check, then run the programs. Stops at the first status that is not 0 or 2.

    Three outcomes, kept apart because they need different work from a reviewer.
    `routed` says the complaint reached a target. `applied` says an artefact changed, and
    it is false both when the target records a request for a human to act on and when the
    correction belongs upstream. Collapsing them into one boolean would make "recorded,
    and now a Skill needs rewriting by hand" read as either done or broken.
    """
    why = refusal(current, target, detail, by)
    if why:
        return {"routed": False, "applied": False, "why": why, "steps": []}

    results = []
    for command in _steps(current.path, target, detail, by):
        completed = subprocess.run(
            command, cwd=data.REPO, capture_output=True, text=True
        )
        results.append(
            {
                "command": " ".join(command),
                "status": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        )
        if completed.returncode == 0:
            continue
        if completed.returncode == 2:
            # Recorded and not applied, which is what this status means everywhere in this
            # repository. The rest of the sequence still runs: the request is a file in the
            # run, and the regression guard reads the run.
            continue
        return {
            "routed": len(results) > 1,
            "applied": False,
            "why": i18n.t("{command} exited {status}; nothing after it ran").format(
                command=" ".join(command), status=completed.returncode
            ),
            "steps": results,
        }

    applied = target != LEAVES_THE_REPOSITORY and all(
        step["status"] == 0 for step in results
    )
    return {"routed": True, "applied": applied, "why": None, "steps": results}

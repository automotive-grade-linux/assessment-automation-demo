# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Turn a reviewer's click into the three programs that already do this.

The write path is not implemented here. It is three existing programs, in this
order, and this module's whole job is to check what a page claimed before running
them and to report what they said afterwards:

    python -m tools.aaa.record_approval --run <run> --approved-by <who>
    python -m tools.aaa.regress record --assessments <run>/approved.jsonl \
        --corpus corpus/decisions.jsonl
    ./scripts/register-vex.sh <run> <who>

The same three, in the same order, as `.github/workflows/review-merge.yml`. That
is the point of calling them: one surface or the other reviews a repository, and if
each had its own idea of what an approval writes, one generation could end up with
two answers. `tools/aaa/record_approval.py` sits outside the workflow so both callers
share the rule rather than agreeing by coincidence.

Nothing here rewrites an artefact. An approval is new files - `approved.jsonl`,
a line in the decision corpus, a generation directory under the registry - which is
invariant 7: corrections are inputs, never edits.

Four refusals, each before any program runs:

*no approver*. `--approved-by` has no default in either program it reaches, because
approval is a human act and a shell login is not one.

*the generation is already approved*. `scripts/register-vex.sh` refuses a second,
different approval, so this is not the safety net - it is saying so instead of
offering a button that would fail. Both surfaces writing one generation is the
either/or this application exists on one side of.

*a statement whose evidence falls short*. `tools/aaa/overlay.py` drops such a
statement at write time, so it is not in the document and there is nothing to
approve; an interface that took the click anyway would tell a reviewer they had
approved something the document omits. The wording shown is the writer's own.

*a page that is not showing the delta*. What a reviewer approves is what the delta
carries, and `tools/aaa/record_approval.py` reads it from there. If the pairs the
page submitted are not that set, the run has moved underneath the page.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

from . import data, i18n

CORPUS = "corpus/decisions.jsonl"


def _steps(run: pathlib.Path, approved_by: str) -> list[list[str]]:
    return [
        [
            sys.executable,
            "-m",
            "tools.aaa.record_approval",
            "--run",
            str(run),
            "--approved-by",
            approved_by,
        ],
        [
            sys.executable,
            "-m",
            "tools.aaa.regress",
            "record",
            "--assessments",
            str(run / "approved.jsonl"),
            "--corpus",
            CORPUS,
        ],
        ["./scripts/register-vex.sh", str(run), approved_by],
    ]


def refusal(current: data.Run, approved_by: str, claimed: set[tuple[str, str]]):
    """Why this approval must not be offered, or None.

    The reason is this application's own sentence, so it is translated. The one place
    a refusal quotes somebody else - `overlay.py`'s wording for dropping a statement -
    stays in that program's words, because it is what the writer will say at write
    time and a paraphrase would be a different claim.
    """
    if not approved_by.strip():
        return i18n.t(
            "Nobody is named as the approver. Neither tools/aaa/record_approval.py nor "
            "scripts/register-vex.sh has a default for it."
        )

    already = current.approval
    if already:
        return i18n.t(
            "generation {generation} of {build} was already approved by {who} at "
            "{when}, and an approved generation is immutable (invariant 7). A better "
            "derivation reaches the registry as the next generation. If that approval "
            "came from the GitHub review path, this repository is using that surface."
        ).format(
            generation=already["generation"],
            build=already["build_id"],
            who=already["approved_by"],
            when=already["approved_at"],
        )

    short = []
    for key in sorted(claimed):
        rejected = current.rejected_not_affected.get(key)
        if rejected:
            short.append(f"{rejected['cve']} on {rejected['component']}: "
                         f"{rejected['why']}")
    if short:
        return (
            i18n.t(
                "tools/aaa/overlay.py drops these statements at write time, so they "
                "are not in the document and there is nothing here to approve:"
            )
            + "\n  "
            + "\n  ".join(short)
        )

    expected = current.delta_keys
    if claimed != expected:
        missing = sorted(expected - claimed)
        extra = sorted(claimed - expected)
        return i18n.t(
            "the statements on the page are not the ones this generation's delta "
            "carries, so the run has moved underneath it. In the delta and not on the "
            "page: {missing}. On the page and not in the delta: {extra}. Reload before "
            "approving."
        ).format(
            missing=missing or i18n.t("none"), extra=extra or i18n.t("none")
        )
    return None


def approve(current: data.Run, approved_by: str, claimed: set[tuple[str, str]]) -> dict:
    """Check, then run the three programs. Stops at the first non-zero status."""
    why = refusal(current, approved_by, claimed)
    if why:
        return {"approved": False, "why": why, "steps": []}

    # The environment is inherited, which is how AAA_REGISTRY reaches
    # scripts/register-vex.sh: the application reads one registry and the approval
    # has to land in that one.
    results = []
    for command in _steps(current.path, approved_by):
        completed = subprocess.run(
            command,
            cwd=data.REPO,
            capture_output=True,
            text=True,
        )
        results.append(
            {
                "command": " ".join(command),
                "status": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        )
        if completed.returncode != 0:
            return {
                "approved": False,
                "why": i18n.t(
                    "{command} exited {status}; nothing after it ran"
                ).format(command=" ".join(command), status=completed.returncode),
                "steps": results,
            }
    return {"approved": True, "why": None, "steps": results}

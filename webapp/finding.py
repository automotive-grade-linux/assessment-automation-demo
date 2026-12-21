# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Record what a reviewer established, through the program that owns the rules.

Two of the three justifications policy marks `decidable_by: human` need statements no
machine can make - whether anything the product starts reaches the code, whether the
product's own boundary puts the vulnerability out of reach. The pages listed those as
things a person had to establish and offered no way to say they had. This is that way.

The write path is one existing program:

    python -m tools.aaa.record_finding --component <c> --cve <cve> \\
        --evidence-id <id> --for-justification <j> --confirmed true|false \\
        --statement <what was established> --looked-at <where they looked> --by <who>

Its four refusals are the rules, so they are not restated here: an evidence id the claim
does not require, a justification `tools/` decides, an id satisfied by a read rather than
a statement, and an unsigned statement. What this module checks first is only what a page
is responsible for - a person named, something stated, and a pair the policy offers -
because a control that cannot work should not be drawn.

**Nothing moves on this page.** A finding is an input: the manifest pins
`corpus/findings/`, so recording one changes the next generation's manifest digest and the
proposal is re-derived there (invariant 7). The page says so rather than showing a status
that changed, because no status changed.
"""

from __future__ import annotations

import subprocess
import sys

from . import data, i18n


def pairs() -> list[tuple[str, str]]:
    """The (justification, evidence id) pairs a person may state, from policy."""
    return data.human_statement_pairs()


def refusal(justification: str, evidence_id: str, statement: str, by: str):
    """Why this finding must not be offered to the program, or None."""
    if not by.strip():
        return i18n.t(
            "Nobody is named. A statement nobody signed is not a human statement, and "
            "tools/aaa/record_finding.py has no default for it."
        )
    if not statement.strip():
        return i18n.t(
            "There is no statement. What was established is the evidence; a tick with no "
            "words behind it is what an Evidence Score must not count."
        )
    if (justification, evidence_id) not in pairs():
        return i18n.t(
            "{evidence_id} is not a statement policy accepts for {justification}. A "
            "justification tools/ decides, or an evidence id satisfied by a read, cannot "
            "be settled by a sentence."
        ).format(evidence_id=evidence_id or i18n.t("(nothing)"),
                 justification=justification or i18n.t("(nothing)"))
    return None


def record(current: data.Run, component: str, cve: str, justification: str,
           evidence_id: str, confirmed: bool, statement: str, looked_at: str,
           by: str) -> dict:
    """Check, then run the program. One step, and it writes one file."""
    why = refusal(justification, evidence_id, statement, by)
    if why:
        return {"recorded": False, "why": why, "steps": []}

    command = [
        sys.executable, "-m", "tools.aaa.record_finding",
        "--component", component,
        "--cve", cve,
        "--evidence-id", evidence_id,
        "--for-justification", justification,
        "--confirmed", "true" if confirmed else "false",
        "--statement", statement,
        "--looked-at", looked_at,
        "--by", by,
        # What it was established against, so a later build that changed the answer is
        # visible rather than assumed. The run knows both.
        "--build-id", current.build_id or "",
        "--registration-digest",
        (current.registration or {}).get("registration_digest") or "",
    ]
    completed = subprocess.run(command, cwd=data.REPO, capture_output=True, text=True)
    step = {
        "command": " ".join(command[2:]),
        "status": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    if completed.returncode != 0:
        return {
            "recorded": False,
            "why": i18n.t("tools/aaa/record_finding.py refused it, in its own words."),
            "steps": [step],
        }
    return {"recorded": True, "why": None, "steps": [step]}

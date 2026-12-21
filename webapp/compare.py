# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Name the two documents worth comparing, and let `tools/sbom/compare.py` compare them.

The comparison is not implemented here and must not be. `tools/sbom/compare.py`
already streams a graph rather than loading it, compares per element id rather than
by position, prints the fields it set aside on every run, and answers with an exit
status a caller can read. What this module adds is which pairs a reviewer actually
wants compared, because "compare two documents" is a function and "is what I am
about to approve the artefact that was frozen" is a question.

Three pairs, and the third only exists when the build has another generation:

*the document against its registered copy*. The reviewer's question. These have to be
identical: `registry/builds/<id>/normalized.spdx.json` is what `registration_digest`
attests, and the run's copy is what the overlay and the OpenVEX document were derived
from. A difference here means the approval would cite a freeze it was not assessed
against.

*the index against its registered copy*. Expected to differ, and the page says so
before showing the result. The run applies the identifier registry to the registered
index, so the run's copy carries the identifiers the products were resolved against
and the registry's carries what the build knew - `tools/aaa/register_vex.py` relies
on exactly that distinction. A comparison that reported "differs" without the reason
would read as a defect.

*this generation's overlay against another generation's*. What triage changed while
the build stood still, which is the two-clocks question: our side can advance while
the primary assessment stays put.

Exit status is read, not guessed at: 0 equivalent, 1 differs with the differences on
stdout, 3 an input could not be read. Anything else is reported as itself rather than
folded into one of the three.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

from . import data, i18n

EQUIVALENT, DIFFERS, UNREADABLE = 0, 1, 3

# The three answers `tools/sbom/compare.py` gives, in this application's words. The
# program's own stdout is shown beside them untranslated, because that is the artefact
# side of the page.
VERDICTS = {
    EQUIVALENT: "equivalent, once the ignored fields are set aside",
    DIFFERS: "they differ, and the differences are named below",
    UNREADABLE: "an input could not be read, or is not JSON",
}


def pairs(current: data.Run) -> dict[str, dict]:
    """The comparisons this run can offer, keyed by the name a URL carries."""
    out: dict[str, dict] = {}

    for name, artefact, expectation in (
        (
            "spdx-vs-registered",
            "normalized.spdx.json",
            "These have to be identical. <code>registration_digest</code> attests the "
            "registered copy, and the overlay and the OpenVEX document were derived "
            "from the run's. A difference means an approval would cite a freeze it was "
            "not assessed against.",
        ),
        (
            "index-vs-registered",
            "normalized.index.json",
            "These differ where the identifier registry applied. The run applies it to "
            "the registered index, so the run's copy carries the identifiers the "
            "products were resolved against and the registry's carries what the build "
            "knew. Read the difference list against the "
            "<code>registry_application</code> block.",
        ),
    ):
        registered = current.registry_artefact(artefact)
        run_side = current.path / artefact
        if registered and run_side.exists():
            out[name] = {
                "question": i18n.t(
                    "Is this run's <code>{artefact}</code> the artefact registered "
                    "for build <code>{build}</code>?"
                ).format(artefact=artefact, build=current.build_id),
                "left": run_side,
                "right": registered,
                "left_label": f"runs/{current.run_id}/{artefact}",
                "right_label": f"registry/builds/{current.build_id}/{artefact}",
                "expectation": i18n.t(expectation),
            }

    for other in current.sibling_runs():
        left = current.path / "overlay.json"
        right = data.runs_dir() / other / "overlay.json"
        if left.exists() and right.exists():
            out[f"overlay-vs-{other}"] = {
                "question": i18n.t(
                    "What did triage change between this run and <code>{other}</code>?"
                ).format(other=other),
                "left": left,
                "right": right,
                "left_label": f"runs/{current.run_id}/overlay.json",
                "right_label": f"runs/{other}/overlay.json",
                "expectation": i18n.t(
                    "Two generations of one build. A difference is our side advancing "
                    "while the build stands still, which is what the delta measures."
                ),
            }
    return out


def run_comparison(left: pathlib.Path, right: pathlib.Path) -> dict:
    """Shell `tools.sbom.compare` and report what it said."""
    command = [sys.executable, "-m", "tools.sbom.compare", str(left), str(right)]
    completed = subprocess.run(
        command, cwd=data.REPO, capture_output=True, text=True
    )
    verdict = VERDICTS.get(completed.returncode)
    return {
        "command": " ".join(command),
        "status": completed.returncode,
        "verdict": i18n.t(verdict)
        if verdict
        else i18n.t(
            "tools/sbom/compare.py exited {status}, which is not one of its three "
            "answers"
        ).format(status=completed.returncode),
        "equivalent": completed.returncode == EQUIVALENT,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }

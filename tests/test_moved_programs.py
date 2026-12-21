# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The programs a script would otherwise carry as a heredoc, checked where they live.

A heredoc has no caller a test can reach, which is why each of these is a module under
`tools/`. One check each, on the behaviour a rewrite would drop without failing anything.
"""

from __future__ import annotations

import json
import pathlib

from tools.aaa import pinned_inputs, policy_edit, skill_improvement, skill_request


def test_policy_edit_touches_one_line_and_refuses_to_invent_a_key(tmp_path):
    """The reasons for a threshold are the comments beside it, so the edit is textual.
    A leaf name that appears under two parents must not be matched by name alone."""
    target = tmp_path / "triage-policy.yaml"
    target.write_text(
        "thresholds:\n"
        "  escalate_above: 7.0  # raised after gen2 swamped the queue\n"
        "reporting:\n"
        "  escalate_above: 1.0\n"
    )

    assert policy_edit.main(
        ["--file", str(target), "--key", "thresholds.escalate_above", "--value", "8.5"]
    ) == 0
    text = target.read_text()
    assert "escalate_above: 8.5  # raised after gen2 swamped the queue" in text
    # The same leaf under another parent is a different setting.
    assert "  escalate_above: 1.0" in text

    # Creating a key silently would let a typo become a setting nothing reads.
    assert policy_edit.main(
        ["--file", str(target), "--key", "thresholds.escalate_abov", "--value", "9"]
    ) == 1


def test_skill_request_asks_only_about_what_routing_sent_it(capsys, tmp_path):
    """A subject the run did not ask about is a model choosing its own escalation, and
    the subject list is what the output checks compare against."""
    (tmp_path / "manifest.json").write_text("{}")
    (tmp_path / "context.json").write_text("{}")
    (tmp_path / "instructions.md").write_text("propose a justification")
    (tmp_path / "routed.jsonl").write_text(
        json.dumps(
            {
                "cve": "CVE-2026-1",
                "component": {"name": "mc"},
                "routing": {"tasks": ["propose_justification"], "why": ["residual"]},
            }
        )
        + "\n"
        + json.dumps(
            {
                "cve": "CVE-2026-2",
                "component": {"name": "mc"},
                "routing": {"tasks": ["reconcile_conflict"], "why": ["conflict"]},
            }
        )
        + "\n"
    )

    assert skill_request.main(
        [
            "--skill", "justification-proposal",
            "--run", str(tmp_path),
            "--skill-file", str(tmp_path / "instructions.md"),
            "--context", str(tmp_path / "context.json"),
        ]
    ) == 0
    request = json.loads(capsys.readouterr().out)
    assert [s["cve"] for s in request["subjects"]] == ["CVE-2026-1"]
    # Recorded beside the answer, because it is provenance.
    recorded = json.loads(
        (tmp_path / "skill-subjects.justification-proposal.json").read_text()
    )
    assert recorded["available"] == 1
    assert recorded["source"] == "routed.jsonl"


def test_pinned_inputs_gives_each_artefact_its_role_name(tmp_path):
    """The registry keeps upstream's name, which is what a report cites; the run gets
    the role name the loop reads. A real registration failed on a missing cve-yocto.json
    because only the fixture bridged the two."""
    source, run = tmp_path / "entry", tmp_path / "run"
    source.mkdir()
    run.mkdir()
    (source / "core-image.rootfs.vex.json").write_text("{}")
    (source / "core-image.rootfs.spdx.json").write_text("{}")
    (source / "extraction.json").write_text(
        json.dumps(
            {
                "artefacts": {
                    "core-image.rootfs.vex.json": {"travels": True},
                    # Registered by digest only: too large to travel.
                    "core-image.rootfs.spdx.json": {"travels": False},
                }
            }
        )
    )

    assert pinned_inputs.main(["copy", "--source", str(source), "--run", str(run)]) == 0
    assert (run / "recipe.vex.json").exists()
    assert (run / "core-image.rootfs.vex.json").exists()
    assert not (run / "image.spdx.json").exists()


def test_skill_improvement_records_the_request_and_applies_nothing(tmp_path):
    """Exit 2, because rewriting instructions is inference. Zero would read as 'the
    correction is in', and open-skill-pr.sh would fail on an empty commit instead."""
    skill_file = tmp_path / "SKILL.md"
    skill_file.write_text("ask about one component at a time\n")
    out = tmp_path / "request.json"

    assert skill_improvement.main(
        [
            "--skill", "identity-resolution",
            "--skill-file", str(skill_file),
            "--complaint", "cited a component the run never asked about",
            "--out", str(out),
        ]
    ) == 2
    request = json.loads(out.read_text())
    assert request["current_instructions_sha"].startswith("sha256:")
    assert skill_file.read_text() == "ask about one component at a time\n"
    assert pathlib.Path(request["skill_file"]) == skill_file

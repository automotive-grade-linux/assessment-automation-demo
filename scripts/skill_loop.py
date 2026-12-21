#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""The harness a Skill actually needs: one subject at a time, reading through the broker.

A Skill's instructions tell it to do two things a single request cannot.
`advisory-prose-extraction` says "read the advisory description in the frozen
record" and then "check each candidate with `broker exists`". Hand the model a context
of paths and digests and ask for the answer, and an honest model returns nothing -
which is indistinguishable from "nothing survived", the expected answer for most
records. A harness that cannot fail looks like one that works.

So this is a tool loop, and the tools are the reach invariant 5 defines and nothing
else: the frozen CVE record, and the evidence bundle through `tools/aaa/broker.py`. Every
broker call is made with the run directory, so it lands in `evidence-access.jsonl` -
which is what makes a Skill's citation checkable rather than merely plausible. A
context stuffed with file contents would have been cheaper and would have made that
log empty.

One subject, one conversation. No history between subjects, so the answer for one
record cannot depend on which records came before it, and a re-run processes them in
the same order. Subjects come from a deterministic tool - the unresolved list in
`affected-files.tools.json`, the queue in `identity-subjects.json` - because deciding
what to ask about is not a judgement.

The transport is injected. `call(system, messages, tools) -> response` is implemented
once per API in scripts/anthropic_runner.py and scripts/bedrock_runner.py, both of
which speak the same message shape; everything here is the same for both, and a test
drives the loop with a scripted response instead of a model.

A subject that exhausts its turns is reported as a failure and contributes nothing.
Half an answer merged into the output would be a fabrication with a citation.
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tools.aaa import broker  # noqa: E402

MAX_TURNS = 8


def family_of(skill: str) -> str:
    """Which layer a Skill belongs to, from where its SKILL.md sits.

    Both transports need it and neither owns it: a procedural Skill and a reasoning
    Skill are prompted differently, so the answer decides what gets sent.
    """
    for family in ("procedural", "reasoning"):
        if pathlib.Path(f"skills/{family}/{skill}/SKILL.md").exists():
            return family
    raise SystemExit(f"cannot place '{skill}' in a layer: no SKILL.md found")

# The whole surface. Named here rather than assembled from the broker's argparse so
# that widening a Skill's reach is an edit to this list and shows up in review.
TOOLS = [
    {
        "name": "read_cve_record",
        "description": "The frozen CVE List V5 record for one CVE, as JSON. This is "
        "the only source for advisory prose; there are no live fetches.",
        "input_schema": {
            "type": "object",
            "properties": {"cve": {"type": "string"}},
            "required": ["cve"],
        },
    },
    {
        "name": "bundle_exists",
        "description": "Does this path exist in the component's upstream archive? "
        "A path that does not exist upstream is a misreading, and reporting it "
        "would inject that error into a deterministic check.",
        "input_schema": {
            "type": "object",
            "properties": {
                "component": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["component", "path"],
        },
    },
    {
        "name": "bundle_list",
        "description": "Paths in the component's upstream archive matching a glob.",
        "input_schema": {
            "type": "object",
            "properties": {
                "component": {"type": "string"},
                "pattern": {"type": "string"},
            },
            "required": ["component", "pattern"],
        },
    },
    {
        "name": "submit_answer",
        "description": "Finish. The answer must arrive this way rather than as prose: "
        "a real model asked for the correct empty answer explains itself instead of "
        "emitting JSON, and an explanation is not something a deterministic check can "
        "re-read. Put the object your instructions document under `answer`.",
        "input_schema": {
            "type": "object",
            "properties": {"answer": {"type": "object"}},
            "required": ["answer"],
        },
    },
    {
        "name": "read_source",
        "description": "One file from the component's upstream archive, truncated. "
        "Only available when the run was given a DL_DIR snapshot.",
        "input_schema": {
            "type": "object",
            "properties": {
                "component": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["component", "path"],
        },
    },
]


class LoopError(Exception):
    pass


def dispatch(name: str, args: dict, *, run: str, bundle: str, records: str | None,
             dl_dir: str | None) -> dict:
    """Run one tool call. Refusals are results, not exceptions.

    A broker refusal - out of scope, digest mismatch, deny list - is handed back to
    the model as the answer to its question. It asked something it is not entitled to
    ask; the reply is that, not a crash, and the attempt is in the access log either
    way.
    """
    try:
        if name == "read_cve_record":
            if not records:
                return {"error": "no frozen CVE records were supplied to this run"}
            path = pathlib.Path(records) / f"{args['cve']}.json"
            if not path.exists():
                return {"error": f"{args['cve']} is not in the frozen record set"}
            return {"record": json.loads(path.read_text())}
        if name == "bundle_exists":
            return {
                "exists_upstream": broker.exists_upstream(
                    bundle, args["component"], args["path"], run
                )
            }
        if name == "bundle_list":
            return broker.list_paths(bundle, args["component"], args["pattern"], run)
        if name == "read_source":
            if not dl_dir:
                return {"error": "this run has no DL_DIR snapshot, so source "
                                 "content cannot be served"}
            text, meta = broker.read_source(
                bundle, dl_dir, args["component"], args["path"], run
            )
            return {"meta": meta, "content": text}
    except broker.BrokerError as refusal:
        return {"refused": str(refusal)}
    except KeyError as missing:
        return {"error": f"missing argument {missing}"}
    return {"error": f"no such tool: {name}"}


def _final_json(text: str) -> dict:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[-1].rsplit("```", 1)[0]
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as error:
        raise LoopError(
            f"output did not parse as JSON ({error}). Rejected rather than passed "
            f"on. First 300 characters: {cleaned[:300]}"
        )


MAX_RESULT_BYTES = 20000


def _result_text(result: dict) -> str:
    """Serialise a tool result, staying valid JSON when it has to be cut.

    Slicing the serialised form was the obvious way and the wrong one: a CVE record
    runs past the cap, and the model was handed JSON ending mid-string. It could read
    a truncated path as a whole one, which is the failure this Skill's own step 4
    exists to prevent. The cut is declared instead, inside an envelope that parses.
    """
    text = json.dumps(result, sort_keys=True)
    if len(text) <= MAX_RESULT_BYTES:
        return text
    return json.dumps(
        {
            "truncated": True,
            "bytes": len(text),
            "note": "the result was longer than this harness serves in one reply; "
            "what follows is its beginning as text, not as a structure. Ask for a "
            "narrower thing rather than reading a fragment as a whole value.",
            "beginning": text[:MAX_RESULT_BYTES],
        },
        sort_keys=True,
    )


# Which tool needs which surface. A Skill not entitled to a surface is not offered the
# tool, rather than being offered it and told no: an offered tool that always refuses
# spends the model's turns proving it, and it reads as a defect in the run rather than as
# a boundary. tools/aaa/skill_context.py is where the entitlement is decided.
NEEDS = {"read_cve_record": "records", "read_source": "dl_dir"}


def tools_for(paths: dict) -> list[dict]:
    """The tools this run may offer, and `submit_answer`, which is always offered."""
    return [
        tool for tool in TOOLS
        if tool["name"] not in NEEDS or paths.get(NEEDS[tool["name"]])
    ]


def one_subject(subject: dict, *, system: str, context: dict, call, paths: dict,
                max_turns: int = MAX_TURNS) -> dict:
    """One conversation, ending in the JSON the Skill's instructions document."""
    messages = [
        {
            "role": "user",
            "content": json.dumps(
                {
                    "subject": subject,
                    "context": context,
                    "instruction": "Answer for this subject only, using the tools to "
                    "read what you cite, and finish by calling submit_answer with the "
                    "object your instructions document. Do not answer in prose.",
                },
                indent=1,
                sort_keys=True,
            ),
        }
    ]

    offered = tools_for(paths)
    for _ in range(max_turns):
        response = call(system, messages, offered)
        blocks = response.get("content") or []
        calls = [b for b in blocks if b.get("type") == "tool_use"]
        for block in calls:
            if block["name"] == "submit_answer":
                answer = (block.get("input") or {}).get("answer")
                if isinstance(answer, dict):
                    return answer
        if not calls:
            # Prose where the answer belonged. Measured on Haiku 4.5, the model
            # reasoned correctly (no verbatim path, so report none) and then
            # explained that in a paragraph, which is the one case where the correct
            # answer is the hardest to get in a machine-readable shape. Parse it if
            # it happens to be JSON, and otherwise ask once more for the tool rather
            # than throwing the reasoning away.
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            try:
                return _final_json(text)
            except LoopError:
                messages.append({"role": "assistant", "content": text})
                messages.append(
                    {
                        "role": "user",
                        "content": "That was prose. Call submit_answer with the same "
                        "conclusion as the object your instructions document; an "
                        "empty result with a reason is a valid answer.",
                    }
                )
                continue
        messages.append({"role": "assistant", "content": blocks})
        messages.append(
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": block["id"],
                        "content": _result_text(
                            dispatch(block["name"], block.get("input") or {}, **paths)
                        ),
                    }
                    for block in calls
                ],
            }
        )
    raise LoopError(f"{max_turns} turns without a final answer")


# The aggregate fields a per-record answer folds into, and what a record-level field
# is called there. `note` becomes `notes` because the aggregate holds one per CVE.
FOLD_RENAMES = {"note": "notes"}
# Fields that describe the subject rather than the answer. Keeping them would leave
# the last subject's cve and component sitting at the top of a merged document.
FOLD_DROPS = ("cve", "component")


def fold(subject: dict, answer: dict) -> dict:
    """Key a per-record answer by its record.

    A Skill answers about one subject and its SKILL.md documents that shape - flat,
    with `cve` and `affected_files: [paths]`. Everything downstream reads the
    aggregate, `affected_files: {cve: [paths]}`. Both shapes were right and nobody
    converted between them: the stub returned the aggregate directly, so the mismatch
    only appeared with a real model, as one document carrying the last subject's cve,
    curl's function names and linux-yocto's note.

    Folding here rather than in each Skill keeps the answer the model gives the shape
    its instructions document. An answer that is already keyed by the subject is left
    alone, so a Skill that aggregates for itself still works.
    """
    # The CVE for a record subject, the component for a package one. Keying on the CVE
    # alone left a package-scope Skill's answers unfolded, so the output was the last
    # package's answer with nothing to say which package it was about.
    key = subject.get("cve") or subject.get("component")
    if not key or not isinstance(answer, dict):
        return answer
    if any(isinstance(v, dict) and key in v for v in answer.values()):
        return answer
    folded = {}
    for field, value in answer.items():
        if field in FOLD_DROPS or field.startswith("_"):
            continue
        folded[FOLD_RENAMES.get(field, field)] = {key: value}
    return folded


def merge(outputs: list[dict]) -> dict:
    """Combine per-subject outputs into the shape the Skill documents.

    Dictionaries keyed by CVE are updated, lists are extended, and anything else
    takes the last value. There is no per-Skill schema here on purpose: the shape is
    checked afterwards by a program under tools/, which is where a check that decides
    something belongs.
    """
    merged: dict = {}
    for output in outputs:
        for key, value in output.items():
            if isinstance(value, dict):
                merged.setdefault(key, {}).update(value)
            elif isinstance(value, list):
                merged.setdefault(key, []).extend(value)
            else:
                merged[key] = value
    return merged


def run(request: dict, call, *, max_turns: int = MAX_TURNS) -> dict:
    """Drive every subject and return the merged output.

    With no subject list this is one conversation for the whole run, which is what a
    Skill that summarises a generation rather than a record wants.
    """
    system = request["instructions"] + request.get("system_suffix", "")
    context = request["context"]
    run_dir = request["run"]
    paths = {
        "run": run_dir,
        "bundle": request.get("bundle") or f"{run_dir}/evidence-bundle",
        "records": request.get("records"),
        "dl_dir": request.get("dl_dir"),
    }
    subjects = request.get("subjects") or [{}]

    outputs, failures = [], []
    for subject in subjects:
        try:
            outputs.append(
                fold(
                    subject,
                    one_subject(
                        subject, system=system, context=context, call=call,
                        paths=paths, max_turns=max_turns,
                    ),
                )
            )
        except LoopError as error:
            failures.append({"subject": subject, "why": str(error)})
            print(f"  subject failed: {subject} - {error}", file=sys.stderr)

    merged = merge(outputs)
    # Counted in the output rather than only on stderr: a caller reading this file a
    # month later has to be able to tell a Skill that answered for 83 subjects from
    # one that answered for 12 and lost the rest.
    merged["_subjects"] = len(subjects)
    merged["_answered"] = len(outputs)
    # What the caller could have asked about, when it asked about less. A trial run
    # against a real model is a legitimate thing to do; reading its output as the
    # generation's answer is not, so the difference is on the record.
    available = request.get("subjects_available")
    if available is not None and available != len(subjects):
        merged["_subjects_available"] = available
        merged["_partial"] = True
    if failures:
        merged["_failed"] = failures
    return merged

#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""A runner for AAA_SKILL_RUNNER, backed by the Anthropic API.

Reads the request that scripts/run-skill.sh writes on stdin and returns the
Skill's output on stdout. Two things make this more than a wrapper.

**Model per layer, pinned.** L2 Skills get the small model, L3 the large one, and
the choice comes from the Skill's family rather than from the caller — so a run
cannot quietly promote a cheap task to an expensive model or the reverse. The
identifier used is exported as AAA_MODEL and lands in the freeze manifest.

**One subject at a time, no history between subjects.** A Skill's instructions say
to read the frozen record and to check candidates through the broker, so a subject
is a conversation with tools rather than a single request - but each subject starts
clean, so one record's answer cannot depend on which records came before it, and a
re-run processes them in the same order. scripts/skill_loop.py is that harness and is
shared with the Bedrock runner; this file is the transport and the model choice.

The API needs a credential this repository does not have and should not carry:

    ANTHROPIC_API_KEY

Without it this exits non-zero and says so. It does not fall back to anything.

    export AAA_SKILL_RUNNER="python3 scripts/anthropic_runner.py"
    export ANTHROPIC_API_KEY=...
    scripts/run-skill.sh affected-files-derive runs/<id>
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import skill_loop  # noqa: E402

API = "https://api.anthropic.com/v1/messages"
VERSION = "2023-06-01"

# Layer to model. Set once here rather than per call: the point of splitting
# layers is that the split is visible and stable.
MODELS = {
    "procedural": os.environ.get("AAA_MODEL_L2", "claude-haiku-4-5-20251001"),
    "reasoning": os.environ.get("AAA_MODEL_L3", "claude-opus-5"),
}

MAX_TOKENS = int(os.environ.get("AAA_MAX_TOKENS", "4096"))

# Output must parse. A Skill that returns prose has not followed its
# instructions, and accepting it would put unvalidated text where tools/ expects
# a structure it can re-check.
SYSTEM_SUFFIX = """
Return only JSON matching the output shape your instructions document. No
preamble, no code fences, no commentary outside the JSON.

Every claim must cite a field and a value that can be re-read from the inputs
named in the context. A claim that cannot be checked carries no weight, however
well argued. Where the inputs do not support a conclusion, say so in the output
rather than arguing for it: an honestly incomplete answer is worth more than a
padded one.

Never write a final status. You propose; a deterministic check or a human
decides.
"""


# Transient on both transports: a rate limit, or the service declining a request it
# would take a moment later. Retried twice with a pause because the alternative is
# losing every subject already answered in this run, and not retried further, because
# a persistent failure is a fact about the run that should surface rather than be
# absorbed.
RETRY_STATUSES = (429, 500, 503, 529)
RETRIES = 2
RETRY_PAUSE_SECONDS = 5


def call(model: str, system: str, messages: list, tools: list, key: str) -> dict:
    """One turn. Returns the whole response, because tool_use blocks are the point."""
    body = json.dumps(
        {
            "model": model,
            "max_tokens": MAX_TOKENS,
            "system": system,
            "messages": messages,
            "tools": tools,
        }
    ).encode()
    request = urllib.request.Request(
        API,
        data=body,
        headers={
            "content-type": "application/json",
            "x-api-key": key,
            "anthropic-version": VERSION,
        },
    )
    import time

    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")[:400]
            if error.code in RETRY_STATUSES and attempt < RETRIES:
                print(
                    f"  API returned {error.code}; retrying in "
                    f"{RETRY_PAUSE_SECONDS}s ({attempt + 1} of {RETRIES})",
                    file=sys.stderr,
                )
                time.sleep(RETRY_PAUSE_SECONDS)
                continue
            raise SystemExit(f"API returned {error.code}: {detail}")


def main() -> int:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        print(
            "ANTHROPIC_API_KEY is not set. This runner does not fall back to "
            "anything: an unattributable inference result is worse than none.",
            file=sys.stderr,
        )
        return 1

    # Same reason as in bedrock_runner.py: a malformed request is the caller's,
    # and a traceback here reads as the runner's.
    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        raise SystemExit(
            f"stdin is not a JSON Skill request: {error}. This runner is called by "
            "scripts/run-skill.sh, which writes the request to it."
        )
    skill = request["skill"]
    family = skill_loop.family_of(skill)
    model = MODELS[family]

    # Recorded so the caller can put it in the freeze manifest. Inference is
    # replayable, not re-derivable, and the identifier is the only thing that
    # makes the replay meaningful.
    print(f"{skill}: {family} -> {model}", file=sys.stderr)

    request["system_suffix"] = SYSTEM_SUFFIX
    try:
        output = skill_loop.run(
            request,
            lambda system, messages, tools: call(model, system, messages, tools, key),
        )
    except skill_loop.LoopError as error:
        raise SystemExit(str(error))
    output.setdefault("_model", model)
    output.setdefault("_run_id", request["context"].get("run_id"))
    json.dump(output, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""A runner for AAA_SKILL_RUNNER, backed by Anthropic models on AWS Bedrock.

Same contract as scripts/anthropic_runner.py — reads the request that
scripts/run-skill.sh writes on stdin, returns the Skill's output on stdout —
and the same two properties that make it more than a wrapper:

**Model per layer, pinned.** L2 Skills get the small model, L3 the large one,
chosen by the Skill's family rather than by the caller. On Bedrock the
identifier is a model id or an inference profile id (for example
``apac.anthropic.claude-haiku-...-v1:0``), and there is no safe default to bake
in here: ids vary by region, account opt-in and profile setup, and the model
identifier lands in the freeze manifest — an invented one would corrupt the
record. So both are REQUIRED:

    AAA_MODEL_L2   Bedrock model/profile id for procedural Skills
    AAA_MODEL_L3   Bedrock model/profile id for reasoning Skills

**One subject at a time, no history between subjects.** The harness is
scripts/skill_loop.py, shared with the Anthropic runner: a Skill's instructions say to
read the frozen record and to check candidates through the broker, so a subject is a
conversation with tools. Each subject starts clean, so one record's answer cannot
depend on which came before it. This file is the transport and the model choice.

Two kinds of credential, because Bedrock accepts two and they are not
interchangeable:

    AWS_BEARER_TOKEN_BEDROCK   a Bedrock API key. One header, no signing, no SDK.
                               botocore only learned this variable after 1.39, so
                               an older install ignores it silently - and an STS
                               preflight cannot validate it, because it is not
                               SigV4 credentials for anything but Bedrock.
    the ambient AWS chain      environment keys, SSO, an assumed role, GitHub OIDC.
                               SigV4 through boto3, which is what needs the SDK.

The bearer path is taken when that variable is set. Neither credential is read or
carried by this script beyond the one call, which is the point of using Bedrock in
an environment where an Anthropic API key cannot leave the cloud boundary. Region
comes from AWS_REGION / AWS_DEFAULT_REGION either way.

    export AAA_SKILL_RUNNER="python3 scripts/bedrock_runner.py"
    export AWS_REGION=us-east-1 AWS_BEARER_TOKEN_BEDROCK=...
    export AAA_MODEL_L2=us.anthropic.claude-haiku-4-5-20251001-v1:0
    export AAA_MODEL_L3=us.anthropic.claude-opus-5
    scripts/run-skill.sh advisory-prose-extraction runs/<id>

Most current models are INFERENCE_PROFILE-only, so the id is usually a profile id
(`us.` or `global.` prefixed) rather than a bare model id. Ask the account which
exist rather than guessing:

    curl -sH "Authorization: Bearer $AWS_BEARER_TOKEN_BEDROCK" \
        https://bedrock.$AWS_REGION.amazonaws.com/inference-profiles
"""

from __future__ import annotations

import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import skill_loop  # noqa: E402

# The version string Bedrock's Anthropic integration requires in the body, in
# place of the anthropic-version header the first-party API takes.
BEDROCK_ANTHROPIC_VERSION = "bedrock-2023-05-31"

MAX_TOKENS = int(os.environ.get("AAA_MAX_TOKENS", "4096"))

# Identical to anthropic_runner.py on purpose: the judgement boundary does not
# move with the transport.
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


def model_for(family: str) -> str:
    variable = {"procedural": "AAA_MODEL_L2", "reasoning": "AAA_MODEL_L3"}[family]
    model = os.environ.get(variable)
    if not model:
        raise SystemExit(
            f"{variable} is not set. Bedrock model and inference-profile ids "
            "vary by region and account, and the identifier is a frozen input, "
            "so there is no default to fall back to."
        )
    return model


def build_body(system: str, messages: list, tools: list) -> dict:
    # Bedrock carries the same message shape as the API it fronts, tool_use blocks
    # included, which is why one harness serves both.
    return {
        "anthropic_version": BEDROCK_ANTHROPIC_VERSION,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "messages": messages,
        "tools": tools,
    }


def call(client, model: str, system: str, messages: list, tools: list) -> dict:
    """One turn; the client is injected so this stays testable."""
    response = client.invoke_model(
        modelId=model,
        contentType="application/json",
        accept="application/json",
        body=json.dumps(build_body(system, messages, tools)),
    )
    return json.loads(response["body"].read())


# Transient on both transports: a rate limit, or the service declining a request it
# would take a moment later. Retried twice with a pause because the alternative is
# losing every subject already answered in this run, and not retried further, because
# a persistent failure is a fact about the run that should surface rather than be
# absorbed.
RETRY_STATUSES = (429, 500, 503, 529)
RETRIES = 2
RETRY_PAUSE_SECONDS = 5


class BearerClient:
    """The boto3 client's one method, over plain HTTPS with a Bedrock API key.

    Shaped like the SDK client rather than replacing the call path: `call()` and its
    test see the same interface whichever credential is in use, so the two paths differ in
    how the client is built and nowhere else.
    """

    def __init__(self, region: str, token: str):
        self.region = region
        self.token = token

    def invoke_model(self, *, modelId: str, contentType: str, accept: str,
                     body: str) -> dict:
        import io
        import urllib.error
        import urllib.parse
        import urllib.request

        url = (
            f"https://bedrock-runtime.{self.region}.amazonaws.com/model/"
            f"{urllib.parse.quote(modelId, safe='')}/invoke"
        )
        request = urllib.request.Request(
            url,
            data=body.encode(),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": contentType,
                "Accept": accept,
            },
        )
        import time

        for attempt in range(RETRIES + 1):
            try:
                with urllib.request.urlopen(request, timeout=180) as response:
                    return {"body": io.BytesIO(response.read())}
            except urllib.error.HTTPError as error:
                detail = error.read().decode("utf-8", "replace")[:400]
                if error.code in RETRY_STATUSES and attempt < RETRIES:
                    print(
                        f"  Bedrock returned {error.code}; retrying in "
                        f"{RETRY_PAUSE_SECONDS}s ({attempt + 1} of {RETRIES})",
                        file=sys.stderr,
                    )
                    time.sleep(RETRY_PAUSE_SECONDS)
                    continue
                raise SystemExit(f"Bedrock returned {error.code}: {detail}")


def _region() -> str:
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not region:
        raise SystemExit(
            "AWS_REGION is not set. Bedrock is regional and the region shapes "
            "which model ids exist, so guessing one would be wrong twice."
        )
    return region


def _client():
    token = os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
    if token:
        # No preflight. A bearer token cannot be checked against STS, and spending a
        # model call to test one would bill for the test, so the first real call is
        # where a bad token surfaces, with the service's own message.
        return BearerClient(_region(), token)
    try:
        import boto3
        import botocore.exceptions
    except ImportError:
        raise SystemExit(
            "boto3 is not installed. This runner needs it: pip install boto3"
        )
    region = _region()
    client = boto3.client("bedrock-runtime", region_name=region)
    # Fail here, legibly, rather than mid-run: an unattributable inference
    # result is worse than none, and so is one that dies on the third record.
    try:
        boto3.client("sts", region_name=region).get_caller_identity()
    except botocore.exceptions.BotoCoreError as error:
        raise SystemExit(f"no usable AWS credentials in the environment: {error}")
    except botocore.exceptions.ClientError as error:
        raise SystemExit(f"AWS credentials were rejected: {error}")
    return client


def main() -> int:
    # The request is read before anything else can be validated, so say what a
    # malformed one is. Without this the caller sees a JSONDecodeError traceback
    # and reads it as a bug in the runner rather than as an empty or truncated
    # request on its stdin.
    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as error:
        raise SystemExit(
            f"stdin is not a JSON Skill request: {error}. This runner is called by "
            "scripts/run-skill.sh, which writes the request to it."
        )
    skill = request["skill"]
    family = skill_loop.family_of(skill)
    model = model_for(family)

    # Recorded so the caller can put it in the freeze manifest. Inference is
    # replayable, not re-derivable, and the identifier is the only thing that
    # makes the replay meaningful.
    print(f"{skill}: {family} -> {model} (bedrock)", file=sys.stderr)

    request["system_suffix"] = SYSTEM_SUFFIX
    client = _client()
    try:
        output = skill_loop.run(
            request,
            lambda system, messages, tools: call(client, model, system, messages, tools),
        )
    except skill_loop.LoopError as error:
        raise SystemExit(str(error))
    output.setdefault("_model", model)
    output.setdefault("_transport", "bedrock")
    output.setdefault("_run_id", request["context"].get("run_id"))
    json.dump(output, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

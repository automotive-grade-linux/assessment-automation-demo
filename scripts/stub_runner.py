#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""A deterministic stand-in for AAA_SKILL_RUNNER, for testing the plumbing.

Not a simulation of judgement. It returns fixed, obviously-synthetic output so
that everything around the inference step can be exercised: context assembly,
input entitlements, output checks, and the tools that consume the result.

Every record it emits is marked synthetic. A stub whose output is
indistinguishable from real output is a way of accidentally reporting fiction as
a measurement, and this project has enough real numbers to not need any.

    export AAA_SKILL_RUNNER="python3 scripts/stub_runner.py" AAA_MODEL=stub
"""

import json
import sys

request = json.load(sys.stdin)
skill = request["skill"]
run_id = request["context"].get("run_id")

if skill == "advisory-prose-extraction":
    # The one job left at L2: reading advisory prose where no structured field
    # exists. The stub returns the path the scenario advisory names, with the only
    # provenance this Skill is permitted to claim, and the quoted sentence a
    # reviewer would need to judge the reading. tools/aaa/gate.py re-checks the
    # path against the evidence bundle and the compiled index; the Skill's
    # output never becomes a status on its own.
    output = {
        "affected_files": {"CVE-2026-11005": ["lib/xmlparse.c"]},
        "provenance": {"CVE-2026-11005": "derived:advisory_text"},
        "strength": {"CVE-2026-11005": "weak"},
        "quoted": {
            "CVE-2026-11005": "state confusion in the XML parser implemented "
            "in lib/xmlparse.c (SYNTHETIC - stub runner, not a derivation)"
        },
    }
elif skill == "tool-output-reconciliation":
    output = {
        "reconciliations": [
            {
                "cve": "CVE-2026-11012",
                "component": "openssl",
                "cause": "version_string_unparsed",
                "citations": [
                    {
                        "field": "matches[].artifact.version",
                        "value": "3.0.13+gitAUTOINC",
                        "supports": "SYNTHETIC - stub runner",
                    }
                ],
            }
        ]
    }
elif skill == "identity-resolution":
    output = {
        "candidates": [],
        "note": "SYNTHETIC - stub runner proposes no identities; accepted "
        "mappings come from the registry, through review",
    }
else:
    output = {"skill": skill, "result": "SYNTHETIC - stub runner produced no work"}

output["_synthetic"] = True
output["_run_id"] = run_id
json.dump(output, sys.stdout, indent=1, sort_keys=True)
print()

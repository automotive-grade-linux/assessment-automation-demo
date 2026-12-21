# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Whether a record is inside the scope this run is assessing.

One rule, one place. Three programs act on it - `route.py` declines the record,
`gate.py propose` proposes nothing for it, `report.py` counts it - and a rule written
three times is a rule with three answers.

The scope comes from `policy/triage-policy.yaml`'s `triage_scope`, and a caller may
override it for a run. `product` is the default and the reason the flag exists is the
opposite case: auditing the build host is a real job, and a `-native` component's CVE is
a real question for whoever runs the build. It is simply not a question about the image
that shipped, so it does not belong in the product's queue or in the product's VEX.

An override is an input to the run, not a preference, so a program that takes one has to
record what it used. `SCOPES` is the closed set and `resolve` is where "the policy says"
and "the caller said" meet, so nothing downstream has to know which of the two happened.
"""

from __future__ import annotations

SCOPES = ("product", "all")

# The value a caller passes when it wants whatever the policy says. Not a scope itself:
# keeping it distinct is what lets a run record `product` rather than `policy`, so a
# manifest states the scope that was applied instead of where it came from.
FROM_POLICY = "policy"

FLAG_HELP = (
    "which components this run assesses. `product` excludes the ones the SBOM flags "
    "native, because a build host tool is not in the image; `all` assesses them too, "
    "for auditing the build host. Default: the value in --policy"
)

WHY_EXCLUDED = (
    "the component is native by the SBOM's own flag, so it is not in the product; "
    "this run's triage_scope is product, and a build tool's CVE is a supply-chain "
    "question rather than a product one"
)


def resolve(policy: dict, override: str | None = None) -> str:
    """The scope in force, from the policy unless the caller named one."""
    if override and override != FROM_POLICY:
        if override not in SCOPES:
            raise ValueError(f"unknown triage scope {override!r}; expected one of {SCOPES}")
        return override
    scope = (policy.get("triage_scope") or {}).get("scope", "product")
    if scope not in SCOPES:
        raise ValueError(f"policy names an unknown triage scope {scope!r}")
    return scope


def excluded(record: dict, scope: str) -> bool:
    """Whether this record falls outside the scope, and so gets no judgement at all.

    Read from the record's stamped `product_scope`, which `tools/yocto/partition.py`
    copied from the SBOM's own flag. Never from the component's name: `-native` as a
    suffix test misses `libtool-cross` and matches a fetched source archive.
    """
    return scope == "product" and record.get("product_scope") == "native"


def excluded_layer(policy: dict) -> str:
    """The layer an excluded record is recorded against. It is terminal and does no work."""
    return (policy.get("triage_scope") or {}).get("excluded_layer", "L1")


def add_argument(parser) -> None:
    """`--triage-scope` on a program that acts on the scope."""
    parser.add_argument(
        "--triage-scope",
        choices=(*SCOPES, FROM_POLICY),
        default=FROM_POLICY,
        help=FLAG_HELP,
    )

#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Record an accepted identifier mapping.
#
# Convention for the detail portion of the comment:
#   improve: identifier_registry: <component> <accepted-identifier> <evidence-ids> [use]
#
# `use` is `identity` (the default) or `lookup`, and they are different claims. An
# identity mapping says this component *is* that upstream product and makes it count
# as identified. A lookup mapping: typically a distro purl such as pkg:deb/debian/pam
#, says some distro ships the same source under that name, so its answers carry that
# distro's patch state: it never makes a component look identified and nothing derived
# from it may support a not_affected
# (docs/content/en/findings/identifiers.md#three-tiers).
#
# The mapping records identity and never a version. A version is stripped on the way
# in and kept as provenance, and tools/aaa/registry.py mints the version each build
# ships; otherwise a mapping approved at @v4.4.36 tells the scanner the wrong version
# for a build shipping 4.5.2 and marks the component identified at the same time.
#
# `unresolved` in place of an identifier records that the question was put and the
# evidence did not support an answer:
#
#   improve: identifier_registry: <component> unresolved <note>
#
# tools/aaa/identity_queue.py skips a component that has been answered, including
# answered with "nothing"; otherwise it costs a model call in every generation.
#
# Usage: scripts/update-registry.sh "<detail>" "<reviewer>"

set -euo pipefail

DETAIL="${1:?detail required}"
REVIEWER="${2:-${GITHUB_ACTOR:-unknown}}"

read -r COMPONENT IDENTIFIER EVIDENCE USE <<<"$DETAIL"
[[ -n "${COMPONENT:-}" && -n "${IDENTIFIER:-}" ]] || {
    echo "expected: <component> <accepted-identifier> [<evidence-ids>], or" \
         "<component> unresolved <note>" >&2
    exit 1
}

DIR="skills/data/identifier-registry/pkg/yocto/core"

# The component names the file, so it decides a path. A correction arrives as text - a
# comment on a pull request, or a form field in the review application - and a name
# carrying a separator or a leading dot would write outside the registry. Refused here,
# where the path is built, so both surfaces are covered by the one check. This is about
# the path and not about the shape of a name: `schema/aaa.common.json` deliberately
# leaves componentName to the producer.
if [[ "$COMPONENT" == */* || "$COMPONENT" == .* ]]; then
    echo "'${COMPONENT}' would not name a file inside ${DIR}" >&2
    exit 1
fi

mkdir -p "$DIR"
UNRESOLVED_FILE="${DIR}/${COMPONENT}.yaml"

if [[ "$IDENTIFIER" == "unresolved" ]]; then
    python3 -m tools.aaa.registry_note --file "$UNRESOLVED_FILE" \
        --component "$COMPONENT" --by "$REVIEWER" \
        --note "${EVIDENCE:-no candidate found}"
    exit 0
fi

if [[ -z "${EVIDENCE:-}" ]]; then
    # Evidence ids are what the Evidence Score counts. A mapping recorded without
    # them cannot contribute to a score later, so it is refused rather than
    # stored in a shape that will need revisiting.
    echo "evidence ids are required; see skills/reasoning/identity-resolution/SKILL.md for the permitted set" >&2
    exit 1
fi

# Path derived from the purl, mirroring the wider platform's facts convention so
# these files transplant without rework.
FILE="${UNRESOLVED_FILE}"

python3 -m tools.aaa.registry_accept --file "$FILE" --component "$COMPONENT" \
    --identifier "$IDENTIFIER" --evidence "$EVIDENCE" --by "$REVIEWER" \
    --use "${USE:-identity}"

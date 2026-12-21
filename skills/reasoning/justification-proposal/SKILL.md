---
name: justification-proposal
description: Propose which VEX justification could apply to a residual CVE and assemble the evidence that justification requires. Use for claims no script can settle — execute path, adversary control, existing mitigations. Assembles evidence and proposes; a human decides.
---

# Propose a justification and assemble its evidence

## Scope

Only for justifications marked `decidable_by: human` in
`policy/evidence-requirements.yaml`. The deterministic ones —
`componentNotPresent` and `vulnerableCodeNotPresent` — are settled by `tools/`
and must not be proposed here.

## Procedure

1. Name the justification from the vocabulary. If none fits, say none fits.
   `cpe-incorrect`, `disputed` and `upstream-wontfix` have **no** standard
   justification term; that is a gap in the vocabulary, not licence to pick the
   nearest one.
2. Gather each item that justification requires, citing the call you made in the
   form the harness logs - `bundle_list("openssl", "**/*.service")`,
   `read_source("openssl", "ssl/quic/quic_port.c")` - in a `cited` field beside the
   item. A confirmation whose call cannot be re-run counts toward nothing:
   `tools/aaa/justification_proposals.py` re-runs it, and this is the direction where a
   sentence would otherwise become a `not_affected`. The
   ids are given to you in the context as `justifications_you_may_propose`; they are
   the only ones that count. An id you invent - `affected_version_in_range`, say -
   is reported separately and counts toward nothing, however well supported it is.
   Something worth saying that has no id goes in `notes`.
3. Report `confirmed/required`. Do not editorialise about how confident you
   feel — the count is the whole signal, and a model's opinion of itself is not
   evidence.
4. State plainly what is missing and who would have to supply it. Product
   deployment facts are usually not in the SBOM at all.

## Output

```yaml
cve: CVE-2026-XXXXX
component: openssl
proposed_justification: vulnerableCodeNotInExecutePath
evidence_score: { confirmed: 2, required: 3 }
evidence:
  - id: packageconfig_state
    confirmed: true
    cited: 'bundle_list("openssl", "recipe_vars")'
    detail: "PACKAGECONFIG for openssl is the empty string, so the recipe defines
             no features and nothing gates the affected code out of the build"
  - id: init_unit_evidence
    confirmed: false
    detail: "a person supplies this. Nothing found here shows the code is reached,
             and nothing found is not evidence that it is not"
  - id: entry_point_evidence
    confirmed: false
    detail: "cannot establish whether product code links the affected entry
             point; needs the integration team"
decision_needed_from: product security owner
```

## Two ids you may not confirm from an absence

`init_unit_evidence` and `entry_point_evidence` are marked `human_statement` /
`contradict_only` in `policy/evidence-requirements.yaml`, and the reason is not
squeamishness. Showing that code is *never* reached cannot be done from an image:
execution starts from init, from socket and D-Bus activation, from a timer, from udev,
from a shell, and from any process that links the library - and for a library no unit
ever names it. So "I searched for units and found none" is an answer to a different
question, and reporting it as `confirmed: true` would turn an absence into a
`not_affected`.

What you can do is the opposite. If you find that the affected code **is** reached - a
unit, timer, socket unit or script that starts it, or a call site in the product's own
sources - report `confirmed: true` with the citation. That refuses the justification
rather than supporting it, and refusing is free: it needs no approval and nothing is
lost by saying it.

Otherwise report `confirmed: false` and name who supplies the fact in
`missing_and_who_supplies_it`. An incomplete set with the owner named is what a
reviewer can act on. A complete-looking set resting on a search that found nothing is
what a reviewer cannot check.

## Boundaries

- Never write a status. Propose a justification and hand over the evidence.
- `confirmed: false` is a normal and useful result. An incomplete evidence set
  reported honestly is worth more than a complete one that was padded.
- For `vulnerableCodeCannotBeControlledByAdversary`, summarise the CVSS vector
  and stop. Whether an attacker can reach the input is a statement about the
  product's boundary, to which this Skill has no access.

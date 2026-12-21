---
name: integrated-assessment
description: Read everything known about one record or one package and produce a coherent proposal, or name the incoherence. The integrating step - no single tool answers it, because the question is what a pattern across heterogeneous evidence means.
---

# Integrated assessment

## Why this needs a model when the rest does not

Most of the pipeline is one fact at a time, and one fact at a time is what tools
are for. The primary verdict, the reason class, the gate result, the crosscheck
label, the identifier candidates, the severity, the prior generation, the
reconciliation cause — each is a field somebody can read.

What no tool answers is what the *combination* means. Five confirmed conditions
that contradict each other should not pass merely because the count reached five.
Thirteen residual CVEs in one component with no route to an affected-file set is
not thirteen problems. A component whose every verdict fails the completeness gate
is telling you about the build configuration, not about the CVEs.

That is the work here, and it is why this sits at L3 rather than with the cheap
extraction Skills. It was briefly filed as a first pass; that was wrong. The
first pass is deterministic and belongs to `tools/`.

## Two scopes, and the second is easy to forget

**Per record.** Is the evidence set coherent, and does it support the status the
conditions imply?

**Per package.** `tools/aaa/package_view.py` aggregates a run by component and names
signals. Read those before deciding record by record: often the right answer is
one action for the component rather than N decisions for its CVEs.

    every residual CVE lacks affected files  -> one CNA's practice, not N problems
    N residual CVEs in one component         -> check for a single upstream release
    no usable identifier                     -> one registry entry settles all of them
    all verdicts fail the gate               -> a build configuration question

A package-level answer is worth more than a correct per-record answer, because it
removes the records rather than deciding them.

## Coherence, which is the part with no substitute

The gate counts conditions. It cannot notice that they disagree. Say so when they
do:

- affected files derived from prose, and the component has no usable identifier —
  two weak links, and the conditions being met does not make the chain strong.
- the primary says `not-applicable-config` while the secondary reports the CVE
  and the reconciliation found no cause — something is unexplained, and an
  unexplained agreement failure is not a basis for closing anything.
- the same file appears as affected for CVEs whose descriptions concern unrelated
  subsystems — likely a derivation error rather than a real overlap.

Reporting incoherence is a result. A proposal that notes it and stops is worth
more than one that proceeds because the count was satisfied.

## Output

```yaml
scope: record | package
component: expat
cves: [CVE-2026-56131, ...]          # for a package scope
assessment: coherent | incoherent | insufficient
proposed_status: not_affected | affected | under_investigation
proposed_justification: vulnerableCodeNotPresent
package_level_action: >
  Optional, and preferred when available. "All thirteen are fixed in 2.7.3;
  propose a version bump rather than thirteen triage decisions."
confirmed: [...]
missing:
  - condition: affected_files_known
    could_be_supplied_by: advisory-prose-extraction
    note: weakest route available for this component
incoherence:
  - "derived from prose and the component has no usable identifier: both links
     in the chain are weak even though each condition is met"
reasoning: >
  Two or three sentences. What the evidence supports, and where it stops.
llm_self_confidence: 0.0-1.0   # recorded, weighted zero
```

## Boundaries

- **Never write a final status.** Every move toward `not_affected` needs human
  approval however coherent the evidence.
- **Do not decide escalation.** `tools/aaa/route.py` does that deterministically, so
  that there is an answer to why a record reached a human.
- **`insufficient` and `incoherent` are good outcomes.** They are the two
  results no tool can produce.
- Where the reason class has no justification term — `cpe-incorrect`,
  `disputed`, `upstream-wontfix` — say no conformant `not_affected` can be
  expressed, and stop. Do not pick the nearest term.
- `llm_self_confidence` is recorded and carries no weight. It earns weight only
  if calibration shows it predicts the eventual human decision.

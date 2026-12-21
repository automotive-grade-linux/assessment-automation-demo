# The result of one generation

*A Japanese version of this page is at [日本語](../../ja/findings/generation/)*

This page gives the result of running one generation from end to end. It is a run that travelled from a real build, through real advisory data and a real model, to an overlay. For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged, while [what the primary assessment left behind](primary.md) holds the detail of the primary assessment.

## The inputs the run pinned {#pinned-inputs}

As the list a reproduction needs, this run pinned the inputs below.

| Input | Pinned value |
|---|---|
| databases | cvelist `add4ed97`, nvd-fkie `63d26bd7`. Both resolved from `AUTOREV` at build time |
| EPSS | model `v2026.06.15`, scored `2026-08-31T12:00:22Z`, 366,526 rows |
| KEV | catalogue `2026.09.02`, 1,694 entries |
| scanner | Grype 0.117.0. The db was fetched per provider on `2026-09-03` |

## The residual count and the stage that counts it {#residual-moves}

Because the residual count changes with the stage at which it is counted, it stands at 557 at the partition stage, whereas it stands at 3,126 once the scanner findings have been matched.

The two of them answer different questions, and neither of them directly expresses how many records a person ought to examine. When one is quoted, the stage its value belongs to is stated in the same sentence.

## The crosscheck counts by label {#labels}

The 2,922 findings Grype returned over 243 components point at 408 distinct CVEs. The shape of the SPDX 2.3 document handed to the scanner is described by [how far identifiers reach](identifiers.md#package-per-component).

`tools/sbom/crosscheck.py merge` classifies each pair of a primary assessment and a crosscheck into a label.

| Label | Count | Meaning |
|---|---:|---|
| `secondary_only` | 2,569 | Grype found it, and the primary assessment said nothing |
| `primary_only` | 438 | the primary assessment found it, and Grype did not |
| `both` | 119 | both found it |
| `suppressed_by_primary_vex` | 234 | the primary assessment said Patched or Ignored, and the gate accepted that |
| `corroborated_against_a_refused_verdict` | 0 | the primary assessment said not affected, the gate refused it, and Grype reported it |

The last row stands at 0 because the gate refused nothing in this build. The 4 that existed on the basis from before the repair are the reason this matching exists at all.

Where the gate refuses an upstream verdict, the scanner is the only source of evidence that remains. Suppressing the scanner therefore makes the ground supporting the refused verdict disappear.

## What the machine resolved before any inference {#resolved-before-inference}

Of the 2,997 scanner findings, 2,815 are wildcard CPE collisions that Grype's `matchDetails` already explains. Because those resolved without demanding any inference, the number that demanded a crosscheck is 107.

## Severity coverage {#severity-coverage}

Severity coverage over the 20,556 distinct CVEs comes out as follows.

| Source | Count out of the 20,556 |
|---|---:|
| CVSS | 18,715 |
| EPSS | all |
| KEV | 37 |

A CVE absent from EPSS is kept in the log as unknown. Ranking it as zero would line up the vulnerabilities with a later publication date at the tail of the queue. Because KEV is the exception to this treatment, absence from the catalogue means that no exploitation is known.

## The proposals and the overlay {#proposals}

The proposals this generation produced come out as follows.

| Proposal | Count |
|---|---:|
| `affected` | 2,954 |
| `under_investigation` | 2 |
| `not_affected` | 1 |

The single `not_affected`, which is `CVE-2026-74729` on `linux-yocto`, holds the release back because no approval exists for it.

The overlay holds 2,957 statements. Because the delta view represents one statement with one file, a review takes this diff as its baseline. The wording of a report is never used as the baseline for a review.

The gate refused 0 records and gave `pass` for 957, and [what the gate refused](gate.md#reference-build-outcomes) holds that breakdown. Affected files resolved for 491 of the 555 distinct CVEs, and [where the evidence came from](evidence.md#affected-files-coverage) holds that breakdown.

## What the model returned {#what-the-model-returned}

Of the model output that stays in the run as `skill-output.*.json`, L2 is Haiku 4.5 and L3 is Opus 5, both of them through Bedrock.

L2 returned 83 replies over 83 subjects, and it obtained affected files for 16 of them. What it obtained stays in the log as `derived:advisory_text`, at `strength` `weak`.

L2 produces a result only where the advisory text contains a path verbatim, for example `arch/x86/mm/cpu_entry_area.c` for `CVE-2023-3640`. The empty arrays the rest returned are the result "the text holds no path", so they are not treated as failures.

The outcomes of the 15 replies L3 returned over 15 subjects come out as follows.

| Outcome | Count |
|---|---:|
| accepted as a proposal | 14 |
| — evidence complete (`complete`) | 0 |
| — partial, waiting on a person | 13 |
| — refused (`refused`) | 1 |
| removed as a justification outside the vocabulary | 1 |
| proposal declined (`declined`) | 0 |

The single `not_affected` that reached the overlay derives from the L1 comparison of affected files. Because `CVE-2026-74729` went through no L3 inference, it does not appear in this table. That `complete` stands at 0 for L3 and that the overlay holds one `not_affected` therefore hold together. [The proposals and the overlay](#proposals) holds the proposal counts.

Producing no `complete` at all is what the design intends. The evidence missing on the 14 accepted proposals comes out as follows.

- 10 of them propose `vulnerableCodeCannotByControlledByAdversary`. The evidence satisfies 1 of the 2 items, and what is missing is `deployment_boundary_statement`.
- 4 of them propose `vulnerableCodeNotInExecutePath`. The evidence satisfies 1 of the 3 items, and what is missing is `entry_point_evidence` together with `init_unit_evidence`.

Because every missing item can be satisfied only by a human statement (`satisfied_by: human_statement`), the model keeps it in the log under `decision_needed_from` and sends the record to a person.

The one refusal is an example of the asymmetry in the evidence requirements working. For `CVE-2026-15308` the model asserted `init_unit_evidence` as `confirmed: true`. Because the id of that evidence is `machine_may: contradict_only`, a machine cannot take the positive side. `tools/aaa/justification_proposals.py` treated the assertion as a contradiction of the justification, so it marked the proposal itself `refused`. The model holding its confidence moved the verdict further away from `not_affected`.

The one removal is an invented term, so it is excluded with a reason as a justification absent from the standard vocabulary. Because the test decides by matching strings, it makes no guess at intent.

That the file list on the image side has not been measured yet is one reason the 14 L3 proposals wait on a person. [What has not been measured yet](open.md#not-yet-measured) holds the unmeasured items.

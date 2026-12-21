---
name: tool-output-reconciliation
description: Explain why two tools disagree about a CVE, and what a single tool's finding actually asserts. Use when the primary assessment and a secondary scanner reach different conclusions, or when a scanner's finding needs interpreting before it can be acted on. Names a cause from a fixed vocabulary and cites the fields that support it.
---

# Reconcile tool output

## Why this is a Skill and not a script

Reading a scanner's output and working out why it disagrees with another tool is
the part of triage that has always fallen to a person, because no tool
reconciles tools. Encoding every pairwise vocabulary mapping by hand would mean
maintaining it forever as those tools change.

It is also the safest thing to hand to a model, and the reason is worth being
precise about: **the output is a claim about documents, not about the world.**
"Grype matched on a CPE whose vendor field is a wildcard" is checkable against
the two documents in front of you. Compare that with "an attacker cannot reach
this code path", which is not checkable at all. Interpretation of documents is
verifiable interpretation.

## First, check whether it is interpretation at all

A large share of what looks like interpretation is structured data nobody reads.
Grype emits `matchDetails` with `matcher`, `searchedBy` and `found`; Trivy emits
`Status` and `DataSource`; OSV emits the range that matched. Before reasoning
about a finding, read what the tool already said about how it got there.

If the fields answer the question, say so and stop. A deterministic answer that
was sitting in the output is worth more than a well-argued one.

## Naming a cause

When the tools genuinely disagree, name the cause from this vocabulary. Prose
explanations cannot be counted, and counting is what turns a pile of
disagreements into a measurement.

| cause | what it means | how it is checked |
|---|---|---|
| `wildcard_cpe_collision` | the secondary matched a CPE whose vendor or product is `*` | read the CPE the scanner searched by |
| `identifier_absent_from_primary` | the primary never compared this component because it had no usable identifier | the component's purls and cpes |
| `version_string_unparsed` | a `+git`, snapshot or distro-suffixed version defeated one tool's parser | the version string and the range that was applied |
| `subpackage_duplication` | one upstream CVE reported against several subpackages of one recipe | the component names and their shared recipe |
| `reason_class_not_honoured` | the secondary does not read the primary's VEX, so it re-reports a settled CVE | the primary's status and reason class |
| `advisory_range_open_ended` | the advisory states no upper bound, so everything matches | the affected ranges in the record |
| `renamed_upstream_component` | the same software under two names, e.g. libcrypt and libxcrypt | the identifiers on both sides |
| `different_advisory_source` | the tools consulted different databases and those records disagree | the source each tool names |
| `genuine_coverage_gap` | the primary should have matched and did not, for none of the reasons above | everything above having been ruled out |

`genuine_coverage_gap` is the residual category and the most interesting one, so
it must never be the first answer. Reaching for it before ruling the others out
converts a mundane tooling artefact into an apparent defect in the primary
assessment.

## Output

```yaml
cve: CVE-2026-XXXXX
component: libpam
primary: { status: Ignored, reason_class: not-applicable-config }
secondary: { tool: grype, verdict: affected }
cause: wildcard_cpe_collision
citations:
  - field: secondary.matchDetails[0].searchedBy.cpes[0]
    value: "cpe:2.3:a:*:linux-pam:1.7.2:*:*:*:*:*:*:*"
    supports: the vendor field is a wildcard, so this matched on product alone
  - field: advisory.containers.cna.affected[0].cpes[0]
    value: "cpe:2.3:a:redhat:linux-pam:*:*:*:*:*:*:*:*"
    supports: the advisory names a vendor the component does not come from
secondary_cause: null
confidence_note: "both citations are verbatim field reads; no inference beyond
  comparing the two vendor fields"
```

### What a field path may start with

`tools/aaa/reconcile.py verify` re-reads every citation, so a path it cannot resolve is
reported as unverifiable however sound the reasoning behind it. These are the roots
it knows:

| root | what it is |
|---|---|
| `secondary.…` | the scanner output pinned for this run |
| `normalized.…` | the normalised component index |
| `advisory.…` | the advisory document, when the run supplies one |
| `subject.…` | the record you were asked about, as the run's own tools described it |
| `context.…` | your frozen context, including `absent_inputs` |
| `read_cve_record("CVE-…").…` | the tool call, re-run. An absent record resolves to `{"error": …}`, so citing the absence is allowed |
| `bundle_exists("component", "path")` | the tool call, re-run through the broker |
| `bundle_list("component", "pattern").…` | the same |

Cite `subject.component`, not `component`: a bare root that is not in that list
cannot be re-read. A tool call is re-run against the same frozen inputs, so cite it
exactly as you made it.

Every citation names a field path and a value. `tools/aaa/reconcile.py` re-reads each
one and rejects the record if a value does not match, so a cause asserted without
support does not survive.

## Boundaries

- **Never change a status.** The reconciliation explains a disagreement; what to
  do about it is decided elsewhere.
- **Cite fields, not impressions.** If the field that would prove the cause is
  not in the documents you were given, say the cause is unsupported rather than
  arguing for it.
- **One cause, or two at most.** A list of five is a way of not deciding.
- **Do not rank the tools.** "Grype is wrong" is not a cause; "the CPE it
  searched by had a wildcard vendor" is.
- When the cause is `genuine_coverage_gap`, say explicitly which of the other
  causes were ruled out and how. That claim carries the most weight and needs the
  most support.

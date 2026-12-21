---
name: advisory-prose-extraction
description: Extract file or function names from an advisory's description, for CVEs where no programFiles field and no resolvable patch reference exist. The last resort, and the weakest evidence in the system - use only after tools/sbom/affected_files.py has found nothing.
---

# Extract affected files from advisory prose

## Read this before starting

This Skill replaced a larger one. The original was going to derive affected files
from the CVE record and from patch references, and measuring that showed it was
mechanical: `tools/sbom/affected_files.py` resolves 108 of 145 CVEs on the reference
image with no inference at all — 101 because the record states `programFiles`
outright, 7 because a commit's own `.patch` lists what it changed.

So do not do that work here. If `tools/sbom/affected_files.py` has not run, run it.
This Skill exists for what it could not resolve: **no `programFiles`, and no
patch reference that any forge handler recognises.** On the reference image that
is 19 CVEs, 13 of them `expat` alone.

## Why this is the weakest evidence in the system

Everywhere else, a claim points at a structured field: a CNA published this file
list, a commit changed these files. Here the claim rests on reading a sentence.
The path might be named exactly, or paraphrased, or inferred from a function name
— and the last of those is not evidence.

That is why the output carries `strength: weak` and why the scoring keeps
provenance tiers. A file extracted from prose and a file published by a CNA are
not the same fact, and flattening them into "we have files" is how a weak claim
gets treated as a strong one.

## Procedure

1. Read the advisory description and any linked notes present in the frozen
   record. Nothing else — no live fetches.
2. Take a path **only if it appears verbatim**. `src/xmlparse.c` in the text is a
   path. "the tokenizer" is not.
3. If only a function name appears, report the function and no path. Do not map a
   function to a file: that mapping is a guess, and a wrong path is worse than
   no path because its absence from the compiled set reads as proof the code was
   not compiled.
4. Check each candidate against the evidence bundle before reporting it
   (`broker exists --component X --path p`). A path that does not exist upstream
   is a misreading, and reporting it would inject our own error into the
   deterministic check.
5. If nothing survives, say so. `affected_files: []` with a reason is the correct
   answer for most of these. An empty answer carries **no `provenance` and no
   `strength`**: both describe where a claim came from, and there is no claim. Put the
   reason in `note`. Inventing a provenance value for an empty answer - `no_evidence`,
   say - is refused by the output check, because the permitted set exists to stop this
   Skill claiming a route it did not take.

## Output

```yaml
cve: CVE-2026-56131
component: expat
affected_files: ["lib/xmlparse.c"]
provenance: derived:advisory_text
strength: weak
quoted:
  - "a crafted document can cause a buffer over-read in lib/xmlparse.c"
functions_only: []
upstream_existence_checked: true
note: >
  One path named verbatim in the description and present in the upstream
  archive. No programFiles, no patch reference.
```

`quoted` is required: the sentence the path came from, so a reviewer can judge
the reading rather than trusting it.

## Boundaries

- Never write a status, a justification or an evidence score.
- Never map a function name to a file path.
- Never report a path that failed the existence check.
- Zero files is the expected outcome for most records here. A padded answer costs
  more than an empty one, because a wrong path can produce a false not_affected
  and an empty one cannot.

# The completeness gate

The completeness gate holds the conditions under which an upstream `not_affected` is allowed to stand. Because a record whose conditions cannot be established is sent to `under_investigation`, this gate never acts in the direction of increasing the number of `not_affected` verdicts.

*A Japanese version of this page is at [日本語](../../ja/design/gate/)*

## Summary

What the gate judges follows from one principle, that absence of evidence is not evidence of absence. The fact that a source list does not contain the vulnerable file means "it was not compiled" only where the list is known to be a list of compiled sources.

Where the kind of list is unknown, an incomplete list and a true absence cannot be told apart from appearance alone. The gate holds the conditions under which that distinction does hold as a single table, and it refuses the records that do not meet them.

## Motivation

The mechanism itself is upstream, where it runs deterministically and waits for input. For example, in a plain build, a flat list passed through this path and produced `vulnerableCodeNotPresent`. In other words, the mechanism worked as designed, and the problem is on the input side.

Upstream runs the sanity test for the Linux kernel only. For every other component it accepts the list without checking that the list is a list of compiled sources. A `not_affected` derived from compiled-sources analysis can therefore stand for a component that never produced compiled-sources data at all.

In the `core-image-minimal` measurement, three verdicts of that shape stood. The breakdown of the counts is in [What the gate refused](../findings/gate.md#minimal-basis).

A measurement over a wider range produced a stronger form. For example, on the image built before upstream's compiled-sources filter was fixed, 963 `not-applicable-config` verdicts had no structural support. The canonical page for that measurement is [The compiled-sources setting](../findings/compiled-sources.md#filter-excluded-compiled-files).

## Out of scope

The gate judges a component only where upstream compared affected files against a source list and reached a verdict. Where no comparison happened, the gate asserts nothing.

What a refusal states is that this verdict has no grounds yet. The claim "the code is vulnerable" is not contained in it. Losing this distinction leaves the gate's output to be read as a count of vulnerabilities.

## Design

### The two lists differ in shape {#two-shapes}

A list of fetched archives and a list of compiled sources are told apart clearly by shape. The first holds only a few paths, stays at a depth of 0, and carries no compilable extension, whereas the second holds many paths, has depth, and carries compilable extensions.

```
linux-yocto   35,579 paths   max_depth 9   compilable extensions present
everything else   <=36 paths  max_depth 0  no compilable extension
```

`max_depth` is the sharpest test of the distinction, because a real source tree never turns out flat.

For a generic component the gate asks at the same time for at least 50 paths, a maximum depth of at least 2, at least one compilable extension, and a ratio of those of at least 0.10. A condition that asks only for a count of one or more falls short.

For the kernel, the gate keeps upstream's marker-path test in the same shape. Where this repository and upstream reach different verdicts, that disagreement becomes visible.

The threshold values live in `policy/triage-policy.yaml`, and the definition of each value is canonical in [Vocabulary](../reference/vocabulary.md). The calibration that put the ratio at 0.10 is set out in [The compiled-sources setting](../findings/compiled-sources.md#sanity-ratio-calibration).

### The condition table and the two directions {#conditions}

The problem being checked is one, whereas the directions from which it is reached are two. Where an upstream verdict exists, the gate checks whether that verdict has grounds. Where no verdict exists, the gate checks whether the evidence this repository can build is complete.

The gate holds the conditions once and changes only the subset it applies per direction.

| Condition | Verify | Propose |
|---|---|---|
| `gate.compiled_sources_enabled` | required | required |
| `gate.index_sanity` | required | required |
| `gate.affected_files_known` | only when available | required |
| `gate.affected_files_exist_upstream` | only when available | required |
| `gate.no_affected_file_in_index` | only when available | required |

![The two directions of the gate](../diagrams/gate.svg)

On the verify side, the gate may assume that the set of affected files existed, since upstream must have held the set to have reached that verdict. What it cannot assume is whether the source list the set was compared against was genuine.

The propose side has to establish the whole column of conditions, because a wrongly derived file name is absent from the compiled set for the reason that it exists nowhere. The counts per direction, and the count accepted on trust, are canonical in [What the gate refused](../findings/gate.md#verify-direction-trust).

### Where the two questions come from {#two-questions}

The two questions have different artefacts as their sources, so confusing them inverts a verdict.

```
bundle  does this path exist upstream at all?
index   was this path compiled into the image?
```

"Exists but was not compiled" counts as evidence, whereas "does not exist" indicates an error in the derivation. That is, the first becomes grounds that support a `not_affected`, and the second becomes a reason to derive the affected files again.

### Where a record that cannot be established goes {#refusal}

When a condition cannot be established, the record moves to `under_investigation` instead of moving to `not_affected`. The gate chooses refusal wherever it cannot tell.

Raising a threshold only increases refusals, and never decreases them. Because a refusal sends the record to `under_investigation`, no change to a threshold acts in the direction of increasing the number of `not_affected` verdicts.

That property also makes the gate's condition table a proposed implementation of the requests to upstream. Those requests are to extend the `sbom-cve-check` sanity test beyond the kernel, and at minimum to warn when this path runs for a component with no `COMPILED_SOURCES`.

## Alternatives

Building the gate as a threshold on a composite score was refused. A score is arguable, while a missing precondition is not open to argument. Holding the preconditions as a short list of booleans means a record says which condition was missing when it was refused.

The place where a score is used is the ranking side, and that split is set out in [The judgement boundary](skills.md#two-scores).

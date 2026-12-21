# The correction loop

Because a correction enters as an input, a reviewer names the artefact that produced the wrong verdict instead of editing the verdict. When that artefact is updated its hash changes, which makes a different frozen manifest and a different generation.

*A Japanese version of this page is at [日本語](../../ja/design/loop/)*

## Summary

Exactly one path for correcting a wrong verdict exists in this repository. A review comment identifies what produced the verdict rather than rewriting the verdict itself. Once the artefact so identified is updated and takes a different hash, that hash makes a different manifest, and that manifest makes a different generation.

A path that edits a verdict directly exists nowhere in this repository. In other words, every correction passes through the manifest at least once, as an update to an input.

## Motivation

An edited verdict cannot be re-derived, because no input exists that explains it. Whether an audit reaches the same conclusion a year later is not settled by the text recorded as the verdict. What settles it is which set of inputs that verdict read.

Treating a correction as an input makes the history of improvement readable as a diff. For instance, what changed in which generation, and which artefact update that change came out of, can be traced through the manifest digests.

## Out of scope

Whether a Skill has become cleverer cannot be tested. The only thing that can be tested is whether it overturned a verdict a human reached earlier, such as a `not_affected` that a reviewer had approved. The definition of a regression therefore rests on that one point as well.

The counts from the loop and the four-generation measurement are outside what this page covers, and those figures are held canonically by [Four generations of the correction loop](../findings/corrections.md).

## Design

### Stacking into the overlay {#overlay}

The same SBOM is assessed many times over, whereas what moves is the status alone. Since the SBOM is the document that describes what shipped, it does not change from one generation to the next.

This repository's statements are therefore placed in a separate overlay document that references the SBOM by digest, and they are added to it per generation. The primary VEX the build produced is never rewritten, so upstream's statements and this repository's statements remain as the statements of two authors.

### The targets of a correction and their scope {#targets}

The table below lists the targets a reviewer can name, together with the scope that a correction to each target reaches.

| Target | Scope |
|---|---|
| The identifier registry | All products, all generations |
| A procedural Skill | All products, all generations |
| A reasoning Skill | All products, all generations |
| A threshold in the policy | All products, all generations |
| Upstream `CVE_STATUS` | Every Yocto user, permanent |

A verdict that does not depend on the product moves outside this repository and becomes a `CVE_STATUS` entry in a recipe. Because that entry then disappears from every future delta, the strongest improvement turns out to be the same act as a contribution upstream.

### `registry.py apply` closes the registry side {#apply}

An approved mapping is the hash of a changed input, so unless a path exists by which that hash enters the next generation, the approval moves nothing.

`tools/aaa/registry.py apply` serves as that path, putting every approved identifier onto the normalised index and then recomputing the content digest while respecting any rejection.

A registry nobody applies is a write-only file. The state without this stage is the same as a state in which the act of approval exists and no result changes.

### How a regression is measured {#regression}

Every approval is recorded together with a frozen set of evidence, and an evidence fingerprint points at that set.

After a change, each corpus entry is re-assessed against its own inputs. Because an entry that flipped asks for an explicit re-approval, a change that quietly inverts a verdict is stopped at that point.

What the convergence measurement looks at is the size of the delta, which target resolved what, and recurrence. An item decided once that reappears in a later generation is a sign that the correction went to the wrong target.

An entry whose evidence moved is reported separately, because a different conclusion drawn from different inputs does not amount to a regression. Merging the two into one report counts an improvement as a regression.

### The release condition {#release}

A release can go out when no `under_investigation` remains in the delta and every `not_affected` carries an approval. Where that condition is not met, the release goes out with the `under_investigation` records declared.

Requiring everything to be closed before shipping creates pressure, and that pressure produces false negatives. What a release needs is an accurate description of what is still open.

What therefore stops a release is a `not_affected` without an approval, and nothing else. A state in which `under_investigation` records remain is not a condition that stops a release.

### Choosing the review path {#review-surface}

The review path can be either a GitHub pull request or `webapp/`, and a repository picks one of the two.

Running both at once puts two approval records on one verdict. `scripts/register-vex.sh` refuses a duplicate approval, so the second path shows up as a failure.

The body of the pull request is what decides whether the loop succeeds or fails. It is ordered by verdict rather than by report, every figure in it carries the path that produced it, and an absence is written down rather than omitted. What the review screen shows is held by [The review application](../reference/webapp.md).

## Alternatives

Describing a cause in free text was refused, because prose cannot be counted, whereas counting is what routes a correction. Holding a fixed cause vocabulary means the record itself settles which target to correct.

The values the cause vocabulary takes are canonical in [Vocabulary](../reference/vocabulary.md).

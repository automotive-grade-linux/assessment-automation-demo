# Identifiers and identity

That an SBOM records an identifier, and that the identifier reaches an advisory database, are two different facts. This design keeps the two as separate fields, so that the state of having failed to reach never turns into "no vulnerabilities".

*A Japanese version of this page is at [日本語](../../ja/design/identity/)*

## Summary

The presence of an identifier and the reach of an identifier are two different questions. For example, `pkg:yocto/...` is valid as a registered purl type, whereas no advisory feed sits behind it. A CPE with a vendor of `*` likewise matches on the product name and the version alone.

Every shipped component can therefore satisfy the Component Identifiers element of the CISA 2026 Minimum Elements while only a few of them carry an identifier that reaches a database.

## Motivation

Ignoring this difference lets the state of having failed to reach turn into "no vulnerabilities". When a scanner matches nothing, what the result means is that the scanner does not know that name. In other words, "there are no vulnerabilities" cannot be read off a result that matched nothing.

Once that misreading happens, a missing identifier becomes a silent false negative. A missing identifier is visible as a count, whereas a false negative is not visible at all, which is why the design stands on the side of forbidding the conversion structurally.

## Out of scope

A finding obtained by claiming to be another distro's package is never used to set a status. Declaring another distro for a Yocto image is a false claim about the product. The patched state of that other distro could otherwise hide a CVE this build carries.

The accuracy of the identity mapping itself is also outside what this page covers. Measurements of the mapping are held canonically in [How far identifiers reach](../findings/identifiers.md).

## Design

### The two fields that separate presence from reach {#two-fields}

The normalised index separates two fields. `identifier_candidates` says whether an identifier exists, whereas `has_usable_identifier` says whether that identifier reaches advisory data.

Folding the two into one field turns the coverage report into "the share of components with an identifier". That figure approaches 100%, yet it says nothing about the range in which triage can run.

### The limit lies on the consumer side {#consumer-limit}

SPDX 2.3 and CycloneDX 1.6 can both express several identifiers per component. Yocto also emits several of them, such as a purl and a CPE for the same component, for a great many shipped components.

Every major scanner reads one identifier only, so the limit lies in the implementation on the consumer side. The expressive power of the format is not where the problem sits. Work spent adding identifiers therefore does not move this limit.

### The three confidence tiers of a finding {#tiers}

A finding falls into one of three confidence tiers according to the path that produced it. Which path matched is settled by what the scanner recorded in its log about its own matching.

- `identity`: the path matched on a CPE with a real vendor.
- `weak`: the path matched on the name, with nothing else matching.
- `lookup`: the path claimed to be another distro's package.

![The three confidence tiers of an identifier](../diagrams/identity.svg)

For a `lookup` finding, `under_investigation` is the ceiling, because a finding from that path cannot become grounds that support a conclusion about this product. The only rows that become such grounds are the `identity` rows.

`lookup` is kept for the sake of recall after shipping. The primary assessment is frozen at build time, whereas advisory data is updated, and on top of that nobody rebuilds an image in order to check again.

The definitions of the three values are canonical in [Vocabulary](../reference/vocabulary.md), and the counts per path are canonical in [How far identifiers reach](../findings/identifiers.md#three-tiers).

### One package per component {#one-package-per-component}

At the scanner boundary, one package is emitted per component and every identifier that component holds is stored into it. No package is created per identifier.

Grype matches a VEX product against the purl of the package the finding landed on. A finding that landed on a package with no purl has no purl to match against, so no VEX statement reaches that finding.

CycloneDX cannot express this shape, because a CycloneDX component holds one `purl` and one `cpe` only. The measurement before and after is canonical in [How far identifiers reach](../findings/identifiers.md#package-per-component).

### The registry that stores identity alone {#identity-not-version}

Name matching for a component is where inference costs the most and where the result stays usable the longest. The judgement that this component is that upstream project does not change when the vulnerability database is republished, nor does it change when the same component is built at another version.

The registry holds identity alone and holds no version. Applying a mapping that includes the version as it stands would pass the scanner a wrong version and, on top of that, treat the component as already identified.

The implementation strips the version on acceptance and keeps it as provenance, and on output it attaches the version of that build. It keeps the shape of a tag, because the shape is approved knowledge.

The provenance that was kept is used for reporting only, never as a key. A mapping approved against one version that is in use on a build at another version is reported by the registry as `approved_against_another_version`. A mismatch is never taken for granted and passed over in silence. The measurement is held by [Recall after shipping](../findings/recall.md#identity-not-version).

### Where name matching happens {#where-it-runs}

Name matching does not happen in extraction, because every extraction stage is a tool and therefore cannot call a model. A build machine holds no model credentials, and in many cases it has no network either. If a model's output varies, re-registration breaks or the identity of the build changes.

A mapping holds for every build that ships that component. Since it is not a fact about one build, it belongs to a shared registry. What extraction carries out is no more than capturing the evidence a mapping needs while the build still exists.

Name matching runs only in a run that has unresolved entries in the queue. It reads the queue, asks only about the unresolved entries, and builds proposals from the answers. An empty queue is the steady state, and in that state no call happens.

The states that keep a component out of the queue are the following: the build has given it a usable identifier, the registry holds an approved mapping, or the log records that it was asked about and had no candidate.

Without a record that it was asked about and had no candidate, a component with no answer repeats a model call in every generation. Recording that state is what caps the cost. The counts are held by [Recall after shipping](../findings/recall.md#identity-paid-once).

## Alternatives

Rewriting the purl so that it reaches advisory data was refused. CPE is the only form that reaches advisory data with no extra claim, so rewriting `pkg:yocto` into another type adds no matches. The work that could be called "conversion" is the work of deciding the vendor itself.

The matches per form are canonical in [How far identifiers reach](../findings/identifiers.md#purl-rewriting).

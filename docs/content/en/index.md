# CVE triage for Yocto images

This proof of concept verifies the verdicts that Yocto's `sbom-cve-check` produced, supplies the inputs those verdicts were missing, and records each stage so that the same verdict can be re-derived later. This site holds the design that follows from that aim, together with the figures measured on a real build.

*A Japanese version of this page is at [日本語](../ja/)*

![The pipeline stages and the split at registration](diagrams/process.svg)

## What it is

The triage verdict belongs to upstream, in that `sbom-cve-check` decides deterministically whether a CVE affects the product. This proof of concept does not re-run that triage; it takes the upstream verdicts as input and carries only the roles below.

- It verifies: it checks each upstream assertion against upstream's own data, and refuses the ones whose support is too thin.
- It supplies inputs: where the deterministic analysis cannot run, it produces the input that the analysis asks for.
- It records: it pins the inputs of every stage by digest, so that a verdict can be re-derived later.

Those roles are implemented as the completeness gate, the derivation of affected files, and the input manifest of each run. The gate holds the conditions under which an upstream `not_affected` is allowed to stand, such as the presence of the patch the claim rests on. The derivation builds the set of affected files that upstream did not have. It is the manifest that makes a later re-derivation possible, because it closes by digest the whole set of inputs one generation read.

### Vulnerability matching stays out

Matching a vulnerability database against components is out of scope for this proof of concept. Since upstream carries out that matching deterministically, holding two copies of it would only add the question of which of the two verdicts is correct. This proof of concept asks a different question instead: what each upstream verdict rested on.

### What is out of scope on purpose

The items below are not part of this proof of concept. Some of them belong to the wider SBOM operations platform, which is why nothing here implements them.

- licence determination
- policy evaluation with OPA
- ticket issuing
- dashboards
- one artefact that combines SBOM and VEX
- conversion to CSAF
- continuous monitoring

The reason SBOM and VEX are not combined into one artefact is invariant 6, in [the invariants](design/index.md#invariants), and the canonical statement of the whole boundary is [Implementation status](status.md#out-of-scope).

## Why

Both of the constraints that fix this design come from the order in which a Yocto build and the vulnerability work proceed, so no choice of technology removes them.

The first constraint is the time placed between reading and judging. A CVE verdict has to be revisited after the product has shipped, and by then the build directory has been deleted. In other words, the facts that only the build directory reveals can be read on a single occasion, while the build still exists. Extraction therefore takes all of those facts on that one occasion.

The second constraint is the repetition of assessment against one build. One build is assessed again each time an advisory appears, so the list of components does not change from generation to generation and only the status of each CVE moves. This property is what produces the shape that holds the VEX apart from the SBOM.

Where each of the two constraints appears is stated stage by stage in [The design](design/index.md).

## How to use it

The reading order follows the purpose for which a page is chosen. One page belongs to a single group, so an explanation never turns into a procedure while it is being read.

To understand why the design has this shape, open the pages below that argue the design.

| Page | What it holds |
|---|---|
| [The design](design/index.md) | The two constraints the design follows, and how registration, triage, VEX, identity and the correction loop fit together |
| [The completeness gate](design/gate.md) | The conditions under which an upstream `not_affected` is refused, and what a refusal means |
| [Identifiers and identity](design/identity.md) | Why `pkg:yocto` reaches no advisory feed, and what a mapping settles |
| [The judgement boundary](design/skills.md) | What a model may read, and what it may not |
| [The correction loop](design/loop.md) | How a wrong verdict gets corrected |
| [The stages](pipeline/index.md) | The order of the stages, and which stages need the build directory |
| [Splitting at registration](pipeline/split.md) | What the build repository and the SBOM repository hand over to each other |

To run it yourself, open the pages below that give the steps.

| Page | What it holds |
|---|---|
| [Three paths](verify/index.md) | The three paths, what each one establishes, and where each one stops |
| [Path B: assess a real build](verify/build.md) | The steps from a build to a registered and assessed build |
| [Path C: approve on GitHub](verify/github.md) | How to confirm that approval happens on a pull request |
| [Repository settings](verify/repository.md) | What to set on the repository before the loop runs |

To look up the definition of an artefact or a field, open the reference pages below.

| Page | What it holds |
|---|---|
| [Where things are](reference/index.md) | The index of the six reference pages |
| [Two artefacts](sbom/index.md) | Field by field, what the distributed document and the index keep |
| [CISA 2026 Minimum Elements](sbom/minimum-elements.md) | The 23 elements, and how far they are met |
| [Three layers of validation](sbom/validation.md) | Who asserts that this document is valid |
| [Vocabulary](reference/vocabulary.md) | The fields this repository defined, and the closed sets of values |

To see the measured figures and what was left unbuilt, open the pages below.

| Page | What it holds |
|---|---|
| [Bases and denominators](findings/index.md) | Which build each figure comes from, and what the denominator is |
| [What the primary assessment left](findings/primary.md) | What upstream decided, and what it left behind |
| [One generation end to end](findings/generation.md) | The output of one full generation |
| [Not yet measured](findings/open.md) | The limits of this proof of concept |
| [Implementation status](status.md) | What works, what is out of scope, and what is undecided |

Every figure quoted outside this repository carries the run id and the manifest digest, because a ratio with no snapshot date cannot be treated as a measurement and because the same quantity changes value with the denominator. For example, one count can be quoted against three different populations, so the canonical definition of each denominator is in [Bases and denominators](findings/index.md#populations).

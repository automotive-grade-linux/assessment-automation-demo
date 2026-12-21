# CISA 2026 Minimum Elements for a Software Bill of Materials

*A Japanese version of this page is at [日本語](../../ja/sbom/minimum-elements/)*

The field list of the normalised SBOM is drawn from CISA 2026 Minimum Elements. This page states
how far the 23 elements are satisfied, which elements are declared as ones we cannot satisfy,
and the denominator those judgements use. The figures are read from
`minimum_element_coverage` and `known_unknowns` in the registered `normalized.index.json` of
the reference build.

## The version of the source {#source}

The formal title is *CISA 2026 Minimum Elements for a Software Bill of Materials*, and the
source is its version 2.1, the final version CISA published on 2026-07-29 with NSA, FBI and
international partners. The final version is what replaces the 2021 NTIA baseline. The version
was checked against the document itself, and the prose below calls the standard CISA 2026
Minimum Elements.

The 23 elements divide into 9 of SBOM metadata, 8 of component data, and 6 of practices and
processes. Those first two groups hold the 17 data fields, of which 13 are satisfied completely
while the remaining 4 are declared as elements we cannot satisfy.

**The list is the material for considering which fields to carry.**
**It is not held up as a standard against which conformance is declared.**
What an SBOM has to carry to be enough, and how that is measured, is a deliverable of the wider
SBOM operations design. In other words, this repository has not settled it.

Because every element is retained, the normalised SBOM is also the document a recipient gets.
This also means that no separate reduced SBOM is produced for distribution, because two
documents that disagree leave nobody able to say which one is right.

The structure of the elements has changed from the 2021 NTIA baseline. That change removed
Access Control and folded it into Distribution and Delivery, and it replaced Known Unknowns
with Explicitly Identifying Unknown Information. It also renamed Supplier Name to Component
Producer, Other Identifiers to Component Identifiers, and Version of the Component to Component
Version.

## Shipped components as the denominator {#denominator}

The test is whether the component installed into the image, so only a component that carries
`install` in `software_primaryPurpose` is counted and a package element never is.

A recipient should be able to conclude that what the SBOM does not list cannot affect them.
A host compiler that never shipped must not appear in the document, and build-only
components and fetched source archives stay out of the denominator.

The judgement reads the purpose of a component. The purpose is what decides, so a component
named `-native` or `-cross` goes through the same install test whatever its name suggests.
The components did not install, which keeps them out of the denominator.

The denominator of the reference build is 435 shipped components, whereas `core-image-minimal`
has 110 shipped components. Since the denominators differ, the figures of the two builds cannot
be compared side by side. The definition of each denominator is on
[Bases and denominators](../findings/index.md#populations).

## The 9 SBOM metadata elements {#sbom-metadata}

| Element | Satisfied | Note |
|---|---|---|
| SBOM Author | 1/1 | The author of this document is this tool |
| SBOM Author Signature | 0/1 | Nothing here signs. A key belongs to whoever publishes |
| SBOM Data Format Name | 1/1 | SPDX |
| SBOM Data Format Version | 1/1 | 3.0.1 |
| SBOM Generation Context | 1/1 | `software_sbomType: build` |
| SBOM Timestamp | 1/1 | The extraction time. Upstream's value is not used |
| SBOM Tool Name | 1/1 | `assessment-automation tools/sbom/normalize.py` |
| SBOM Tool Version | 1/1 | Carried as a purl identifier on the `Tool` element |
| SBOM Version | 1/1 | Carried in the name of `software_Sbom` |

The denominator is 1 because these are requirements about one SBOM.

The place each element is carried in is the following.

| Element | Where it is carried |
|---|---|
| SBOM Generation Context | `software_Sbom.software_sbomType = ["build"]` |
| SBOM Version | `software_Sbom.name`. SPDX 3.0.1 has no dedicated field |
| SBOM Tool Version | `externalIdentifier` on `Tool` (`pkg:generic/assessment-automation@0.1`) |
| SBOM Author | From `CreationInfo.createdBy` to our own `SoftwareAgent` |

`Tool` has no version property, which is an SPDX constraint. The constraint is why Yocto
embeds the version in the name string (`oe-spdx-creator 1.0`), which leaves the recipient
parsing prose, so the version is carried here as an identifier instead.

The timestamp arrives through `--created`, which `extract-local.sh` fills with `extracted_at`
from the extraction log instead of reading a clock. The same input therefore produces the same
bytes, per invariant 1.

Upstream's own timestamps are the source dates that reproducible builds fixed (161 records, all
`2009-04-20T02:00:22Z`). Because the element asks for a different value, those are not read as
the SBOM Timestamp. The field carries a further constraint, since SPDX 3.0.1 requires a
`Z` terminator on `created` and rejects `+00:00`, which the validator reported.

## The 8 component data elements {#component-data}

| Element | Satisfied | Note |
|---|---|---|
| Component Name | 435/435 | |
| Component Version | 435/435 | |
| Component Identifiers | 435/435 | 31 of them reach an advisory database |
| Component Hash Value | 0/435 | Yocto states none on a shipped package |
| Component Hash Algorithm | 0/435 | With no value there is nothing to describe |
| Component License | 435/435 | |
| Component Producer | 0/435 | Upstream keeps no original project name |
| Component Dependency Relationship | 2,289 edges | No denominator. The number of edges is the answer |

Component License is satisfied on all 435 because the denominator is the shipped components. If
771 is taken as the denominator, the satisfied count stays at 435, which leaves the remaining
336 blank. Those 336 are the 168 fetched source archives and the 168 recipe-level elements that
produce no package. An element that produces no package holds no package-level declaration, and
that absence does not amount to a gap. Reporting those 336 as licence blanks would be
wrong.

An identifier exists on all 435 components, although only 31 of them reach an advisory
database. These two are held as separate fields in the index, where `identifier_candidates` is
a statement about existence and `has_usable_identifier` is a statement about usefulness.

`pkg:yocto/...` is a well-formed purl with no advisory feed behind it. It satisfies the element,
although it does not serve the purpose of looking up a vulnerability. The counts and their
breakdown are on
[Every shipped component carries an identifier](../findings/identifiers.md#reach).

A gap separates satisfying an element from identifying why the element exists, and that gap is
widest at the identifiers. For the other 7 of the 8 elements, the count satisfied and the count
that is useful do not diverge this far.

## The 6 practices and processes elements {#practices}

| Element | How it is handled |
|---|---|
| Machine-Processable Data | SPDX 3.0.1 JSON-LD. An outside implementation answers valid |
| Explicitly Identifying Unknown Information | An element we cannot satisfy is declared. The successor to Known Unknowns in the 2021 NTIA baseline |
| Coverage | Shipped components are covered. Build-only ones are excluded deliberately |
| Accommodation of Updates to SBOM Data | A correction changes an input and makes another generation. No artefact is rewritten |
| Distribution and Delivery | Out of scope here. The delivery path is an operational decision |
| Frequency | The same. The scope ends at registration being the trigger |

## Declaration of the elements that cannot be satisfied {#known-unknowns}

CISA 2026 Minimum Elements replaced Known Unknowns with Explicitly Identifying Unknown
Information, which asks an author to separate what they do not know from what they hold and
withhold. Each entry below is of the first kind, and each is recorded as `withheld: false`.
This declaration is itself one of the elements, so a declared gap conforms to the standard.

### Component Producer

The element asks for the name of the original project or the maintaining organisation, and that
name is absent from the Yocto SBOM. This leaves a homepage and a recipe layer as hints a person
could follow, although they do not amount to the entity name the element asks for.

The practice of counting those hints as satisfaction was stopped. Because 421 components of the
reference build carry a hint, counting them would report 421 of 435 satisfied where the real
answer is 0. The same happened in the `core-image-minimal` measurement, which read as 105 of
110 while the real figure was 0 of 110.

Setting `SPDX_PACKAGE_SUPPLIER` does not solve it, because that field names the distributor.
That confusion is why CISA 2026 Minimum Elements renamed Supplier Name to Component Producer.

### Component Hash Value and Component Hash Algorithm

This is the result of a choice to leave the value out after recognising that the element exists.

The element points at the artefact of an executable component, that is, the `.ipk`. The
artefact is distinct from the patched source tree (`S`), which falls outside what the element
asks for. Where `SPDX_INCLUDE_SOURCES` is enabled, the patched sources do carry a hash per File
element, and that hash answers a different question: which files went into the build.

In the reference build each of the 435 shipped components corresponds to one `.ipk`. The
correspondence was confirmed by measurement, since `spdx30_tasks.py:925` creates one
`software_Package` per package.

The value was still left out, because matters that have to be decided remain open.

First, subpackages exist, and one recipe builds many packages, so this reference build generated
5,914 `.ipk` files of which 435 went into the image. For example, `acl` generates `acl`,
`acl-dev`, `acl-dbg`, `acl-doc` and `acl-locale-*`.

An installed subpackage appears as a shipped component in its own right, for example
`glibc-locale-en-gb` and `mc-locale-en-gb`. By contrast, `glibc-locale` carries only a
`specification` purpose and did not ship. A hash lands on a package element, and a recipe-level
element never carries one. Only what shipped enters the distributable subset, so the
granularity has to be settled first.

Second, more than one package format is possible for the same component. The reference build
produces `.ipk` only, although listing deb and rpm in `PACKAGE_CLASSES` would give the same
component two or three artefacts. The element asks for one value and one algorithm, so which
one to choose has to be decided.

Third, the unit a recipient receives is not fixed to one either. For whoever receives the image,
the image hash is what they verify, and it already exists as `sha256_file`. A per-package hash
means something only where distribution happens by package.

Reproducible builds are required as a precondition, because if two builds from the same source
give the `.ipk` different hashes, that value cannot serve a recipient's verification.

The element itself states that an author without access to the executable artefact should mark
the value unknown. The provision covers us, since our position is that of reading an SBOM.
The value is upstream's to state, so it is filed as a request on
[No package hash](../findings/upstream.md#defect-10-no-package-hash).

### SBOM Author Signature

This element stays unsatisfied because the signing key belongs to whoever publishes the
document, and this repository does not publish it.

## Why this tool is the SBOM author {#authorship}

What is distributed is the reduced document, and we produced it. Therefore the SBOM Author is
`normalize.py`, and Yocto does not count as the SBOM Author, because what Yocto produced is the
image SBOM before the reduction.

`normalize.py` authors its own `CreationInfo`, `SoftwareAgent`, `Tool` and `software_Sbom`
elements. Upstream's `CreationInfo` records stay on the package elements, and the image SBOM of
the reference build holds 161 of them. The count shows Yocto merging 161 partial
documents.

Therefore who stated the component data and who reduced it both remain readable from the
document. Both assertions coexist in the same document, although they are never mixed together.

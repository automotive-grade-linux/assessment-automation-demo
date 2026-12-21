# Two artefacts

*A Japanese version of this page is at [日本語](../../ja/sbom/)*

`tools/sbom/normalize.py` reduces the image SBOM to two artefacts, of which
`normalized.spdx.json` is the one a recipient gets and `normalized.index.json` is the one the
assessment loop reads. This page states which fields stay in the distributable document, which
elements are dropped, and where a dropped one can be retrieved from. The figures come from
`core-image-full-cmdline` / `genericx86-64`, poky wrynose, registration `a10555c9a3c6b520`.

## The distributable document and the document the assessment loop reads {#two-artefacts}

The reduction splits into two artefacts, and the reasons for not mixing them into one document
are the following.

First, a derived field is our own judgement, so mixing it into the distributable document would
leave a recipient unable to separate that judgement from an upstream fact. Second, a build-only
component in the distributable document would break the recipient's own reasoning that a
component absent from the SBOM cannot affect them.

|  | `normalized.spdx.json` | `normalized.index.json` |
|---|---|---|
| Format | A subset of SPDX 3.0.1 | Our own schema `aaa.normalized-sbom/1` |
| Distributed | Yes | No |
| Size | 1,154,325 bytes (1,386 elements) | 742,182 bytes |
| Content | Only what shipped | Derived fields on all 771 components: shipped, build-only and fetched archives |
| Who reads it | Recipients, SPDX tools, the separated VEX | The assessment loop, `skills/` |

The input image SBOM is 1,092,575,205 bytes, whereas the two artefacts together come to 0.17%
of that figure.

On `core-image-minimal`, 65.9 MB becomes 1,040 KB and 338 KB, which is 2.09% in total. These
two ratios cannot be read side by side, because the reference build has compiled sources
enabled for every recipe while the `core-image-minimal` measurement had it enabled for one
recipe only. The two image SBOMs therefore differ in size by two orders of magnitude.

## Fields the distributable document keeps {#kept}

The authoritative list of the fields that stay is `KEEP_PACKAGE_FIELDS` in
`tools/sbom/normalize.py`.

| Field | Why it stays | Present in the reference build |
|---|---|---|
| `type`, `spdxId` | Element identity. A VEX joins on `spdxId` | Yes |
| `name` | Component Name | Yes |
| `software_packageVersion` | Component Version | Yes |
| `externalIdentifier` | Component Identifiers | Yes |
| `software_packageUrl` | The same, duplicated by Yocto | Yes |
| `verifiedUsing` | Component Hash | No |
| `suppliedBy` | Component Producer, where stated | No |
| `creationInfo` | What SBOM Author, Tool and Timestamp point at | Yes |
| `software_homePage` | A provenance hint | Yes |
| `software_downloadLocation` | A provenance hint | No |
| `software_sourceInfo` | The recipe filename and the layer name, which is as close to a producer as Yocto gets | Yes |
| `software_primaryPurpose` | Whether the component shipped. This fixes the denominator | Yes |

`verifiedUsing` and `suppliedBy` are in the list but do not appear on a shipped package of the
reference build. That is, the list reads as an instruction to keep a field wherever it exists.

`verifiedUsing` does appear on the fetched source archives, since Yocto records the hash of a
downloaded archive without carrying it to the package built from that archive, which leaves
Component Hash at 0 of 435. This gap stays as it is, because no step fills it in by inference.

## Fields and elements that are dropped {#dropped}

The counts are read from `dropped` in the registered `normalized.index.json` of the reference
build.

| Dropped | Count | Why |
|---|---|---|
| `software_File` | 819,900 | Per-file entries. The broker retrieves one by digest when it is needed |
| `hasDeclaredLicense` (from a file) | 802,152 | Component License is enough per package |
| `hasOutput` | 675 | Structural in appearance, and what it points at is a file |
| `generates` | 435 | An edge to a build element, which is not a dependency |
| `security_Vulnerability` | 343 | A status has a lifetime of its own |
| `security_VexFixedVulnAssessmentRelationship` | 272 | The same |
| `build_Build` | 243 | A large dictionary of unexpanded variables, which cannot serve as evidence |
| `hasInput` | 234 | Structural in appearance, and what it points at is a file |
| `patchedBy` | 128 | A relationship on the status side |
| `security_VexNotAffectedVulnAssessmentRelationship` | 71 | The same |
| `hasAssociatedVulnerability` | 71 | The same |
| `description`, `summary` | 676 each | Prose. Outside CISA 2026 Minimum Elements, and most of what remains |
| `externalRef` | 42 | Outside CISA 2026 Minimum Elements |
| `SpdxDocument` | 1 | A subset is not the original document |
| `software_Sbom` | 1 | Upstream's SBOM element. The normalised document authors its own |

The total number of relationships cannot be added up from this table. The table lists counts
per kind, so the two `security_Vex*` rows give counts of relationship elements rather than of
edges. Counting only the dropped relationships gives 803,695, which is the figure that pairs
with the 2,289 dependency edges the distributed document keeps.

The 802,152 for `hasDeclaredLicense` (file source) carries a note. It was measured before
licence-relationship classification was changed to a form that does not depend on element
order, and the package-level declarations of the 168 fetched archives are counted inside it as
file-level ones, which leaves the true count unmeasured. The table still gives 802,152,
because the plan and the later gap review disagreed over this note, and the value the
registered `normalized.index.json` of the reference build actually holds was taken.

Dropping `security_*` is the design's branch point. Because a status moves per generation while
the SBOM does not, what every assessment re-derives does not belong inside a document that
stays still. This is where the invariant against combining SBOM and VEX into one artefact
appears.

OpenEmbedded's own `extension` (100 of them, carrying `is-native`) is absent from this table.
The removal happens in the repair step, which runs before field selection, so the count stays
in `upstream_repairs`. The repairs are described in
[mechanical repairs to upstream defects, counted](validation.md#upstream-repairs).

## The kinds of relationship that stay {#relationships}

The relationships that stay are `contains`, `dependsOn`, and those `hasDeclaredLicense` and
`hasConcludedLicense` relationships whose source element is a package.

A licence relationship is classified by the type of its source element. Where that source is a
package the relationship stays, and where it is a file the relationship is dropped and counted
into `relationship/<type>(file)` under `dropped`. Such a source, for example an id absent from
the document or an element of another type, is counted into
`relationship/<type>(unclassified)` and raises a warning on standard error. The exit status
stays 0 even where that warning is raised.

A non-zero `unclassified` count means that the shape of the input changed, whereas for the
reference build the key does not appear in `dropped` at all.

A relationship that falls into `unclassified` is dropped, so a component whose only declaration
was that relationship reads to a recipient as having no declaration. This is not a gap that
stops distribution of a shipped component, because the route that declares an unsatisfied
element records it. Such a case never occurred on the reference build, where all 435 shipped
components hold a package-level declaration. The form of the declaration is given on
[CISA 2026 Minimum Elements](minimum-elements.md#known-unknowns).

The document is read twice to classify them, because the first pass collects package and file
ids only while the second pass classifies each declaration where it is read. That order is
needed because Yocto sometimes records the declaration of a fetched archive before the package
element it belongs to. Instead the relationships could all be held in memory and classified at
the end, although memory then grows with the number of relationships, and an image SBOM holds
hundreds of thousands of per-file declarations.

Dependency edges come from upstream's `dependsOn` elements, which are carried through verbatim
rather than minted here. Because minting them would make us supply the id and the
`creationInfo`, we would be writing elements without the `creationInfo` that SPDX 3.0.1
requires of every Element. Those upstream elements instead leave in the document who asserted
which edge, and on the reference build they number 2,289.

`hasInput` and `hasOutput` look structural, although what they overwhelmingly point at is a
file, so the edges that tie a build to its sources sit in the compiled-sources index rather
than in this document.

The `@graph` of the reduced document holds 1,386 elements, and the breakdown by type is the
following.

| Type | Count |
|---|---:|
| `software_Package` | 509 |
| `Relationship` | 435 |
| `LifecycleScopedRelationship` | 293 |
| `CreationInfo` | 95 |
| `simplelicensing_LicenseExpression` | 48 |
| `Tool` | 2 |
| `Organization` | 1 |
| `SoftwareAgent` | 1 |
| `simplelicensing_SimpleLicensingText` | 1 |
| `software_Sbom` | 1 |

The 95 `CreationInfo` records are 94 from upstream and 1 from this tool. All 435
`Relationship` elements are `hasDeclaredLicense`, one for each of the 435 shipped
components. All 293 `LifecycleScopedRelationship` elements are `dependsOn`, and those 293
elements express the 2,289 edges between components.

Keep an element count and a component count apart when quoting either. There are 509 package
elements against 435 shipped components, because one component can hold both a recipe element
and a package element. A relationship element count and an edge count are two different
quantities in the same way: 293 gives the number of relationship elements, whereas 2,289 gives
the number of edges those elements express. The denominator discipline is stated
authoritatively in [Bases and denominators](../findings/index.md#populations).

## Reuse of the original ids {#ids}

`spdxId` is reused verbatim because the separated VEX points at it, and minting a new id would
break that join without raising an error, which lets the work proceed with nobody noticing.

The exception is the `@id` of `CreationInfo`, which carries no `spdxId` because `CreationInfo`
is not an Element. That is why Yocto itself emits it as a blank node, for example
`_:CreationInfo0`.

References have to close inside the document. When a subset keeps an element and drops what it
references, a dangling reference is left behind, and an SPDX validator rejects the whole
document rather than the one element, so a single missing reference fails the document as a
whole. `normalize.py` adds what a kept element points at until the closure is stable,
following `creationInfo`, `createdBy`, `createdUsing`, `suppliedBy`, `from` and `to`.

## Fixing the order and the formatting {#ordering}

The hash of `normalized.spdx.json` enters the registration digest. If the order and the
formatting followed the order of the input, two documents with the same content would look like
different documents.

Elements are ordered with `CreationInfo` first, then by type, then by id, and an array inside an
element is treated as a set. Both `externalIdentifier` and `to` have an order of their own:
`externalIdentifier` orders `packageUrl` first, then by kind, then by identifier, then by the
whole entry, and `to` orders by the id string. The strings compare by Unicode code point, so
the order does not depend on the locale or on the Python version.

Sorting happens after licence declarations are classified and immediately before output.
Because that classification does not depend on element order, no intermediate file is written
for the sort. `source.sha256` in the index stays the hash of the original input.

The formatting matches what Prettier 3 gives JSON by default: two-space indentation, sorted
keys, objects always expanded, and an array of scalars on one line where it fits in 80 columns
and one item per line where it does not. Applying Prettier in an editor therefore does not
change the file.

Prettier itself is never run, and `normalize.py` emits the same shape instead, because running
Prettier would require Node.js in every environment that normalises an SBOM. It would also tie
the output bytes to a Prettier release, which can change them.

Prettier and Python write two values differently, namely a non-integer number and an array
inside an array. The two have never appeared in this document, and `normalize.py` stops
without emitting if one of them does appear.

This order and formatting belong to `normalized.spdx.json` alone, while the index and the other
artefacts are written by `spdxio.write_json` with an indentation of 1.

## Fields of the index {#index-fields}

The index is the artefact that is not distributed, and it keeps upstream's facts and our own
derivations apart.

The fields it keeps for each component are the following.

| Field | Meaning |
|---|---|
| `name`, `versions`, `purposes` | Upstream's facts |
| `purls`, `cpes` | Upstream's facts |
| `identifier_candidates` | How many identifiers exist. A statement about existence |
| `has_usable_identifier` | Whether one reaches an advisory database. A statement about usefulness |
| `has_hash`, `has_license` | Whether the evidence is complete. `has_license` is true where any element of the component carries a per-package declaration, and a fetched archive counts |
| `producer_hint` | A hint a person can follow: a homepage, a recipe layer. The name says it is not the element's answer |
| `supplied_by` | Only where upstream emitted `suppliedBy`. Null for every component of the reference build |
| `deferred.elements` | Element ids in the original SBOM. The broker resolves by these |
| `deferred.file_count` | How many files were removed. A record of what went |

The fields it keeps for the document as a whole are the following.

| Field | Meaning |
|---|---|
| `schema` | `aaa.normalized-sbom/1` |
| `build_id` | Which build this is the normalisation of |
| `selection_criterion` | The basis for the field selection, stated in the document itself |
| `source.artefact`, `source.sha256` | What it was built from. The broker traces the original by these |
| `sbom_generation_context` | `during_build`. Recorded because it cannot be derived from the artefact |
| `component_counts` | 435 shipped, 168 build-only, 168 fetched archives |
| `relations` | Dependency edges at component-name level: 2,289 |
| `minimum_element_coverage` | Completeness per element of CISA 2026 Minimum Elements, with its denominator |
| `known_unknowns` | The declaration for an element nothing supplies |
| `dropped` | The kind and count of what was removed |
| `upstream_repairs` | How many upstream defects were repaired mechanically |
| `content_digest` | The digest of the content. The registry verifies it |
| `normalised_at` | A timestamp. Outside `content_digest`, per invariant 1 |

How to read `minimum_element_coverage` and `known_unknowns` is on
[CISA 2026 Minimum Elements](minimum-elements.md).

## The route for retrieving removed information {#deferred}

Reducing 1 GB to 2 MB loses information, although most of what was removed is per-file records.

When one of those records is needed, `tools/aaa/broker.py` retrieves it from the original
artefact by digest and appends the reference to the run's access log. The detail therefore
leaves the loop and stays retrievable on request.

The kind and count of what was removed stay in `dropped` in the index, which lets a recipient
tell "not recorded" from "does not exist".

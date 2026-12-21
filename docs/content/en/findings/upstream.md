# Defects to report upstream

*A Japanese version of this page is at [日本語](../../ja/findings/upstream/)*

This page lists 12 defects to report upstream, ordered from the hardest to argue against. Where another page holds the canonical count for an item, this page states only the request and the source, then links there. For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## The mapping from `no-version-ranges` to `Unknown` {#defect-01-no-version-ranges}

When an advisory carries no version range at all, upstream emits `Unpatched`, although it ought to map that case to `Unknown`. On the reference build, 25 records fall into it.

The `Unknown` state already exists in `cve-check-map.conf`, and it even carries a comment saying to use it when the presence of a vulnerability cannot be concluded. This request therefore adds no implementation, and the only thing that changes is the mapping. [What the primary assessment left behind](primary.md#no-version-ranges) holds the count and the examples.

## Testing a source list by its provenance {#defect-02-source-list-provenance}

`sbom-cve-check` does hold a guard against deriving this verdict with no data, yet that guard never fires. Because `add_download_files` runs unconditionally, any recipe with a `SRC_URI` has its fetched archive enter the source set of `hasInput`, which keeps the set from ever being empty. The verdict then rests on nothing more than a basename match against a tarball name.

What the test examines should therefore change from whether the set is empty to where the list came from. Extending the kernel sanity test to the other recipes is the remaining half of this proposal. At the very least, a warning should be emitted when this path runs for a component that has no `COMPILED_SOURCES`.

[The compiled-sources setting](compiled-sources.md#empty-test-cannot-fire) holds the mechanism. The evidence consists of the three verdicts detected on the `core-image-minimal` basis, which [what the gate refused](gate.md#minimal-basis) holds. The guard is not what holds back the reach of this path, and that the completeness of `programFiles` is what decides it is described by [the compiled-sources setting](compiled-sources.md#programfiles-limits-reach).

## A mark for compiled sources in SPDX {#defect-03-mark-compiled-sources}

The fact that a source list has been narrowed to the compiled files cannot be read from the artefact. Since that leaves the gate with no option but to read it from the build, the SPDX side needs a mark for it. The compiled-sources index of this repository is one proposal for that implementation.

## The unexpanded values `SPDX_INCLUDE_BUILD_VARIABLES` leaves behind {#defect-04-build-variables-unexpanded}

Because `SPDX_INCLUDE_BUILD_VARIABLES` logs each variable at its value before expansion, the original intent of telling builds apart by their configuration cannot be realised in that form. [The compiled-sources setting](compiled-sources.md#unexpanded-variables) holds the figures.

## The `not-applicable-platform` mapping and the granularity of a class {#defect-05-not-applicable-platform}

The mapping from `not-applicable-platform` to `vulnerableCodeNotPresent` does not match the granularity of a class. Because one class carries two meanings, a mapping whose unit is the class cannot come out right whichever term it selects. For example, the two meanings are set out by [what the primary assessment left behind](primary.md#justification-mapping).

## The disagreement in `security_vexVersion` {#defect-06-vex-version}

That the value of `security_vexVersion` disagrees with itself inside a single document is a defect that is both small and free of any room for interpretation. [The compiled-sources setting](compiled-sources.md#unexpanded-variables) holds the counts.

## The duplicated revision in a `pkg:github` purl {#defect-07-duplicated-revision-in-purls}

The duplication of `@<sha>` in a `pkg:github` purl affects 12 components on the reference build. **Upstream has completed this one.** The repair that was sent entered wrynose as oe-core [`c89778d7b6`](https://git.openembedded.org/openembedded-core/commit/?id=c89778d7b6), so this repository carries no patch for it. The version that landed differs from the one that was sent only in its quoting.

## `software_primaryPurpose` changing with a setting {#defect-08-primary-purpose-moves}

Since enabling `SPDX_INCLUDE_SOURCES` moves the files with a `patch` purpose from 391 to 6, the value of `software_primaryPurpose` changes with the configuration. The same field of the same document then names a different set depending on that configuration.

## The exclusion of compiled sources by `SPDX_INCLUDE_COMPILED_SOURCES` {#defect-09-compiled-sources-excluded}

`SPDX_INCLUDE_COMPILED_SOURCES` was excluding the compiled sources, the opposite of the inclusion its name suggests. Of the 12 defects it has the largest effect and is the easiest to demonstrate. [The compiled-sources setting](compiled-sources.md#filter-excluded-compiled-files) holds the mechanism and the before-and-after measurement.

The figures for the reproduction are 172 places scanned, 708,509 files examined and 0 matches.

**Upstream has completed this one.** Benjamin Robin's repair entered wrynose as oe-core [`c4bf5e9f24`](https://git.openembedded.org/openembedded-core/commit/?id=c4bf5e9f24), and the three earlier commits of the same series ([`c05b6d9274`](https://git.openembedded.org/openembedded-core/commit/?id=c05b6d9274), [`2f93028821`](https://git.openembedded.org/openembedded-core/commit/?id=2f93028821), [`7402f4742d`](https://git.openembedded.org/openembedded-core/commit/?id=7402f4742d)) are on wrynose as well.

The reference build was measured with those four cherry-picked. Now that wrynose carries them, this repository holds no patch for them.

One of the adjacent defects is that the same filter applies to the scan of installed files as well, where a path rooted at the install destination matches nothing. The other is that the extension is taken as everything after the first dot. [The compiled-sources setting](compiled-sources.md#extension-after-first-dot) describes the second of these.

The first of them appears in the SBOM of this build as a problem of duplication rather than of missing content. The scan of the sysroot yields 775 `usr/include` elements, and not one of them belongs to a recipe that compiles target code. `openssl`, for example, places 146 headers into the sysroot, while the document records none of them on the sysroot side.

Because 56 of those headers also enter the source list of `openssl`, they remain in the log under a different name. The other 90 are files generated from `.h.in` during the build. They exist in no source tree, and they appear nowhere in the document. The `.pc` files beside them survive because `pc` is an extension that never appears in the debug sources.

In other words, the value of the report lies in the fact that a reader cannot state what gets excluded. Since the machinery is nearly sufficient, this item sits closer to a concern than to a proposal.

`get_package_sources_from_debug` resolves the path of a debug source under `SPDXWORK`, `PKGD`, `STAGING_DIR_TARGET`, `STAGING_DIR_NATIVE` and `STAGING_KERNEL_DIR`. It hashes each instance it detects, then ties that instance to a source element carrying the same hash. This processing is how `cpio` comes to hold `libio/stdio.h` from glibc.

`${B}` is absent from that list of roots, and the function merely ties to elements that already exist rather than creating any. A compiled file generated during the build therefore resolves nowhere, and it is discarded at the `bb.debug` level.

The share of debug sources that no scan consumed is the diagnostic for this defect itself. That share stood at 100% for as long as the rooting was wrong, so a single warning would have exposed it on the first build.

## The absence of any means to log a package hash {#defect-10-no-package-hash}

`verifiedUsing` is generated from the expected checksum of the fetcher for a fetched source archive, and from `sha256_file` for a file of the image. A runtime package element carries a name, a version, purposes, `suppliedBy`, a homepage, a summary, a description and a purl, while it carries no hash. None of the `SPDX_INCLUDE_*` variables can add that hash.

CISA 2026 Minimum Elements makes Component Hash Value and Component Hash Algorithm required elements, and it defines the value as the hash of the artefact of an executable component. That artefact exists at build time as `tmp/deploy/ipk/<arch>/*.ipk`. Because the `oe.spdx30.Hash` machinery is already used in two other places, a few lines at `spdx30_tasks.py:925` suffice without implementing any additional feature. All 435 shipped components of the reference image correspond one-to-one with an `.ipk`.

This implementation is deliberately kept out of the local tree. The report should state, alongside the request, the questions that arise once it is implemented.

- One recipe produces many packages. This build holds 5,914 `.ipk` files, of which 435 were installed. Because an installed subpackage is itself a component, the hash goes on the package element rather than on the recipe.
- A build with several `PACKAGE_CLASSES` creates two or three artefacts per component, while the element demands exactly one value and one algorithm.
- A recipient of the image need only verify the hash of the image, which already exists.
- The value helps only where the build is reproducible.

[CISA 2026 Minimum Elements](../sbom/minimum-elements.md#known-unknowns) holds this decision.

## The absence of any means to log a component producer {#defect-11-no-component-producer}

The specification defines the `suppliedBy` field, which takes whatever `SPDX_PACKAGE_SUPPLIER` is set to, as the Agent that supplies the artefact the build produced. That is, the field names the distributor.

CISA 2026 Minimum Elements replaced Supplier Name with Component Producer, which resolved the ambiguity against the distributor. What it demands is the originating project or the maintaining organisation. A recipe carries `HOMEPAGE`, which often records a maintainer, yet neither of those reaches the SBOM as the producer.

Until they do reach it, a conforming SBOM has to declare the producer unknown for all 435 shipped components, and this repository declares it that way.

## The case of a licence-expression operator {#defect-12-licence-expression-case}

The `LICENSE` string of a recipe passes into `simplelicensing_licenseExpression` unchanged. Because of that, `GPL-2.0-only or Apache-2.0` ships as an invalid expression, and a second element is created alongside the expression the document already holds. One image has 13 such expressions, with 3 duplicate pairs arising from them.

The repair comes down to one normalisation at the point where the expression is written. The evidence for this defect is the output of the validator itself. [Three layers of validation](../sbom/validation.md#upstream-repairs) holds the figures from before and after validation.

Because the document fails validation in the first place, this is the hardest of the 12 to argue against.

**Upstream has not settled this one.** The repair sits in `build-config/patches/0002-sbom30-canonicalize-license-expression-case.patch`. Neither wrynose, nor master, nor master-next carries the same repair, as checked on 2026-12-02, and `git am` takes the patch onto the wrynose tip `1dc4b90903` without fuzz.

## The two that belong to tools-java {#not-yocto}

Two of the defects above are problems in spdx/tools-java. One is a case-insensitive folding of IRIs, and the other is the refusal of an unknown extension. The place to report them is therefore the tools-java tracker. They do not go to a Yocto mailing list.

A figure resting on these defects carries the manifest digest, so that it stays reproducible from a frozen run.

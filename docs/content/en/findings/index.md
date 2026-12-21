# Bases and denominators

*A Japanese version of this page is at [日本語](../../ja/findings/)*

This page fixes the basis and the denominators that every measurement in this repository rests on. Because a figure on any other findings page comes from the reference build defined here, a figure resting on some other basis carries the identifier of that basis on the page that quotes it.

## A measurement is written together with its denominator {#discipline}

This repository logs every measurement together with its denominator. Because the same quantity turns into a different figure once the denominator changes, state in writing what the population was before you quote a ratio.

The share of `pkg:yocto` shows one fact looking like two figures depending on the denominator. For example, it comes out at 93% when recipes are counted and at 97.5% when purl strings are counted, and neither figure is wrong, because the two counts cover different objects.

A figure that leaves this repository carries the run id and the manifest digest with it. "58% false positives" without a snapshot date is not a measurement. Reproducibility is what this repository claims, so the identifiers a reproduction needs stay attached to the figure.

## A single basis, with the exceptions named {#baseline}

The reference build is the one the table below describes, so a figure quoted from it carries no note about its basis.

| Item | Value |
|---|---|
| build | `a10555c9a3c6b520`, `core-image-full-cmdline`, `genericx86-64` |
| registration | `sha256:71aab193df177820f5abe836972eb3daa3abb8a9dc3f58f3d679d326eb380054` |
| run | `a10555c9a3c6b520-gen1`, manifest `sha256:668fb6021d1115641fdfff086add1b062755bfb622639a5c0da05565e578c1ab` |
| advisory snapshot | `registry/advisory/2026-08-31/a10555c9a3c6b520`. Not synthetic |
| inference | Haiku 4.5 at L2, Opus 5 at L3, both through Bedrock |
| the upstream compiled-sources defect | the repair patch is applied (`build-config/patches/`) |

This table is what gives the reference build its identity. Because the last row limits the set of objects under measurement, a build without the patch describes a different set, and figures from such a build therefore do not sit side by side with figures from the reference build. The defect itself is described by [the compiled-sources setting](compiled-sources.md#filter-excluded-compiled-files).

## Three bases that are not registered {#other-bases}

A figure that rests on something other than the reference build comes from one of the bases in the table below, so any figure quoted from them states which basis it came from.

| Basis | What it measured |
|---|---|
| `254dd66f04c7e6e7` | the before-and-after comparison, and how product scope removes records |
| `core-image-minimal` 2026-07-02 (`sbom-cve-check` v1.3.1, five settings) | how the settings behave. Only `linux-yocto` had compiled sources enabled |
| `d39ec743a79d8f27`, `core-image-full-cmdline`, a stub runner | four generations of the correction loop |

These bases differ from one another in the build, in the database revision and in the denominator, so figures spanning more than one of them are never presented side by side.

Leaving all three unregistered is deliberate, and that choice has a consequence. The identifier records only which evaluation produced a figure, which means this repository cannot recompute any figure resting on these three bases. The rule that a figure outside the reference build names its basis exists to put that consequence in front of the reader.

The `core-image-minimal` basis needs a note of its own, because the `sbom-cve-check` in it is v1.3.1 while oe-core master pins v1.3.3. Since the exclusion logic differs between the two revisions, a figure from this basis may have to be measured again. The difference itself is described by [what the primary assessment left behind](primary.md#inside-sbom-cve-check).

## The population splits five ways {#populations}

The objects this build holds split into the five sets below, although the project did not keep those sets apart while the build was being developed.

| Population | Count | What it counts |
|---|---:|---|
| unique component names | 771 | the names the normalised index holds |
| shipped components | 435 | those with an `install` purpose, delivered into the image |
| build-only | 168 | host tools, cross compilers, recipe-level elements that produce no package |
| fetched source archives | 168 | the tarballs Yocto emits. Provenance records. Not components of the product |
| `software_Package` elements in the reduced document | 509 | shipped only. A recipe element and a package element repeat one name |

A coverage figure takes the 435 shipped components as its denominator. Putting build-only components and fetched archives into that denominator makes every item read lower than it is, so a description of a delivered product counts only what was delivered.

A component count and a record count are separate quantities. A record is a `(component, CVE)` pair, and this build holds 23,310 of them, so a ratio taken over components cannot be read as a ratio over records.

An element count and a component count are separate in the same way. The reduced document holds 509 `software_Package` elements while the build ships 435 components, because one component can carry both a recipe element and a package element. These two counts therefore never appear mixed together in one quotation, and using an element count as a denominator over components is avoided for the same reason.

## Retired denominators {#retired-denominators}

Earlier measurements used 253, 374 and 433 as their populations, and all three were wrong, so none of the three is written as a denominator here.

`tests/test_invariants.py` and `tests/audit.py` search the prose for the forms `N/M`, `N of M` and `N out of M`, and they fail when M is one of those three numbers. Because a test pins the prohibition as an invariant, it binds more tightly than a convention about wording would.

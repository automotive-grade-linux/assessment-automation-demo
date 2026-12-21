# Product scope

*A Japanese version of this page is at [日本語](../../ja/findings/scope/)*

This page gives how many records move once host-side tools are taken out of the triage. The exclusion rule itself is fixed by [the design as a whole](../design/index.md#product-scope). For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## A CVE on `qemu-native` and the product scope {#why}

A CVE on `qemu-native` belongs to a program that ran on the build machine, and it never enters the image. In a product vulnerability run it therefore leaves a person nothing to decide.

Which components fall into this class is recorded by the SBOM as the `is-native` flag that the OpenEmbedded recipe extension carries. In this build the flag is set on 100 of the 771 components.

## How many were excluded {#counts}

The counts that became subject to the exclusion on the reference build come out as follows.

| Subject | Count |
|---|---|
| components with `is-native` set | 100 of 771 |
| records excluded from the triage | 169 of 23,310 |
| proposals written for an excluded record | 0. No statement either |
| OpenVEX product ids that name a native component | 0 of 2,957 |

## An excluded component remains in the artefacts {#not-deleted}

An excluded component is never deleted, and it remains in both the normalised index and the compiled-sources index.

Because a CVE on a build tool is a real problem for whoever runs the build, deleting the record would amount to asserting that it never existed in the first place.

## The effect of the exclusion on the statements {#statements}

Because a status is a verdict, `gate.py propose` omits an excluded record. The overlay records one statement per proposal, so the difference shows up in the number of statements in the document.

Build `254dd66f04c7e6e7`, on which the mechanism was measured, has 153 fewer statements, and the reference build has 169 fewer. Were this exclusion absent, the document handed to a consumer would describe a build tool as `affected`.

## Changing the scope for one run only {#triage-scope-all}

To change the scope for one run only, pass `--triage-scope all` to `scripts/assess-run.sh`, to `scripts/propose.sh`, or to the three tools that read the scope, rather than editing the policy.

On build `254dd66f04c7e6e7`, where the mechanism was measured, 153 proposals came back, dividing into `affected` 136 and `under_investigation` 17. Because this run has not been performed on the reference build, [what has not been measured yet](open.md#not-yet-measured) holds it as an unmeasured item.

The scope that was applied is kept in `metrics.json` as a log. Since an override is an input to the run, a run that leaves it out of the log cannot account for its own statement count.

## The point where the scope rule goes {#where-the-rule-goes}

Because the primary assessment never touches a native component, all 20,741 lines are `in_product`. Every record that becomes subject to the exclusion arrives together with the crosscheck.

The lightweight `cve-check` artefact the pipeline reads holds only what upstream assessed. By contrast, what the scanner reads is the index this repository emits, which holds everything the build created.

The scope rule therefore has to sit at the point where the records meet. `tools/sbom/crosscheck.py merge` marks the records it creates itself. A rule placed at the partition point turned out to exclude nothing.

## Derivations that look sound and come out wrong {#wrong-derivations}

The derivations this section lists look sound while coming out wrong, and because each one appears to work at first glance, its failure stays undetected.

The first is the derivation that uses the `install` purpose, a purpose aimed at the very same question of whether a component enters the image. Using it excludes 19,468 records that are in the product, of which 18,242 belong to `linux-yocto`. The recipe element of a target recipe carries `purposes: ["specification"]`, and the compiled-sources evidence hangs on that element. Because the kernel is the whole reason this analysis exists, a decision taken by purpose excludes the kernel before anything else.

The second is a decision by name, which goes wrong because the `-native` suffix misleads in both directions. `libtool-cross`, for example, is an unmarked host-side tool. `perl-cross-1.6.4.tar.gz` falls outside the subject set, because the name points at the result of a fetch rather than at a component.

A scope value is taken from what the document states about the subject, so no guess is made from the outward look of a name.

The third is the order of reading, which is why the mark is read ahead of `sanitize.repair`. That repair drops the recipe extension partway through converting the licence expression into a valid one. A value derived after a repair that removed the source of the exclusion reads as a clean `false`, and a `false` of that kind is indistinguishable from "in the product".

One further condition is the matching key, which is why a record and a component are matched by element id. The assessment SBOM writes the recipe as `glib-2_0` while the index writes it as `glib-2.0`. Matching by name alone leaves the `-native` records surviving outside the scope. The spelling that `tools/yocto/paths.recipe_of` uses agrees across both documents.

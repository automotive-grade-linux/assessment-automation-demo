# What the gate refused

*A Japanese version of this page is at [日本語](../../ja/findings/gate/)*

This page gives how many records the completeness gate refused, together with how many it accepted on trust. The conditions of the gate themselves are fixed by [the completeness gate](../design/gate.md#conditions). For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## The setting enabled for every recipe {#enabled}

The reference build enabled `SPDX_INCLUDE_COMPILED_SOURCES` for every recipe. The value saying it is enabled is read back out of the build, then kept in `enabled.json` as a log. Because a bbappend or a distro configuration can override it, the include file is never the side that gets read.

All 231 components the compiled-sources index holds sit on the enabled side.

## The gate outcomes on the reference build {#reference-build-outcomes}

The gate outcomes on the reference build, where the refusal count is 0, come out as follows.

| Outcome | Count | Breakdown |
|---|---:|---|
| `pass` | 957 | comparison redone 942, `trusted` 15 |
| `fail` | 0 | — |
| `not_applicable` | 6 | `linux-yocto` 3, `openssh` 2, `perl` 1 |

What the gate worked over is the 963 records upstream had called `not-applicable-config`. Of those, 957 came from the tool's own computation, whereas the remaining 6 are recipe declarations. The mapping of the verdicts itself is held by [what the primary assessment left behind](primary.md#justification-mapping).

## The same image before the repair {#before-the-fix}

On the same image before the compiled-sources defect was repaired, the outcomes were different.

| Outcome | Count | Breakdown |
|---|---:|---|
| `fail` | 8 | `cpio` 3, `perl` 3, `curl` 1, `libpam` 1 |
| could not be decided | 955 | — |
| `pass` | 0 | — |

Once the index became a subset of what was actually compiled, refusals turned into verdicts. `build-config/README.md` holds the measurement from before and after that change, whereas the content of the defect is described by [the compiled-sources setting](compiled-sources.md#filter-excluded-compiled-files).

## The distribution of `index_sanity` {#sanity-distribution}

Since `index_sanity` measures a source list by whether it is a subset of what was compiled, the distribution over the 231 components of the reference build comes out as follows.

```
max_depth   0: 8   1: 13   2: 22   3: 25   4: 22   5: 18   6: 95   7: 13   8: 4   9: 6   10: 1   12: 4
ratio of compiled extensions   median 0.1367   minimum 0.0   maximum 0.8441
```

The generic test demands four conditions, namely 50 or more paths, a depth of 2 or more, 1 or more compiled extension, and a ratio of 0.10 or more. Of the 231 components, 129 satisfy all of them.

| Reason for failing | Count |
|---|---:|
| the ratio only | 65 |
| the compiled count and the ratio | 12 |
| all four conditions | 11 |
| the depth only | 4 |

Because the remaining 102 stay unable to reach `not_affected`, a record that arrives there becomes `under_investigation`. [Vocabulary](../reference/vocabulary.md) holds the threshold values, and [the compiled-sources setting](compiled-sources.md#sanity-ratio-calibration) holds the calibration behind them.

## The conditions per direction, and the trust {#verify-direction-trust}

Because the verify direction demands a set of affected files to compare against, its derivation runs ahead of the gate. What verify looks at is the records upstream decided, while the residual set is by definition what upstream did not decide. The two sets therefore do not overlap, and the residual set on its own cannot carry the comparison.

`scripts/derive-advisories.py` keeps `verifiable.json` beside `unpatched.json` as a log, along with `derivable.json` as the union of the two. Measured on build `d39ec743a79d8f27` with the `2026-08-27` snapshot, the result comes out as follows.

```
in verify scope, undecided        963 CVEs
derived (no inference)            469 CVEs
overlap                             0
in verify scope with a CVE log      0
```

The snapshot holds logs for the residual records alone. A rule that makes both directions mandatory therefore refuses 963 verdicts, of which 955 are `linux-yocto`. Because refusing a verdict on the grounds that the evidence cannot be obtained adds 963 records to the human review, that way of operating is not a careful one.

How far this snapshot covered the two directions has been measured on the reference build. `derivable.json` holds 1,514 `(component, CVE)` pairs, and the distinct CVEs appearing in them come to 1,512. The snapshot holds a CVE List V5 record for all 1,512 of them.

The patch side of the same snapshot does not reach every reference. The references that `cve-records/` names with a `patch` tag are 122 distinct URLs spanning 34 CVEs. Of those, 100 were fetched, while 2 of the rest returned HTTP 404 and 20 were not GitHub commit URLs. These 22 are references that hold no route to the evidence. They do not amount to CVEs holding no evidence at all, because what is missing is the path to the evidence rather than the evidence itself. The artefact side is described by [data flow (the loop)](../reference/dataflow-loop.md#advisory-snapshot).

`comparison_redone` puts the use of trust into a form that can be counted per record.

| Basis | Outcome and `comparison_redone` | Count | Meaning |
|---|---|---:|---|
| reference build | `pass`, `true` | 942 | our comparison agrees with upstream |
| reference build | `pass`, `false` | 14 | the derived path does not exist upstream |
| reference build | `pass`, `false` | 1 | no affected-file set was derived for this CVE |
| reference build | `fail` | 0 | — |
| reference build | `not_applicable` | 6 | the recipe declared it |
| `d39ec743a79d8f27` | `pass`, `false` | 955 | the comparison cannot be redone |
| `d39ec743a79d8f27` | `fail`, `true` | 6 | our comparison disagrees with upstream |
| `d39ec743a79d8f27` | `fail`, `false` | 2 | the source list is not a source list |
| `d39ec743a79d8f27` | `not_applicable` | 6 | the recipe declared it |

One single reason explains why the 955 on the older basis cannot be redone. All 955 are `linux-yocto`, and the `git2_*.tar.gz` that recipe fetches is a bare repository carrying no file tree. Since a list of files to compare against cannot be built on the spot, `comparison_redone` comes out `false`. [Where the evidence came from](evidence.md#git-listings) holds the procedure for obtaining a listing from an expanded clone instead.

On the reference build, 15 of the 957 were accepted on trust. Those 14 of the 15 take the same shape as one another, in that their affected paths (`drivers/hv/mshv_regions.c` and `kernel/sched/ext/ext.c`) do not exist in the kernel tree at that revision. These 14 therefore do not amount to a blank in the coverage.

Invariant 4 describes the first two mandatory conditions that upstream does not test, namely `gate.compiled_sources_enabled` and `gate.index_sanity`. The upstream comparison against a list of compiled sources is accepted on trust. Each record therefore states whether it used that trust, so that a reviewer can confirm it.

One `not_affected` was proposed from real data. It is `CVE-2026-74729` on `linux-yocto`, which has all five conditions confirmed while it still holds `requires_human`. Across this whole run, `under_investigation` stands at 2.

That count of 2 moves by three orders of magnitude once the basis changes. Counted the same way across a whole run, it stood at 976 on the older basis `d39ec743a79d8f27` and at 20 on the previous build `254dd66f04c7e6e7`. The reason it settles at 2 on the reference build is that the gate could redo the upstream comparison for 942 records. On a basis where it cannot be redone, the same conditions send the same records to `under_investigation`. The older basis `d39ec743a79d8f27`, for example, is such a basis.

The 6 disagreements on the older basis are records upstream had judged to be unaffected. Our comparison detected one of their affected paths inside the compiled set. Nowhere else in the pipeline catches this.

## The upstream matching rule that the re-comparison uses {#upstream-matching-rule}

Because `is_compiled` in `tools/aaa/gate.py` uses the upstream matching rule verbatim, it holds no rule of our own. It looks a path up by basename, then decides by a suffix match taken after a leading slash is added to both sides. To verify a verdict is to put again the question that produced that verdict. Using a rule of our own would do no more than create a disagreement that explains nothing about the verdict.

The rule is cited by file and version, and on top of that the test compares the four transcribed upstream lines against cases that need the distinction drawn, for example the two below.

- `et/tun.c` against the candidate `net/tun.c` matches only when the leading slash is left out.
- `net/tun.c` against the candidate `drivers/net/tun.c` matches only on a suffix match, since the two are not equivalent.

As a deliberate difference, `IGNORED_AFFECTED_NAMES` removes `Makefile` and `Kconfig` ahead of the comparison, whereas upstream removes neither of them.

Because this difference works in one direction only, upstream emits no verdict when it detects a `Makefile` in a source list. We then report `no_affected_files` and leave the record to a person. We never reach a `not_affected` that upstream does not reach.

## A different finding on `core-image-minimal` {#minimal-basis}

The `core-image-minimal` basis produced a different finding. Although `linux-yocto` was the only recipe with compiled sources enabled, upstream had derived `not_affected` from a compiled-sources analysis for 3 components, namely `libpam`, `perl-native` and `qemu-native`.

The `not-applicable-config` verdicts the tool produced on this basis divide by recipe as follows.

| Component | Count | `SPDX_INCLUDE_COMPILED_SOURCES` |
|---|---:|---|
| `linux-yocto` | 152 | enabled |
| `libpam` | 1 | disabled |
| `perl-native` | 1 | disabled |
| `qemu-native` | 1 | disabled |

The finding is that a verdict came out of the 3 components where the setting was disabled, whereas the 152 verdicts on `linux-yocto`, where the setting was enabled, fall outside this finding.

The same fact counts as 1 or as 3 depending on the denominator. Counting shipped components alone gives 1, while counting build-time components as well gives 3. Only `libpam` can be reproduced from the lightweight `yocto.json`, since the `-native` components never appear in an artefact that records shipped recipes alone. Only `libpam` affects the product in practice too. Because the `-native` components never enter the image, they are handled under `componentNotPresent` and remain as an example of the mechanism.

| Component | Paths | `max_depth` |
|---|---:|---:|
| `linux-yocto` | 35,579 | 9 |
| everything else | 36 or fewer | 0 |

What brought `libpam` to a verdict is those 9 paths, whose detail is a tarball and the names of some patches. Because a genuine source tree does not come out flat, the sharpest discrimination comes from `max_depth`. The thresholds used on this basis live in `policy/triage-policy.yaml`.

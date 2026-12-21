# What the primary assessment left behind

*A Japanese version of this page is at [日本語](../../ja/findings/primary/)*

This page gives the counts the upstream `sbom-cve-check` reached for the reference build, together with the part those verdicts left behind. Because the figures only aggregate the upstream output, they carry none of the additional processing this repository performs. For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## The counts upstream decided on {#upstream-counts}

Upstream emitted 20,741 CVE issue lines, although the distinct CVEs appearing in them come to only 20,556.

| Upstream status | Count | Share of the 20,741 |
|---|---:|---:|
| Patched | 19,178 | 92.47% |
| Ignored | 1,006 | 4.85% |
| Unpatched | 557 | 2.69% |

Since 459 of the 557 Unpatched lines (82.4%) belong to `linux-yocto`, the distinct CVEs outside the kernel come to only 96. The `statusNotes` on those 557 lines read `version-in-range` for 532 of them and `no-version-ranges` for the remaining 25.

Out of the 20,741 candidates, upstream withheld a verdict on 557. With `core-image-minimal` as the reference image, the same figure stood at 145 out of 17,513. A fair objection arrived at that point, namely that 145 records are too few to support a claim about automation, and the reference image changed because of it.

## The entry-state classification {#entry-states}

`tools/yocto/partition.py` classifies records by entry state, reading the lightweight `yocto.json` that the registration supplies.

```
asserted  20,184    residual  557    unassessed  0
```

The zero for `unassessed` is a result that follows from the test having run. Because `unassessed_check: ran` records that run in the log, a reader can tell that none of the 435 shipped components was left unmatched.

When the test does not run, the field logs `null` in place of a count. Writing both a genuine zero and "outside the scope of the evaluation" as the same zero would make the two indistinguishable.

## The classification figures and the artefact they came from {#which-artefact}

Because the same classification yields different figures depending on the artefact it reads, on the `core-image-minimal` basis the large SPDX artefact gave `asserted 17,444` with `unassessed 309` while the lightweight `yocto.json` gave `asserted 17,368` with `unassessed 302`.

Both artefacts agreed on 145 for residual, whereas the other two items move with the artefact that was read. The denominator shifted four times inside this work, so a quotation of a classification figure states in the same sentence which artefact the value came from.

On that same `core-image-minimal` basis, the `(component, CVE, status)` triples the two artefacts hold were matched one triple at a time. They differ by 216 triples, of which 146 appear only in the large SPDX artefact and 70 appear only in the lightweight `yocto.json`. Neither artefact is therefore a subset of the other.

The surplus on the SPDX side concentrates in a small number of components. Of those 146 triples `glib-2_0-initial` holds 35, `unzip-native` holds 15 and `grub-native` holds 11, whereas the 70 triples in the other direction carry no explanation. On this basis the SPDX artefact exceeds 1 gigabyte while the lightweight `yocto.json` stands at 25 MB.

The gate result changes with the artefact as well, so on this basis the gate reported a failure for 3 components when it read the SPDX artefact and for 1 component when it read the lightweight `yocto.json`. The 2 components in the difference are `perl-native` and `qemu-native`, which the lightweight format does not record. [What the gate refused](gate.md#minimal-basis) holds the detail of that difference.

That the two artefacts are not equivalent is a known gap, and [implementation status](../status.md#known-gaps) holds the list that includes it.

## The records that reached a human judgement {#reaching-a-human}

Of all 23,310 records, 20 reached a human judgement.

| How it arrived | Count |
|---|---:|
| `routed_to_L4` | 17 |
| `under_investigation` | 2 |
| `toward_not_affected` | 1 |

Among those three overlapping rows, the 17 are reviews of records upstream had called `Ignored`, and they break down into `disputed` 9, `upstream-wontfix` 3, `cpe-incorrect` 3 and `ignored` 2. Inference cannot express a verdict that the vocabulary does not contain, which is why these records need a person to handle them.

These 17 are the same records as the 17 statements without a justification that [the justification mapping](#justification-mapping) lists. The two counts of 17 are not two separate sets that happen to agree, because one and the same cause sends a record to a person and leaves it without a justification.

The 557 residual records fall outside all 20 of the records that reached a human judgement. A verdict that settles `affected` from a version range leaves a person nothing to decide.

## Inside `sbom-cve-check` {#inside-sbom-cve-check}

The upstream exclusion analysis demands a list of affected files as its input. `affected_sources` derives from `containers[].affected[].programFiles` in CVE List V5, whereas the NVD side carries no such field (`database/db_cvelist.py`).

When `programFiles` is empty, the exclusion analysis returns early and never runs. In this build it ran 955 times for the kernel and only once each for `curl` and `libpam`, because the kernel CNA is the one that fills that field in.

The mechanism exists upstream and operates deterministically, yet nothing supplies it with input. Supplying that input is the correct place for an agent to stand. [Where the evidence came from](evidence.md#affected-files-coverage) shows how far the supply of affected files actually reached.

When the logic moved from v1.3.1 to v1.3.3, two filters arrived with it.

- `_filter_affected_files` removes `Makefile` and `Kconfig` from the affected files. Because v1.3.1 had left such records unpatched through the early return, this filter raises the number of `not-applicable-config` verdicts.
- `_filter_compiled_files` confirms that the source list is sound. It confirms this for the Linux kernel alone and accepts everything else unchecked, and the defect that [the compiled-sources setting](compiled-sources.md#filter-excluded-compiled-files) describes comes about along that unchecked path.

Upstream emits each status as an SPDX relationship, although the two artefacts disagree on the counts.

| Upstream status | SPDX relationship | SPDX artefact | Lightweight `yocto.json` |
|---|---|---:|---:|
| Patched | `security_VexFixedVulnAssessmentRelationship` | 19,278 | 19,178 |
| Ignored | `security_VexNotAffectedVulnAssessmentRelationship` | 1,027 | 1,006 |
| Unpatched | `security_VexAffectedVulnAssessmentRelationship` | 557 | 557 |

The difference runs to 100 for Patched and 21 for Ignored, whereas Unpatched agrees. Of these two artefacts, the one the pipeline reads is the lightweight `yocto.json`.

`Unpatched` is emitted as `affected`, and it carries no justification. The relationship type is `relationshipType: affects`, and the `statusNotes` holds either `version-in-range` or `no-version-ranges`. Because the only ground for this verdict is a version-range match, it involves no reachability analysis.

## The justification mapping {#justification-mapping}

Upstream maps `statusNotes` onto an OpenVEX justification.

| `statusNotes` | `justificationType` | Count |
|---|---|---:|
| `not-applicable-config` | `vulnerableCodeNotPresent` | 963 |
| `not-applicable-platform` | `vulnerableCodeNotPresent` | 26 |
| `disputed` | none | 9 |
| `cpe-incorrect` | none | 3 |
| `upstream-wontfix` | none | 3 |
| `ignored` | none | 2 |

Because `CVE_CHECK_VEX_JUSTIFICATION` is defined for two classes only, 17 of the 1,006 `not_affected` statements carry no justification. The cause is that the standard vocabulary holds no term matching those classes. In other words, these 17 records arise from a limit of VEX.

These 17 statements are the same records as the 17 `routed_to_L4` records that [the records that reached a human judgement](#reaching-a-human) lists. The last four rows of the table above, at 9, 3, 3 and 2, make up those 17.

[What the gate refused](gate.md#reference-build-outcomes) holds the breakdown of the 963 `not-applicable-config` verdicts and the treatment the gate gave them.

The mapping from `not-applicable-platform` to `vulnerableCodeNotPresent` holds as a statement about the class, while it stays questionable for individual instances, because one class carries two meanings.

- `CVE-2018-6557` on `base-files` reads "Ubuntu specific motd update code", and the code is not held at all.
- `CVE-2023-0664` on `qemu` reads "Issue only applies on Windows", and the code is present.

A mapping whose unit is the class gets one of the two wrong whichever term it selects.

## `no-version-ranges` as the strongest instance {#no-version-ranges}

The 25 `no-version-ranges` records are the strongest instance of an upstream verdict that holds no evidence of applicability. The advisory retains no version range whatsoever, and the verdict still comes out as `affected`. They break down as 12 records on `linux-yocto`, 10 on `libevent`, and one each on `glibc`, `util-linux` and `util-linux-libuuid`. For example, they include `CVE-2010-4756` on `glibc` and the run of `CVE-2026-63379` through `CVE-2026-63495` on `libevent`.

`cve-check-map.conf` already defines `CVE_CHECK_STATUSMAP[unknown] = "Unknown"`, and a comment on it says to use that state when the presence of the vulnerability cannot be concluded. The state exists, yet the automatic path makes no use of it. [Defects to report upstream](upstream.md#defect-01-no-version-ranges) describes the request.

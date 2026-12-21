# The compiled-sources setting

*A Japanese version of this page is at [日本語](../../ja/findings/compiled-sources/)*

This page gives what `SPDX_INCLUDE_COMPILED_SOURCES` guarantees and what it leaves unguaranteed. Its reader is a person who puts this setting into a build of their own. For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## The two inclusion settings that are coupled {#two-settings-coupled}

`SPDX_INCLUDE_SOURCES` cannot be held at 0 in a build that uses compiled sources, because oe-core sets it. On the reference build, `bitbake-getvar --value SPDX_INCLUDE_SOURCES` returns `1`, and it does the same even when `aaa-assessment.inc` assigns `"0"`.

```python
# meta/classes/spdx-common.bbclass:92   (c6a2f1fca7, 2025-06-10,
#                                        "spdx: add option to include only
#                                        compiled sources")
python () {
    if d.getVar("SPDX_INCLUDE_COMPILED_SOURCES") == "1":
        d.setVar("SPDX_INCLUDE_SOURCES", "1")
}
```

Under this deliberate coupling, the compiled subset is identified from the debugsource information, and the File elements become necessary to the document because they name what the analysis works on. What has to be checked is therefore `SPDX_INCLUDE_COMPILED_SOURCES`, while the value of `SPDX_INCLUDE_SOURCES` says nothing about what was configured.

One earlier figure that depends on this distinction remains. With `SPDX_INCLUDE_SOURCES = "1"`, `CVE-2026-54411` on `libpam` moves back from `Ignored (not-applicable-config)` to `Unpatched`. That measurement was taken with the option enabled and compiled sources disabled, which is not the configuration this project builds. Do not quote this figure until it has been measured again with compiled sources enabled.

## The emptiness test that cannot fire {#empty-test-cannot-fire}

`sbom-cve-check` does hold a guard against deriving a verdict with no data, yet what the test examines is whether the set is empty, and the set under test never becomes empty.

`compiled_sources_index` is built from those `hasInput` relationships of the build whose `software_primaryPurpose` is `source` (`sbom/lib_spdx3.py:867`). Two places on the oe-core side fill that set, and only one of the two carries a condition.

```python
# meta/lib/oe/spdx30_tasks.py:851
source_files = add_download_files(d, build_objset)          # unconditional
build_inputs |= source_files
...
if oe.spdx_common.process_sources(d) and include_sources:   # SPDX_INCLUDE_SOURCES
    files, _ = add_package_files(..., [software_SoftwarePurpose.source], ...)
    build_inputs |= files
```

Because the unconditional `add_download_files` gives `primaryPurpose = source` to every non-patch item of `SRC_URI`, any recipe that fetches something holds at least the fetched archive in that set. `compiled_sources_index` never becomes empty, and it passes the test for emptiness.

The next step is a basename match, which a tarball name does not satisfy. The function then returns `not_affected` and `vulnerableCodeNotPresent` for a list holding not a single source file.

```python
# sbom_cve_check/analysis/computed_vuln.py:335   (v1.3.1)
affected_files = {f for e in vuln_entries for f in e.affected_sources}
if not affected_files:
    return None
compiled_files = self._comp_build.compiled_sources_index
if not compiled_files:
    return None
for affected_file in affected_files:
    paths = compiled_files.get(pathlib.Path(affected_file).name)
    ...
        if f"/{path}".endswith(p):
            return None                        # compiled: emit no verdict
return VexNotAffectedAssessment(
    impact_statement="Source code not compiled by config",
    status_notes="not-applicable-config",
    justification=VexJustification.VULNERABLE_CODE_NOT_PRESENT,
)
```

The three verdicts detected on the `core-image-minimal` basis are the result of this mechanism. They did not come out as anything peculiar to those recipes. The detail behind `libpam` reaching a verdict on 9 paths is a tarball and the names of some patches. [What the gate refused](gate.md#minimal-basis) holds the counts on that basis.

## The completeness of `programFiles` that decides the reach {#programfiles-limits-reach}

What holds back the reach of this processing is how much of `programFiles` is filled in. The guard is not the thing holding it back. `db_base.affected_sources` returns an empty set, and nvd-fkie contributes nothing (`database/db_cvelist.py:368`, `database/db_base.py:121`).

`programFiles` is filled in for 97.6% of the 459 residual kernel CVEs and for 6.3% of the 96 outside the kernel, yet because the first test fires earlier, this processing is almost never reached. Its reach widens as the content of `programFiles` grows richer, which makes it independent of the build side. [Where the evidence came from](evidence.md#affected-files-coverage) holds the detail of that coverage.

The intent of the setting became active for the first time on the reference build. Enabling `SPDX_INCLUDE_COMPILED_SOURCES` is an intent to narrow the list down to what was compiled, and that is the condition for a state in which `not_affected` can be derived.

On a target recipe before the repair, the filter was excluding the files of the languages that get compiled. The gain in accuracy from this setting existed as an intent alone, and accuracy appeared on `-native` recipes only. After the repair, 129 of the 231 components satisfy `index_sanity`, so those can reach the exclusion processing.

## The upstream filter that was excluding the compiled sources {#filter-excluded-compiled-files}

This section describes the condition before the repair of a defect that has already been identified and repaired. The reference build carries the patch applied, and `build-config/README.md` holds the measurement from before and after. The reason the mechanism stays here is that what the `Ignored (not-applicable-config)` verdicts rested on is the centre of this PoC.

`SPDX_INCLUDE_COMPILED_SOURCES` intends to reduce the source list of each recipe to the compiled files. The build before the repair did the opposite on every target recipe. The files of compiled languages went missing, while documents, test data and scripts stayed.

| Component | `.c` | `.h` | What stayed instead |
|---|---:|---:|---|
| `openssl` (before the repair) | 0 | 0 | `.pod` 898, `.pem` 819, `.t` 367, `.pl` 268 |
| `openssl-native` (before the repair) | 1,656 | 546 | — |
| `openssl` (reference build) | 1,134 | 480 | 5,054 paths, ratio 0.2244 |

The zeros in that table carry a denominator. Before the repair, the build element of the `openssl` recipe held 3,456 `hasInput` relationships, and the document held 3,475 `software_File` elements for that component. The 0 `.c` files and the 0 `.h` files are therefore values taken over those 3,456 source files. The 1,656 `.c` files and 546 `.h` files of `openssl-native` are values taken over the 5,705 `hasInput` relationships held by the build element of that recipe.

For `crypto/evp/digest.c`, which exists in the upstream release archive, the evidence bundle returned `exists_upstream: true`. Even so, that file was absent from every one of the 3,447 paths of the compiled index.

The mechanism is a mismatch between the shapes of the paths the filter compares. `compiled_sources` derives from `read_debugsources_info`, and its entries are install paths, for example `/usr/src/debug/openssl/3.5.7/crypto/evp/digest.c`. Because `filename` is relative to the workdir, as in `sources/openssl-3.5.7/crypto/…`, `filename in compiled_sources` never becomes true.

Every file whose extension existed in `types` was excluded, while a file whose extension did not exist there was retained by the early return. A `-native` recipe is unaffected because it builds no debug package, which leaves `compiled_sources` empty, so the filter does not work there at all.

`sbom-cve-check` reads this set in order to decide whether a vulnerable file was compiled. On the image before the repair, 963 records became `Ignored (not-applicable-config)`. A target recipe could reach no other class of verdict, because not a single `.c` file was ever detected. 963 verdicts on one image carried no structural support. That failure, the one invariant 4 describes, occurred in production at this scale.

The measurement of this defect is that repairing it and rebuilding moved 6 of upstream's own verdicts (`cpio` 3, `perl` 3). The repair entered wrynose as oe-core [`c4bf5e9f24`](https://git.openembedded.org/openembedded-core/commit/?id=c4bf5e9f24), and the reference build was measured with it cherry-picked. `build-config/README.md` holds the patch that remains and the method of applying it. [Defects to report upstream](upstream.md#defect-09-compiled-sources-excluded) holds the request to upstream.

## The three behaviours of one setting {#three-behaviours}

`get_compiled_sources` builds `types` from the debug sources of the recipe in process. It does not exist as a fixed table of compiled-language extensions.

```python
# meta/lib/oe/spdx_common.py:251
def is_compiled_source(filename, compiled_sources, types):
    if not compiled_sources:
        return True                      # no debugsources.list: keep everything
    basename = os.path.basename(filename)
    ext = basename.partition(".")[2]
    if ext not in types:
        return True                      # not a compiled-language file: keep
    return filename in compiled_sources  # compiled-language file: keep if compiled
```

A recipe with no debug information has neither `types` nor `compiled_sources`. In that case `is_compiled_source` returns `True` on its first line whatever it is asked about. The purpose of the setting lies in the third line alone, and before the repair that third line was wrong. The two paths it was comparing were `/usr/src/debug/openssl/3.5.7/crypto/evp/digest.c` and `sources/openssl-3.5.7/crypto/evp/digest.c`, so the containment test never once held.

The three behaviours correspond to kinds of recipe.

| Kind of recipe | What `read_debugsources_info` returns | The filter | What enters the document |
|---|---|---|---|
| a recipe that compiles nothing | empty | inert | the whole source tree |
| a `-native` recipe | empty, because it builds no debug package | inert | the whole source tree |
| a target recipe with a debug package | the debug source list | active | the compiled subset |

For the first two kinds, the content of the document comes out identical to a build with `SPDX_INCLUDE_SOURCES` alone enabled. The claim that `SPDX_INCLUDE_COMPILED_SOURCES` was enabled stays in the document while no reduction happens, so a recipient cannot tell those two states apart from the document.

What affects the verdicts is the first two lines, yet no means exists afterwards for telling them apart from the third. That is because no log saying the filter was inert exists anywhere in the document. A consumer who read a whole source tree cannot tell that case apart from one that happens to be a complete compiled subset.

This asymmetry is the reason the completeness gate exists. `gate.compiled_sources_enabled` confirms only that the setting is enabled, and it confirms nothing about the list that was produced. What takes on the second question is `gate.index_sanity`.

## The extension as everything after the first dot {#extension-after-first-dot}

As one further consequence of `basename.partition(".")[2]`, the extension becomes everything after the first dot, so that, for example, the extension of `alloca.in.h` is `in.h` and the file stays because `in.h` does not exist in `types`, whereas `config.h` does not stay. The set that stays is not even a consistent subset of anything.

What this behaviour brings about, however, is retention alone. Because `types` is built from the same analysis, the spellings on both sides line up, so no compiled file is ever excluded by it.

On the reference build, 3,261 of 805,843 paths (0.40%) carry a compiled-language extension under a name containing two or more dots. These are mostly `vmlinux.lds.S` and gnulib templates. For the direction a verdict travels in, this quirk sits on the safe side. A file in the list that was never compiled only makes `vulnerableCodeNotPresent` harder to emit, and it cannot make it be emitted.

Repairing the analysis alone lowers the coverage, because gnulib compiles the `alloca.h` it generates from `alloca.in.h` while that product sits under `${B}` rather than in the source tree. 29 components hold the template alone.

What the advisory names is the template side. What keeps that file in the document is this quirk.

## The weight of an SBOM that includes compiled sources {#weight}

Because the reference build enabled this setting for every recipe, the assessment SBOM takes in 805,843 compiled-source paths spanning 231 components.

| Class | Components | Paths | Share of the 805,843 |
|---|---:|---:|---:|
| shipped (`install` purpose) | 67 | 68,295 | 8.5% |
| build-only | 164 | 737,548 | 91.5% |

The three largest are `gcc-cross-x86_64` (143,605), `linux-libc-headers` (90,467) and `qemu-native` (75,269). Those three account for 38% of all paths, yet none of them exists in the image.

The median per component is 408 paths, and 76 components exceed 1,000. The figures are derived from `compiled-index.json` and `normalized.index.json` of the reference run.

This distribution is why the pre-processing separates by concern rather than by size. A CVE on a build tool is a genuine concern, so its paths are retained. The SBOM a recipient receives is not the place to put them, so they stay in the compiled-sources index and never enter the reduced document.

## The sanity-check threshold decided from a measurement {#sanity-ratio-calibration}

A test that demands a count of 1 or more let `openssl` pass, because it held exactly one of its 3,447 paths. `index_sanity.generic.min_compiled_extension_ratio`, which discriminates by ratio, was therefore set at `0.10` and calibrated on this build.

A `-native` recipe is unaffected by the defect above and presents a sound list. 64 of 98 sit at 0.10 or above, with the highest at 0.84, whereas a broken list concentrates below 0.01.

One direction stays beyond what the ratio test can catch. A filter that excluded every compiled-language file drives the ratio to nearly 0 and gets refused, whereas a filter that never worked in the first place leaves the whole source tree in the list, where the ratio looks sound. This ratio test therefore cannot discriminate that direction.

That direction is self-limiting, however, in that the whole tree contains the affected file, so upstream emits no verdict out of it for anyone to verify. The re-comparison likewise judges the file to be present in the list and refuses the `not_affected`. Because no verdict comes out in that direction, the threshold does not have to be lowered to catch it.

The gate judges a component only where upstream reached a verdict by comparing affected files against a source list. On the reference build, 5 of the 771 components fall under that.

| Component | Records | Ratio |
|---|---:|---:|
| `linux-yocto` | 958 | 0.1269 |
| `openssh` | 2 | 0.2476 |
| `curl` | 1 | 0.1112 |
| `libpam` | 1 | 0.1626 |
| `perl` | 1 | 0.0088 |

Before the repair there were 6 components, with ratios of 0.0 for `perl` and `cpio`, 0.0006 for `curl` and 0.0020 for `libpam`. The reason the verdicts on `cpio` and `perl` shifted is that those ratio values shifted. Refusals from `index_sanity` rose from 6 to 8, with `curl` and `libpam` added.

The reason `openssl` is absent from this table altogether is that upstream reached no compiled-sources verdict about it, so nothing exists to verify. 118 of the 133 target components sit below the threshold. The rest hold no applicable verdict, which puts them outside the test.

`linux-yocto` passed at a ratio of 0.1269, and it also passed the kernel branch, which is the same marker-path test upstream uses. The reason its 958 records stay `incomplete` is a separate one, namely that no set of affected files has been derived for them yet.

## A global assignment and the per-recipe read {#per-recipe-read}

Because `SPDX_INCLUDE_COMPILED_SOURCES` can be assigned to every recipe at once, the reference build assigned it that way. The base configuration returns `1`, and so does `-r bash`, which is absent from the generated include file.

The reason this tool exists is that `tools/yocto/select_recipes.py capture` reads the effective value without trusting the include file. The recipe list does derive from that file, however, and a global assignment leaves no line inside it.

| Item | Before the widening | After |
|---|---:|---:|
| components in `compiled-index.json` | 231 | 231 |
| components marked `compiled_sources_enabled` | 25 | 231 |
| refused by the gate as unknown | 206 | 0 |

Although those 206 components held a compiled-source list, the gate was sending every reachability question about them to `under_investigation`. That sits on the safe side, while it was discarding evidence produced with the setting enabled.

`capture` queries the base configuration once and keeps that value in the log as the default. For the recipes the include file names, it queries per recipe, because a global value is not always the final result.

Because a bbappend can override one recipe alone, the shape that cannot be caught is a recipe that overrides the value to `0` with no include file present. Querying all 231 individually is impractical, since one parse demands 30 seconds.

## The variables that enter unexpanded {#unexpanded-variables}

Because `PACKAGECONFIG` enters the log unexpanded, counting directly from the image SBOM of the reference build gives 74 of the 101 entries as non-empty, of which 45 are raw bitbake expressions.

| Variable | Unexpanded |
|---|---|
| `S` | 243/243 |
| `B` | 243/243 |
| `CVE_VERSION` | 240/243 |
| `SRC_URI` | 203 of the 229 non-empty |
| `PN` | 154/243 |

The captured variables run to 2,231 distinct keys. Because this build has `SPDX_INCLUDE_KERNEL_CONFIG = "0"`, the kernel config does not enter.

The reason `tools/yocto/recipe_vars.py` exists is that an unexpanded value, for example `${@bb.utils.filter('DISTRO_FEATURES', 'pam', d)}`, is no evidence of `packageconfig_state`.

The `sbom-cve-check` fragment sets `SRCREV:pn-...-native = "${AUTOREV}"` for the recipes of both databases. The behaviour of removing the baseline tag that way is deliberate, because a build ought to consult the advisory database. The resolved revision still has to be captured at the point of extraction, yet the output keeps nothing about it in its own log.

Two items hold values that disagree inside the same document. `security_vexVersion` holds two values in one document, `"1"` on 20,519 and `"1.0.0"` on 343. `security_actionStatementTime` reads `2011-04-05T23:00:00Z` on all 557 affected statements, which is a source date pinned for reproducible builds. The time at which a verdict was made is not what this field holds.

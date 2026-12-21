# Build configuration

The reference target for this proof of concept, and for every figure that leaves this repository.

## The target

| | choice |
|---|---|
| distro | **poky**, branch `wrynose` (6.0 LTS) |
| machine | `genericx86-64` |
| image | `core-image-full-cmdline` |
| analysis | `bitbake-config-build enable-fragment core/yocto/sbom-cve-check` |

### Why poky and not AGL

AGL's current release, Ultimate Unagi (branch `unagi`), is built on Yocto Scarthgap LTS 5.0.16 and is supported for about two years. Scarthgap predates `sbom-cve-check`, the SPDX 3.0.1 output and the configuration-fragment mechanism, so **the tooling this work is about does not run on an AGL release built on it.** Backporting it would put the backport itself inside the measurement, which is the last thing an argument about auditability should rest on.

This work is about Yocto-based supply chains rather than about AGL specifically, so the target only needs stating precisely.

AGL `master` tracks oe-core more closely and may work. It is a moving target, and it would be measured on a different tree from the one that ships. If a secondary check is worth it, confirm this first.

```bash
git -C meta-agl show master:meta-agl/conf/layer.conf | grep LAYERSERIES_COMPAT
```

**The gap is worth reporting on its own.** The CRA vulnerability-reporting obligations began on 11 September 2026 and full application follows in December 2027, while the automotive distribution most teams use will still be on an LTS that does not carry the CVE tooling. That is a dated, concrete problem rather than an abstraction.

### Why this machine and this image

`genericx86-64` keeps continuity with the existing five-variant dataset on `core-image-minimal`, so moving to a larger image changes one variable rather than two.

`core-image-full-cmdline` is used because a measurement taken on `core-image-minimal` invites the fair objection that 145 residual CVEs do not justify automating anything. The existing minimal data is kept as a control: two images disagreeing about the same mechanism would be worth knowing.

### Two measurements, two purposes

One image cannot answer both questions.

| build | settings | what it answers |
|---|---|---|
| `core-image-full-cmdline` | compiled sources on for the selected recipes | does the mechanism work: the gate outcomes, the exclusion gains, the evidence scores |
| `core-image-weston` (optional) | compiled sources **off** everywhere | how large the problem is at product scale: the residual count per release |

The second one only counts, so it requires no compiled-sources data and stays cheap enough to be worth doing under time pressure. If something has to go, cut it and quote the scale figure from `core-image-full-cmdline` with its denominator stated.

## The setting the assessment depends on

```
SPDX_INCLUDE_COMPILED_SOURCES = "1"
```

This is what makes the VEX verdicts accurate. It puts the compiled subset of each recipe's sources into the SBOM, and that is the evidence the completeness gate requires in order to tell "the vulnerable file was not built" from "we cannot tell".

### Do not check `SPDX_INCLUDE_SOURCES` for `0`

The two settings are coupled upstream, and the coupling runs in the direction that matters here: enabling compiled sources turns source inclusion on.

```python
# meta/classes/spdx-common.bbclass:92   (oe-core c6a2f1fca7, 2025-06-10,
#                                        "spdx: add option to include only
#                                        compiled sources")
python () {
    if d.getVar("SPDX_INCLUDE_COMPILED_SOURCES") == "1":
        d.setVar("SPDX_INCLUDE_SOURCES", "1")
}
```

The `= "0"` in `aaa-assessment.inc` is applied and then overridden, so the reference build answers `1`. That is expected and not a misconfiguration. The compiled subset is identified from the debugsource information about source files, so those File elements have to be present for the analysis to have anything to point at. Check that compiled sources are on, and read the effective value out of the build rather than the intent out of the configuration.

One older figure has to be re-established before it is quoted again. With `SPDX_INCLUDE_SOURCES` enabled, CVE-2026-54411 on libpam moved from `Ignored (not-applicable-config)` back to `Unpatched`. It was measured in a configuration outside the reference build, most likely with compiled sources off. See docs/content/en/findings/_index.md §8.

## The databases are unpinned by default

The recommended fragment overrides the pinned revisions of the recipes.

```
SRCREV:pn-sbom-cve-check-update-nvd-native     = "${AUTOREV}"
SRCREV:pn-sbom-cve-check-update-cvelist-native = "${AUTOREV}"
```

Its own description says so: `Configures CVE database recipes to fetch the latest git revision using AUTOREV`. The recipes ship a pinned `SRCREV` against an upstream baseline tag, and the fragment replaces it with `${AUTOREV}`, which resolves to whatever HEAD the fetch sees.

With the recommended configuration, every build therefore resolves the vulnerability databases to whatever HEAD happens to be, and nothing in the output records which HEAD that was. **Two assessments a day apart are not comparable, and the artefacts give no way to notice.**

Both databases are ordinary git repositories with full history: CVE List V5 upstream, and `fkie-cad/nvd-json-data-feeds` for NVD. Pinning therefore costs nothing and makes an assessment re-derivable. `aaa-assessment.inc` pins both and expects the revision to be refreshed by editing one line rather than implicitly on every build.

Verify before measuring.

```bash
bitbake -e core-image-full-cmdline | grep -i '^SRCREV.*AUTOREV' || echo "all pinned"
```

## Setup

```bash
git clone -b wrynose git://git.yoctoproject.org/poky
source poky/oe-init-build-env build-assess
bitbake-config-build enable-fragment core/yocto/sbom-cve-check

cat >> conf/local.conf <<'EOF'
MACHINE = "genericx86-64"
require ${TOPDIR}/../assessment-automation-demo/build-config/aaa-assessment.inc
EOF
```

## The oe-core patches this build carries

`patches/` holds the oe-core changes a build still has to carry on wrynose. Each patch is a mailbox file whose commit message states the defect, so read the messages rather than a list here. They change files under `meta/lib/oe/`, and oe-core's metadata is MIT (`meta/COPYING.MIT`), so they carry that licence rather than this repository's Apache-2.0. `THIRD-PARTY.md` records that.

Only `0002` remains, and it is ours. Five patches were removed on 2026-12-02, because oe-core's wrynose branch now carries every one of them. The table names the upstream commit that superseded each.

| Patch | Upstream commit on wrynose | Author | Difference from the patch |
|---|---|---|---|
| `0001-spdx30_tasks-fix-duplicated-revision-in-git-purls` | [`c89778d7b6`](https://git.openembedded.org/openembedded-core/commit/?id=c89778d7b6) | ours | quoting only (`"/"` against `'/'`) |
| `0003-spdx_common-simplify-get_patched_src-implementation` | [`c05b6d9274`](https://git.openembedded.org/openembedded-core/commit/?id=c05b6d9274) | Benjamin Robin | none |
| `0004-spdx_common-modify-UNPACKDIR-instead-of-WORKDIR` | [`2f93028821`](https://git.openembedded.org/openembedded-core/commit/?id=2f93028821) | Benjamin Robin | line numbers only |
| `0005-spdx_common-ensure-kernel-dir-name-to-be-BP` | [`7402f4742d`](https://git.openembedded.org/openembedded-core/commit/?id=7402f4742d) | Benjamin Robin | none |
| `0006-package-no-longer-modify-paths-in-save_debugsources_info` | [`c4bf5e9f24`](https://git.openembedded.org/openembedded-core/commit/?id=c4bf5e9f24) | Benjamin Robin | line numbers only |

The number `0002` is kept, because the patch's own header reads `[PATCH 2/2]` and renaming it would break the correspondence with the series that was submitted.

Those four decide what the analysis can conclude. `SPDX_INCLUDE_COMPILED_SOURCES` compares source paths under two different rootings, which removes the compiled files it exists to keep. With that comparison broken, a source list holds no compiled file, `Ignored (not-applicable-config)` rests on "the file was not where I looked", and `gate.index_sanity` refuses every component rather than judging it. Every figure quoted from the reference build assumes the comparison is repaired.

The reference build repaired it with our own equivalent patch, written before the upstream series existed, and the series replaces it. The set a comparison accepts is the same, and the names differ, because `0004` re-unpacks under `UNPACKDIR` rather than `WORKDIR` and a source file is then `acl-2.3.2/libacl/acl.h` where the registered build has `sources/acl-2.3.2/libacl/acl.h`. `tools/yocto/paths.py` reads both shapes. A build made with the series is a new build id, so nothing registered moves.

### Applying them

```bash
cd poky
git am ../assessment-automation-demo/build-config/patches/*.patch
```

`git am` keeps the authorship and the commit messages. To apply without committing, use `git apply -p1 <patch>` from the poky root: the paths are `meta/...`.

`0002` was last applied to oe-core `1dc4b90903` on branch `wrynose` (2026-12-02), where `git am` took it without fuzz. The reference build in `registry/` was made on `ef022bf82d` (`yocto-6.0.2-157-gef022bf82d`, 2026-08-18) with all six patches, so re-measure before quoting a figure from a build on a newer tip.

### Confirming they took effect

Two checks. The first says the text is there, and the second says the build behaved differently.

```bash
grep -c "srcdir_rel" poky/meta/lib/oe/spdx_common.py                        # 6
grep -c "canonicalize_license_expression" poky/meta/lib/oe/spdx_common.py   # 1 or more

# after a build and an extraction, the compiled-sources index for a target recipe.
# A ratio near zero means the comparison is still broken.
jq -c '.components.openssl.features
       | {path_count, compiled_extension_count, compiled_extension_ratio}' \
   runs/$RUN/compiled-index.json

# the licence repairs drop to the validator workaround alone
jq -c '.upstream_repairs' runs/$RUN/normalized.index.json
```

### Rebuild into a clean TMPDIR

Changing a file under `meta/lib/oe/` may not move the task signature of `do_create_spdx`, which is the first open question below, so a restored sstate task can serve an SBOM built by the old code. For anything that is being measured, build into a fresh `TMPDIR`, or remove `tmp/`, after applying the patches.

## Two passes

Compiled sources are enabled per recipe, and the list comes from the first pass rather than from a guess. On `core-image-minimal` this selected **10 of the 110 shipped components**: the nine carrying residual CVEs plus one whose upstream verdict required a check. Exactly the components with work to do. The reference build enables it globally instead, which is why 231 components carry an index (findings §6).

```bash
# pass 1: compiled sources off, except linux-yocto which the fragment enables
touch conf/aaa-compiled-recipes.inc
bitbake core-image-full-cmdline

python -m tools.yocto.partition --cve-sbom "$CVE_SBOM" --recipe-vex "$RECIPE_VEX" \
    --image-sbom "$IMAGE_SBOM" --run-id pass1 --out runs/pass1/assessments.jsonl

python -m tools.yocto.select_recipes select --assessments runs/pass1/assessments.jsonl \
    --out conf/aaa-compiled-recipes.inc --limit 25

# pass 2: rebuild with the generated list, then record what took effect
bitbake core-image-full-cmdline
python -m tools.yocto.select_recipes capture --recipes conf/aaa-compiled-recipes.inc \
    --out runs/$RUN/enabled.json
```

`capture` reads the value back out of the build rather than trusting the include file. A bbappend or a distro configuration can override it, and the completeness gate depends on what happened rather than on what was asked for.

## The evidence bundle

```bash
python -m tools.yocto.evidence_bundle --dl-dir "$DL_DIR" \
    --components runs/$RUN/components.json \
    --recipe-vars runs/$RUN/recipe-vars.json \
    --out runs/$RUN/evidence-bundle
```

`BB_GENERATE_MIRROR_TARBALLS = "1"` exists for this step. It makes a git-fetched recipe enumerable as an ordinary archive, so the bundle builder requires no bare-repository code path.

`--recipe-vars` comes from `bitbake-getvar` and not from the SBOM. `PACKAGECONFIG` is recorded unexpanded in the SPDX output for a large share of the recipes, so the SBOM cannot answer "was ssl enabled" and the build has to be asked directly.

## Open questions

1. **sstate and `do_create_spdx`.** Does changing `SPDX_INCLUDE_COMPILED_SOURCES` move the task signature, or can a restored task serve a stale SBOM? It is cheap to settle: `bitbake -S none` with the setting on and off, then `bitbake-diffsigs`. If the signature does not move, that is a hole worth reporting upstream.
2. **A pinned variant of the fragment.** Upstream may well take a patch that adds one, or a note in the description stating that the default is deliberately irreproducible. Worth raising upstream.
3. **Non-rootfs firmware.** U-Boot, TF-A and OP-TEE appear on ARM machines only, so the gap found earlier is invisible on `genericx86-64`. A `qemuarm64` run would show it, and it is a second axis and probably out of scope.

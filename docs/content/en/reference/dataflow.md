# Data flow (extraction to registration)

*A Japanese version of this page is at [日本語](../../ja/reference/dataflow/)*

This page lists, stage by stage from extraction to registration, what each stage reads and what
it writes. It also says whether an artefact travels with the registration and which digest
covers it. Those stages from the loop onwards are on
[Data flow (the loop)](dataflow-loop.md).

## The one question this page answers {#scope}

This page answers one question per stage: what is read there, and what comes out.

The filenames listed are limited to what a script or a tool in this repository opens. A stage
that can be skipped, and an input that can legitimately be absent, say so in the notes column,
so nothing absent is filled in by inference.

![Data flow from extraction to registration](../diagrams/dataflow.svg)

## Two words in the notes column {#notation}

The notes column uses two properties over and over, "travels" and "covered by a digest".

"Travels" means the artefact is in the registry because `tools/aaa/register.py` copied it to
`registry/builds/<build-id>/`. register copies every file and directory in the extraction
directory, so more goes in than a later run needs. What reaches a later run is limited to what
`scripts/fetch-pinned-inputs.sh` selects by name. Artefacts therefore exist that are in the
registry and never reach a run.

"Covered by a digest" says which digest an artefact sits inside. The digests are several chains
rather than one, and each answers a different question.

## The digests and what each covers {#digests}

| Digest | Computed by | What it covers |
|---|---|---|
| `content_digest` of `extraction.json` | `tools/yocto/extract.py` | The extraction body: the image, the machine, the artefact table with each artefact's sha256, the database revisions, the layer revisions, the normalised paths, the config and the tooling. `build_id`, `extracted_at` and `locations` are excluded |
| `build_id` | `tools/yocto/extract.py` | The first 16 characters of that digest. It is the identity of the build |
| `registration_digest` | `digest_for` in `tools/aaa/register.py` | The 10 artefacts `DIGESTED_ARTEFACTS` lists: the `content_digest` of `extraction.json`, the `content_digest` of `normalized.index.json`, the file sha256 of `normalized.spdx.json`, the `content_digest` of `evidence-bundle/index.json`, the `content_digest` of `patched-cves.json`, the `content_digest` of `compiled-index.json`, the file sha256 of `spdx-validation.json`, the file sha256 of `enabled.json`, the `content_digest` of `license-evidence.json`, and the `content_digest` of `installed-files.json`. An absent one enters as `null`, so "no bundle" and "a bundle" are different digests |
| `content_digest` of `normalized.index.json` | `tools/sbom/normalize.py`, recomputed by `tools/aaa/registry.py apply` | The index body. `normalised_at` is excluded |
| `content_digest` of `evidence-bundle/index.json` | `tools/yocto/evidence_bundle.py` | One entry per component. Each entry holds `paths_digest` and the sha256 of every archive that was read. `built_at` and `locations` are excluded |
| `content_digest` of `patched-cves.json` | `tools/yocto/patch_cves.py` | The set of CVEs this build's patches name |
| `content_digest` of `compiled-index.json` | `tools/yocto/sbom_index.py` | The set of compiled-source paths and `compiled_sources_enabled` per component. One of the 10 artefacts `registration_digest` covers, and the run's manifest pins it as well |
| `content_digest` of `manifest.json` | `tools/aaa/freeze.py` | The run's whole input set and the guarantee level per input. This is the digest a figure leaving the repository cites |
| `digests` in `snapshot.json` | `scripts/build-advisory-snapshot.sh` | The sha256 of each file directly in the snapshot. A directory is only named in `contents` and carries no digest here |
| `content_digest` of `patch-corpus/index.json` | `scripts/prefetch-patches.py` | The reference map and which references could be stored |
| `content_digest` of `identity-queue.json` | `tools/aaa/identity_queue.py` | The queue and the breakdown of skip reasons |
| `content_digest` of `overlay.json` | `tools/aaa/overlay.py` | That generation's statements. The next generation cites it as `previous_overlay` |

## The build {#build}

The build is where the inputs to the artefacts on this page come from. Because that stage sits
outside this repository, it is the last place some of those artefacts exist.

| Reads | Writes | Notes |
|---|---|---|
| `conf/local.conf`, the `core/yocto/sbom-cve-check` fragment, `conf/aaa-compiled-recipes.inc` | `DEPLOY_DIR_IMAGE/<image>-<machine>.rootfs.spdx.json` | The image SBOM, at gigabyte scale. Only its digest and its location are registered; it is not copied |
| | `...rootfs.sbom-cve-check.spdx.json` | The assessment SBOM holding the compiled-sources graph. Also registered by digest only |
| | `...rootfs.sbom-cve-check.yocto.json` | cve-check's lightweight output. Small enough to travel, and it does |
| | `...rootfs.vex.json` | The recipe VEX. It travels |
| | `SBOM_CVE_CHECK_DEPLOY_DB_DIR/{cvelist,nvd-fkie,...}` | git checkouts. They are fetched with `AUTOREV`, so their revision exists nowhere else |
| | `DL_DIR/*` | The fetched source archives. `evidence_bundle` only reads them; nothing is copied |
| | The layer checkouts `BBLAYERS` points at | Where the patches are. `patch_cves` reads them |

`scripts/resolve-build.sh` reads all of the above and writes nothing. It prints `BUILD_DIR`,
`IMAGE`, `MACHINE`, `DEPLOY`, `DL_DIR`, `LAYERS`, `DB_DIR`, `IMAGE_SBOM`, `CVE_SBOM`, `RECIPES`
and `PER_RECIPE_ASSIGNMENTS` as `KEY=VALUE` on standard output, and every stage below runs on
that output.

## Extraction {#extract}

`scripts/extract-local.sh <build-dir> <image>` runs the extraction, and `just extract` calls
the same thing. That stage is made of nine tool calls plus one stage embedded in the script, and
it stops at the registration at the end. The directory it writes to is `RUN`, which is named
`runs/<timestamp>-<short-sha>`.

### `tools.yocto.select_recipes capture`

| Reads | Writes | Notes |
|---|---|---|
| `$BUILD_DIR/conf/aaa-compiled-recipes.inc` | `$RUN/enabled.json` | Requires `bitbake-getvar`. It asks for the global value first, then per recipe named in the include file. The setting can be assigned in bulk in `local.conf`, in which case not one line is left in the file. An empty include file is a normal state |

`enabled.json` is copied to the registry with the rest of the run directory.
`registration_digest` covers the file sha256 of it, because this file is the only record of
which recipes had compiled sources in effect, and copying a file into the registry does not
attest it. It is not selected into a later run, so its content reaches the assessment only
through `compiled-index.json`.

### `tools.yocto.extract`

| Reads | Writes | Notes |
|---|---|---|
| `DEPLOY_DIR_IMAGE` (globbed with four patterns), `DB_DIR`, `DL_DIR`, `bitbake-layers show-layers`, `bitbake-getvar`, `bitbake -e <image>`, `git` in each checkout | `$RUN/extraction.json` | The only tool that requires a build directory |
| | `$RUN/<image>-<machine>.rootfs.vex.json` | Copied. `travels: true`. Its sha256 is recorded in `extraction.json` |
| | `$RUN/<image>-<machine>.rootfs.sbom-cve-check.yocto.json` | Copied. `travels: true` |

The two large SBOMs are recorded as `travels: false` with their sha256, byte count and location
only. That sha256 is inside `extraction.json`, so `registration_digest` covers them without the
files moving.

Machine-specific paths are excluded from the digest: `paths` holds the canonical form
(`${DL_DIR}`, `${LAYERDIR:core}`) and is inside the digest, whereas `locations` holds the actual
locations and is outside it. `extracted_at` and the hostname are outside too, and the hostname
is not recorded at all.

`--scan-autorev` runs after `bitbake -e` and lists the recipes whose revision was resolved
rather than pinned. That scan is slow, and `extract-local.sh` passes it every time.

### `tools.yocto.sbom_index`

| Reads | Writes | Notes |
|---|---|---|
| `$CVE_SBOM` (the assessment SBOM, streamed), `$RUN/enabled.json` | `$RUN/compiled-index.json` | Per component: the set of compiled-source paths, the shape features derived from it, and `compiled_sources_enabled`. The last of those cannot be expressed in the SBOM at all, which is why the gate exists |

It is in the registry and is selected into a later run. `registration_digest` covers its
`content_digest`, and `tools/aaa/freeze.py` also pins both the file sha256 and the
`content_digest` into `manifest.json`. It is the gate's ground truth, so the registration side
and the run side both pin it.

### `tools.sbom.normalize`

| Reads | Writes | Notes |
|---|---|---|
| `$IMAGE_SBOM` (streamed), and `build_id` and `extracted_at` read back from `$RUN/extraction.json` | `$RUN/normalized.index.json` | The component-scope view with our derived fields added: `has_usable_identifier`, `purposes`, and the known-unknown declarations |
| | `$RUN/normalized.spdx.json` | The reduced subset of SPDX 3.0.1. Element ids are reused verbatim, so the separated VEX still resolves |

`created` is passed as an argument rather than read from a clock, so the same input gives the
same bytes. normalize validates its own output and raises before emitting a subset that merely
looks like SPDX. The repairs in `tools/sbom/sanitize.py` run while normalize streams, and the
validation covers the repaired state. The detail of that validation is on
[Two artefacts](../sbom/index.md).

Both artefacts are in the registry and reach a later run. `registration_digest` covers the index
by its `content_digest` and the document by its file sha256.

### `tools.sbom.spdx_validate`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.spdx.json`, the jar at `AAA_SPDX_TOOLS_JAR` | `$RUN/spdx-validation.json` | It asks an SPDX implementation rather than our reading of the specification. A missing jar is a failure and never a skip. `extract-local.sh` checks for it before the resolver, which takes minutes |

The file recording the verdict is copied to the registry, and `registration_digest` covers the
file sha256 of it. Because the verdict is the claim that an invalid document did not become a
registered one, it is pinned alongside the document that was validated. That file is not
selected into a later run.

### `components.json`

This is a `python3` heredoc embedded inside `extract-local.sh`, and it does not exist as a tool
of its own.

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.index.json` | `$RUN/components.json` | `[{name, version}]` for components whose purposes are not `source` alone. A fetched source archive is a provenance record and is not counted as a component of the product |

It is in the registry, is not selected into a later run, and is covered by no digest. It exists
to fix the scope of the two stages that follow.

### `tools.yocto.recipe_vars capture`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/components.json`, `DL_DIR` (to limit it to components with an archive), one `bitbake -e <recipe>` per component | A `mktemp` temporary file, removed on exit | Writing it outside the run directory is deliberate. register copies what is there, so putting it in the run would make it an unattested second source for values the evidence bundle already holds per component |

It holds the expanded `PACKAGECONFIG`, `SRC_URI`, `HOMEPAGE` and `LICENSE`, and a normalised
`S`. A variable the recipe does not define is recorded as `null` rather than as an empty string,
because that difference decides whether `vulnerableCodeNotInExecutePath` can hold.

### `tools.yocto.evidence_bundle`

| Reads | Writes | Notes |
|---|---|---|
| The archive listing of `DL_DIR`, `$RUN/components.json`, the recipe-vars temporary file | `$RUN/evidence-bundle/<component>.json` | Per component: `sources[]` with the sha256 of each archive, `paths`, `paths_digest`, `recipe_vars`, and the content itself for the allowlist of small files |
| | `$RUN/evidence-bundle/index.json` | The bundle's own `content_digest`, which `registration_digest` covers |

The archive content stays in `DL_DIR`, so `tools/aaa/broker.py` serves one file at a time. It
checks each link of the digest chain before serving, and appends every request to
`<run>/evidence-access.jsonl`.

`dl_dir_snapshot.path` holds the string `${DL_DIR}` rather than a directory. That avoids a
mirrored `DL_DIR` producing a different bundle digest, and that producing a different
registration digest.

### `tools.yocto.patch_cves`

| Reads | Writes | Notes |
|---|---|---|
| The recipe-vars temporary file (for the expanded `SRC_URI`), the layer checkouts `$LAYERS` points at | `$RUN/patched-cves.json` | It implements upstream's two rules unchanged: the last `CVE-\d{4}-\d{4,}` in a patch filename, and every `CVE:` line in a patch body |

It is in the registry, reaches a later run, and is covered by `registration_digest` through its
`content_digest`. A registration made before this tool existed lacks it, and
`scripts/assess-run.sh` says so rather than working around it.

## Registration {#register}

| Reads | Writes | Notes |
|---|---|---|
| Every file and directory in `$RUN`, `$RUN/normalized.index.json`, `$RUN/normalized.spdx.json` | `registry/builds/<build-id>/*` | It copies what it found in the run directory as it is |
| | `registry/builds/<build-id>/artefacts.json` | Per non-travelling artefact: where to get it, its sha256, its byte count, and `resolvable_from`. That is `anywhere` where `--artefact-store` is given and `the build machine only` where it is not. Excluded from every digest deliberately: a location can change without changing what was built |
| | `registry/builds/<build-id>/registration.json` | `registration_digest`, `triggers`, and the map from each role name the assessment reads to a filename |
| | `registry/builds/index.jsonl` | Appended. One line per build. It holds the component counts, the database revisions and the missing elements of CISA 2026 Minimum Elements |

Before anything else, register recomputes the digest of `extraction.json` itself, so an edited
extraction is refused. Re-registering identical content does nothing, whereas registering
different content under the same `build_id` fails.

Exit status 3 means the registration succeeded but one or more database revisions could not be
captured. It is distinct from 1, which is any hard failure.

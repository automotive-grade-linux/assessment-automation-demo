# `schema/`: the bundle a build hands over

The CISA 2026 Minimum Elements and BSI TR-03183 state what an SBOM has to contain. Neither states what *else* a build has to hand over for the assessment of that SBOM to be automated, and that is the gap this directory fills. The schemas here define a bundle: the SBOM, the build-time facts only the build knows, the evidence a justification requires, and the digest that ties them together. The tools of the pipeline depend on the bundle rather than on a build system.

```bash
just bundle registry/builds/$BUILD        # what this build handed over, and what it did not
just conformance-check                    # does it match the schemas: 0, 1 or 3
just conformance-check runs/$RUN          # a run, extraction included
```

JSON Schema 2020-12, one file per format: `aaa.compiled-index/1` is `schema/aaa.compiled-index.json`. The version lives in the schema, declared in `$id` and in the `const` on the artefact's own `schema` field, so it is written once and the tree carries the current version only. An artefact written against an older version is not quietly checked against the version the tree holds: `schema_check` states which version that is, and the older schema is in `git log -- schema/<name>.json`.

## What belongs here, and what does not

One rule decides every case.

> An element belongs in the specification when a consumer's decision depends on it, or when an evidence id in `policy/evidence-requirements.yaml` requires a machine to supply it. Everything else is the bookkeeping of our pipeline.

The directory states which is which. `schema/` is the specification, and `schema/internal/` is our own bookkeeping: a work queue, a view for the review pages, the recount of a Skill's own claims, and our conformance self-checks. Those are written down because we maintain them, and they are not what a producer implements or what a consumer reads. `index.json` carries the verdict per format, and a test fails if a file sits on the wrong side of that line.

## The bundle

`aaa.bundle/1` is the entry document and the only one a consumer has to read first. It names the elements this bundle provides, each with a digest, and the elements it does **not** provide, each with the evidence it leaves unanswerable. An absence is declared for the same reason the SBOM declares a known unknown: a producer that supplies no installed-file inventory and a file that failed to copy look identical from outside.

| element | schema | what it answers |
|---|---|---|
| `sbom` | SPDX 3.0.1 | the components, reduced to what triage reads |
| `component_inventory` | `aaa.normalized-sbom/1` | the component scope, with our derived fields |
| `build_facts` | `aaa.extraction/1` | what only the build knew: the settings, the source revisions, and the advisory database revisions it resolved |
| `compiled_source_index` | `aaa.compiled-index/1` | which source paths each component compiled |
| `source_capture_settings` | `aaa.compiled-sources-enabled/1` | whether that capture was on, read back out of the build |
| `evidence_surface` | `aaa.evidence-bundle/1` and `-component/1` | what inference may look at, and nothing else |
| `patch_inventory` | `aaa.patched-cves/1` | which CVEs this build already patches |
| `licence_evidence` | `aaa.license-evidence/1` | the file-level licence facts, lifted out of the SBOM |
| `sbom_validity` | `aaa.spdx-validation/1` | an implementation's verdict on the SBOM |
| `installed_files` | `aaa.installed-files/1` | what each component placed into the product, and which of those files an init system reads |
| `artefact_pointers` | `aaa.artefact-pointers/1` | the files too large to travel, by digest |

One assessment generation adds the advisory snapshot it pinned, the patch corpus, the frozen manifest, the assessment records, the affected-file sets, the severity snapshot, the overlay, the release decision and an approval.

### Declared absent

Two elements that the evidence vocabulary asks a machine for and that no bundle supplies yet. The list lives in `tools/aaa/bundle.py` and the catalogue agrees with it, so it shrinks by supplying an element rather than by editing prose.

| element | the evidence it blocks | why it matters |
|---|---|---|
| `component_artefact_digests` | `component_hash_value`, `component_hash_algorithm` | the CISA 2026 Minimum Elements require a component hash and the producer states none |
| `runtime_config` | `kernel_or_runtime_config`, `mitigation_statement` | a mitigation that is switched on cannot be shown to be on |

`installed_files` was the third until it was supplied. What it bought is worth stating exactly, because it is less than it looks. `init_unit_evidence` is `machine_may: contradict_only`, so the element lets a machine *refuse* a `vulnerableCodeNotInExecutePath` for a component the product starts. It cannot confirm one. No unit naming a component is not evidence that nothing starts it, because a library runs inside whatever links it, and `entry_point_evidence` stays a person's answer because the producer's file list carries sizes and not modes.

**None of the three has a schema, on purpose.** A format nobody writes is a wish, and the shape of an element is decided by the extraction that fills it rather than in advance. Declaring the absence costs nothing and is checkable, while describing a document that does not exist would be a specification of something we have not done. A test holds that line: every schema here has to name what writes it.

## Producer-neutral, and where it is not

The loop is neutral and the extraction is not, and pretending otherwise would be worse than saying so. A field that only one kind of build can supply is marked twice.

    "x-producer": "yocto"              this producer's shape
    "x-neutral-concept": "..."         what another producer supplies instead

Those fields are never required, so a bundle from another producer is still a bundle. What is required is the neutral part: the components, the versions, the identifiers, the digests, the paths, and the one distinction the completeness gate rests on.

`aaa.bundle/1` carries that distinction directly, as `source_list_kind` per component.

    compiled | all_sources | fetched_only | none | unknown

A list of fetched archives and a list of compiled files look alike and mean opposite things. This producer states it in two ways, a per-component flag in the index and a settings file whose key is a bitbake variable, and neither of those is a statement another producer could make. One word per component is.

## `artefact`, spelled that way on purpose

Our field names spell it `artefact`. SPDX's `Artifact` class and the scanner's `"artifact"` field keep their own spelling, because they are not the same thing: theirs name an element in somebody else's document, and ours name the files a bundle carries.

Keeping the two spellings apart is what makes them searchable. `grep artifact` lands in the scanner's output and in the upstream SBOM, and `grep artefact` lands in ours. One spelling for both would make either search useless, and the reader who needs to know which side a field belongs to is the one doing the searching.

## Versioning

The identifier ends in an integer. The rule is short.

- a new optional field, or a loosened type: the same version, and the schema is updated
- a removed field, a renamed field, a narrowed type, or a changed meaning: a new version, which means editing `$id` and the `const` in the same file rather than adding a file
- the artefact and its schema move together, and `index.json` lists both

A digested artefact makes this stricter than it looks. The root digest covers the bytes of the files it names, so re-shaping an artefact that is already registered migrates nothing: it produces a new registration, and the old one stays readable under the version it was written with. That is why the per-component evidence manifests still carry no `schema` field. Adding one changes registered bytes, so it waits for a version bump rather than being slipped in. `--as` covers them in the meantime.

```bash
python -m tools.aaa.schema_check --as aaa.evidence-bundle-component/1 \
    --bundle registry/builds/$BUILD/evidence-bundle
```

## What is deliberately not here

The third-party artefacts a bundle carries and does not own: the producer's own SBOM and VEX, the CVE records, EPSS, the KEV catalogue, and the scanner's output. They have their own formats and their own owners, and a schema of ours describing them would be a second reading of somebody else's specification. `schema_check` reports them as unlabelled and leaves them alone.

# tools and skills

*A Japanese version of this page is at [日本語](../../ja/reference/files/)*

This page is an index of what every file in `tools/` and `skills/` does, in one to three
lines. Those lines summarise each module's docstring, which is the canonical source, so
where the two disagree the code is right.

## What each directory holds {#directories}

| Directory | Content |
|---|---|
| `tools/` | The deterministic half. No model call, no network, and no reading of a clock that affects the output. Three layers: `sbom/` is the SBOM work any project needs, `yocto/` is what is specific to one producer, and `aaa/` is this proof of concept. Imports only ever point downward |
| `skills/` | Inference. A procedural Skill takes facts from one frozen input; a reasoning Skill proposes across inputs |
| `policy/` | Evidence requirements and thresholds. Taken into the manifest by digest |
| `schema/` | What the `schema` field of each artefact points at. One JSON Schema 2020-12 file per identifier, plus the list of shapes not yet written |
| `runs/` | One per assessment run. Not tracked, and never edited by hand |
| `registry/` | Tracked. An audit re-derives verdicts from it, so it is kept diffable rather than behind an LFS pointer |
| `scripts/` | Orchestration and the outside world: the network, the model, GitHub |
| `build-config/` | The configuration fragments of the reference build, and the reason for each line |
| `scenarios/` | Synthetic test data. All of it is synthetic and says so |
| `tests/` | Tests that pin the invariants one at a time, and a mechanical audit |
| `webapp/` | The review application. It is the **alternative** to the GitHub review route, and a repository uses only one of the two. Standard library only, loopback by default, three programs on the write path |

The boundary between directories is also the boundary of judgement. Therefore, where a
model call has to go inside `tools/`, what has moved is the design rather than the
requirement.

The import direction is defined as the two prohibitions below. That is, `sbom/` depends on
neither `yocto/` nor `aaa/`, and `yocto/` does not depend on `aaa/`. This graph is what
lets each layer be lifted out as its own project, and the directory names are not what
makes that so.

An import in the wrong direction is hard to find, because it still runs. Therefore the
coupling stays until the day somebody tries to separate a layer. That day arrives with the
wrong dependency already holding the structure up.

Which layer a module belongs to follows from its subject rather than from its caller. For
example, `canonical_path` and `recipe_of` sit in `tools/yocto/paths.py` rather than in
`spdxio.py`, because they parse the shape of a Yocto SPDX document id. `score.py` is a
second module placed by the same test: it looks like generic ranking, yet what it weights
is the vocabulary of one producer, so it sits in `tools/aaa/`. These placements are not
something the import test catches.

`scripts/` and the workflows are in [scripts and workflows](scripts.md), and `webapp/` is
in [The review application](webapp.md).

## Reading order {#reading-order}

Where the starting point is unclear, read four files: `spdxio.py`, then `partition.py`,
then `gate.py`, then `overlay.py`. Those four complete one turn of this project's argument.

## `tools/sbom/` {#tools-sbom}

The eleven modules here cover the SBOM work any project needs, so this layer knows nothing
about Yocto.

One question decides whether a module belongs here: would its explanation still make
sense to a project that had never heard of bitbake? Those modules may depend on the
standard library, `ijson` and the other modules of `sbom/`, and on nothing beyond that.

| File | What it does |
|---|---|
| `spdxio.py` | Streaming helpers for SPDX 3.0.1 JSON-LD. It reads `@graph` one element at a time and never materialises the document, because an assessment SBOM reaches several gigabytes |
| `normalize.py` | Reduces an image SBOM to what must be kept and what the loop needs. Two outputs: `normalized.spdx.json` is a subset of SPDX 3.0.1, and `normalized.index.json` is the component-scope view with the derived fields and a coverage report. Element ids are reused verbatim |
| `sanitize.py` | Repairs, mechanically, the defects in a Yocto SBOM that stop an SPDX validator reading it: the case of the licence expression operators, and an extension the validator does not know. No inference, and the count of every repair applied is reported |
| `spdx_validate.py` | Validates the normalised document with spdx/tools-java, so the verdict comes from an implementation other than ours. It requires the affirmative line, and a missing jar is a failure rather than a skip |
| `identifiers.py` | Decides which of a component's identifiers can actually reach an advisory database. The rule is one function, called from `normalize.py` and from `tools/aaa/registry.py`, because two copies of a rule drift |
| `severity.py` | Builds the frozen severity snapshot (CVSS, EPSS, KEV). It is for ranking only and never affects whether evidence is sufficient. It records per source what an absent value means |
| `crosscheck.py` | Takes a crosscheck and combines it with the primary assessment. `export` writes SPDX 2.3 with one package per component; `merge` takes a union rather than an intersection and labels the direction of agreement |
| `affected_files.py` | Derives the affected source files from an advisory's patch references. The fetch is in `scripts/prefetch-patches.py`; this reads the pinned corpus. Backports are unioned, and test paths are excluded |
| `affected_merge.py` | Merges the derived affected-file sets into the one document the gate reads. The deterministic route always wins a collision. Provenance and strength are kept per CVE |
| `openvex.py` | Knows the OpenVEX format. Given statements it assembles a document; given a document it returns a list of problems. Assembly raises; validation returns every problem |
| `compare.py` | Asks whether two documents are the same content, ignoring what varies per build. It prints the ignored fields on every run and distinguishes three answers by exit status |

## `tools/yocto/` {#tools-yocto}

The twelve modules here carry what is specific to one producer.

| File | What it does |
|---|---|
| `extract.py` | Extracts everything the assessment will need, from inside the build environment. It is the only tool that requires a build directory: a fact obtainable only there is captured there. It records the database revisions too |
| `partition.py` | Classifies every CVE candidate by the kind of statement upstream made: `asserted`, `residual` or `unassessed`. For an `asserted` record it also determines who made the statement |
| `sbom_index.py` | Extracts the compiled-sources index from an assessment SBOM: the set of source paths per component, and whether compiled sources were actually enabled. The SBOM cannot express the second |
| `select_recipes.py` | Picks the recipes worth enabling compiled sources for, and captures the result. `select` chooses from the first pass; `capture` records, per recipe, whether the setting was in effect |
| `recipe_vars.py` | Captures the expanded recipe variables for the components the bundle can cover, because the SBOM records them unexpanded. One `bitbake -e` per component. A variable the recipe does not define is recorded as `null` rather than as an empty string |
| `evidence_bundle.py` | Builds the evidence bundle for one assessment run. It is keyed on the recipe and not on a component name. A git-fetched recipe is listed from the bare clone with `git ls-tree` |
| `patch_cves.py` | Reads what this build patched, by CVE, from the patches themselves. It implements both of upstream's rules exactly - the filename and the `CVE:` lines. It decides nothing and records evidence |
| `license_evidence.py` | Lifts the file-level licence evidence out of an image SBOM into a compact artefact. Two keys, recipe and component. It concludes no licence |
| `installed_files.py` | Lists which files each component put into the assembled image. Only this stage can, because it reads `pkgdata` together with the image manifest. It does not record the execute bit, because `FILES_INFO` carries no modes |
| `source_plan.py` | Says what to fetch for a run's evidence bundle: component, artefact, digest, URL. Deterministic and offline. A component with no URL is reported with an empty URL rather than dropped |
| `src_uri.py` | Decides which URL in a recipe's `SRC_URI` fetches a given archive. Parsing only, with no network. Only entries whose basename matches the recorded artefact are candidates |
| `paths.py` | The path and namespace shapes that only Yocto produces: two functions that read how bitbake lays out a build directory and how a document namespace is minted per recipe |

## `tools/aaa/` {#tools-aaa}

The thirty-eight modules here form the layer specific to this proof of concept, covering
registration, the gate, the proposals and the review.

| File | What it does |
|---|---|
| `register.py` | Registers a normalised SBOM into the SBOM management repository. Registration divides the pipeline. Re-registering identical content is a no-op; different content under the same build id fails rather than overwriting. A large artefact is recorded by digest and location |
| `registry.py` | Applies the identifier registry to the normalised index. The version is re-applied from the build every time. Both purl and CPE are applied, and `use: lookup` is kept apart in `lookup_identifiers`. Without this the registry is write-only |
| `registry_accept.py` | Records one approved mapping. The version is removed and kept as `derived_for_version`. A CPE keeps `*` in the version field |
| `registry_note.py` | Records "we looked and there was no candidate". It is not a verdict about the component but a record that the question was put. It can be deleted and asked again when the evidence changes |
| `identity_queue.py` | Lists only the components whose identity still needs resolving. Three reasons leave the queue - identified, mapped in the registry, looked at and unresolved - and the third is the ceiling on cost |
| `identity_proposals.py` | Checks what the identity-resolution Skill returned before anyone reads it: was the component asked about, and are the evidence ids known. A candidate carrying a version keeps the identity only. It writes nothing to the registry |
| `freeze.py` | Builds the frozen input manifest for one assessment run. A run is frozen, not a build. It states per input how strongly it can be pinned: `git_sha`, `checksum` or `self_archived` |
| `pinned_inputs.py` | `copy` brings the artefacts the registration carries into the run; `verify` recomputes the registration digest from the items on disk and refuses a mismatch |
| `broker.py` | The single mediated path to anything a Skill may read. It serves the upstream archive, the detail normalisation removed, and the location of a large artefact. Scope is the bundle, only an artefact that matches by digest is served, and every request is appended to the run's access log |
| `gate.py` | **The core of this repository.** It tests in two directions whether `not_affected` may stand. `verify` checks an upstream verdict against three conditions; `propose` builds one against five. A condition that cannot be established always sends the record to `under_investigation` |
| `scope.py` | Decides in one place whether a record is in the scope this run assesses. Three programs follow it: `route.py`, `gate.py propose` and `report.py` |
| `route.py` | Decides deterministically which layer handles a record. If a model decided its own promotion, "why did this reach a human" would be unanswerable. L2 and L3 always carry a task and are never terminal |
| `score.py` | Two scores. `applicability` is how well the claim about this build is supported; `priority` is the order a human should look in. It normalises by the sum of the configured weights and preserves the signal vector |
| `reconcile.py` | `interpret` reads the structure a scanner recorded about its own matching and settles wildcard CPE collisions before the model. `verify` re-reads every field a Skill's claim cited; `tally` counts the distribution of causes and routes them |
| `human_findings.py` | Folds a person's established statement into the evidence set and proposes only what is satisfied. A negation becomes a refusal. What the gate wrote is kept as `superseded_proposal` |
| `record_finding.py` | Records one thing a person established by investigating, as an input: a statement in `corpus/findings/<component>.yaml` rather than a decision. It refuses four things - no author, an evidence id the justification does not require, a justification `tools/` decides, and an evidence id a statement cannot satisfy |
| `justification_proposals.py` | Tests a justification proposal against `policy/evidence-requirements.yaml` where it was made. It does not trust the score and recomputes it |
| `record_approval.py` | Turns a human's approval of a generation into the record downstream reads. It decides no status, edits no verdict and invents no approver. Only a move toward `not_affected` is recorded |
| `overlay.py` | Records the overlay VEX per generation and the delta against the previous one. It enforces the asymmetry at write time. The primary VEX is never rewritten. The delta is one file per statement |
| `overlay_vex.py` | Restates one generation's overlay as an OpenVEX v0.2.0 document. Products are resolved against `normalized.index.json`, a component with no usable identifier is dropped and counted, and a justification not in the table rejects the whole document |
| `register_vex.py` | Records an approved OpenVEX document into the registry, one entry per generation. It carries its own digest chain rather than the registration's, and the tie to the build is a citation. Different content under the same generation fails |
| `vex_consumer.py` | Asks how far a consumer can act on this document. The re-derivable half is computed from the run's pinned `scan.json`; the optional half runs grype. Reading a 0 as a pass is the failure this program prevents |
| `report.py` | Writes the run's metrics and a Markdown summary. Every figure carries the run id and the manifest digest |
| `finalize.py` | Reports the shape of the release decision. A remaining `under_investigation` does not block. Only an unapproved `not_affected` blocks |
| `regress.py` | Checks whether a judgement a human already made was overturned. It records an approval with an evidence fingerprint, and a reversal requires re-approval. A case where the evidence itself changed is reported separately |
| `pr_body.py` | Assembles the review content for one generation. It is ordered by judgement rather than as a report, in six parts. An absence is written as an absence |
| `skill_context.py` | Assembles what one Skill may read, from the run's frozen manifest. The entitlement table is here. A Skill absent from the table is an error and never defaults to everything |
| `skill_request.py` | Builds the request the runner reads on stdin: the instructions, the context and the list of subjects. The subjects come from a deterministic source |
| `skill_improvement.py` | Turns a reviewer's `improve:` comment into a request against a Skill's instructions. A comment that names neither a Skill nor a complaint exits non-zero and records nothing |
| `prose_check.py` | Tests the output of the prose extraction before accepting it, shape before content. The only provenance it allows is `derived:advisory_text` |
| `integrated_check.py` | Tests the output of `integrated-assessment`: are the values inside the vocabulary, and does every record carry `requires_human`. A field a consumer would read as an answer is refused |
| `package_view.py` | Aggregates a run to the component scope and names the pattern as a fact. A package-level answer removes records rather than deciding them |
| `policy_edit.py` | Sets one dotted key in a file under `policy/`. A key that does not already exist is refused. A threshold is a reviewable input, so a correction is an edit to the policy |
| `snapshot_record.py` | Records `snapshot.json` for an advisory snapshot: the digest per file, which build it was derived for, and the guarantee per source |
| `lookup_scan.py` | `export` writes the SPDX 2.3 input for scanning the components that hold an approved lookup identifier; `record` writes the claimed distro into the scan output. With no such component the exit status is 3 |
| `resolve.py` | Selects the advisory snapshot derived for that build and prints `advisory=<path>`. With none it prints nothing. It is one program because the same answer was being computed in two places |
| `bundle.py` | Describes a registered build as a bundle: each element and its digest, the elements it does **not** hold and the evidence those make unreachable, and the source-list kind per component. It derives. It does not author |
| `schema_check.py` | Tests an artefact against `schema/`. Each artefact names its own schema, so nothing is guessed. Three exit statuses: 1 is a violation, 3 is a shape or version the tree does not hold, and 0 is conformant |

## `skills/` {#skills}

Four rules hold for every Skill: cite, treat an absence as a result, never record a
status, and read the snapshot rather than the network.

### `skills/procedural/`

The eight Skills here each handle one frozen input.

| Directory | Content |
|---|---|
| `advisory-prose-extraction/` | The only L2 task `route.py` routes. For a CVE with no structured field, it takes filenames from the advisory prose. It accepts only a path that appears verbatim and never guesses a file from a function name. It always marks `strength: weak` |
| `compiled-index-query/` | Answers in order: was it enabled, is it visible as a source tree, does that path exist. Unless the first two pass, "not in the index" must not be reported as "not compiled" |
| `cve-record-lookup/` | Reads the pinned CVE List V5 / NVD / OSV snapshots. If it is not in the snapshot, "it is not there" is the answer |
| `evidence-bundle-query/` | Answers "does this exist upstream" and reads the expanded recipe variables (`PACKAGECONFIG` and others). The SBOM holds them unexpanded, so this is the only trustworthy source |
| `normalized-sbom-query/` | Reads the normalised index. The point is the difference between `identifier_candidates` (does it exist) and `has_usable_identifier` (does it reach a database) |
| `prior-generation-lookup/` | Checks the previous generation and the decision corpus first. Nothing already approved is re-derived while the evidence is unchanged. A recurrence is a sign the correction went to the wrong place |
| `scanner-output-reader/` | Reads what the scanner recorded about itself first. Folding back is done on the `aaa:component` property; folding on the artifact name double-counts |
| `severity-lookup/` | For priority only. It must never be cited in support of a status. An absent value means something different in each of the three sources |

### `skills/reasoning/`

The four Skills here judge across inputs rather than inside one.

| Directory | Content |
|---|---|
| `integrated-assessment/` | A tool can read each field but not what the combination means. This stops five contradictory conditions passing because the count was satisfied. `incoherent` and `insufficient` are good results |
| `identity-resolution/` | Proposes candidates for a component with no usable identifier. The evidence ids are a fixed set. Zero candidates and several candidates are both legitimate answers |
| `justification-proposal/` | Limited to justifications marked `decidable_by: human`; the deterministic ones belong to `tools/`. It reports `confirmed/required` and never states a confidence |
| `tool-output-reconciliation/` | Names, from a fixed vocabulary, why two tools disagree, and cites the fields. `genuine_coverage_gap` is the residual category and must not be the first answer |

### `skills/data/`

| File | Content |
|---|---|
| `identifier-registry/README.md` | The layout and the format. An identifier mapping is a fact about a package rather than about a product, so it lives outside the run and is versioned through a pull request |
| `identifier-registry/pkg/yocto/core/libxcrypt.yaml` | One approved entry: the state of the repository that lets the scenario test use it from generation 1. `libyaml.yaml` is created by case 2 and is not here |

## `build-config/` {#build-config}

| File | Content |
|---|---|
| `README.md` | The reference target and the reason for it. The distro is poky at `wrynose` (6.0 LTS), the machine is `genericx86-64`, and the image is `core-image-full-cmdline`. It also holds why AGL was not chosen: AGL's current release sits on Yocto Scarthgap 5.0, which predates `sbom-cve-check`, the SPDX 3.0.1 output and the configuration-fragment mechanism. A backport would put the backport itself inside the measurement. The two-pass procedure and what each of the two builds answers are here as well |
| `aaa-assessment.inc` | The configuration fragment that `conf/local.conf` pulls in with `require`. Every line carries a comment with its reason. `SPDX_INCLUDE_COMPILED_SOURCES = "1"` is what the assessment rests on. The vulnerability database `SRCREV`s are pinned explicitly, because the recommended fragment overrides the recipes' pinned `SRCREV` with `AUTOREV` |
| `patches/` | The patches submitted upstream, or still to be submitted |

## `policy/` {#policy}

The three files in `policy/` hold the evidence requirements and the thresholds. Each
reason for a threshold goes in a comment in the same file as the value, because a
threshold is a reviewable input.

| File | Content |
|---|---|
| `evidence-requirements.yaml` | The set of evidence ids each justification requires. It separates `decidable_by: deterministic` from `decidable_by: human`. `unmappable_reason_classes` holds four values: `cpe-incorrect`, `disputed`, `upstream-wontfix` and `ignored` |
| `scoring.yaml` | The weights of the two scores. A severity signal acts only on the `priority` side. The weight of `llm_self_confidence` is 0. It declares `calibration_state: uncalibrated`, so every value is a starting position and not a finding |
| `triage-policy.yaml` | The triage scope, the `index_sanity` thresholds (`min_path_count: 50`, `min_max_depth: 2`, and the ratio threshold), the sampling rate for re-reviewing carried-over records, the layer definitions, the improvement targets, the routing from a crosscheck cause to a correction target, the finalization conditions, and the retention policy |

## `schema/` {#schema}

`schema/` holds the definition of each shape an artefact's `schema` field points at, as
one JSON Schema 2020-12 file per identifier. Each version is declared in `$id` and in the
`const` on the artefact's own `schema` field, so the tree carries one version of a shape
at a time.

`index.json` is the catalogue of shapes, so it gives one of three verdicts per shape. Of
all 45 shapes, 24 are `defined`, 18 are `internal` and 3 are `not defined yet`. Those 18
`internal` shapes are kept out of the specification on purpose, because our pipeline
writes them for itself: no other producer has a reason to write one, and no consumer's
decision rests on one.

| File | Content |
|---|---|
| `aaa.bundle.json` | The entry document. It names the elements this bundle provides with a digest each, and the elements it does **not** provide with the evidence each one leaves unanswerable |
| `aaa.extraction.json` | What only the build knew: the settings, the source revisions, and the advisory database revisions it resolved |
| `aaa.installed-files.json` | What each component placed into the product, and which of those files an init system reads |
| `aaa.common.json` | The definitions that several shapes share |
| `internal/` | The shapes our pipeline writes for itself: a work queue, a view for the review pages, the recount of a Skill's own claims, and the conformance self-checks |

`x-producer` marks a field as the shape of one producer, and the `x-neutral-concept`
beside it states what another producer supplies instead. Because the two are optional, a
bundle from another producer is still a bundle.

Conformance is checked with `just conformance-check [dir]`, which has three exit statuses:
0 conforms, 1 violates, and 3 is a shape or a version the tree does not hold.

## Where the documents and the figures are {#docs}

| Page | Role |
|---|---|
| `README.md` | The entry to the repository: why this proof of concept exists, what works, and where things are |
| `AGENTS.md` | The seven invariants and the working rules. Read it before changing code |
| `index.md` | The entry to the site. The first paragraph says what it does and what it does not do |
| `design/` | Five pages: the design, the completeness gate, identifiers and identity, the judgement boundary, the correction loop |
| `pipeline/` | Two pages: the stages, and splitting at registration |
| `sbom/` | Three pages: two artefacts, the CISA 2026 Minimum Elements, three layers of validation |
| `findings/` | Twelve pages of measurements: bases and denominators, the primary assessment, one generation, the correction loop, product scope, the gate, the compiled-sources setting, where the evidence came from, how far identifiers reach, recall after shipping, defects to report upstream, and what is not yet measured |
| `verify/` | Four pages: three paths, path B, path C, repository settings |
| `reference/` | Seven pages including this index: where things are, tools and skills, scripts and workflows, the review application, two data-flow pages, and the vocabulary |
| `status.md` | The implementation status: what works, what is out of scope, the undecided design questions, and the known gaps |

The six figures in `docs/content/<lang>/diagrams/` are referenced relatively from each
page. `process.svg` is the flow of verification, verdict and judgement; `pipeline.svg` is
the order of the stages; `gate.svg` is the conditions of the completeness gate;
`identity.svg` is the identifier tiers; `split.svg` is the split at registration; and
`dataflow.svg` is the data flow.

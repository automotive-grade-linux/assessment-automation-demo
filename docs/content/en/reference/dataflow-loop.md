# Data flow (the loop)

*A Japanese version of this page is at [日本語](../../ja/reference/dataflow-loop/)*

This page lists, stage by stage from the advisory snapshot to review, what each stage reads and
what it writes. Extraction to registration is on
[Data flow (extraction to registration)](dataflow.md), along with the two words used in the
notes column and the list of digests.

## The advisory snapshot {#advisory-snapshot}

The stage that builds this snapshot is run by
`scripts/build-advisory-snapshot.sh <build-id> [<databases-dir>] [<epss-date>]`. Its output goes
to `registry/advisory/<epss-date>/<build-id>/`, and it never writes into a location that already
exists.

A snapshot carries a date and is not changed afterwards, because the advisory data is the input
that keeps moving. Several snapshots therefore exist per build, and one pairing of the two is
one generation.

The build id is in the path because a snapshot belongs to one build. It holds that build's
scanner output and derived CVE set, so no other build can borrow it.
`scripts/assess-run.sh` reads `derived_for_build` and refuses a snapshot meant for another
build.

### `derive-advisories.py`

| Reads | Writes | Notes |
|---|---|---|
| `registry/builds/<id>/extraction.json`, the single `.sbom-cve-check.yocto.json`, the single `.rootfs.vex.json`, `normalized.index.json`, `<databases>/nvd-fkie`, `<databases>/cvelist/cves` | `<snapshot>/cves.txt` | One CVE per line: what the primary assessment considered. This is the population severity ranks |
| | `<snapshot>/unpatched.json` | `[[component, cve]]`. The residual set |
| | `<snapshot>/verifiable.json` | `[[component, cve]]`. The records where upstream derived a `not_affected` from a compiled-sources comparison. These are what `gate verify` compares against |
| | `<snapshot>/derivable.json` | `[[component, cve]]`. The union of `unpatched.json` and `verifiable.json`. One list for the two consumers that want every CVE files might be derived for: the patch corpus and `tools/sbom/affected_files.py` |
| | `<snapshot>/advisories.json` | `{cve: {base, vector, metric, source}}`. CVSS comes from nvd-fkie, because many CVE List records have empty metrics |
| | `<snapshot>/cve-records/<CVE>.json` | The CVE List V5 record per residual CVE, laid out flat by id |

The databases are git checkouts at the revision `extraction.json` recorded, so this stage uses
no network and reads what the primary assessment read.

It calls `tools.yocto.partition` rather than restating the definition of the residual set, so
only one definition of "residual" exists in the repository.

Without `verifiable.json`, `gate verify` has nothing to compare and every one of those records
becomes `under_investigation`. That is safe and is also human review nobody asked for. The
counts are on
[What verify can require in each direction](../findings/gate.md#verify-direction-trust).

`cve-records/` is only named in `contents` in `snapshot.json` and carries no digest of its own.

### `fetch-advisory-data.sh`

| Reads | Writes | Notes |
|---|---|---|
| `epss.empiricalsecurity.com/epss_scores-<date>.csv.gz`, CISA's KEV feed | `<snapshot>/epss.csv` | Decompressed in flight. `severity.py` picks a reader by extension |
| | `<snapshot>/kev.json` | |
| | `KEY=VALUE` on standard output | The URLs, the model date EPSS states itself, line and entry counts, and the sha256 of both. The caller records these into `snapshot.json` |

Reaching the network is `scripts/`'s job, and `tools/` never touches it. The date fetched is
the previous day in UTC by default, because the file for the day itself is published during the
day and asking early returns a 404 rather than an older score.

The guarantee levels of EPSS and KEV differ, and FIRST keeps dated files. Meanwhile CISA
publishes a slice of a catalogue, so our copy is the record itself.

### `scan-image.sh`

| Reads | Writes | Notes |
|---|---|---|
| `registry/builds/<id>/normalized.index.json`, `skills/data/identifier-registry/`, `grype` and its database | `<snapshot>/scan.gen1.json` | Grype's JSON, with `descriptor.configuration` removed and the database cache path replaced by `<cache>/…`. The snapshot is committed, and that path is under `$HOME` |

It applies the identifier registry to a temporary file first, then
`tools.sbom.crosscheck export --format spdx2` produces a temporary SPDX 2.3 document. Both
temporary files are removed when the stage that made them ends.

export produces one package per component and lists every identifier that component has on it.
The results are folded back through the `aaa:component` property. Only the output is pinned,
because the database is updated whenever its publisher republishes it.

### `scan-lookup.sh`

| Reads | Writes | Notes |
|---|---|---|
| `registry/builds/<id>/normalized.index.json`, the identifier registry, `grype --distro <distro>` | `<snapshot>/scan.lookup.json` | Optional. Exit status 3 means no component holds an approved `use: lookup` identifier, and the caller deletes the file rather than leaving an empty result |

Only components with an approved lookup identifier are scanned. Two marks go into the output:
`aaa.role = "lookup"`, which names this route, and `aaa.distro_claimed`, which names the distro
that was claimed. That distro decides the result, so hiding it hides which tracker answered.
`AAA_LOOKUP_DISTRO`, which names the distro to claim, defaults to `debian:12`.

### `prefetch-patches.py`

| Reads | Writes | Notes |
|---|---|---|
| `<snapshot>/derivable.json`, `<snapshot>/cve-records/`, `github.com/<o>/<r>/commit/<sha>.patch` | `<snapshot>/patch-corpus/<sha256 of url>.patch` | One file per reference that could be fetched. The name is a truncated digest of the URL |
| | `<snapshot>/patch-corpus/index.json` | `references`, `stored`, `fetch_status`, and its own `content_digest` |

The only references considered are the ones tagged `patch`. A handler exists for GitHub commit
URLs only,
and anything else is reported as a reference shape with no handler. What that report asks for is
a handler and not a model. A corpus that comes out nearly empty is a legitimate outcome.

On the reference-build snapshot the coverage of these two artefacts came out as follows.
`cve-records/` holds a record for every one of the 1,512 distinct CVEs that `derivable.json`
names. The `index.json` of `patch-corpus/` records 100 of the 122 distinct URLs across 34 CVEs
as `stored`, and the rest under `fetch_status` as `http_404` 2 and `not_a_github_commit_url` 20.
[What the gate refused](../findings/gate.md#verify-direction-trust) gives how to read this on
the verdict side.

### `snapshot.json`

This `snapshot.json` is written last, by a heredoc inside `build-advisory-snapshot.sh`.

| Reads | Writes | Notes |
|---|---|---|
| The `KEY=VALUE` output of every stage above, and the files and directories directly in the snapshot | `<snapshot>/snapshot.json` | `contents` (files and directories), `digests` (files only), `sources` with the guarantee level per source, the `queue` counts, and `synthetic: false` |

`synthetic` is `true` in a scenario fixture, and `assess.yml` filters on it. Assessing a real
build with synthetic EPSS and a synthetic scan produces a manifest that looks like a
measurement and is not one. The definitions of these fields are on
[The advisory snapshot](vocabulary.md#vocab-advisory-snapshot).

## Assessment {#assess}

The command that runs one generation of this assessment is
`scripts/assess-run.sh <build-id> <generation> <trigger> <run-dir> <advisory-dir> [<previous-overlay>]`.
A local scenario run and the workflow call this same script, and what it reads is limited to the
registry. Both `AAA_SKILL_RUNNER` and `AAA_MODEL` are required, and the stub runner keeps a run
entirely offline and records its output as synthetic.

### `fetch-pinned-inputs.sh`

| Reads | Writes | Notes |
|---|---|---|
| In `registry/builds/<id>/`: `registration.json`, `extraction.json`, `artefacts.json`, `normalized.index.json`, `normalized.spdx.json`, `compiled-index.json`, `patched-cves.json`, `evidence-bundle/` | The same names under `$RUN/` | This list is exactly what `tools.aaa.register.digest_for` covers plus the artefacts extraction recorded as travelling. A name the digest covers and this list misses fails verification on the far side |
| The `artefacts` table in `extraction.json` | `$RUN/<original name>` plus a role-name alias | `.rootfs.sbom-cve-check.yocto.json` becomes `cve-yocto.json`, `.rootfs.vex.json` becomes `recipe.vex.json`, `.rootfs.spdx.json` becomes `image.spdx.json` |
| | `verified registration sha256:…` on standard output | `registration_digest` is recomputed by importing `tools.aaa.register.digest_for`. The procedure is not restated |

Only artefacts with `travels: true` are copied, so `image.spdx.json` does not appear for a real
registration: the image SBOM is registered by digest alone. A large artefact recorded by digest
only is **not** fetched. Where to put one is the deployment's choice, and `artefacts.json`
records the location per artefact.

The role-name aliases exist because the registry keeps upstream's filenames. A report quotes
those names, and the loop refers to the role names.

Anything missing is reported on standard error and the script stops, which fails safe. A tool
that needs one of these is given the path. A document whose digest does not match is refused.

### `tools.aaa.registry apply`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.index.json`, `skills/data/identifier-registry/*.yaml` | `$RUN/normalized.index.json` | Replaced in place. It recomputes `has_usable_identifier`, keeps `lookup_identifiers` apart, records which file supplied what into `identifier_registry`, and then recomputes `content_digest` |

The run's copy differs from the registered copy deliberately. Digest verification is the
previous stage and is finished before this runs.

An identifier recorded as `rejected` is effective here too. A correction is an input, so an
identifier a reviewer called wrong is excluded even where the SBOM carries it.

### Copying the advisory inputs

| Reads | Writes | Notes |
|---|---|---|
| `<advisory>/scan.gen<N>.json`, or the highest `scan.gen*.json` by version where that is absent | `$RUN/scan.json` | An advisory directory does not grow a new file per generation without limit |
| `<advisory>/patch-corpus/` | `$RUN/patch-corpus/` | |
| `<advisory>/scan.lookup.json` | `$RUN/scan.lookup.json` | Optional. Its absence must not look like an empty result, so every stage after this takes it conditionally |

### `tools.sbom.severity`

| Reads | Writes | Notes |
|---|---|---|
| `<advisory>/cves.txt`, `<advisory>/epss.csv`, `<advisory>/kev.json`, `<advisory>/advisories.json` | `$RUN/severity.json` | `entries`, `sources` with the guarantee level per source, `coverage`, and `content_digest` |

A CVE not listed in EPSS is recorded as unknown and the record is flagged
`priority_incomplete`. Scoring it zero would sort additions that have just arrived to the bottom of the
queue. KEV is the exception: not listed means not known-exploited. These signals order the human
queue and never reach the gate.

### `tools.aaa.freeze`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/cve-yocto.json`, `$RUN/compiled-index.json`, `$RUN/normalized.index.json`, `$RUN/evidence-bundle/index.json`, `$RUN/patched-cves.json`, `$RUN/scan.json`, `$RUN/scan.lookup.json`, `$RUN/severity.json`, `policy/*.yaml`, `corpus/findings/*.yaml`, `$RUN/extraction.json` (for the CVE List revision), `skills/**` (the caller computes the digest), the `content_digest` of the previous overlay | `$RUN/manifest.json` | One entry per input, each with its guarantee level. The values are on [guarantee](vocabulary.md#vocab-guarantee) |

On a real run, `cve-yocto.json` is what `--assessment-sbom` receives. The gigabyte assessment
SBOM does not travel, so what the manifest pins under the name `assessment_sbom` is cve-check's
lightweight output.

The CVE List revision is found by looking for a key containing `cvelist` in
`vulnerability_databases` in `extraction.json`. A real build uses `cvelist` and a fixture uses
`cvelistV5`. Zero matches or several are a hard failure, and so is a match whose revision was
not recorded.

The scanner's name and version come from `descriptor` in `scan.json` itself.
`--previous-generation` and `--previous-sha256` are passed only where a previous overlay was
given, which is never the case for the first generation.

### `tools.yocto.partition`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/cve-yocto.json` (`--cve-yocto`), `$RUN/recipe.vex.json`, `$RUN/normalized.index.json` (`--normalized-index`) | `$RUN/assessments.jsonl` | One record per (component, CVE). `entry_state` is one of `asserted`, `residual` or `unassessed`, and the record carries upstream's `status`, `reason_class` and `derived_by` |

`--cve-sbom` and `--image-sbom` are a different entry point that takes the gigabyte artefacts,
such as the image SBOM, and the real path does not use them. Neither travels with the registration, so requiring one
here would skip the check of shipped components on every real run. The normalised index carries
the same names, identifiers and purposes.

### `tools.aaa.identity_queue`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.index.json`, `skills/data/identifier-registry`, `$RUN/assessments.jsonl` | `$RUN/identity-queue.json` | It considers only components whose purposes include `install`, and skips the already identified, those mapped in the registry, and those asked about with no answer. The rest are ordered by residual CVE count, descending |

An empty queue is one of the normal steady states. A mapping approved once is reused at a later
build's version. The values for the skip reasons are on
[SKIP_REASONS](vocabulary.md#vocab-skip-reasons).

### `tools.aaa.gate verify`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/assessments.jsonl`, `$RUN/compiled-index.json`, `policy/triage-policy.yaml` | `$RUN/verified.jsonl` | Every input record is written out. The ones in scope gain `checks[]` and a `gate` verdict |

The scope is records with `status: Ignored`, `reason_class: not-applicable-config` and
`derived_by: tool`. A verdict a person wrote into a recipe is recorded as `not_applicable`,
because what a person wrote, a person owns.

A single `fail` among the conditions replaces upstream's verdict with `under_investigation`.
`--affected-files` can be given in this direction too, and `assess-run.sh` does not pass it
here, so `gate.affected_files_known` is `unknown` and the record comes out `incomplete` rather
than `pass`.

### `tools.sbom.crosscheck export`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.index.json` | `$RUN/scan-input.spdx2.json` | SPDX 2.3, generated rather than converted: one package per component, carrying every identifier that component has. A finding that lands on a package with no purl is a finding no VEX statement reaches, which is what splitting packages per candidate produced. This is the only place 2.3 appears |

This SPDX 2.3 document is kept in the run as evidence of what the scan took as input. The scan
itself is already pinned in the advisory snapshot, so this document is not what produced
`scan.json`.

### `tools.sbom.crosscheck merge`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/normalized.index.json`, `$RUN/verified.jsonl`, `$RUN/scan.json`, `$RUN/scan.lookup.json` (optional), `$RUN/patched-cves.json` (optional) | `$RUN/gated.jsonl` | A labelled union rather than an intersection. The label values are on [crosscheck labels](vocabulary.md#vocab-crosscheck-labels). Each finding carries an `evidence_confidence`, derived from the scanner's own description of its match |

A scanner's silence is not evidence, so `primary_only` records are kept. A finding this build
has patched is presented with `patched-cves.json` as the grounds.

### `tools.aaa.reconcile interpret`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/scan.json` | `$RUN/scan-interpretation.json` | It settles the mechanical causes of a disagreement before any model is asked. `tools/aaa/pr_body.py` reads it |

### `tools.sbom.affected_files`

| Reads | Writes | Notes |
|---|---|---|
| `<advisory>/derivable.json`, `<advisory>/cve-records/`, `$RUN/patch-corpus/` | `$RUN/affected-files.tools.json` | It extracts the affected paths per CVE from the pinned patch corpus, with the provenance and an `unresolved_needs` entry for what no handler reached |

This stage uses no network, because fetching finished in `prefetch-patches.py`, and test paths
are excluded by their shape. Where a fix was backported to several branches the file sets are
the same, so the union is taken rather than one of them chosen.

### `run-skill.sh advisory-prose-extraction`

| Reads | Writes | Notes |
|---|---|---|
| `skills/procedural/advisory-prose-extraction/SKILL.md`, `$RUN/manifest.json` | `$RUN/skill-context.advisory-prose-extraction.json` | The context is only the part of `inputs` in `manifest.json` that the table in `run-skill.sh` allows. A Skill absent from the table is an error, and the default is never everything the run froze |
| The context on the runner's standard input | `$RUN/skill-output.advisory-prose-extraction.json` | Tested before it is accepted. Every entry needs a provenance, and that provenance has to start with `derived:advisory_text`. The structured path belongs to `affected_files.py` |

Without `AAA_SKILL_RUNNER` it assembles the context, prints what is missing and exits 3.
Without `AAA_MODEL` it fails before assembling the context at all. The model identifier is a
frozen input, so a run without one cannot be traced to what produced its output.

### `tools.sbom.affected_merge`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/affected-files.tools.json`, `$RUN/skill-output.advisory-prose-extraction.json` | `$RUN/affected-files.json` | The tool-derived set wins. A prose-only entry is added and recorded as `strength: weak`, so strength is not flattened to "the file exists" and reaches the score |

## Proposal {#propose}

The command that runs the proposal for one generation is
`scripts/propose.sh <run-dir> <generation> [<previous-overlay>]`. Its required inputs are
`manifest.json`, `compiled-index.json` and `gated.jsonl`, so where one of them is missing it
names that one and fails.

### `tools.aaa.gate propose`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/gated.jsonl`, `$RUN/compiled-index.json`, `$RUN/affected-files.json`, `$RUN/evidence-bundle/` (optional), `policy/triage-policy.yaml` | `$RUN/proposed.jsonl` | There are five conditions. Where all of them hold it proposes `not_affected` with `vulnerableCodeNotPresent` and an evidence score. Anything short of that is `under_investigation`, and where an affected file was actually compiled it proposes `affected` |

Where `affected-files.json` is absent, `propose.sh` writes an empty one and says on standard
error that no exclusion can be proposed in this generation. Where the evidence bundle is
absent, it says `not_affected` will not be proposed. Both are the correct result, and neither
is a degradation. Without the bundle, `gate.affected_files_exist_upstream` cannot be established,
and a path absent upstream indicates a wrong derivation rather than uncompiled code.

### `tools.aaa.human_findings`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/proposed.jsonl`, `corpus/findings/*.yaml`, `policy/evidence-requirements.yaml`, `$RUN/justification-proposals.json` (optional), `$RUN/installed-files.json` (optional) | `$RUN/proposed.jsonl` (replaced in place) | It folds what a person established into the evidence set. The human half comes from the findings and the machine half from the re-check of the Skill's output. A claim missing either half moves nothing. A negation becomes a refusal, and what the gate stated stays as `superseded_proposal` |

An investigation's result persists, and the manifest pins `corpus/findings/`. Recording one
therefore leaves this generation's result unchanged and changes the next generation's manifest
digest. This is invariant 7 applied to a person's own evidence: an input rather than an edit.

### `tools.aaa.route`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/proposed.jsonl`, `policy/triage-policy.yaml` | `$RUN/routed.jsonl` | It records which path resolved each record, so a count in the review body can state what produced it |

### `tools.aaa.score`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/routed.jsonl`, `policy/scoring.yaml`, `$RUN/severity.entries.json` (optional) | `$RUN/scored.jsonl` | `priority_score` and the evidence score |
| `$RUN/severity.json` | `$RUN/severity.entries.json` | Extracted by a heredoc inside `propose.sh`. score takes `entries` rather than the whole snapshot |

Without a severity snapshot, `priority_score` stays null and the queue is ordered by evidence
alone. That state is printed by `propose.sh` on standard error.

### `tools.aaa.overlay`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/scored.jsonl`, `$RUN/manifest.json`, `policy/evidence-requirements.yaml`, the previous overlay (optional) | `$RUN/overlay.json` | It holds our statements only and references the SBOM by digest. The primary VEX is never rewritten |
| | `$RUN/delta/<cve>.json` | One file per changed statement. This is what is reviewed |
| | `$RUN/rejected.json` | Written beside `delta/` only where something was dropped |

This is the second place the asymmetry is enforced. `not_affected` requires a justification from
the standard vocabulary, the evidence set `policy/evidence-requirements.yaml` lists for that
justification, and human approval. A statement that falls short is dropped and counted, so the
rule holds even where a reviewer is inattentive.

### `tools.aaa.report`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/scored.jsonl`, `$RUN/manifest.json`, `$RUN/compiled-index.json` | `$RUN/metrics.json` | Every figure carries the run id and the manifest digest |
| | `$RUN/summary.md` | Written only where `--markdown` is passed, and `propose.sh` passes it |

### `tools.aaa.finalize`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/overlay.json`, `$RUN/scored.jsonl`, `policy/triage-policy.yaml` | `$RUN/release.json` | `--out` is optional. `propose.sh` calls it ignoring failure, so a failure here does not lose the generation's other outputs |

## Review {#review}

### `skill-regression.sh`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/scored.jsonl`, `corpus/decisions.jsonl` (`AAA_CORPUS`) | `$RUN/regressions.json` | By way of `tools.aaa.regress check` |

No corpus exists until the first generation is approved, which is expected. The corpus is built
from approvals, so regression detection starts working at the second generation, and the script
exits 0 saying so.

A reversed verdict is not necessarily an error, so a non-zero exit status does no more than ask
the reviewer for attention. Whether the change was bad is not judged here.

`tools.aaa.regress record` is the other half and appends an approval to the corpus.
`assess-run.sh` does not call it, because recording an approval belongs to a human act.

### `tools.aaa.pr_body`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/metrics.json`, `$RUN/overlay.json`, `$RUN/delta/*.json`, `$RUN/proposed.jsonl` or `$RUN/scored.jsonl`, `$RUN/manifest.json`, `$RUN/rejected.json`, `$RUN/identity-queue.json`, `$RUN/scan-interpretation.json` | `$RUN/pr-body.md` | Everything other than `metrics.json` is read as empty where it is absent, so a body can be assembled from a partial run |

The body is ordered by judgement rather than as a report: that this pull request asks a person
to approve, how far each finding can be trusted, what resolved without a judgement, what a
Skill proposed, and what moved.

### `open-pr.sh`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/metrics.json`, then `tools.aaa.pr_body` | `$RUN/pr-body.md` | `--body-only` stops here. `assess-run.sh` always uses it |
| `$RUN/delta/`, `$RUN/overlay.json`, `$RUN/metrics.json`, `$RUN/summary.md` | A branch, a commit, a pull request | It requires `AAA_BRANCH_PREFIX`, `AAA_BASE_BRANCH` and an authenticated `gh`. The branch naming convention is the repository's arrangement, which this project does not know |

On this route, merging the pull request is what counts as the approval. A correction names the
input that produced the verdict rather than editing the verdict itself. That input is the
identifier registry, a Skill, or a threshold in `policy/`. The changed artefact produces a
different manifest, and that produces another generation.

### `tools.aaa.register_vex`

| Reads | Writes | Notes |
|---|---|---|
| `$RUN/openvex.json`, `$RUN/openvex-check.json`, `$RUN/overlay.json`, `$RUN/manifest.json`, `$RUN/registration.json`, `$RUN/normalized.index.json`, and `registry/builds/<id>/registration.json` | `registry/builds/<id>/vex/gen<N>/openvex.json` | Copied. What the registry holds is the reviewed bytes themselves |
| | `registry/builds/<id>/vex/gen<N>/approval.json` | `aaa.vex-approval/1`. It holds its own digest chain and is cited by `registration_digest` rather than contained in it. The fields are on [The approved VEX record](vocabulary.md#vocab-vex-approval) |
| | `registry/builds/<id>/vex/index.jsonl` | One line appended per approved generation |

`register_vex` does not touch `registry/builds/index.jsonl`, whose line was recorded at
registration, when no generation existed yet. Attempting a second line for a build id is
refused by `register.py`.

`review-merge.yml` runs this in the same commit as `tools.aaa.regress record`. An approval is
one act, and splitting it into two commits lets one of them land alone.

## Reading a file the loop does not carry {#broker}

The detail the loop leaves behind, for example the content of a file inside an upstream
archive, is reachable only through `tools/aaa/broker.py`.

| Subcommand | Reads | Writes |
|---|---|---|
| `exists`, `list` | `evidence-bundle/`, a component, and a path or a glob | Standard output |
| `source` | The bundle and `--dl-dir`. Each link of the digest chain is checked before serving | Standard output, and an append to `<run>/evidence-access.jsonl` |
| `files`, `vex` | A large artefact by path, checked against `--expect-sha256` | Standard output, and the same access record |
| `locate` | `artefacts.json` | Each location with `available_locally` added |

A component outside the bundle is refused, and that refusal is itself the correct verdict.
Because widening the scope is a change to the run, it is not a request the broker can grant.

A tarball re-fetched into `DL_DIR` is not a substitute for the one the build registered, and
the digest check is what guarantees that. The rules for using the broker are on
[The broker is the only way in](../design/skills.md#broker).

# Vocabulary

*A Japanese version of this page is at [日本語](../../ja/reference/vocabulary/)*

This page is the vocabulary of the fields this repository defined and the values they can
take. Each field and value that does not come from a standard vocabulary is collected here. The
VEX statuses and justifications come from the OpenVEX specification, and every other field and
value is one this repository defined.

Each list of values is declared as a constant in the code under `tools/`. Because a test checks
this page against those constants, adding a value without documenting it here fails the test. A
value read out of an artefact is written as it is spelled, without paraphrase.

## entry_state: how a record entered {#vocab-entry-state}

The values of `entry_state`, which names how a record entered the assessment, are declared in
`ENTRY_STATES` in `tools/yocto/partition.py`.

| Value | Meaning |
|---|---|
| `asserted` | Upstream claimed Patched or Ignored. It comes with a reason class |
| `residual` | Unpatched. The version is in range and nobody stated a status. A work queue rather than a finding |
| `unassessed` | Never matched against anything. Usually because no usable identifier exists |

`entry_state` is also an `enum` in `schema/aaa.assessment.json`, so the test checks the code
against the schema there. That is what a consumer validates against.

## product_scope: whether a record is in the product {#vocab-product-scope}

The values of `product_scope`, which says whether a record is part of the product, are
declared in `PRODUCT_SCOPE` in `tools/yocto/partition.py`.

| Value | Meaning |
|---|---|
| `in_product` | Part of what was built and shipped. The record is triaged |
| `native` | A host tool. It ran on the build machine and is not in the image. `tools/aaa/route.py` assigns it no work, so it reaches no layer |

`product_scope` is read from the SBOM rather than from the component's name. A `native` record
is excluded from triage and never deleted: the component stays in the SBOM and in the
compiled-sources index. That is because a CVE in a build tool is a real question for whoever
runs the build.

Whether to include `native` again is decided by `triage_scope` in `policy/triage-policy.yaml`.
Where the decision is to include them, what changes is the policy value rather than a program.

## SCOPES: which components a run assesses {#vocab-scopes}

The scopes a run can assess are declared in `SCOPES` in `tools/aaa/scope.py`. An override is
an input to the run, so the run records the scope it applied.

| Value | Meaning |
|---|---|
| `product` | Only what the image holds. The components the SBOM flags native are excluded, because a build host tool is not in the image |
| `all` | Those as well, which is the scope for auditing the build host |

`policy` is what a caller passes to take whatever the policy says. Because it names no scope
of its own, the manifest records the applied `product`, and it leaves out where that value came
from.

## gate: the completeness gate's verdict {#vocab-gate}

The verdicts of the completeness gate are declared in `GATE_RESULTS` in `tools/aaa/gate.py`.

| Value | Meaning |
|---|---|
| `pass` | The required conditions held |
| `fail` | One of the conditions did not hold. Upstream's `not_affected` is refused and moves to `under_investigation` |
| `incomplete` | The conditions could not be established. The verdict is withheld |
| `not_applicable` | A verdict a recipe declared. What a person wrote, a person owns |

`tools/aaa/report.py` reports the breakdown of the records that passed as
`gate_pass_by_verification`, with the keys below.

| Key | Meaning |
|---|---|
| `trusted` | `pass`. The comparison was not re-done |
| `verified` | `pass`. The comparison was re-done and agreed with upstream |

A re-done comparison that disagreed is a `fail` and is counted under `gate_outcomes`. Both keys
appear whenever there is at least one `pass`, so zero can be told from not computed.

## Condition ids {#vocab-conditions}

The ids of the conditions both directions of the gate evaluate are declared in
`VERIFY_CONDITIONS` and `PROPOSE_CONDITIONS` in `tools/aaa/gate.py`.

| Id | What it tests | Direction |
|---|---|---|
| `gate.compiled_sources_enabled` | Whether compiled sources were enabled for that component | Required in both directions |
| `gate.index_sanity` | Whether the index has the shape of a source tree | Required in both directions |
| `gate.affected_files_known` | Whether an affected-file set to compare against is at hand | Required to propose |
| `gate.affected_files_exist_upstream` | Whether the paths compared against exist in the upstream archive | Required to propose. Added on verify only where it could be established |
| `gate.no_affected_file_in_index` | Whether the affected files are absent from the compiled set | Required to propose. Added on verify only where it could be established |
| `gate.match_confidence` | Whether the finding reached us by more than a `lookup` mapping | Propose |
| `gate.build_patch_present` | Whether this build applies a patch that names that CVE | Propose |

The last two appear as literals inside `tools/aaa/gate.py` and are in neither
`VERIFY_CONDITIONS` nor `PROPOSE_CONDITIONS`. This page lists them beside the constants, and
whether to add them to the constants is a separate decision.

The rule for which conditions apply in which direction is on
[The gate's conditions](../design/gate.md#conditions).

## Verification annotations {#vocab-verify-annotations}

The keys of the verification annotations the gate leaves behind are declared in
`VERIFY_ANNOTATIONS` in `tools/aaa/gate.py`.

| Key | Meaning |
|---|---|
| `comparison_redone` | A boolean. True means an affected-file set was at hand and the comparison was re-done. False means it could not be and upstream's own computation was taken on trust |
| `not_redone_because` | A sentence. Why it could not be re-done: either nothing could be derived or the upstream archive was out of reach |

The count of `comparison_redone: false` says how much of the queue rests on trust. The figures
are on [What verify can require in each direction](../findings/gate.md#verify-direction-trust).

## crosscheck labels {#vocab-crosscheck-labels}

The labels that record what the crosscheck reported are declared in `LABELS` in
`tools/sbom/crosscheck.py`.

| Value | Meaning |
|---|---|
| `both` | The primary assessment and the scanner both reported it |
| `primary_only` | Only the primary did. A scanner's silence is not evidence |
| `secondary_only` | Only the scanner did. A measurement of the primary's matching reach rather than a finding about the component |
| `secondary_only_lookup` | The same, reached by asking under another distro's name |
| `suppressed_by_primary_vex` | The primary claimed Patched or Ignored, and the gate accepted it |
| `corroborated_against_a_refused_verdict` | The primary claimed not affected, the gate refused it, and the scanner reports it. Suppressing this loses the independent evidence |

## CAUSES: why two tools disagree {#vocab-reconcile-causes}

The names for why the primary assessment and a scanner disagree are declared in `CAUSES` in
`tools/aaa/reconcile.py`. A disagreement is named out of that closed set and cites the fields it
rests on, which is what turns a pile of disagreements into a measurement.

| Value | Meaning |
|---|---|
| `wildcard_cpe_collision` | The secondary matched a CPE whose vendor or product is `*` |
| `identifier_absent_from_primary` | The primary never compared this component, because it had no usable identifier |
| `version_string_unparsed` | A `+git`, snapshot or distro-suffixed version defeated one tool's parser |
| `subpackage_duplication` | One upstream CVE reported against several subpackages of one recipe |
| `reason_class_not_honoured` | The secondary does not read the primary's VEX, so it re-reports a settled CVE |
| `advisory_range_open_ended` | The advisory states no upper bound, so everything matches |
| `renamed_upstream_component` | The same software under two names, such as libcrypt and libxcrypt |
| `different_advisory_source` | The tools consulted different databases, and those records disagree |
| `genuine_coverage_gap` | The primary should have matched and did not, for none of the reasons above |

`genuine_coverage_gap` is the residual category and carries the most weight, so `reconcile.py`
refuses it unless the record also says which of the others were ruled out.

## evidence_confidence: how far a finding can be trusted {#vocab-evidence-confidence}

The values for how far a finding can be trusted are declared in `TIERS` in
`tools/sbom/crosscheck.py`. Each one is derived from what the scanner wrote about its own match,
so none of them is used for a value we declare.

| Value | Meaning |
|---|---|
| `identity` | A CPE with a real vendor, or a purl asserted deliberately. This is a claim about this build |
| `weak` | A name-only match: a wildcard vendor, or a guess at a language ecosystem. Collisions concentrate here |
| `lookup` | The result of asserting the component is another distro's package. It raises a question and nothing more, and `under_investigation` is its ceiling |

`build_patch` lists the filenames of the patches this build applies, and `matched_through`
lists the namespaces the scanner searched. The counts per tier are on
[Counts per tier](../findings/identifiers.md#three-tiers).

## The read kinds the broker records {#vocab-broker-tool}

These are the values of `tool` in `evidence-access.jsonl`, which is the kind of read the broker
recorded.

| Value | What it reads |
|---|---|
| `broker.source` | The content of a file inside an upstream archive |
| `broker.exists` | Whether that path exists upstream. Recorded because it is a read that decides a gate condition |
| `broker.list` | Paths matching a pattern. The number of matches is recorded rather than the paths |
| `broker.files` | The files a component contains, out of a registered artefact |
| `broker.vex` | Upstream's VEX statements about a component |

The inputs and outputs of each subcommand are on
[Reading a file the loop does not carry](dataflow-loop.md#broker).

## TRIGGERS: what starts a generation {#vocab-freeze-triggers}

The triggers that start a generation are declared in `TRIGGERS` in `tools/aaa/freeze.py`. What
gets frozen is a run, meaning one assessment of one build. Because a build has several runs, the
build itself is not the unit of freezing. The same build is assessed again whenever one of these
triggers moves, for example when a later advisory snapshot arrives, and the manifest names which
one it was.

| Value | Meaning |
|---|---|
| `new_build` | A new registration, and the first generation against it |
| `new_advisory_data` | A later advisory snapshot, or a re-scan against one |
| `policy_change` | A threshold or a scope in `policy/` changed |
| `skill_update` | A Skill changed, or something a Skill proposed was approved |
| `human_finding` | A person recorded a finding, which arrives as an input rather than as an edit to a verdict |

Which trigger each generation of the reference build carried is on
[The trigger and the changed input per generation](../findings/corrections.md#four-generations).

## guarantee: how an input is pinned {#vocab-guarantee}

The guarantee values for how an input is pinned are declared in `GUARANTEE` in
`tools/aaa/freeze.py`. Each value states, per input, how that input could be obtained again.
Because reproduction is not equally strong for every input, no single guarantee is implied for
the whole.

| Value | Meaning |
|---|---|
| `git_sha` | The upstream repository is the record and can be fetched again |
| `checksum` | Upstream publishes a digest, and the input can be fetched again as long as it is kept |
| `checksum_exploratory` | The same shape, a different claim: fetched by asserting components are another distro's packages |
| `mirrored_tarball` | Upstream does not guarantee its own history, so our copy is the record |
| `content_addressed_at_registration` | The build is not re-run. It was content-addressed at registration |
| `recorded_at_extraction` | Obtainable only at extraction, such as what `AUTOREV` resolved to |
| `mixed_see_snapshot` | It differs per source. The snapshot records each one |
| `human_statement` | A person's statement. No machine re-derives it, which is what `satisfied_by: human_statement` means. It is diffable, so the file says who established it, when, and against which build |
| `replayable_not_rederivable` | The same prompt and the same model do not guarantee the same output. This is inference |

## USES: the identifier registry {#vocab-uses}

The values of the `use` field in the identifier registry are declared in `USES` in
`tools/aaa/registry_accept.py`.

| Value | Meaning |
|---|---|
| `identity` | This component is that upstream product. It counts as an identifier that is settled |
| `lookup` | Some distro ships the same source under that name. For reference only, and counted neither in `has_usable_identifier` nor in any evidence count |

The other fields an approved entry in the identifier registry carries are below.

| Field | Meaning |
|---|---|
| `derived_for_version` | The version in front of the reviewer at approval. A provenance value, never used as a key |
| `unresolved` | A log entry. Asked and no candidate existed. It records who recorded it and when |

## identifier_registry: the application log {#vocab-identifier-registry}

The application log of the identifier registry is the record `tools/aaa/registry.py apply`
writes into the index.

| Field | Meaning |
|---|---|
| `added` | An identifier added to the index. The version comes from the build |
| `lookup` | One kept apart, for reference |
| `version_from_build` | The version that was attached |
| `approved_as` | The shape at approval, where it carried a version |
| `approved_against_another_version` | The version at approval differs from this build's |
| `not_applied` | Not applied, because no version could be attached. It comes with a reason |
| `unapplied_shape` | Neither a `pkg:` nor a `cpe:` shape. Approved, with nothing to apply it to |

## SKIP_REASONS: the queue that settles identifiers {#vocab-skip-reasons}

The reasons a component leaves the queue are declared in `SKIP_REASONS` in
`tools/aaa/identity_queue.py`. That queue exists to make the cost of inference proportional to
the number of components rather than to the number of runs.

| Value | Meaning |
|---|---|
| `already_identified` | The build already attached a usable identifier |
| `mapped_in_registry` | An approved mapping exists. The version comes from the build, so it is reusable |
| `asked_and_unresolved` | Already recorded as asked with no candidate. Without this, every generation asks the model again |
| `not_shipped` | Not in the image. Inference is not spent on something the recipient is not exposed to |

The counts are on [An approved identifier is reused](../findings/recall.md#identity-paid-once).

## The evidence bundle {#vocab-evidence-bundle}

The fields each entry of the evidence bundle carries are written by
`tools/yocto/evidence_bundle.py`, one entry per component.

| Field | Meaning |
|---|---|
| `paths_digest` | The digest of that component's file list. The broker checks against it |
| `recipe_vars` | Expanded recipe variables. Where they were not captured the value is null and never `{}`, because an empty setting and an uncaptured one are different claims |
| `recipe_vars_captured` | The boolean for the above |
| `components_with_recipe_vars` | How many components they were captured for |
| `inline_files` | The content of allowlisted licence texts and of `configure.ac` |
| `components_without_archive` | Components with no archive in `DL_DIR` |
| `locations` | Where things were. Outside the digest, because it is a property of a machine and not of the bundle |
| `recipes` | One manifest per recipe, and the components that recipe covers. The key is the recipe because the recipe is what fetched the archive |
| `recipe` (per component) | Which recipe's manifest corresponds to this component |
| `git_sources` | The repositories a git-fetching recipe listed, and the revision each had pinned |
| `git_listings` | Per recipe, whether a mirror could be listed and, where it could not, why. A recipe nobody could list must not read as a recipe with no files |
| `fetched_but_not_listable` | A patch or a single file a recipe fetched. Not an archive, so it has no file list. Only the count is recorded |

How many components keying on `recipes` reaches is on [The bundle is keyed by
recipe](../findings/evidence.md#bundle-keyed-by-recipe).

## Package scope {#vocab-package-view}

The fields of the package scope belong to the subject `tools/aaa/package_view.py` builds and
hands to integrated-assessment.

| Field | Meaning |
|---|---|
| `signals` | It states a pattern as a fact and never as a conclusion. A package with no signal is not asked about |
| `scope` | `package` for this subject and `record` for the others. A package-level verdict removes records rather than judging them |
| `package_level_action` | The most valuable verdict. One action rather than N judgements |
| `incoherence` | Every condition holds and they contradict one another. Reporting it is itself the result |
| `assessment` | One of `coherent`, `incoherent`, `insufficient` |
| `proposed_status` | A proposal. `tools/aaa/integrated_check.py` refuses output carrying a status, a decision or a verdict: no field may exist that a consumer reads as a judgement |
| `llm_self_confidence` | Recorded with a weight of 0. A model's self-assessment is not evidence |

## The patch record {#vocab-patch-record}

The fields of the patch record are written by `tools/yocto/patch_cves.py`, which reads them per
build out of the patches themselves.

| Field | Meaning |
|---|---|
| `cves` | The mapping from a CVE to the patch filenames that name it |
| `rules` | The two rules applied, with their source: the last match in a filename, and the `CVE:` lines in the body |
| `patches_not_scanned` | A patch named in `SRC_URI` whose content could not be read. "No CVE line" and "not read" are not conflated |
| `patch_names_in_several_layers` | The same patch name existed in more than one layer |

## The artefact pointer {#vocab-artefact-pointer}

The fields of each fetch pointer sit inside the corresponding entry of
`registry/builds/<build-id>/artefacts.json`.

| Field | Meaning |
|---|---|
| `travels` | A boolean. Whether the artefact is carried with the registration |
| `resolvable_from` | `anywhere` is a URI and resolves from the far side of the split. `the build machine only` is a local path, which in a two-repository setup is a pointer nothing can reach |

## STATUSES and JUSTIFICATIONS: the VEX vocabulary {#vocab-openvex}

The statuses and the justifications are declared in `STATUSES` and `JUSTIFICATIONS` in
`tools/sbom/openvex.py`. Both sets are closed sets OpenVEX defined rather than ones this
repository defined. Therefore a status or a justification outside them is refused when the
document is written, instead of being carried to a consumer.

| Status | Meaning |
|---|---|
| `not_affected` | The vulnerability does not affect the product. It requires a justification |
| `affected` | The product is affected. Stating it needs no evidence and no approval |
| `fixed` | The product carries the fix |
| `under_investigation` | Not settled. Where everything the gate refused ends up |

A `not_affected` carries exactly one justification, so its value comes from the table below.

| Justification | Meaning |
|---|---|
| `component_not_present` | The component is not in the image at all |
| `vulnerable_code_not_present` | The component is there and the vulnerable code was not compiled into it |
| `vulnerable_code_not_in_execute_path` | The code is present and nothing reaches it |
| `vulnerable_code_cannot_be_controlled_by_adversary` | It is reachable, and no input an attacker holds reaches it |
| `inline_mitigations_already_exist` | The build already blocks the path |

What each justification requires as evidence, and whether a machine can decide it at all, is in
`policy/evidence-requirements.yaml`. `tools/aaa/overlay_vex.py` holds the mapping from the names
that file uses to these labels, and refuses to import if the two disagree.

## The approved VEX record {#vocab-vex-approval}

`tools/aaa/register_vex.py`, which writes this record, gives it the schema `aaa.vex-approval/1`
and places it at `registry/builds/<build-id>/vex/gen<N>/approval.json`.

| Field | Meaning |
|---|---|
| `document.file` | The document in the same directory (`openvex.json`). A copy rather than a re-serialisation, so the bytes here are the ones the reviewer approved |
| `document.sha256` | The digest of those bytes. The first link in the chain the approval holds itself |
| `document.id` | The OpenVEX `@id`. The run and the generation are in it |
| `document.version` | The version of the document itself. The value is the generation |
| `document.statements` | Statement counts per status, and `statements_total` |
| `cites.registration_digest` | The registration this generation assessed. Cited rather than contained |
| `cites.overlay_digest` | The overlay this document restates |
| `cites.manifest_digest` | That run's frozen inputs |
| `approved_by` | Who approved. Inside `content_digest`, because who approved is part of the claim. There is no default |
| `approved_at` | When they approved. Outside the digest, for the same reason as `built_at` in the evidence bundle. This is why re-recording the same approval is a no-op |
| `checks` | The verdicts in that run's `openvex-check.json`. Our own tests and the reference implementation's are kept apart, in the same shape as the check |
| `content_digest` | The digest of the body. It excludes itself and `approved_at` |

`cites.registration_digest` is a citation rather than a containment because of what
`registration_digest` means. It covers eight named files and nothing else, and it is the freeze
of a build taken before any triage ran. A generation's verdicts arrive weeks later, and there
are N of them. Widening the digest to cover them would change it on every approval, and every
assessment that cited the old value would stop being verifiable. Therefore the approval carries
its own chain of digests, and the tie to the build stays a citation.

`vex/index.jsonl` holds one catalogue entry, one line, per approved generation. Because this
catalogue is what holds the approval log, no listing is built by scanning the directory. One
line holds `build_id`, `generation`, `run_id`, `path`,
`document_sha256`, `content_digest`, `approved_by` and `approved_at`. A generation whose line is
in the catalogue and whose directory is gone cannot be approved again, for the same reason a
deleted registry entry cannot be registered again.

## The justification proposal check {#vocab-justification-proposal}

`tools/aaa/justification_proposals.py`, which writes this record, judges a proposal against
`policy/evidence-requirements.yaml`.

| Field | Meaning |
|---|---|
| `evidence_score` | Recomputed here. The Skill's output is not trusted. The ratio of confirmed ids among those the policy lists to the number required |
| `evidence_score_as_stated` | The value the Skill claimed. Kept beside the recomputed one |
| `score_disagrees` | The two disagreed. They disagreed on the first run with a real model |
| `evidence_ids_not_required_by_this_justification` | An id absent from the policy's list. Reported and not counted |
| `still_missing` | An id that is required and not confirmed |
| `complete` | Every requirement was confirmed. Still not an approval |

## The record of a request to a Skill {#vocab-skill-request}

The fields of the record of a request to a Skill are written by `tools/aaa/skill_request.py`
and `tools/aaa/skill_context.py`, once per request.

| Field | Meaning |
|---|---|
| `subjects` | One per conversation. A deterministic tool decides it |
| `_subjects` / `_answered` | How many were asked and how many answered. A subject that was not answered mixes into nothing |
| `_subjects_available` / `_partial` | An attempt that asked about only some of them. Recorded so a partial execution cannot be read as the generation's verdict |
| `advisory_record_available` | Whether the frozen corpus holds a record for that identifier. It does not for the scanner's GHSAs |

## The advisory snapshot {#vocab-advisory-snapshot}

The fields of the advisory snapshot's `snapshot.json` are written by
`scripts/build-advisory-snapshot.sh` as it builds the snapshot.

| Field | Meaning |
|---|---|
| `synthetic` | Whether the data is synthetic. Automatic selection excludes real snapshots from the candidates |
| `derived_for_build` | Which build id it was derived from. Enforced: `scripts/assess-run.sh` refuses a snapshot for another build, and refuses one that does not say which build it is for, because the scan and the derived CVE set belong to that build |
| `queue` | The total number of CVEs and the number of residuals |
| `sources.*.guarantee` | The guarantee per source. A different set from `freeze.GUARANTEE` |

`sources.*.guarantee` is a different set from `freeze.GUARANTEE` because the question differs.
`tools/aaa/freeze.py` asks how a run's inputs are pinned, whereas the snapshot asks how the
content data could be obtained again.

| Value | Meaning |
|---|---|
| `dated_publication` | Upstream publishes a file per date and it stays fetchable. This is EPSS |
| `mirrored_copy` | Upstream keeps no history, so this copy is the record. This is KEV |
| `covered_by_advisory_pin` | It comes from the advisory database, whose revision the build already pinned. This is CVSS |

## Affected-file provenance {#vocab-affected-files-provenance}

The values of `provenance`, which name where an affected file came from, are set by
`tools/sbom/affected_files.py` and `tools/sbom/affected_merge.py` on each affected file they
derive.

| Value | Meaning |
|---|---|
| `cvelist_v5.programFiles` | From a structured field of CVE List V5 (`strength: strong`) |
| `derived:fix_commit` | From a fix commit in the pinned patch corpus (`strength: strong`) |
| `derived:advisory_text` | From the prose extraction Skill. The weakest evidence in this system (`strength: weak`) |

The rule that what needs no inference always wins a conflict is decided by
`tools/sbom/affected_merge.py`. The counts per source are on
[Which source resolved what](../findings/evidence.md#affected-files-provenance).

## The extraction record {#vocab-extraction}

The fields of the extraction record are written into `extraction.json` by
`tools/yocto/extract.py` at extraction time.

| Field | Meaning |
|---|---|
| `BODY_KEYS` | The keys the build id takes a digest of. Changing them changes every build's id, so a test pins them together with the schema version |
| `locations` | Where things were. Paths are rewritten to roles (`${DL_DIR}`, `${LAYERDIR:core}`, `${DB_DIR}/cvelist`). Outside the digest |
| `config` | The effective values of the settings that decide a conclusion |

## VERDICTS: an artefact against its schema {#vocab-schema-check-verdicts}

The verdicts for an artefact checked against its schema are declared in `VERDICTS` in
`tools/aaa/schema_check.py`. Every artefact this repository writes names its own schema in a
`schema` field, so the check never guesses which schema applies. Each verdict then says in which
way an artefact failed to conform, for instance by naming a format nobody wrote down.

| Value | Meaning |
|---|---|
| `conforms` | The artefact validates against the schema it names |
| `violates` | It names a schema in the tree and does not validate against it. A disagreement between a tool and a schema |
| `other_version` | It names a version of a format the tree carries only at another version. The older schema is in this file's history |
| `undefined` | It names a format nobody wrote down. `schema/index.json` is where that is tracked |
| `unlabelled` | It carries no `schema` field. Checking one needs `--as` to say which schema to apply |

A violation exits 1 and `other_version` or `undefined` exits 3, because the two need different
work: `violates` is a tool and a schema to reconcile, whereas the other two are a format to
write down.

## The code is the canonical source

Where this page and the code disagree, the code is the canonical source. Check whether the
constant in `tools/` or this page is older, and then take the code as correct.

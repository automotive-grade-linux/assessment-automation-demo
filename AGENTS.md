# AGENTS.md

Working notes for agents operating in this repository. Read this before changing
code or proposing a verdict. `CLAUDE.md` is a symlink to this file.

Apache-2.0 for code and data, CC BY 4.0 for the documentation pages and diagrams
(`LICENSE-docs`): a page is written to be quoted and translated elsewhere, and a digested
artefact is not. A new `.py` or `.sh` file carries a copyright line and
`# SPDX-License-Identifier: Apache-2.0` after its shebang; `just license-headers` writes
them, and `just license-check` fails on a file whose header does not match
`.nwa-config.yaml`. Data files carry no header: a digest attests them, so a line above
the first byte changes what the digest says. A documentation page has to exist in both
`docs/content/en/` and `docs/content/ja/`; a test fails on a page that exists in one
language only.

## What this project is

A proof of concept for AI-assisted CVE triage on Yocto-based images. It does
**not** re-implement vulnerability matching. Yocto's `sbom-cve-check` already
produces a primary assessment deterministically. This repository sits beside it
and has the roles below.

- It verifies the assertions upstream made, and refuses the ones its own inputs
  cannot support.
- It supplies inputs upstream is missing, so its deterministic analysis can run
  where it cannot.
- It records every step, so a verdict can be re-derived later.

## Invariants

Breaking one of these invalidates the design.

### 1. `tools/` is deterministic

No model calls, no network, no wall-clock reads that affect output. Given the
same inputs, every file under `tools/` produces byte-identical output.
Timestamps may appear in metadata fields, never inside a digested body.

Inference lives in `skills/`. The directory boundary is the judgement boundary.

### 2. The agent never decides a status

Skills produce candidates, evidence and derived inputs. `tools/` turns evidence
into a proposal. A human turns a proposal into a decision. No path exists where a
model's output alone changes a status.

A person's own evidence enters the same way, as an input rather than as a decision:
`tools/aaa/record_finding.py` writes what they established into `corpus/findings/`,
`tools/aaa/human_findings.py` folds it into the evidence set, and the proposal is
re-derived. Two of the three justifications `policy/evidence-requirements.yaml` marks
`decidable_by: human` cannot complete without it, so without that path the vocabulary
was three entries smaller than the policy said.

### 3. Evidence requirements are asymmetric

Toward `affected` or `under_investigation`: automatic, no evidence required.
Raising the stated risk never needs approval.

Toward `not_affected`: a justification named from the standard vocabulary, the
evidence set `policy/evidence-requirements.yaml` lists for that justification,
and human approval. `tools/aaa/overlay.py` enforces this at write time and drops
statements that fall short, so the rule holds even if a reviewer is inattentive.

### 4. Absence of evidence is not evidence of absence

A source list that does not contain the vulnerable file means the code was not
compiled only if the list is known to be a compiled-sources list. Upstream checks
that for the Linux kernel and accepts it unchecked elsewhere, which is why
`tools/aaa/gate.py` exists. When completeness cannot be established, the record
goes to `under_investigation` and never to `not_affected`.

### 5. A Skill reads the evidence bundle and nothing else

The build does not have to be reproducible for the assessment to be. What has to
be frozen is what a Skill may look at: file manifests, expanded recipe variables,
a few licence files. Source content comes through `tools/aaa/broker.py` one file
at a time, scoped to the components under assessment, and every read is appended
to `evidence-access.jsonl`.

Never hand a Skill the build tree, `DL_DIR` itself, or a path outside the bundle.
Widening the scope is a change to the run, not a request the broker can grant.

The scope is checkable because the digests chain: `registration_digest` covers the
bundle index, the index covers each component manifest, a manifest covers its own
path list, and `sources[].sha256` covers the archive a file is served from.
`tools/aaa/broker.py` checks each link before serving and refuses on a mismatch,
because a re-fetched tarball in `DL_DIR` is not the one the build registered.
Copying a file into the registry does not attest it; the digest has to name it.

Two questions with two different sources. Confusing them inverts a verdict:

    bundle  does this path exist upstream at all?
    index   was this path compiled into the image?

"Exists but was not compiled" is evidence. "Does not exist" means the derivation
was wrong.

### 6. The primary VEX is never rewritten

Our statements live in a separate overlay document that references the SBOM by
digest, so `upstream:yocto:<recipe>` and our own statements never merge into one
artefact.

### 7. Corrections are inputs, never edits

A reviewer does not edit a verdict. A review comment names what produced the wrong
verdict: the identifier registry, a procedural Skill, a reasoning Skill, or a
threshold in `policy/`. The updated artefact gets a new hash, which produces a new
frozen manifest and a new generation. Never patch an output in place.

The same applies to our own improvements. When a derivation improves while the
build stays the same, the registered entry keeps what its digest attested, and
`tools/aaa/register.py` reports what differs rather than overwriting it.
Otherwise a registration digest becomes a moving target for everything that cited
it. A revised derivation reaches a registered build by registering it again.

## The identifier inside the artefacts

`normalized.spdx.json` names its producer `assessment-automation
tools/sbom/normalize.py`, and an OpenVEX document is
`urn:assessment-automation:openvex:<run>:<generation>`. Both sit inside documents
the registry attests by digest, so changing the string invalidates every
registered generation. Rename the repository rather than the identifier; if the
identifier has to change, re-normalise and register again.

## Writing

Prose is checked with `suikou check <path>`, which reads English and Japanese and
reports local findings and document metrics. `.suikou/` holds its configuration, including
the type each page declares; `suikou brief --doctype <type>` prints what that type has to
carry. The tool is installed rather than vendored; `THIRD-PARTY.md` names it.

`.claude/skills/` holds two vendored skills: `simplified-technical-english` for
procedures and reference pages, and `ponytail` for code. Its README says when each
applies and where they disagree with the invariants below.

## Layout

```
tools/     deterministic. see invariant 1. three layers, one direction
  sbom/      SBOM and vulnerability work any project could use: SPDX, purl, CPE,
             CVE List V5, CVSS, EPSS, KEV, a scanner's output. Knows no Yocto
  yocto/     bitbake, recipes, DL_DIR, SRC_URI, PACKAGECONFIG, and the shape of
             what sbom-cve-check and create-spdx-3.0 emit
  aaa/       this proof of concept: the gate, the overlay, the registry and its
             digests, routing, the Skill boundary, the reports a reviewer reads
           yocto/evidence_bundle.py builds what a Skill may look at;
           aaa/broker.py is the only way in
skills/    inference. procedural Skills fetch facts, reasoning Skills propose
policy/    evidence requirements and thresholds. digested into the manifest
schema/    what each artefact's `schema` field means. JSON Schema, one file per
           identifier, and a catalogue that lists the formats nobody wrote down yet
runs/      one directory per assessment run; outputs are not edited by hand.
           Not tracked: a run is re-derivable from its registration and manifest
registry/  tracked, because an audit re-derives a verdict from it. Kept diffable
           rather than behind an LFS pointer
webapp/    the review pages a person reads. An alternative to the GitHub review
           path rather than an addition: a repository uses one or the other
```

**`sbom/` imports nothing from `yocto/` or `aaa/`, and `yocto/` imports nothing
from `aaa/`.** A test enforces the direction, because an import pointing the wrong
way still runs: two layers then stay coupled until someone tries to lift one out.
Each layer is meant to be extractable as its own project, which is a property of
the import graph rather than of the directory names.

A module's layer follows from its subject, not from its caller. `canonical_path`
and `recipe_of` live in `tools/yocto/paths.py` rather than in `spdxio` because
they parse the shape of a Yocto SPDX document id, which the generic layer must not
know. The import test does not catch that, so ask what a module would need
explained to it in a project that had never heard of bitbake.

## `schema/` is a bundle specification, not a description of our JSON

CISA's minimum elements and BSI TR-03183 say what an SBOM contains. Neither says what else a
build has to hand over for the assessment of that SBOM to be automated, and that is what
`schema/` defines: the SBOM, the build-time facts only the build knows, the evidence surface,
and the digest that ties them together. `aaa.bundle/1` is the entry document, and it declares
what a bundle does *not* provide as well as what it does.

**One rule decides whether a format belongs there.** An element is in the specification when a
consumer's decision depends on it, or when an evidence id in
`policy/evidence-requirements.yaml` needs a machine to supply it. Everything else is our own
bookkeeping: it lives in `schema/internal/` and is marked `internal` in `schema/index.json`.
The split is what keeps the specification's outline visible - a work queue described beside
the bundle reads as something a producer has to implement.

**A schema exists because something writes it.** A format with no producer is a wish, and its
shape belongs to the extraction that fills it. `aaa.bundle/1` declares the elements a bundle
lacks - what they would answer and which evidence ids stay out of reach - and that declaration
is what a missing element gets instead of a schema. A test fails on a schema nothing writes.

`just conformance-check [dir]` (`tools/aaa/schema_check.py`) checks a directory: 0 conforms, 1
violates, 3 names a format with no schema. A tool that starts emitting a field, or stops, fails
it until the schema moves with the tool. Emitting a new identifier with no catalogue entry
fails a test, so a format cannot become undocumented by accident. Adding an optional field
keeps the version; removing, renaming or re-meaning one takes a new version, and the artefact
and its schema move together.

**A field only Yocto can supply is optional and marked.** `x-producer` says whose shape it is
and `x-neutral-concept` says what another producer supplies instead, and no such field is
required - a bundle from another build system is still a bundle. The one distinction that
cannot be optional is `source_list_kind`: a list of fetched archives and a list of compiled
files look alike and mean opposite things, and the completeness gate rests on telling them
apart.

**Spell it `artefact`.** SPDX's `Artifact` and a scanner's `"artifact"` field keep their
spelling, ours keep theirs, and the two stay greppable: `grep artifact` finds what someone
else's document called an artifact, `grep artefact` finds what a registration carries. One
spelling for both makes both searches useless.

The loop after registration reads three of them - the normalised SBOM, the
compiled-source index and the evidence bundle - and no Yocto artefact at all. A build
system that writes those three gets the whole loop, so the fields only a Yocto build can
supply are marked `x-producer` rather than left to be discovered.

## One program, one job

Every program under `tools/` and `scripts/` does one thing. Composition happens
outside them, in a script that calls several or in a justfile recipe.

**No flag that switches a program between two jobs.** Resolving what a build says
is `scripts/resolve-build.sh`, which prints `KEY=VALUE` and writes nothing.
Running the pipeline over it is `scripts/extract-local.sh`, which consumes that
output. As one program with a mode flag, neither half is usable on its own.

**A program that reads prints something another program can consume.**
`KEY=VALUE` on stdout, diagnostics on stderr. Then both `eval "$(resolve-build.sh
…)"` and `resolve-build.sh … | grep '^DB_DIR='` work.

**The environment is not a channel between programs.** `scripts/in-build-env.sh`
exists because "run this inside the build environment" is a job of its own.
Sourcing `oe-init-build-env` inside a program that also does work makes the
environment invisible shared state, and splitting that program later drops
`bitbake` from `PATH` in the next one without any error.

**The justfile is an interface and holds no logic.** One recipe, one call to one
script. Logic there is untested, and it cannot run on a build machine without a
task runner. Machine-specific values come from `.env`, which is not committed.

**A long heredoc belongs in a program.** A `python3 - <<'PY'` block that carries
arguments between two commands is the script's own composition. One that
assembles, decides or validates is a job, and a job inside a heredoc has no
`--help`, no argparse and no test that can call it. Those live under `tools/aaa/`.

For the same reason, a rule two callers need lives in one module:
`tools/aaa/resolve.py` picks the advisory snapshot for both `assess-local.sh` and
`assess.yml`, because two copies drift and the caller reading the stale one passes
for the wrong reason.

**One exit status per meaning.** `tools/aaa/register.py` returns 3 for a warning
and 1 for a hard failure, so a caller can tell a warning from a digest mismatch.
One status for both makes the caller treat a failure as success.

## Shell

Every `.sh` file starts with `set -euo pipefail`, every workflow declares
`shell: bash`, and every justfile recipe sets the same. A test pins both.
Without `pipefail`, `cmd | tee out` reports what `tee` did, so a failure on the
left is indistinguishable from success. GitHub Actions' default shell is
`bash -e {0}` with no pipefail; the `bash` keyword is `bash --noprofile --norc -eo
pipefail {0}`.

Two traps remain that `pipefail` does not fix:

    if cmd | head -3; then     # head's status, and head then SIGPIPEs cmd to 141
    if cmd; then ... elif [[ $? -eq 2 ]]   # right only while nothing runs between

Capture the status with `cmd || status=$?`, and read input with something that
reads to the end: `sed -n '1,3p'` rather than `head -3`.

## The pipeline, and where the freeze is

```
   needs the build                      |  needs only the registry
                                        |
build -> extract -> normalize -> register|-> scan export -> triage loop, N times
                                        |
                                   registration
```

Registration is both the freeze and the trigger, and it comes after normalisation.
A build is not registered until its normalised SBOM exists, because everything
downstream reads `normalized.index.json` rather than the image SBOM or a build
directory.

`registration.json` is what the downstream stages watch. Scanning and triage key
off a registration rather than a schedule: a registered build has everything an
assessment needs, and an unregistered one cannot be assessed reproducibly.

Two digests, for two questions. `build_id` says what was built, and it is a digest
of the extraction body alone; `tools/yocto/extract.py` names that body's keys in
`BODY_KEYS`, so a change to them cannot happen quietly. `registration_digest`
covers everything an assessment reads out of the entry, and it is what downstream
verifies against. Every artefact an assessment reads is named in it, because
copying one into the registry does not attest it.

`tools/yocto/extract.py` is the only tool that needs a build directory. Anything
learnable only there has to be captured there, because the loop runs weeks later
against a build tree that no longer exists: the resolved AUTOREV revisions of the
vulnerability databases, expanded `PACKAGECONFIG`, the effective
`SPDX_INCLUDE_COMPILED_SOURCES` per recipe, layer revisions and dirty state.
`tools/yocto/recipe_vars.py` is the expanded-variable half and needs bitbake too,
because the SBOM carries `PACKAGECONFIG` unexpanded. A variable nobody captured is
recorded as null and never as empty; the difference decides a
`vulnerableCodeNotInExecutePath`.

`tools/aaa/register.py` freezes the entry. Re-registering identical content is a
no-op; registering different content under the same build id fails. A build id
must not change meaning, or every assessment that cited it becomes unverifiable.

**The loop never reads the image SBOM.** `tools/sbom/normalize.py` reduces a
gigabyte-scale document to two artefacts of a few megabytes.

`normalized.spdx.json` is SPDX 3.0.1 and a *reduced subset*, not a re-modelling.
Element ids are reused verbatim so the separated VEX still resolves against it,
and staying in the format keeps the document readable by sbom-cve-check. Never
mint new ids here: a VEX statusment points at an spdxId, and inventing one breaks
the join with no error.

**A reduced subset is not automatically a valid document.** Dropping an element
that others reference leaves a dangling reference, and an SPDX validator rejects
the document rather than the element. `tools/sbom/normalize.py` therefore
validates its own output on every run and raises: references resolve, every
Element carries a `creationInfo`, no id was minted, and every minimum element is
complete or declared a known unknown.

`tools/sbom/spdx_validate.py` then asks spdx/tools-java the same question, because
our checks are our reading of the specification and a validator is independent of
it. It runs before registration, so an invalid document cannot become a registered
one, and the verdict is covered by the registration digest. The jar is a pinned
input; a missing jar is a failure and never a skip.

Yocto's own SBOM does not validate, so extraction is followed by a repair step.
The recipe `LICENSE` string reaches the document as an SPDX license expression
unchanged, which makes `GPL-2.0-only or Apache-2.0` invalid, so
`tools/sbom/sanitize.py` canonicalises what is mechanically repairable and counts
every repair into the index. Extraction, repair, normalisation, validation. Keep
the repairs mechanical: a repair that needs judgement belongs in `skills/`.

**Validate the reduced document, never the image SBOM.** The repairs run while
`normalize.py` streams, so checking its output covers the repaired state, and that
output is the artefact a recipient gets. Validating the gigabyte input needs tens
of gigabytes of heap, does not finish in half an hour, and would assert something
about a document no recipient sees. The full-document path in `sanitize.py` is for
investigating an upstream defect one abort at a time, not a stage.

`normalized.index.json` is the component-scope view with our derived fields, which
do not belong in a distributable document.

The field list comes from the CISA 2026 Minimum Elements (version 2.1, published
2026-07-29 by CISA with NSA, FBI and international partners; final, replacing the
2021 NTIA baseline), as the material it was drawn from and not as a standard this
repository declares itself to meet: what an SBOM has to carry to be enough, and
how that is measured, is a deliverable of the wider design rather than something
already settled. Retaining all of them means the normalised document is the one a
recipient gets, instead of a second stripped SBOM to keep in agreement with the
first. Where Yocto supplies nothing, the field is declared a known unknown, which
is itself one of the elements. Never fill one in by inference.

**Count components that carry an `install` purpose, and never package elements.**
That is what reached the image, and it is the population the minimum elements
describe: a recipient should be able to conclude a vulnerability does not affect
them if the SBOM does not list the component, so a host compiler that never
shipped must not appear. Yocto also emits fetched source archives as packages, and
those are provenance records rather than parts of the product. State which
denominator a ratio uses, in writing, before quoting it.

SPDX 2.3 appears at one place only, the scanner boundary
(`tools/sbom/crosscheck.py export`), and is generated rather than converted. One
package per component, carrying every identifier that component has, and never one
package per identifier: Grype matches a VEX product against the purl of the
package the finding landed on, so a finding on a CPE-only package has no purl to
match and its VEX statusment can never be applied. Which identifier the scanner
matched on comes from its own `matchDetails`. CycloneDX cannot express this,
because a CycloneDX component holds one `purl` and one `cpe`.

Each component keeps a deferred reference, which `tools/aaa/broker.py` resolves on
request, by digest, with the request appended to the run's access log. Detail moves
out of the loop and stays retrievable.

This is the A2 normalisation activity of the wider SBOM operations automation
pipeline, restricted to Yocto. Keep the name: a parallel vocabulary for the same
activity would make two designs look like different things. Where this repository
and that design disagree, the design is the one that is right.

**Ranking signals are frozen too.** CVSS, EPSS and KEV order the human queue and
never reach the gate. EPSS is republished daily and KEV changes without notice, so
`tools/sbom/severity.py` builds a pinned snapshot per run and `tools/aaa/freeze.py`
records it with a guarantee per source: CVSS comes with the advisory pin, EPSS has
dated files that can be re-fetched, and KEV exists only as our copy.

Absence is not zero. An unlisted EPSS means the CVE probably postdates the
model run, so it is recorded as unknown and the record is flagged
`priority_incomplete`; scoring it zero would sort additions that have just
arrived to the bottom of the queue. KEV is the exception: not listed means not
known-exploited.

**Two database revisions.** The primary assessment used the revision captured at
extraction, fixed for that build. Our re-assessment uses whatever revision the
current run pins, and that one moves. A change between generations can therefore
come from our side advancing while the primary assessment stays where it was, so
the two are recorded as separate inputs. Merging them makes delta movement
unattributable, which defeats measuring convergence.

AUTOREV on the databases is intended: a build should see current advisory data.
What matters is recording what it resolved to.

## Running an assessment

```bash
# Stages 0-4 need the build. Everything after tools.aaa.register does not.
#
# On a build machine this is `just extract`, which is scripts/extract-local.sh
# <build-dir> <image>. That reads where everything is from
# scripts/resolve-build.sh, so the paths below are not arguments anyone types. The
# steps are what it runs.
#
# 0. capture which recipes had compiled sources enabled. Not available
#    from the SBOM at all, which is why the gate is necessary. Reads the value
#    back from the build rather than trusting the include file: a bbappend or
#    distro config can override it.
python -m tools.yocto.select_recipes capture \
    --recipes "$BUILD_DIR/conf/aaa-compiled-recipes.inc" \
    --out runs/$RUN/enabled.json

python -m tools.yocto.sbom_index  --sbom "$ASSESSMENT" --enabled-vars runs/$RUN/enabled.json \
                            --out runs/$RUN/compiled-index.json
python -m tools.sbom.normalize   --image-sbom "$IMAGE_SBOM" --build-id "$RUN" \
                            --created "$(jq -r .extracted_at runs/$RUN/extraction.json)" \
                            --out-index runs/$RUN/normalized.index.json \
                            --out-spdx  runs/$RUN/normalized.spdx.json
# An SPDX implementation rather than our reading of it, and before registration:
# an invalid document must not become a registered one. AAA_SPDX_TOOLS_JAR.
python -m tools.sbom.spdx_validate --document runs/$RUN/normalized.spdx.json \
                            --out runs/$RUN/spdx-validation.json
python -m tools.aaa.register    --extraction runs/$RUN --registry "$REGISTRY" \
                            --normalized-index runs/$RUN/normalized.index.json \
                            --normalized-spdx  runs/$RUN/normalized.spdx.json
python -m tools.aaa.freeze      --run-id "$RUN" --trigger new_build \
                            --assessment-sbom "$ASSESSMENT" \
                            --compiled-index runs/$RUN/compiled-index.json \
                            --cvelist-repo "$CVELIST" --out runs/$RUN/manifest.json
python -m tools.yocto.partition   --cve-sbom "$CVE_SBOM" --recipe-vex "$RECIPE_VEX" \
                            --image-sbom "$IMAGE_SBOM" --run-id "$RUN" \
                            --out runs/$RUN/assessments.jsonl
python -m tools.aaa.gate verify --assessments runs/$RUN/assessments.jsonl \
                            --compiled-index runs/$RUN/compiled-index.json \
                            --out runs/$RUN/gated.jsonl
# skills/procedural/affected-files-derive produces runs/$RUN/affected-files.json
python -m tools.aaa.gate propose --assessments runs/$RUN/gated.jsonl \
                            --compiled-index runs/$RUN/compiled-index.json \
                            --affected-files runs/$RUN/affected-files.json \
                            --evidence-bundle runs/$RUN/evidence-bundle \
                            --out runs/$RUN/proposed.jsonl
# What people established, folded in. Two of the three human-decidable justifications
# cannot complete without a statement no machine can make; corpus/findings/ holds them and
# the manifest pins it, so recording one makes the next generation rather than this one.
python -m tools.aaa.human_findings --assessments runs/$RUN/proposed.jsonl \
                            --findings corpus/findings \
                            --proposals runs/$RUN/justification-proposals.json \
                            --installed-files runs/$RUN/installed-files.json \
                            --build-id "$BUILD" --out runs/$RUN/proposed.jsonl
python -m tools.aaa.overlay     --assessments runs/$RUN/proposed.jsonl \
                            --manifest runs/$RUN/manifest.json --generation "$GEN" \
                            --previous "$PREV_OVERLAY" \
                            --out-overlay runs/$RUN/overlay.json --out-delta runs/$RUN/delta
python -m tools.aaa.report      --assessments runs/$RUN/proposed.jsonl \
                            --manifest runs/$RUN/manifest.json \
                            --compiled-index runs/$RUN/compiled-index.json \
                            --out runs/$RUN/metrics.json --markdown runs/$RUN/summary.md
```

## The build the numbers come from

poky `wrynose`, `genericx86-64`, `core-image-full-cmdline`, with the
`core/yocto/sbom-cve-check` fragment and the oe-core patches in
`build-config/patches/`. See [build-config/README.md](build-config/README.md).

**The figures assume those patches.** One of them makes
`SPDX_INCLUDE_COMPILED_SOURCES` keep the compiled files rather than drop them.
Without it a source list holds no compiled file, so `not-applicable-config` rests
on "the file was not where I looked" and the gate refuses every component instead
of judging it. A build without the patches describes a different population, so do
not quote figures from both side by side.

Two settings decide what the analysis can conclude.

`SPDX_INCLUDE_COMPILED_SOURCES = "1"` is the one to check, and check it from the
build rather than from the include file: a bbappend or a distro config can
override it. Do not check `SPDX_INCLUDE_SOURCES`, which oe-core sets to `1` itself
whenever compiled sources are enabled, so its value says nothing about what was
configured. See `docs/content/en/findings/compiled-sources.md#two-settings-coupled`.

Pin the vulnerability database revisions explicitly. The recommended fragment
overrides the recipes' pinned `SRCREV` with `AUTOREV`, so by default every build
uses a different database and no artefact records which one.

## Reporting numbers

Any figure that leaves this repository carries the run id and the manifest digest.
"58% false positives" without a snapshot date is not a measurement, and
reproducibility is what this project claims.

The same quantity also differs by denominator. `pkg:yocto` is 93% of purl strings
by one count and 97.5% by another, because one counted recipes and the other
counted purls. Fix the denominator in writing before quoting a ratio.

## Out of scope

Licence determination, OPA policy evaluation, ticket issuing, dashboards, enriched
SBOM (SBOM and VEX combined into one artefact), CSAF conversion, continuous
monitoring. Some of these belong to the wider platform. Combining SBOM and VEX
contradicts invariant 5 and will not be added.

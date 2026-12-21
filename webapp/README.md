# `webapp/`: the local review pages

A mostly-read web application over what the pipeline has already produced: the registered builds, the normalised SBOM, the OpenVEX document, and the records that require a person. It exists to make a person's judgement easier to make. It does not make it for them.

```bash
just review                     # scripts/serve-review.sh, http://127.0.0.1:8931/
python3 -m webapp.server --port 9000
```

`AAA_REGISTRY` and `AAA_RUNS` state which registry and which runs directory to read. Both default to the ones in this repository.

## Two surfaces with different jobs

The GitHub side records a result and re-runs the loop. Merging an assessment pull request is the approval, and an `improve:` comment routes a correction and dispatches the next generation. Triage itself happens here. Reading thirty records, following the evidence for one of them, writing down what an investigation established, and seeing what a generation moved are all things a pull-request comment is a poor instrument for.

This application therefore carries the acts a reviewer performs, and the GitHub side carries the record of them. An approval can be made on either, and one repository uses one of them for that: both writing one generation would be two answers about one human act.

Before it offers an approval, this application reads `registry/builds/<id>/vex/index.jsonl`, and if somebody has already approved it states who approved the generation and when. `scripts/register-vex.sh` refuses a second approval with different content in any case. The artefact is the enforcement, and no configuration flag here pretends to be.

## What it refuses to do

**It never decides a status.** Invariant 2. Every page shows a proposal and the evidence behind it. The `decision` slot of a record arrives holding nulls, because the assessment knows a person has to fill it, and nothing here fills it except by running the program that records a named person's approval.

**It never edits a verdict, in either direction.** Invariant 7: a correction is an input. No control writes `affected` onto a record and none rewrites a proposal. A reviewer who disagrees names the artefact that produced it, that artefact takes a new digest, and the next generation is the answer.

An approval produces new files: `approved.jsonl`, a line in the decision corpus, and a generation directory under `registry/builds/<id>/vex/`. Nothing under `registry/` and nothing already in a run is rewritten. A better derivation reaches the registry as the next generation.

**It reimplements no rule.** The gate, the overlay, the evidence requirements, the digest recipes and the approval record are programs under `tools/`. A second implementation inside a web page would be a second answer, and this repository has already lost a digest check that way. The write path is therefore exactly three existing programs, called in the order `.github/workflows/review-merge.yml` calls them.

```
python -m tools.aaa.record_approval --run <run> --approved-by <who>
python -m tools.aaa.regress record --assessments <run>/approved.jsonl \
    --corpus corpus/decisions.jsonl
./scripts/register-vex.sh <run> <who>
```

Recording what an investigation established is the same arrangement, and it is the act that was missing entirely. Two of the three justifications that `policy/evidence-requirements.yaml` marks `decidable_by: human` require evidence marked `satisfied_by: human_statement`. Nothing could write one, so the pages listed what a person had to establish and offered no way to say that they had.

```
python -m tools.aaa.record_finding --component <c> --cve <cve> \
    --evidence-id <id> --for-justification <j> --confirmed true|false \
    --statement <what was established> --looked-at <where> --by <who>
```

It writes one statement into `corpus/findings/<component>.yaml` and moves no status. The manifest pins that directory, so the finding changes the inputs of the next generation and `tools/aaa/human_findings.py` re-derives the proposal there. The form offers exactly the (justification, evidence id) pairs the policy permits, because an id settled by a read cannot be settled by a sentence.

Disagreeing is the same arrangement. A reviewer who considers a verdict wrong names what produced it, and the programs are the ones an `improve:` comment reaches through `.github/workflows/skill-update.yml`.

```
./scripts/classify-improvement.sh "improve: <target>: <detail>"
  identifier_registry  ->  ./scripts/update-registry.sh "<detail>" "<by>"
  procedural_skill     ->  ./scripts/update-skill.sh procedural "<detail>" "<run>"
  reasoning_skill      ->  ./scripts/update-skill.sh reasoning "<detail>" "<run>"
  policy_threshold     ->  ./scripts/update-policy.sh "<detail>"
  upstream_cve_status  ->  nothing here: it belongs in a recipe, upstream
./scripts/skill-regression.sh <run> corpus/decisions.jsonl
```

`scripts/open-skill-pr.sh` is the one step left out. A pull request is how the GitHub surface gets a second pair of eyes on the correction itself. Here the change lands in the working tree and `git diff` is that review. The targets offered come from `policy/triage-policy.yaml`, so a control this page shows is one the classifier accepts.

`webapp/approve.py` runs those three and reports what they said. `webapp/compare.py` shells out to `tools/sbom/compare.py` in the same way, for the same reason. Whether a `not_affected` may stand is decided by importing `tools.aaa.overlay.build` and reading what it rejects, and what an approval covers is read through `tools.aaa.record_approval.approved_keys`. The wording shown for a refusal is the writer's own and not a paraphrase of it.

**It respects the asymmetry.** Invariant 3. Toward `affected` or `under_investigation` no approval is required, no control is offered, and the page says why. Toward `not_affected` the record page shows the justification, the requirements `policy/evidence-requirements.yaml` lists for it, the conditions that did not pass, and, where `tools/aaa/overlay.py` would drop the statement, the sentence it drops it with. There is no button. An interface that offered an approval the writer refuses at write time would only mislead.

**It quotes the artefacts rather than improving on them.** The three checks over the OpenVEX document state three different things: ours is conformance, `vexctl`'s is that a parser loaded the document, and a consumer's is what it can act on today with an unpinned database. Each appears under its own heading with its own guarantee.

## The constraints it was built under

The Python standard library only: `http.server`, HTML rendered on the server, and about twenty lines of plain JavaScript for filtering and sorting a table. There is no framework, no build step, no package manager and no CDN link. The build machine has no network, and the whole project depends on `ijson`, `PyYAML` and `pytest` and nothing else.

Loopback by default. This reads a registry and writes approvals, and `0.0.0.0` would publish both.

## Japanese and English

`?lang=ja` switches, and the choice is remembered in a cookie so that every existing link keeps working without carrying a parameter. `webapp/i18n.py` holds the table, keyed on the English source string.

**Text quoted out of an artefact is not translated.** `tools/` writes English into the registry, so `guarantee_note`, a gate condition's `detail`, the sentence `tools/aaa/overlay.py` gives for dropping a statement, and a program's standard output appear in those words in either language. A reviewer approves what the artefact says, and a page that paraphrased it into Japanese would be asking for approval of the paraphrase. The Japanese footer says so.

The vocabulary is not translated either, for the same reason: `not_affected` and `vulnerableCodeNotInExecutePath` are values in a document. They appear verbatim and carry a `?` that opens their explanation, which is HTML's own `popover` and requires no JavaScript. `webapp/glossary.py` holds the terms and `/glossary` lists all of them. An explanation restates nothing a file settles: the requirement lists of the five justifications are read out of `policy/evidence-requirements.yaml` and the two spellings out of `tools/aaa/overlay_vex.py`.

## Routes

Each function is named with its format and version, which is `tools.spdx.org`'s shape: the verb, then exactly which format at which version. A reviewer approving a document should not have to open the artefact to learn what it is. Both version strings are read off the documents, `specVersion` on the SPDX `CreationInfo` elements and the last segment of OpenVEX's `@context`, and never from a constant here.

| route | function | what it shows |
|---|---|---|
| `/` | Registered builds | the registered builds, and per build its runs, its generations and which of them are approved |
| `/run/<id>/sbom` | Browse SPDX 3.0.1 | the components with their versions, identifiers and purposes, whether an identifier reaches a database, the coverage against the CISA 2026 Minimum Elements, and the declared known unknowns. It links to the SPDX document rather than pretty-printing it |
| `/run/<id>/spdx-validation` | Validate SPDX 3.0.1 | the verdict of spdx/tools-java on the reduced document, with the digest of the pinned jar and the invocation. An implementation this repository did not write |
| `/run/<id>/vex` | Browse OpenVEX v0.2.0 | the statements of the document, filterable by status |
| `/run/<id>/vex-conformance` | Conformance Check OpenVEX v0.2.0 | three claims that are not each other: ours is conformance, `vexctl`'s is that a parser loaded the document, and a consumer's is what it can act on today |
| `/run/<id>/compare` | Compare SPDX 3.0.1 · overlay | `tools/sbom/compare.py` over the pairs a reviewer asks about: the document against its registered copy, the index against its registered copy, and this generation's overlay against another's |
| `/run/<id>/generations` | What moved | statement by statement against the previous generation, read out of `delta/`: added, changed with what it changed from, and withdrawn. It states how many came from a person's findings rather than from a program |
| `/run/<id>/queue` | Triage queue | the records that require a person, and the approve control where there is one |
| `/run/<id>/record/<component>/<cve>` | | one record, the control for recording what an investigation established about it, and the control for routing a correction. The record shows the gate conditions with their details, the crosscheck label and why, the severity with CVSS, EPSS and KEV and whether the priority is incomplete, the affected files with their provenance and strength, the reason for the proposal, the reason for the routing, the score with its absent signals, and the empty decision slot |
| `/run/<id>/packages` | Per package | `package-view.json`: the patterns a per-record view cannot see. A package-level answer removes records rather than deciding them |
| `/glossary` | Glossary | every term at once, with where each one is defined. The `?` answers a term where it appears; this answers "what are all of them" |
| `/run/<id>/<artefact>.json` | | `normalized.spdx.json`, `openvex.json`, `metrics.json` and `manifest.json`, served as bytes |

Validate and Conformance Check are separate entries for the reason `tools.spdx.org` keeps them apart: they are separate questions, and the navigation is where a reader meets that before the detail.

Every page carries the run id and the manifest digest, because "Reporting numbers" in AGENTS.md applies to a screen as well.

## What it does not do

It has no authentication and no session. The approver types their own name, which is a claim this application takes at face value and which loopback is the only thing restricting.

A few short diagnostics stay in English in both languages. "no such directory" and "is not in this run's queue" in `webapp/data.py` are raised outside a request as well, and translating an exception message would make one string answer to two callers.

It does not serve the evidence bundle and does not call `tools/aaa/broker.py`, so source content stays out of reach of the browser.

It renders every row of a filtered table at once rather than paging, which is comfortable at 435 components and 3,098 statements and would not be at ten times that.

A correction is routed and not composed. The form takes a target and the detail that target's script parses, and there is no free-text review comment, because prose that routes nowhere is a complaint nothing acts on.

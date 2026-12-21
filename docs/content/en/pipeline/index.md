# The stages

The pipeline takes the shape of nine stages standing in one line. What each stage needs is divided in two at registration. A stage before registration needs the build directory, whereas a stage after it is satisfied by the registered output alone.

*A Japanese version of this page is at [日本語](../../ja/pipeline/)*

## The order of the stages and what they need {#stages}

The table below gives the order of the stages and what each one needs. Reading the column of what a stage needs shows where the stages that need the build directory come to an end.

| Stage | What it does | What it needs |
|---|---|---|
| build | Runs `bitbake` twice. The first pass decides which recipes get compiled sources enabled | The build directory |
| extract | Captures every fact that is available only here: the resolved `AUTOREV` revisions, the layer revisions and dirty state, the effective settings, the expanded recipe variables, the CVEs a patch names, the evidence bundle, and the compiled-sources index | The build directory, including `bitbake` |
| repair | Fixes the mechanical defects of the upstream SBOM and counts each repair | The extracted image SBOM |
| normalise | Reduces the image SBOM to two artefacts: the SPDX 3.0.1 subset for distribution, and the component-scope index | The image SBOM |
| validate | Runs the normalised SBOM through spdx/tools-java, before registration | The pinned jar |
| register | Both the freeze and the trigger. Produces `build_id` and `registration_digest` | The extraction and the normalisation artefacts |
| advisory snapshot | Builds a set whose dated names do not change: the derivation from the CVE database the build pinned, plus EPSS, KEV and a Grype run | The registration, the pinned database, the network |
| assess | The input manifest, the registry apply, the severity freeze, classification, gate verify, the crosscheck, the derivation of affected files, and the L2 Skill | The registration and the snapshot |
| propose | The propose side of the gate, routing to layers, scores, the overlay and the delta, the report, and the release decision | The output of assess |

![The pipeline and the split at registration](../diagrams/pipeline.svg)

The only stages that need the build directory are the first two. The assessment loop runs weeks later, and by that time the build tree is no longer there.

## The build runs twice {#two-passes}

Which recipes get compiled sources enabled is settled by the result of the first pass. That first pass runs with an empty include file, and the second pass rebuilds the recipes selected from its result.

The criteria for selecting out of the first result are a component that holds a residual CVE, and a component that holds a tool-derived `not_affected` and needs a test of its source list. Both are judged from the output of the first pass, so nothing is selected by guess.

The reason for running twice is to avoid the case where the assessment SBOM grows past a distributable size. Enabling the setting for every recipe takes the size of the SBOM beyond the practical range.

Two settings are such that dropping either one leaves this shape unworkable. Enabling `SPDX_INCLUDE_COMPILED_SOURCES` puts the compiled subset into the SBOM, which is what the gate uses as evidence. The vulnerability database revisions have to be pinned by hand, because the recommended fragment overrides the recipes' pinned `SRCREV` with `AUTOREV`, so by default no output anywhere records what it resolved to.

## How far extraction needs the build {#extraction}

Information that can be read only in the build tree has to be captured while the build exists. The triage loop runs weeks later, by which time that tree is no longer there.

A variable that could not be captured is logged as `null` rather than as an empty value, because an empty value reads as "this recipe enabled nothing". That difference decides whether a `vulnerableCodeNotInExecutePath` holds.

One of the extractions worth naming is reading the effective value of a setting back from the build, where a bbappend or a distro config can override it and the include file is therefore not trusted. The other is running `bitbake -e` once per component under assessment, because the SBOM carries `PACKAGECONFIG` unexpanded and much of it stays as raw bitbake expressions.

The patches are read at extraction time as well. The rules used are upstream's own, and they look at both the patch file name and the `CVE:` line inside the patch. The primary assessment is no substitute for this reading, since it reports `fix-file-included` only for a CVE the database knew at build time.

## The order of repair, reduction and validation {#repair-normalize-validate}

Yocto's own SBOM does not pass validation, so a repair runs after extraction. The recipe `LICENSE` string reaches the document unchanged as an SPDX licence expression, which produces an invalid expression such as `GPL-2.0-only or Apache-2.0`. `tools/sbom/sanitize.py` canonicalises what is mechanically repairable and counts every repair into the index.

The repairs are held to what is mechanical, because at the point where judgement becomes necessary that work turns into a job for `skills/`. A silent fix leaves a defect that should be reported upstream recorded nowhere.

Normalisation reduces the image SBOM to two artefacts and then validates its own output on every run. `tools/sbom/spdx_validate.py` next asks spdx/tools-java the same question, because this repository's tests amount to no more than this repository's reading of the specification, whereas the validator answers as an independent implementation.

Validation runs before registration, so an invalid document never becomes a registered one. The jar, being a pinned input, fails rather than skips when it is absent. This is because a run that validated nothing must not look like a run that passed.

## Registration is both the freeze and the trigger {#registration}

The stages after registration watch `registration.json`. Scanning and triage work from a registration as their starting point, whereas they hold no path by which a schedule starts them. A registered build holds everything an assessment needs, whereas an unregistered build cannot be assessed reproducibly.

Re-registering identical content does nothing, whereas an attempt to register different content under the same `build_id` fails. `tools/aaa/register.py` returns 3 for a warning and 1 for a hard failure, which is a shape that lets a caller tell a warning from a digest mismatch.

`registry/` is tracked in git, whereas `runs/` is not, because a run can be re-derived from its registration and its frozen manifest. The registry is where an audit re-derives a verdict, so it stays diffable and never goes behind an LFS pointer.

## The advisory snapshot and the generation {#advisory-snapshot}

A build is registered once, whereas advisory data keeps moving afterwards. These two in combination, taken once, amount to one generation.

The snapshot is built as a set whose dated names do not change, and it is then recorded into the log with a guarantee per source. CVSS can be fetched along with the advisory pin, and EPSS has dated files that can be re-fetched, whereas KEV exists only as this repository's copy.

The half that comes from the build needs no network, and it reads nothing but the registration and the CVE database the build pinned. That half is therefore derived from data of the same moment as the primary assessment.

The build tree itself is not needed either. The git checkout of the pinned database sits by default under the build's deploy directory (`SBOM_CVE_CHECK_DEPLOY_DB_DIR`), though the location can be passed with `--databases`, so what this stage needs is that directory and nothing more. The EPSS fetch, the KEV fetch and the Grype run do need the network.

Every snapshot carries a `synthetic` flag, so automatic selection excludes the ones on which that flag is set. Measuring a real build with a synthetic EPSS file would produce something that looks like a measurement.

An EPSS that is not in the list is not treated as zero. That absence means the CVE was published after the model run.

## The four commands that go once around {#commands}

On a build machine, the sequence of commands below goes once around. No place exists in it where a person types a path.

```bash
just resolve            # prints the resolved values as KEY=VALUE. Writes nothing
just extract            # extraction through registration. About ten minutes
just advisory-snapshot <build id>
just assess <build id>
```

The detailed steps and the points to check are in [Path B: assess a real build](../verify/build.md).

## A single job per program {#one-job}

`just` works as an interface only, so it holds no logic. One recipe makes no more than one call to one script, which means that script runs on its own without `just`. It is a shape that avoids a state where nobody can run the pipeline on a build machine with no task runner.

Values that differ per machine are kept out of the justfile as well, and `set dotenv-load := true` reads them from `.env`. Since `.env` is not committed, one machine's answers never land in a tracked file.

A program that only reads prints to stdout in a form another program can process, with diagnostics on stderr. This makes a shape in which both `eval "$(resolve-build.sh …)"` and `resolve-build.sh … | grep '^DB_DIR='` work.

Environment variables are not used as a channel between programs. "Run this inside the build environment" is a job of its own, so `scripts/in-build-env.sh` carries that job.

The reason for this separation is that sourcing `oe-init-build-env` inside a program that also does work creates a shared state nobody can see. Splitting that program in two later leaves the half that did not source the environment unable to reach `bitbake` through `PATH`. On top of that, nothing reports the omission.

Where one program holds two jobs, its exit status carries two meanings. One status is assigned per meaning, so that a caller can tell the two apart.

# Implementation status

This list sets out the implemented stages and features, what is out of scope on purpose, the undecided design decisions, and the known gaps. The figures measured on a real build are held by [Bases and denominators](findings/index.md) and the pages below it.

*A Japanese version of this page is at [日本語](../ja/status/)*

## Implemented stages and features {#implemented}

All of the major stages and features are implemented. The table below shows the state of each stage.

| Stage | State |
|---|---|
| extract, normalize, register | Implemented. Confirmed on a real build. `build_id` is identical after a re-extraction |
| compiled-sources index, freeze | Implemented. The digests are stable |
| partition, gate (verify and propose) | Implemented. Verify re-runs upstream's comparison on many records |
| crosscheck export and merge | Implemented. One package per component, holding every identifier that component has |
| reconcile interpret and verify | Implemented. Mechanical causes are settled before the model runs |
| route, score, severity | Implemented |
| overlay, regress, report | Implemented, including the write-time asymmetry test |
| the evidence bundle and the broker | Implemented. The scope, digest and access-log constraints all apply |
| the Skill runners (L2 and L3) | Implemented. One generation has run end to end against real models. The stub is kept so that every stage can run with no credentials |
| the review path | A GitHub pull request or `webapp/`. A repository picks one of the two |

How many records verify re-ran and how many it refused are canonical in [What the gate refused](findings/gate.md#reference-build-outcomes), and the output of running one generation end to end is held by [One generation end to end](findings/generation.md).

## Out of scope on purpose {#out-of-scope}

The items below are not implemented in this repository, and some of them are treated as the responsibility of the wider platform.

- licence determination
- policy evaluation with OPA
- ticket issuing
- dashboards
- one artefact that combines SBOM and VEX
- conversion to CSAF
- continuous monitoring

Combining SBOM and VEX contradicts the sixth of the [invariants](design/index.md#invariants), so it is not added. If upstream's statements and this repository's statements are mixed into one artefact, which author made which claim stops being readable.

## Undecided design decisions {#undecided}

Each of the open questions is a matter to settle as policy, because tuning a threshold settles neither of them.

**How to add a key to the extraction body after the freeze.** `build_id` is a digest of the extraction body, so adding a key to that body renames every build and leaves every assessment that cited one unable to resolve it. `BODY_KEYS` in `tools/yocto/extract.py` names the body's keys, and a test pins those keys together with the schema version. What has to be settled is the choice between "never add a key" and "change the schema version and add the key together with a registration log".

**How far to trust upstream's data in verify.** Upstream's comparison is trusted only where it ran against a genuine list of compiled sources. Whether a record exercised that trust is shown by `comparison_redone`. Loosening the condition reduces the number of records that reach a human, whereas tightening it increases that number. What counts as safe differs from one reader to the next, which makes this question one to treat as policy.

## Known gaps {#known-gaps}

For each item that is missing in implementation or in verification, what the gap is and the range it affects are given below.

**sstate and `do_create_spdx`.** Whether a change to `SPDX_INCLUDE_COMPILED_SOURCES` changes the task signature is unverified. If it does not change it, a restored task can supply an old SBOM, which makes this a question of assessment consistency. It does not touch the distributed document.

**Calibration.** None of the weights or thresholds has been through calibration. Because the corpus starts empty, regression detection starts working from the second generation. The weights in `policy/scoring.yaml` are a starting position.

**A model call needs a runner.** `scripts/run-skill.sh` itself does not call a model. How a harness, a model identifier and credentials reach CI is decided outside this repository, so `AAA_SKILL_RUNNER` has to be set. Two reference runners keep the contract of that setting.

**Transport of large artefacts is not wired.** Where a gigabyte-scale artefact goes is a decision for the deployment side, so this repository holds no location for it. A missing artefact shows up as a failure at the point of use.

**Branch conventions.** The pull-request script composes the body, yet it does not guess a branch naming scheme. The caller gives it as a variable.

**Editing Skill instructions is not scripted.** Turning a review comment into changed guidance amounts to inference. Appending comments mechanically produces a file that never converges, so the editing is left to a reviewed commit.

**The two `sbom-cve-check` artefacts are not equivalent, and which one is read matters.** Since the SPDX form and the lightweight form disagree, which one is read changes both the denominator and the number of findings the gate makes. The content of the disagreement is set out in [What the primary assessment left](findings/primary.md#which-artefact).

**SBOM Author Signature.** This is an element added in the CISA 2026 Minimum Elements. Neither Yocto nor this repository emits it, so the element is present in no artefact.

**Build-only components are not assessed.** They are excluded from the distributed SPDX, whereas they are kept in the index. These components belong to a pipeline bill of materials.

**Denominators.** Because the same quantity can be quoted against three different populations, every ratio has to state the denominator it uses. The definitions of the populations are canonical in [Bases and denominators](findings/index.md#populations).

## What comes next {#next}

The items to start on next are chosen from the table in [Not yet measured](findings/open.md#not-yet-measured), so this list puts a reference to that table rather than duplicating it.

Among the defects to report upstream, some have a patch and have been measured before and after on a full build. A claim made outside this repository carries the frozen manifest digest, so that whoever reads it can reproduce the same figures. The list of items is in [Defects to report upstream](findings/upstream.md).

## Tests pin the invariants {#tests-pin-the-invariants}

The seven invariants are pinned by one test per condition, so which condition broke is told by the name of the failing test.

What the tests read includes the vocabulary page as well. `tests/test_invariants.py` reads both language versions of [Vocabulary](reference/vocabulary.md) directly and checks that every value of each closed set appears there. `tests/audit.py` checks that every file name under `tools/` and `webapp/` appears somewhere in the pages.

Dropping a value or a file name from a page therefore fails a test. In other words, a disagreement between the documents and the code shows up as a failed audit.

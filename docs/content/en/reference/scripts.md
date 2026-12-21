# scripts and workflows

*A Japanese version of this page is at [日本語](../../ja/reference/scripts/)*

This page is an index of what each file in `scripts/` does, what each workflow in
`.github/workflows/` does, and what `scenarios/`, `tests/` and `runs/` hold, so that a
path of execution can be followed from one end to the other. Those two directories,
`tools/` and `skills/`, are covered instead by [tools and skills](files.md).

## Each script carries one job {#one-job}

One script does one job, and composition happens outside the script. That is, it happens
in another script or in a justfile recipe.

The outside world lives in `scripts/`, which is where the network, the model calls and
anything that talks to GitHub are. Those three are absent from `tools/`, which is
deterministic and never reaches the network.

Of those, the ones that show or prepare local state come first.

| File | Job |
|---|---|
| `init-env.sh` | Writes `.env`: the three answers about this machine (where the build tree is, which image to assess, where the validator jar is kept), asked interactively. The image cannot be guessed, because a deploy directory accumulates every image ever built into it |
| `clean.sh` | Removes what a run leaves behind, and nothing else. It never touches `registry/`. Removing tracked state is a decision, so `--registry` has to say so. Whether the tree is clean is a different question and belongs to `preflight.sh` |
| `preflight.sh` | Checks before a push: the tests, a clean tree, nothing in the registry that names a person or a machine, and no oversized blob. The registry is committed, so what goes in cannot be taken out later |
| `show-registry.py` | Prints what is registered and what carrying it costs: the builds with the database revisions they are pinned to, and the size on disk and in git. A synthetic registration is marked |
| `show-coverage.py` | Prints the 2026 CISA minimum element coverage of every registered build. It is a view and not a computation: `tools/sbom/normalize.py` works it out into the index and this reads it back. Every line carries its denominator |

## The pipeline {#pipeline-scripts}

| File | Job |
|---|---|
| `in-build-env.sh` | Runs one command inside the bitbake build environment. It has the shape of `env(1)`: set up the environment and exec. Everything that calls bitbake goes through it. The arguments are saved into an array before the source, because the bitbake-setup wrapper ends with `set --` and clears the positional parameters |
| `resolve-build.sh` | Asks the build, and prints the answers as `KEY=VALUE`. It only reads and records nothing. It can be `eval`-ed, so it composes |
| `extract-local.sh` | Stages 0-4, run by hand on the build machine, stopping at registration. It does not work out where anything is: it `eval`s the output of `resolve-build.sh` and runs the stages. Only the three stages that need bitbake go through `in-build-env.sh`. The intermediate file of recipe variables goes outside the run, through `mktemp`. Register copies everything it finds in the run, so a copy inside the run would be a second source for values the bundle already carries per component, and it would put a source no digest covers into the registry |
| `check-extract-result.sh` | Checks in one pass what `extract` produced and whether it can be assessed. It prints every CLI it runs, one per line. It does not mix the report with the verdict. The verdict has four items, the last being the recomputation of `registration_digest` |
| `fetch-sources.sh` | Fetches the upstream archive a Skill may be served source from, and refuses the wrong one. Both the URL and the digest come from the registration. An archive whose digest does not match is deleted rather than kept |
| `fetch-validator.sh` | Fetches the pinned SPDX validator and refuses anything that is not it. It is the one place in the repository that downloads a tool. The version, URL and expected digest are arguments |
| `derive-advisories.py` | Derives the build half of an advisory snapshot from the registration and the CVE databases the build pinned. No network is needed. It does not restate the definition of residual and calls `tools.yocto.partition` instead |
| `fetch-advisory-data.sh` | Fetches EPSS and KEV, two sources with different levels of guarantee. EPSS comes from FIRST, which publishes a dated file per day and keeps it, so a run can re-fetch the same day's file. KEV comes from CISA, which publishes only the catalogue as it stands at that moment, so our copy is the only record of it. EPSS is decompressed from `.gz` on the way in, because `severity.py` selects a reader by extension |
| `prefetch-patches.py` | Fetches the `.patch` of a fix commit once and pins it. The network is here because a derivation that depends on a live fetch answers differently under rate limiting, which is the variability the freeze removes |
| `scan-image.sh` | Asks Grype for a crosscheck. It takes the SPDX 2.3 from `tools.sbom.crosscheck export` as input and pins the output as the file the run cites. `AAA_GRYPE` replaces the binary |
| `scan-lookup.sh` | The exploratory scan. It covers only the components that hold a `use: lookup` identifier, and asks Grype while claiming a distro. It is a separate program from `scan-image.sh` because the claim is different. The counts are in [Recall after shipping](../findings/recall.md#post-ship-recall) |
| `build-advisory-snapshot.sh` | Composes the four above into one dated snapshot that never changes. It records into `snapshot.json` what came from where, with digests, and sets `synthetic: false` |
| `resolve-identities.sh` | Runs name matching deliberately. It is not in extraction, because the build machine has no credentials and the extraction is covered by the registration digest. It is not per run either, because an approved identifier is reused in every later generation. With an empty queue it does nothing and exits 0. The shape of the cost is in [An approved identifier is reused in every later generation](../findings/recall.md#identity-paid-once) |
| `fetch-pinned-inputs.sh` | Resolves a registered build's inputs into the run and verifies them by recomputing `registration_digest`. It is a partial implementation: fetching the large artefacts that are registered by digest alone is not wired up |
| `assess-run.sh` | One whole generation of the assessment. It is the single script that both the local scenario test and the GitHub workflow call, so what runs in CI is what was rehearsed locally. It runs from the registry resolution to the pull request body |
| `assess-local.sh` | Runs one generation by hand. It only resolves locally the three arguments `assess-run.sh` takes: the snapshot to use, the generation number, and the previous overlay. The transport is selected by the same rule as CI |
| `run-skill.sh` | Runs a Skill against a frozen run. It holds the entitlement table of inputs and tests the output before accepting it. The model call is deliberately unimplemented and delegated to `AAA_SKILL_RUNNER` |
| `skill_loop.py` | The harness a Skill actually needs: one subject at a time, reading through the broker. Every broker call is made with the run directory, so it lands in the access log. One subject, one conversation, with no history between subjects. A subject that exhausts its turns is reported as a failure and contributes nothing |
| `assess-packages.sh` | Asks the `integrated-assessment` Skill about the packages worth looking at. It is separate from `assess-run.sh` because the subject is a package rather than a record, and running it every generation would pay for answers nobody reads. The subject list comes from `tools/aaa/package_view.py` |
| `propose.sh` | Runs from gate propose through to finalize. With no affected files or no evidence bundle it prints that it cannot propose and continues empty, which is the correct result rather than a degradation |
| `openvex.sh` | Builds the run's OpenVEX document and puts it through both checks in the same pass. A non-conformant document fails the run. It keeps three claims apart: our own check, vexctl, and grype. The three arguments it assembles each have a source: the author is `AAA_VEX_AUTHOR`, or this checkout's git identity when that is unset; the timestamp is the manifest's `frozen_at`; the action statement is in `policy/triage-policy.yaml`. `propose.sh` and `just openvex` both call this script, so they share the same assembly |
| `fetch-vexctl.sh` | Fetches the pinned `openvex/vexctl` binary and refuses anything whose digest does not match the release. It is a sibling of `fetch-validator.sh` rather than a second job inside it |
| `validate-registered.sh` | Puts every registered document in front of the SPDX implementation again. It covers the registered artefact rather than what a run left behind, because that is what a recipient gets - and it also shows whether anything edited the registry |
| `skill-regression.sh` | A thin wrapper around `tools.aaa.regress check`. On the first generation, with no corpus, it exits 0 |
| `run-scenarios.sh` | The scenario test. It runs the whole loop locally and offline in one command, through the same chain of scripts the workflow calls. It covers three cases and clears the state it owns at the start, so it is idempotent |

## The improvement loop {#improvement-scripts}

| File | Job |
|---|---|
| `classify-improvement.sh` | Routes `improve: <target>: <detail>` to one artefact. It refuses to guess from prose, because a misroute reappears as a recurrence and destroys the measurement of convergence. `upstream_cve_status` leaves this repository |
| `update-registry.sh` | Records an approved identifier mapping. It refuses one with no evidence id |
| `update-policy.sh` | Rewrites one threshold. It never creates a key that does not exist. It warns that re-emitting the YAML loses the comments |
| `update-skill.sh` | Unimplemented, and not implementable here: rewriting instructions is inference rather than substitution. It assembles the request for a change, with evidence, and stops there |
| `open-pr.sh` | Opens the review pull request for a generation. The body is assembled by `tools/aaa/pr_body.py`. Branch naming and the remote are conventions, so it requires `AAA_BRANCH_PREFIX` and `AAA_BASE_BRANCH` |
| `open-skill-pr.sh` | The body of a correction pull request, with the checklist for before the merge: re-approve the regressions, record why a threshold moved, and decide whether it should go upstream |
| `register-vex.sh` | Records a run's approved OpenVEX document into the registry. It is the same act `review-merge.yml` performs on a merge, in a form a machine with no remote can run. The approver is an argument |
| `serve-review.sh` | Starts the review application against this machine's registry and runs. It does one job, so there is no flag that switches it to a different one. `AAA_REGISTRY` and `AAA_RUNS` decide what it reads |
| `walkthrough.sh` | Demonstrates the pipeline in front of a person. It presents the stages and the artefacts each one made, in 18 steps, printing the command every time. It only calls programs that already exist and holds no stage logic. The flags are `--pause`, `--from N`, `--to N`, `--plain` and `--run-extract`. The build extraction is shown rather than run by default, because bitbake needs 12 to 20 minutes, and `--run-extract` is what runs it for real. Only the assessment step writes a record, and the normalisation output goes under a `mktemp -d` |
| `publish-pages.sh` | Puts a built site on a branch as one commit that replaces the whole tree. It does not build. This is what lets Pages serve a branch rather than a workflow artefact |

## The model calls {#runners}

The files below implement the `AAA_SKILL_RUNNER` contract, which is what
`scripts/run-skill.sh` delegates a model call to.

| File | Content |
|---|---|
| `anthropic_runner.py` | The first-party API. It pins the model per layer, so a caller cannot promote a cheap task to an expensive model on its own. Batch rather than conversation, and output that does not parse as JSON is refused |
| `bedrock_runner.py` | AWS Bedrock. The same contract and the same pinning per layer. Credentials come from the environment's AWS chain. The model id has no default and is required |
| `stub_runner.py` | A deterministic stand-in. It does not simulate judgement; it exists to exercise everything around the inference step. Every output carries `_synthetic: true` |

## `.github/workflows/` {#workflows}

The directory holds seven files, and extraction is absent from them, because extraction
needs a machine with the build tree and therefore a self-hosted runner. Instead,
`scripts/extract-local.sh` is run by hand and `registry/` is pushed, so that registration
is the trigger.

| File | Content |
|---|---|
| `tests.yml` | Runs the invariant tests and the offline loop on a pull request and on a push. Without it, nobody has verified anything after a push. It does not go through `just`: the recipe is one line, and a task runner buys nothing there |
| `assess.yml` | One generation. It starts on a registration push, on a dispatch, and on a weekly schedule (the second clock, on which advisory data moves). It resolves the build, the generation and the previous overlay, selects the transport, calls `scripts/assess-run.sh`, and opens a pull request |
| `register-scenario-build.yml` | The entry on the GitHub side. It registers the synthetic test data into the registry, commits it, and dispatches assess - because a push made with `GITHUB_TOKEN` does not start a push trigger |
| `review-merge.yml` | A review ends two ways. Merging an assessment pull request is an approval, recorded into the corpus with an evidence fingerprint. Merging an improvement pull request dispatches the next generation, because an input changed |
| `skill-update.yml` | Routes an `improve:` comment, applies it to the named artefact, runs the regression check, opens a correction pull request, and reports back on the original one. A comment that cannot be routed fails with the reason on the pull request |
| `pages.yml` | Builds `docs/` with a pinned site generator and calls `scripts/publish-pages.sh` to put the site on `gh-pages`, which Pages serves. Enterprise Server has no artifact v2 API, so no action that needs it is used |

## `scenarios/` {#scenarios}

The directory holds synthetic test data, and every file in it is synthetic and says so.

| File | Content |
|---|---|
| `README.md` | The steps for both the GitHub version (registration is the trigger, the pull request is what is reviewed) and the local version, the repository settings, the three cases, what is stubbed, and how to remove the stub |
| `make_fixture.py` | Generates the deterministic synthetic test data, pinning the mtime of the archives. One component corresponds to each case |
| `register_fixture.py` | Registers the synthetic data through the real procedure, via `tools/aaa/register.py`, so the digests are verified downstream. The advisory snapshot runs on a different clock, so it is placed beside the build |
| `review.py` | The reviewer action on the scenario side. Only `approve`, and it refuses to approve a record with no proposal |

## `tests/` {#tests}

| File | Content |
|---|---|
| `test_invariants.py` | Tests that pin the invariants in `AGENTS.md` one at a time, rather than tests for coverage. A failure means the design moved and not that a helper broke. It includes the audit of the documents |
| `test_scenarios.py` | Confirms that the synthetic data goes through the real pipeline and lands on the verdict the design says it should. Each assertion corresponds to one case |
| `audit.py` | A mechanical sweep: every tool and every `webapp/` module imports, `--help` works, each is documented and tested, Skill frontmatter, script shebangs and `set -euo pipefail` and the execute bit, retired denominators, references to files that do not exist, and YAML parsing. Run it with `just audit` |

The rest of the files are tests grouped by the area they cover. Each of those pins one
thing: the `test_audit_*` files, such as `test_audit_advisory.py`, check an artefact end
to end; `test_layers.py` pins the direction of the imports; and `test_openvex.py` and
`test_schema.py` pin the formats.

## `runs/` {#runs}

`runs/` holds one line of `README.md`, and it is where an assessment run writes. It is
never edited by hand, because a correction arrives there as an input (invariant 7).
